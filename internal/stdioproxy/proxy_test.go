package stdioproxy

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"image/png"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/jsonrpc"
	"github.com/modelcontextprotocol/go-sdk/mcp"

	"git.tomadoi.com/4sterisk/droidbridge-mcp/internal/adb"
	"git.tomadoi.com/4sterisk/droidbridge-mcp/internal/audit"
	"git.tomadoi.com/4sterisk/droidbridge-mcp/internal/config"
	"git.tomadoi.com/4sterisk/droidbridge-mcp/internal/device"
	"git.tomadoi.com/4sterisk/droidbridge-mcp/internal/httpserver"
	"git.tomadoi.com/4sterisk/droidbridge-mcp/internal/testutil"
	"git.tomadoi.com/4sterisk/droidbridge-mcp/internal/tools"
)

const proxyToken = "proxy-bearer-token-0123456789-SECRET"

func TestMain(m *testing.M) {
	os.Exit(testutil.RunWithFakeADB(m))
}

type proxyEnv struct {
	home     string
	auditDir string
	logger   *audit.Logger
	ts       *httptest.Server
	endpoint string
}

func newProxyEnv(t *testing.T, fc testutil.FakeConfig) *proxyEnv {
	t.Helper()
	home := t.TempDir()
	if fc.Devices == "" {
		fc.Devices = testutil.DefaultDevices
	}
	testutil.WriteFakeConfig(t, home, fc)

	auditDir := filepath.Join(t.TempDir(), "audit")
	ts := httptest.NewUnstartedServer(http.NotFoundHandler())
	host := ts.Listener.Addr().String()

	cfg := config.Default()
	cfg.ADB.Path = testutil.FakeADBPath()
	cfg.Audit.Dir = auditDir
	cfg.Wireless.AllowCIDRs = []string{"192.168.0.0/16", "10.0.0.0/8", "172.16.0.0/12"}
	cfg.Limits.MaxOutputBytes = 1 << 20
	cfg.AllowedHosts = []string{host}
	if err := cfg.Validate(); err != nil {
		ts.Close()
		t.Fatalf("Validate: %v", err)
	}

	runner, err := adb.NewRunner(adb.RunnerOptions{
		Path:           testutil.FakeADBPath(),
		ServerPort:     5038,
		Home:           home,
		Timeout:        5 * time.Second,
		MaxOutputBytes: 1 << 20,
		MaxStderrBytes: 64 << 10,
	})
	if err != nil {
		ts.Close()
		t.Fatalf("NewRunner: %v", err)
	}
	logger, err := audit.NewLogger(auditDir, cfg)
	if err != nil {
		ts.Close()
		t.Fatalf("NewLogger: %v", err)
	}
	t.Cleanup(func() { _ = logger.Close() })

	svc := tools.NewService(cfg, runner, device.NewManager(runner), logger)
	srv, err := httpserver.New(cfg, proxyToken, svc, logger, "proxy-test-version")
	if err != nil {
		ts.Close()
		t.Fatalf("httpserver.New: %v", err)
	}
	ts.Config.Handler = srv.Handler()
	ts.Start()
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		_ = ts.Config.Shutdown(ctx)
		ts.Close()
	})
	return &proxyEnv{
		home:     home,
		auditDir: auditDir,
		logger:   logger,
		ts:       ts,
		endpoint: ts.URL + "/mcp",
	}
}

func resultText(t *testing.T, res *mcp.CallToolResult) string {
	t.Helper()
	for _, c := range res.Content {
		if tc, ok := c.(*mcp.TextContent); ok {
			return tc.Text
		}
	}
	t.Fatalf("result has no text content: %#v", res.Content)
	return ""
}

func TestProxyEndToEnd(t *testing.T) {
	env := newProxyEnv(t, testutil.FakeConfig{})
	defer env.ts.Close()

	inR, inW := io.Pipe()
	outR, outW := io.Pipe()
	defer inR.Close()
	defer outR.Close()

	proxyErrCh := make(chan error, 1)
	go func() {
		proxyErrCh <- Run(context.Background(), Options{
			URL:   env.endpoint,
			Token: proxyToken,
			In:    inR,
			Out:   outW,
		})
	}()

	client := mcp.NewClient(&mcp.Implementation{
		Name:    "stdio-proxy-client",
		Version: "0.9.0",
	}, nil)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	session, err := client.Connect(ctx, &mcp.IOTransport{
		Reader: outR,
		Writer: inW,
	}, nil)
	if err != nil {
		t.Fatalf("client.Connect via proxy: %v", err)
	}

	if initRes := session.InitializeResult(); initRes == nil || initRes.ServerInfo == nil || initRes.ServerInfo.Name != "droidbridge-mcp" {
		t.Fatalf("unexpected initialize result via proxy: %+v", initRes)
	}

	listed, err := session.ListTools(ctx, &mcp.ListToolsParams{})
	if err != nil {
		t.Fatalf("ListTools via proxy: %v", err)
	}
	if len(listed.Tools) != 22 {
		t.Fatalf("ListTools via proxy returned %d tools, want 22", len(listed.Tools))
	}
	foundScreenshot := false
	for _, tool := range listed.Tools {
		if tool.Name == "screenshot" {
			foundScreenshot = true
		}
	}
	if !foundScreenshot {
		t.Fatal("ListTools via proxy missing screenshot tool")
	}

	res, err := session.CallTool(ctx, &mcp.CallToolParams{
		Name:      "list_devices",
		Arguments: map[string]any{},
	})
	if err != nil {
		t.Fatalf("CallTool(list_devices) via proxy: %v", err)
	}
	if res.IsError || !strings.Contains(resultText(t, res), "emulator-5554") {
		t.Fatalf("list_devices via proxy failed: isError=%v content=%q", res.IsError, resultText(t, res))
	}

	res, err = session.CallTool(ctx, &mcp.CallToolParams{
		Name:      "screenshot",
		Arguments: map[string]any{},
	})
	if err != nil {
		t.Fatalf("CallTool(screenshot) via proxy: %v", err)
	}
	if res.IsError {
		t.Fatalf("screenshot via proxy failed: %s", resultText(t, res))
	}
	var imageContent *mcp.ImageContent
	for _, c := range res.Content {
		if ic, ok := c.(*mcp.ImageContent); ok {
			imageContent = ic
		}
	}
	if imageContent == nil {
		t.Fatal("screenshot via proxy missing image content")
	}
	if imageContent.MIMEType != "image/png" {
		t.Fatalf("screenshot MIME = %q, want image/png", imageContent.MIMEType)
	}
	cfg, err := png.DecodeConfig(bytes.NewReader(imageContent.Data))
	if err != nil {
		t.Fatalf("decode screenshot png via proxy: %v", err)
	}
	if cfg.Width != 2 || cfg.Height != 2 {
		t.Fatalf("screenshot dimensions via proxy = %dx%d, want 2x2", cfg.Width, cfg.Height)
	}

	// Audit records must carry HTTP metadata and MCP clientInfo from the stdio
	// client through the proxy.
	records, err := audit.Query(env.auditDir, audit.QueryOptions{Event: "tool_call"})
	if err != nil {
		t.Fatalf("audit.Query: %v", err)
	}
	toolsSeen := make(map[string]bool)
	for _, rec := range records {
		toolsSeen[rec.Tool] = true
		if rec.Remote == "" {
			t.Errorf("audit tool %s missing remote", rec.Tool)
		}
		if rec.ClientInfo.Name != "stdio-proxy-client" || rec.ClientInfo.Version != "0.9.0" {
			t.Errorf("audit tool %s clientInfo = %+v, want stdio-proxy-client/0.9.0", rec.Tool, rec.ClientInfo)
		}
		if rec.MCPSession == "" {
			t.Errorf("audit tool %s missing MCP session", rec.Tool)
		}
	}
	for _, want := range []string{"list_devices", "screenshot"} {
		if !toolsSeen[want] {
			t.Errorf("audit log missing tool_call for %s", want)
		}
	}
	if raw := testutil.RawAuditLog(t, env.auditDir); strings.Contains(raw, proxyToken) {
		t.Fatal("audit log leaked bearer token")
	}
	testutil.VerifyAudit(t, env.auditDir)

	// Closing the local client closes stdin to the proxy, which must exit
	// cleanly on EOF.
	if err := session.Close(); err != nil {
		t.Fatalf("session.Close: %v", err)
	}
	select {
	case err := <-proxyErrCh:
		if err != nil {
			t.Fatalf("proxy Run returned %v on stdin EOF, want nil", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("proxy did not exit on stdin EOF")
	}
}

func TestRedirectRefusedAndTokenNotForwarded(t *testing.T) {
	var (
		targetHits   atomic.Int32
		redirectHits atomic.Int32
		mu           sync.Mutex
		targetAuth   string
		redirectAuth string
	)
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		targetHits.Add(1)
		mu.Lock()
		targetAuth = r.Header.Get("Authorization")
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{}`)
	}))
	defer target.Close()
	redirector := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		redirectHits.Add(1)
		mu.Lock()
		redirectAuth = r.Header.Get("Authorization")
		mu.Unlock()
		http.Redirect(w, r, target.URL+"/mcp", http.StatusFound)
	}))
	defer redirector.Close()

	outR, outW := io.Pipe()
	defer outR.Close()
	defer outW.Close()

	initLine := `{"jsonrpc":"2.0","id":42,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"redirect-test","version":"1.0"}}}` + "\n"
	errCh := make(chan error, 1)
	go func() {
		errCh <- Run(context.Background(), Options{
			URL:        redirector.URL + "/mcp",
			Token:      proxyToken,
			In:         strings.NewReader(initLine),
			Out:        outW,
			HTTPClient: &http.Client{}, // proxy must still force redirect refusal
		})
	}()

	lineCh := make(chan []byte, 1)
	readErrCh := make(chan error, 1)
	go func() {
		br := bufio.NewReader(outR)
		line, err := br.ReadBytes('\n')
		if err != nil {
			readErrCh <- err
			return
		}
		lineCh <- line
	}()

	var line []byte
	select {
	case line = <-lineCh:
	case err := <-readErrCh:
		t.Fatalf("read proxy output: %v", err)
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for proxy error response")
	}

	msg, err := jsonrpc.DecodeMessage(bytes.TrimSpace(line))
	if err != nil {
		t.Fatalf("decode proxy output %q: %v", line, err)
	}
	resp, ok := msg.(*jsonrpc.Response)
	if !ok {
		t.Fatalf("proxy output is %T, want JSON-RPC response", msg)
	}
	if fmt.Sprint(resp.ID.Raw()) != "42" {
		t.Fatalf("error response ID = %v, want 42", resp.ID.Raw())
	}
	if resp.Error == nil {
		t.Fatal("proxy response has no error after redirect")
	}

	select {
	case runErr := <-errCh:
		if runErr == nil {
			t.Fatal("proxy Run succeeded despite redirect, want error")
		}
	case <-time.After(3 * time.Second):
		t.Fatal("proxy did not exit after redirect error")
	}

	if got := targetHits.Load(); got != 0 {
		t.Fatalf("redirect target received %d requests, want 0", got)
	}
	if got := redirectHits.Load(); got < 1 {
		t.Fatalf("redirecting server received %d requests, want at least 1", got)
	}
	mu.Lock()
	defer mu.Unlock()
	if targetAuth != "" {
		t.Fatalf("redirect target received Authorization header %q", targetAuth)
	}
	if redirectAuth != "Bearer "+proxyToken {
		t.Fatalf("redirecting server Authorization = %q", redirectAuth)
	}
}

func TestOptionsValidation(t *testing.T) {
	tests := []struct {
		name string
		opts Options
	}{
		{
			name: "empty URL",
			opts: Options{Token: proxyToken},
		},
		{
			name: "invalid URL",
			opts: Options{URL: "://bad", Token: proxyToken},
		},
		{
			name: "unsupported scheme",
			opts: Options{URL: "ftp://127.0.0.1:1/mcp", Token: proxyToken},
		},
		{
			name: "missing host",
			opts: Options{URL: "http:///mcp", Token: proxyToken},
		},
		{
			name: "empty token",
			opts: Options{URL: "http://127.0.0.1:1/mcp"},
		},
		{
			name: "token with newline",
			opts: Options{URL: "http://127.0.0.1:1/mcp", Token: "bad\ntoken"},
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			err := Run(context.Background(), tc.opts)
			if err == nil {
				t.Fatal("Run returned nil error, want validation error")
			}
			if tc.opts.Token != "" && strings.Contains(err.Error(), tc.opts.Token) {
				t.Fatalf("validation error leaked token: %v", err)
			}
		})
	}
}

func TestCleanExitOnEOFAndCancel(t *testing.T) {
	dummy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	defer dummy.Close()

	t.Run("stdin EOF", func(t *testing.T) {
		inR, inW := io.Pipe()
		_ = inW.Close()
		_, outW := io.Pipe()
		defer inR.Close()

		errCh := make(chan error, 1)
		go func() {
			errCh <- Run(context.Background(), Options{
				URL:   dummy.URL + "/mcp",
				Token: proxyToken,
				In:    inR,
				Out:   outW,
			})
		}()
		select {
		case err := <-errCh:
			if err != nil {
				t.Fatalf("Run returned %v on stdin EOF, want nil", err)
			}
		case <-time.After(3 * time.Second):
			t.Fatal("proxy did not exit on stdin EOF")
		}
	})

	t.Run("context cancellation", func(t *testing.T) {
		inR, inW := io.Pipe()
		outR, outW := io.Pipe()
		defer inW.Close()
		defer outR.Close()
		defer outW.Close()

		ctx, cancel := context.WithCancel(context.Background())
		errCh := make(chan error, 1)
		go func() {
			errCh <- Run(ctx, Options{
				URL:   dummy.URL + "/mcp",
				Token: proxyToken,
				In:    inR,
				Out:   outW,
			})
		}()
		time.Sleep(50 * time.Millisecond)
		cancel()
		select {
		case err := <-errCh:
			if err != nil {
				t.Fatalf("Run returned %v on context cancellation, want nil", err)
			}
		case <-time.After(3 * time.Second):
			t.Fatal("proxy did not exit on context cancellation")
		}
	})

	t.Run("server shutdown", func(t *testing.T) {
		env := newProxyEnv(t, testutil.FakeConfig{})
		inR, inW := io.Pipe()
		outR, outW := io.Pipe()
		defer inR.Close()
		defer outR.Close()

		errCh := make(chan error, 1)
		go func() {
			errCh <- Run(context.Background(), Options{
				URL:   env.endpoint,
				Token: proxyToken,
				In:    inR,
				Out:   outW,
			})
		}()

		br := bufio.NewReader(outR)
		initLine := `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"shutdown-test","version":"1.0"}}}` + "\n"
		if _, err := io.WriteString(inW, initLine); err != nil {
			t.Fatalf("write initialize: %v", err)
		}
		lineCh := make(chan []byte, 1)
		go func() {
			line, err := br.ReadBytes('\n')
			if err == nil {
				lineCh <- line
			}
		}()
		select {
		case line := <-lineCh:
			msg, err := jsonrpc.DecodeMessage(bytes.TrimSpace(line))
			if err != nil {
				t.Fatalf("decode initialize response: %v", err)
			}
			resp, ok := msg.(*jsonrpc.Response)
			if !ok || resp.Error != nil {
				t.Fatalf("unexpected initialize response: %#v", msg)
			}
		case <-time.After(3 * time.Second):
			t.Fatal("timed out waiting for initialize response")
		}

		// Shut down the remote server, then issue another request. The proxy
		// must return an error response preserving the request ID and terminate
		// without hanging.
		env.ts.Close()
		listLine := `{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}` + "\n"
		if _, err := io.WriteString(inW, listLine); err != nil {
			t.Fatalf("write tools/list: %v", err)
		}
		go func() {
			line, err := br.ReadBytes('\n')
			if err == nil {
				lineCh <- line
			}
		}()
		var errorLine []byte
		select {
		case errorLine = <-lineCh:
		case <-time.After(3 * time.Second):
			t.Fatal("timed out waiting for error response after server shutdown")
		}
		msg, err := jsonrpc.DecodeMessage(bytes.TrimSpace(errorLine))
		if err != nil {
			t.Fatalf("decode error response: %v", err)
		}
		resp, ok := msg.(*jsonrpc.Response)
		if !ok || fmt.Sprint(resp.ID.Raw()) != "2" || resp.Error == nil {
			t.Fatalf("unexpected error response after shutdown: %#v", msg)
		}
		select {
		case runErr := <-errCh:
			if runErr == nil {
				t.Fatal("Run returned nil after server shutdown failure, want error")
			}
		case <-time.After(3 * time.Second):
			t.Fatal("proxy did not terminate after server shutdown")
		}
		_ = inW.Close()
		_ = outW.Close()
	})
}

func TestParseErrorAndDrainPendingOnEOF(t *testing.T) {
	t.Run("invalid JSON returns ParseError", func(t *testing.T) {
		env := newProxyEnv(t, testutil.FakeConfig{})
		var out bytes.Buffer
		err := Run(context.Background(), Options{
			URL:   env.endpoint,
			Token: proxyToken,
			In:    strings.NewReader("not-valid-json\n"),
			Out:   &out,
		})
		if err != nil {
			t.Fatalf("Run: %v", err)
		}
		var resp struct {
			Error *struct {
				Code int64 `json:"code"`
			} `json:"error"`
		}
		if err := json.Unmarshal(bytes.TrimSpace(out.Bytes()), &resp); err != nil {
			t.Fatalf("decode parse error response %q: %v", out.String(), err)
		}
		if resp.Error == nil || resp.Error.Code != jsonrpc.CodeParseError {
			t.Fatalf("error = %+v, want code %d", resp.Error, jsonrpc.CodeParseError)
		}
	})

	t.Run("EOF drains in-flight request before exiting", func(t *testing.T) {
		env := newProxyEnv(t, testutil.FakeConfig{DelayMs: 150})
		initLine := `{"jsonrpc":"2.0","id":7,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"drain-test","version":"1.0"}}}` + "\n"
		var out bytes.Buffer
		err := Run(context.Background(), Options{
			URL:   env.endpoint,
			Token: proxyToken,
			In:    strings.NewReader(initLine),
			Out:   &out,
		})
		if err != nil {
			t.Fatalf("Run: %v", err)
		}
		msg, err := jsonrpc.DecodeMessage(bytes.TrimSpace(out.Bytes()))
		if err != nil {
			t.Fatalf("decode drained response %q: %v", out.String(), err)
		}
		resp, ok := msg.(*jsonrpc.Response)
		if !ok || fmt.Sprint(resp.ID.Raw()) != "7" || resp.Error != nil {
			t.Fatalf("unexpected drained response: %#v", msg)
		}
	})
}

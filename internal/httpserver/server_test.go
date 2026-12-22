package httpserver

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"git.tomadoi.com/4sterisk/droidbridge-mcp/internal/adb"
	"git.tomadoi.com/4sterisk/droidbridge-mcp/internal/audit"
	"git.tomadoi.com/4sterisk/droidbridge-mcp/internal/config"
	"git.tomadoi.com/4sterisk/droidbridge-mcp/internal/device"
	"git.tomadoi.com/4sterisk/droidbridge-mcp/internal/tools"
)

var fakeADBPath string

const (
	testToken  = "test-bearer-token-0123456789-SECRET"
	wrongToken = "wrong-bearer-token-9876543210-LEAKCHECK"
)

const defaultDevices = `List of devices attached
emulator-5554          device product:sdk_gphone64_x86_64 model:Pixel_7 device:panther transport_id:1
R58M123456A            unauthorized usb:1-1 transport_id:3
`

func TestMain(m *testing.M) {
	dir, err := os.MkdirTemp("", "droidbridge-httpserver-fake-adb-")
	if err != nil {
		panic(err)
	}
	bin := filepath.Join(dir, "fake-adb")
	goBin, err := exec.LookPath("go")
	if err != nil {
		goBin = filepath.Join(runtime.GOROOT(), "bin", "go")
	}
	cmd := exec.Command(goBin, "build", "-o", bin, ".")
	cmd.Dir = filepath.Join("..", "..", "testdata", "fake-adb")
	if out, err := cmd.CombinedOutput(); err != nil {
		_ = os.RemoveAll(dir)
		panic("build fake-adb: " + err.Error() + "\n" + string(out))
	}
	fakeADBPath = bin
	code := m.Run()
	_ = os.RemoveAll(dir)
	os.Exit(code)
}

type fakeConfig struct {
	Devices          string            `json:"devices,omitempty"`
	PhysicalSize     string            `json:"physicalSize,omitempty"`
	Battery          string            `json:"battery,omitempty"`
	Packages         []string          `json:"packages,omitempty"`
	Properties       map[string]string `json:"properties,omitempty"`
	UIAutomatorXML   string            `json:"uiautomatorXml,omitempty"`
	Logcat           string            `json:"logcat,omitempty"`
	Files            map[string]string `json:"files,omitempty"`
	ScreenshotBase64 string            `json:"screenshotBase64,omitempty"`
	DelayMs          int               `json:"delayMs,omitempty"`
}

func writeFakeConfig(t *testing.T, home string, fc fakeConfig) {
	t.Helper()
	data, err := json.Marshal(fc)
	if err != nil {
		t.Fatalf("marshal fake config: %v", err)
	}
	if err := os.WriteFile(filepath.Join(home, "fake-adb-config.json"), data, 0o600); err != nil {
		t.Fatalf("write fake config: %v", err)
	}
}

type testRuntime struct {
	cfg      config.Config
	svc      *tools.Service
	logger   *audit.Logger
	home     string
	auditDir string
}

func newTestRuntime(t *testing.T, fc fakeConfig, mutateCfg func(*config.Config)) *testRuntime {
	t.Helper()
	home := t.TempDir()
	if fc.Devices == "" {
		fc.Devices = defaultDevices
	}
	writeFakeConfig(t, home, fc)

	auditDir := filepath.Join(t.TempDir(), "audit")
	cfg := config.Default()
	cfg.ADB.Path = fakeADBPath
	cfg.Audit.Dir = auditDir
	cfg.Wireless.AllowCIDRs = []string{"192.168.0.0/16", "10.0.0.0/8", "172.16.0.0/12"}
	cfg.Limits.MaxOutputBytes = 1 << 20
	if mutateCfg != nil {
		mutateCfg(&cfg)
	}

	runner, err := adb.NewRunner(adb.RunnerOptions{
		Path:           fakeADBPath,
		ServerPort:     5038,
		Home:           home,
		Timeout:        5 * time.Second,
		MaxOutputBytes: 1 << 20,
		MaxStderrBytes: 64 << 10,
	})
	if err != nil {
		t.Fatalf("NewRunner: %v", err)
	}
	logger, err := audit.NewLogger(auditDir, cfg)
	if err != nil {
		t.Fatalf("NewLogger: %v", err)
	}
	t.Cleanup(func() { _ = logger.Close() })

	devices := device.NewManager(runner)
	svc := tools.NewService(cfg, runner, devices, logger)
	return &testRuntime{
		cfg:      cfg,
		svc:      svc,
		logger:   logger,
		home:     home,
		auditDir: auditDir,
	}
}

type httpTestEnv struct {
	*testRuntime
	t      *testing.T
	server *Server
	ts     *httptest.Server
	host   string
	base   string
	url    string
}

func newHTTPTestEnv(t *testing.T, fc fakeConfig, mutateCfg func(*config.Config)) *httpTestEnv {
	t.Helper()
	rt := newTestRuntime(t, fc, mutateCfg)
	ts := httptest.NewUnstartedServer(http.NotFoundHandler())
	host := ts.Listener.Addr().String()
	cfg := rt.cfg
	cfg.AllowedHosts = []string{host}
	if err := cfg.Validate(); err != nil {
		ts.Close()
		t.Fatalf("Validate: %v", err)
	}
	srv, err := New(cfg, testToken, rt.svc, rt.logger, "test-version")
	if err != nil {
		ts.Close()
		t.Fatalf("New: %v", err)
	}
	ts.Config.Handler = srv.Handler()
	ts.Start()
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		_ = ts.Config.Shutdown(ctx)
		ts.Close()
	})
	return &httpTestEnv{
		testRuntime: rt,
		t:           t,
		server:      srv,
		ts:          ts,
		host:        host,
		base:        ts.URL,
		url:         ts.URL + "/mcp",
	}
}

func (e *httpTestEnv) rawRequest(method, path string, body []byte, mutate func(*http.Request)) (*http.Response, []byte) {
	e.t.Helper()
	req, err := http.NewRequest(method, e.base+path, bytes.NewReader(body))
	if err != nil {
		e.t.Fatalf("NewRequest: %v", err)
	}
	if mutate != nil {
		mutate(req)
	}
	client := &http.Client{Timeout: 5 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		e.t.Fatalf("%s %s: %v", method, path, err)
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(resp.Body)
	if err != nil {
		e.t.Fatalf("read response: %v", err)
	}
	return resp, data
}

func setMCPHeaders(req *http.Request) {
	req.Header.Set("Accept", "application/json, text/event-stream")
	req.Header.Set("Content-Type", "application/json")
}

type bearerRT struct {
	token string
	base  http.RoundTripper
}

func (b *bearerRT) RoundTrip(req *http.Request) (*http.Response, error) {
	clone := req.Clone(req.Context())
	if clone.Header == nil {
		clone.Header = make(http.Header)
	}
	clone.Header.Set("Authorization", "Bearer "+b.token)
	return b.base.RoundTrip(clone)
}

func (e *httpTestEnv) connectMCP(t *testing.T, name, version string) *mcp.ClientSession {
	t.Helper()
	httpClient := &http.Client{
		Transport: &bearerRT{token: testToken, base: http.DefaultTransport},
	}
	client := mcp.NewClient(&mcp.Implementation{Name: name, Version: version}, nil)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	session, err := client.Connect(ctx, &mcp.StreamableClientTransport{
		Endpoint:   e.url,
		HTTPClient: httpClient,
	}, nil)
	if err != nil {
		t.Fatalf("mcp Connect: %v", err)
	}
	t.Cleanup(func() { _ = session.Close() })
	return session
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

func auditRecords(t *testing.T, dir string) []audit.Record {
	t.Helper()
	records, err := audit.Query(dir, audit.QueryOptions{})
	if err != nil {
		t.Fatalf("audit.Query: %v", err)
	}
	return records
}

func rawAuditLog(t *testing.T, dir string) string {
	t.Helper()
	matches, err := filepath.Glob(filepath.Join(dir, "audit-*.jsonl"))
	if err != nil {
		t.Fatalf("glob audit: %v", err)
	}
	var b strings.Builder
	for _, path := range matches {
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatalf("read audit file: %v", err)
		}
		b.Write(data)
	}
	return b.String()
}

func verifyAudit(t *testing.T, dir string) {
	t.Helper()
	results, err := audit.VerifyDir(dir)
	if err != nil {
		t.Fatalf("VerifyDir: %v", err)
	}
	if len(results) == 0 {
		t.Fatal("VerifyDir found no audit files")
	}
	for _, r := range results {
		if !r.OK {
			t.Fatalf("audit file %s failed verification: %v", r.Name, r.Err)
		}
	}
}

func TestHostOriginAndAuthValidation(t *testing.T) {
	env := newHTTPTestEnv(t, fakeConfig{}, nil)

	// Missing Bearer token -> 401.
	resp, _ := env.rawRequest(http.MethodPost, "/mcp", []byte(`{}`), func(req *http.Request) {
		setMCPHeaders(req)
	})
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("missing auth status = %d, want 401", resp.StatusCode)
	}
	if got := resp.Header.Get("WWW-Authenticate"); got != "Bearer" {
		t.Fatalf("WWW-Authenticate = %q, want Bearer", got)
	}

	// Wrong Bearer token -> 401.
	resp, _ = env.rawRequest(http.MethodPost, "/mcp", []byte(`{}`), func(req *http.Request) {
		setMCPHeaders(req)
		req.Header.Set("Authorization", "Bearer "+wrongToken)
	})
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("wrong auth status = %d, want 401", resp.StatusCode)
	}

	// Disallowed Host header -> 403.
	resp, _ = env.rawRequest(http.MethodPost, "/mcp", []byte(`{}`), func(req *http.Request) {
		setMCPHeaders(req)
		req.Host = "evil.example:8765"
		req.Header.Set("Authorization", "Bearer "+testToken)
	})
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("disallowed host status = %d, want 403", resp.StatusCode)
	}

	// Disallowed Origin header -> 403.
	resp, _ = env.rawRequest(http.MethodPost, "/mcp", []byte(`{}`), func(req *http.Request) {
		setMCPHeaders(req)
		req.Header.Set("Authorization", "Bearer "+testToken)
		req.Header.Set("Origin", "http://evil.example")
	})
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("disallowed origin status = %d, want 403", resp.StatusCode)
	}

	// Unparseable Origin header is also rejected.
	resp, _ = env.rawRequest(http.MethodPost, "/mcp", []byte(`{}`), func(req *http.Request) {
		setMCPHeaders(req)
		req.Header.Set("Authorization", "Bearer "+testToken)
		req.Header.Set("Origin", "null")
	})
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("invalid origin status = %d, want 403", resp.StatusCode)
	}

	// Allowed Origin passes middleware and reaches the MCP handler.
	resp, _ = env.rawRequest(http.MethodPost, "/mcp", []byte(`{}`), func(req *http.Request) {
		setMCPHeaders(req)
		req.Header.Set("Authorization", "Bearer "+testToken)
		req.Header.Set("Origin", "http://"+env.host)
	})
	if resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden {
		t.Fatalf("allowed origin rejected with %d", resp.StatusCode)
	}

	// /healthz requires no auth but does require an allowed Host.
	resp, body := env.rawRequest(http.MethodGet, "/healthz", nil, nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("healthz status = %d, want 200", resp.StatusCode)
	}
	var health map[string]string
	if err := json.Unmarshal(body, &health); err != nil || health["status"] != "ok" {
		t.Fatalf("healthz body = %q err=%v, want status ok", body, err)
	}
	resp, _ = env.rawRequest(http.MethodGet, "/healthz", nil, func(req *http.Request) {
		req.Host = "evil.example"
	})
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("healthz disallowed host status = %d, want 403", resp.StatusCode)
	}
	resp, _ = env.rawRequest(http.MethodGet, "/other", nil, nil)
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("unknown path status = %d, want 404", resp.StatusCode)
	}

	records := auditRecords(t, env.auditDir)
	var authFailed, hostRejected int
	for _, rec := range records {
		switch rec.Event {
		case "auth_failed":
			authFailed++
			if rec.Result != "denied" {
				t.Errorf("auth_failed result = %q, want denied", rec.Result)
			}
			if rec.Remote == "" {
				t.Error("auth_failed missing remote")
			}
		case "host_rejected":
			hostRejected++
			if rec.Result != "denied" {
				t.Errorf("host_rejected result = %q, want denied", rec.Result)
			}
			if rec.Remote == "" {
				t.Error("host_rejected missing remote")
			}
		}
	}
	if authFailed != 2 {
		t.Fatalf("auth_failed records = %d, want 2: %+v", authFailed, records)
	}
	if hostRejected != 4 {
		t.Fatalf("host_rejected records = %d, want 4: %+v", hostRejected, records)
	}
	raw := rawAuditLog(t, env.auditDir)
	if strings.Contains(raw, testToken) {
		t.Fatal("audit log leaked valid bearer token")
	}
	if strings.Contains(raw, wrongToken) {
		t.Fatal("audit log leaked provided wrong bearer token")
	}
	verifyAudit(t, env.auditDir)
}

func TestOversizedRequestBody(t *testing.T) {
	env := newHTTPTestEnv(t, fakeConfig{}, func(cfg *config.Config) {
		cfg.Limits.MaxRequestBytes = 128
	})
	big := []byte(strings.Repeat("A", 512))

	// Known Content-Length.
	resp, _ := env.rawRequest(http.MethodPost, "/mcp", big, func(req *http.Request) {
		setMCPHeaders(req)
		req.Header.Set("Authorization", "Bearer "+testToken)
	})
	if resp.StatusCode != http.StatusRequestEntityTooLarge {
		t.Fatalf("oversized known-length status = %d, want 413", resp.StatusCode)
	}

	// Chunked request with unknown Content-Length.
	resp, _ = env.rawRequest(http.MethodPost, "/mcp", big, func(req *http.Request) {
		setMCPHeaders(req)
		req.Header.Set("Authorization", "Bearer "+testToken)
		req.Body = io.NopCloser(bytes.NewReader(big))
		req.ContentLength = -1
	})
	if resp.StatusCode != http.StatusRequestEntityTooLarge {
		t.Fatalf("oversized chunked status = %d, want 413", resp.StatusCode)
	}

	// Under the limit reaches the handler (and fails JSON parsing, not 413).
	resp, _ = env.rawRequest(http.MethodPost, "/mcp", []byte(strings.Repeat("A", 64)), func(req *http.Request) {
		setMCPHeaders(req)
		req.Header.Set("Authorization", "Bearer "+testToken)
	})
	if resp.StatusCode == http.StatusRequestEntityTooLarge {
		t.Fatalf("small request unexpectedly rejected as 413")
	}

	// Server remains healthy after oversized requests.
	resp, _ = env.rawRequest(http.MethodGet, "/healthz", nil, nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("healthz after oversized requests = %d, want 200", resp.StatusCode)
	}
	verifyAudit(t, env.auditDir)
}

func TestConcurrencyLimitReturns429(t *testing.T) {
	env := newHTTPTestEnv(t, fakeConfig{DelayMs: 800}, func(cfg *config.Config) {
		cfg.Limits.MaxConcurrent = 1
	})
	session := env.connectMCP(t, "concurrency-client", "1.0.0")

	type callResult struct {
		res *mcp.CallToolResult
		err error
	}
	resCh := make(chan callResult, 1)
	start := time.Now()
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		res, err := session.CallTool(ctx, &mcp.CallToolParams{
			Name:      "list_devices",
			Arguments: map[string]any{},
		})
		resCh <- callResult{res: res, err: err}
	}()

	// Wait until fake-adb has logged the invocation, which means the POST is
	// inside the handler and holds the single concurrency slot.
	deadline := time.Now().Add(2 * time.Second)
	for {
		data, err := os.ReadFile(filepath.Join(env.home, "fake-adb-log.jsonl"))
		if err == nil && len(data) > 0 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("fake-adb did not start in time: %v", err)
		}
		time.Sleep(5 * time.Millisecond)
	}

	resp, _ := env.rawRequest(http.MethodPost, "/mcp", []byte(`{"jsonrpc":"2.0","method":"notifications/initialized"}`), func(req *http.Request) {
		setMCPHeaders(req)
		req.Header.Set("Authorization", "Bearer "+testToken)
	})
	if resp.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("concurrency overflow status = %d, want 429", resp.StatusCode)
	}
	if got := resp.Header.Get("Retry-After"); got != "1" {
		t.Fatalf("Retry-After = %q, want 1", got)
	}

	select {
	case out := <-resCh:
		if out.err != nil {
			t.Fatalf("in-flight CallTool failed: %v", out.err)
		}
		if out.res.IsError {
			t.Fatalf("in-flight CallTool returned tool error: %s", resultText(t, out.res))
		}
		if time.Since(start) < 400*time.Millisecond {
			t.Fatalf("in-flight CallTool returned too quickly (%v); delay config not applied", time.Since(start))
		}
	case <-time.After(5 * time.Second):
		t.Fatal("in-flight CallTool did not complete")
	}
	verifyAudit(t, env.auditDir)
}

type trackingReadCloser struct {
	reads atomic.Int64
	data  []byte
}

func (b *trackingReadCloser) Read(p []byte) (int, error) {
	b.reads.Add(1)
	if len(b.data) == 0 {
		return 0, io.EOF
	}
	n := copy(p, b.data)
	b.data = b.data[n:]
	return n, nil
}

func (b *trackingReadCloser) Close() error { return nil }

func TestConcurrencyLimitRejectsBeforeReadingBody(t *testing.T) {
	env := newHTTPTestEnv(t, fakeConfig{}, func(cfg *config.Config) {
		cfg.Limits.MaxConcurrent = 1
	})

	// Occupy the only concurrency slot so the request hits the 429 path.
	env.server.sem <- struct{}{}
	defer func() { <-env.server.sem }()

	body := &trackingReadCloser{data: []byte(`{"jsonrpc":"2.0","method":"notifications/initialized"}`)}
	req := httptest.NewRequest(http.MethodPost, env.base+"/mcp", body)
	req.Host = env.host
	req.Header.Set("Authorization", "Bearer "+testToken)
	setMCPHeaders(req)

	rec := httptest.NewRecorder()
	env.server.ServeHTTP(rec, req)

	resp := rec.Result()
	if resp.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("concurrency overflow status = %d, want 429", resp.StatusCode)
	}
	if got := resp.Header.Get("Retry-After"); got != "1" {
		t.Fatalf("Retry-After = %q, want 1", got)
	}
	if reads := body.reads.Load(); reads != 0 {
		t.Fatalf("request body was read %d times while semaphore was full, want 0", reads)
	}
}

func TestEndToEndStreamableHTTP(t *testing.T) {
	env := newHTTPTestEnv(t, fakeConfig{}, nil)
	session := env.connectMCP(t, "http-e2e-client", "1.2.3")

	initRes := session.InitializeResult()
	if initRes == nil || initRes.ServerInfo == nil || initRes.ServerInfo.Name != "droidbridge-mcp" {
		t.Fatalf("unexpected initialize result: %+v", initRes)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	listed, err := session.ListTools(ctx, &mcp.ListToolsParams{})
	if err != nil {
		t.Fatalf("ListTools: %v", err)
	}
	if len(listed.Tools) != 22 {
		t.Fatalf("ListTools returned %d tools, want 22", len(listed.Tools))
	}
	toolNames := make(map[string]bool, len(listed.Tools))
	for _, tool := range listed.Tools {
		toolNames[tool.Name] = true
	}
	for _, want := range []string{"list_devices", "tap"} {
		if !toolNames[want] {
			t.Errorf("ListTools missing %s", want)
		}
	}

	res, err := session.CallTool(ctx, &mcp.CallToolParams{
		Name:      "list_devices",
		Arguments: map[string]any{},
	})
	if err != nil {
		t.Fatalf("CallTool(list_devices): %v", err)
	}
	if res.IsError || !strings.Contains(resultText(t, res), "emulator-5554") {
		t.Fatalf("list_devices result = isError=%v content=%q", res.IsError, resultText(t, res))
	}

	res, err = session.CallTool(ctx, &mcp.CallToolParams{
		Name:      "tap",
		Arguments: map[string]any{"x": 10, "y": 20},
	})
	if err != nil {
		t.Fatalf("CallTool(tap): %v", err)
	}
	if res.IsError {
		t.Fatalf("tap failed: %s", resultText(t, res))
	}

	records := auditRecords(t, env.auditDir)
	toolRecords := make(map[string]audit.Record)
	for _, rec := range records {
		if rec.Event != "tool_call" {
			continue
		}
		toolRecords[rec.Tool] = rec
		if rec.Remote == "" {
			t.Errorf("tool %s audit record missing remote: %+v", rec.Tool, rec)
		}
		if rec.ClientInfo.Name != "http-e2e-client" || rec.ClientInfo.Version != "1.2.3" {
			t.Errorf("tool %s audit clientInfo = %+v, want http-e2e-client/1.2.3", rec.Tool, rec.ClientInfo)
		}
		if rec.MCPSession == "" {
			t.Errorf("tool %s audit record missing MCP session ID", rec.Tool)
		}
		if rec.Result != "ok" {
			t.Errorf("tool %s result = %q, want ok", rec.Tool, rec.Result)
		}
	}
	for _, want := range []string{"list_devices", "tap"} {
		if _, ok := toolRecords[want]; !ok {
			t.Errorf("missing audit record for tool %s", want)
		}
	}
	if raw := rawAuditLog(t, env.auditDir); strings.Contains(raw, testToken) {
		t.Fatal("audit log leaked bearer token")
	}
	verifyAudit(t, env.auditDir)
}

func freeAddr(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen free addr: %v", err)
	}
	addr := ln.Addr().String()
	if err := ln.Close(); err != nil {
		t.Fatalf("close free listener: %v", err)
	}
	return addr
}

func waitForHealth(t *testing.T, client *http.Client, endpoint string) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	var lastErr error
	for time.Now().Before(deadline) {
		resp, err := client.Get(endpoint + "/healthz")
		if err == nil {
			_, _ = io.Copy(io.Discard, resp.Body)
			_ = resp.Body.Close()
			if resp.StatusCode == http.StatusOK {
				return
			}
			lastErr = errors.New(resp.Status)
		} else {
			lastErr = err
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("server did not become healthy: %v", lastErr)
}

func TestListenAndServeGracefulShutdown(t *testing.T) {
	rt := newTestRuntime(t, fakeConfig{}, nil)
	addr := freeAddr(t)
	cfg := rt.cfg
	cfg.Listen = addr
	cfg.AllowedHosts = []string{addr}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("Validate: %v", err)
	}
	srv, err := New(cfg, testToken, rt.svc, rt.logger, "test-version")
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	errCh := make(chan error, 1)
	go func() { errCh <- srv.ListenAndServe(ctx) }()

	client := &http.Client{Timeout: time.Second}
	waitForHealth(t, client, "http://"+addr)

	cancel()
	select {
	case err := <-errCh:
		if err != nil {
			t.Fatalf("ListenAndServe returned %v, want nil", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("ListenAndServe did not shut down")
	}

	records := auditRecords(t, rt.auditDir)
	var sawStart, sawStop bool
	for _, rec := range records {
		switch rec.Event {
		case "server_start":
			sawStart = rec.Result == "ok"
		case "server_stop":
			sawStop = rec.Result == "ok"
		}
	}
	if !sawStart || !sawStop {
		t.Fatalf("missing server lifecycle audit records: start=%v stop=%v records=%+v", sawStart, sawStop, records)
	}
	verifyAudit(t, rt.auditDir)
}

func writeTestCertificate(t *testing.T) (string, string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "127.0.0.1"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		IPAddresses:           []net.IP{net.ParseIP("127.0.0.1")},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("CreateCertificate: %v", err)
	}
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatalf("MarshalECPrivateKey: %v", err)
	}
	dir := t.TempDir()
	certFile := filepath.Join(dir, "cert.pem")
	keyFile := filepath.Join(dir, "key.pem")
	if err := os.WriteFile(certFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600); err != nil {
		t.Fatalf("write cert: %v", err)
	}
	if err := os.WriteFile(keyFile, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}), 0o600); err != nil {
		t.Fatalf("write key: %v", err)
	}
	return certFile, keyFile
}

func TestListenAndServeTLS(t *testing.T) {
	certFile, keyFile := writeTestCertificate(t)
	rt := newTestRuntime(t, fakeConfig{}, func(cfg *config.Config) {
		cfg.TLS.CertFile = certFile
		cfg.TLS.KeyFile = keyFile
	})
	addr := freeAddr(t)
	cfg := rt.cfg
	cfg.Listen = addr
	cfg.AllowedHosts = []string{addr}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("Validate: %v", err)
	}
	srv, err := New(cfg, testToken, rt.svc, rt.logger, "test-version")
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	errCh := make(chan error, 1)
	go func() { errCh <- srv.ListenAndServe(ctx) }()

	client := &http.Client{
		Timeout: time.Second,
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{InsecureSkipVerify: true}, // test-only self-signed cert
		},
	}
	waitForHealth(t, client, "https://"+addr)

	cancel()
	select {
	case err := <-errCh:
		if err != nil {
			t.Fatalf("TLS ListenAndServe returned %v, want nil", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("TLS ListenAndServe did not shut down")
	}
	verifyAudit(t, rt.auditDir)
}

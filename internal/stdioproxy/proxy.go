// Package stdioproxy bridges a local newline-delimited JSON-RPC MCP client on
// stdio to a remote Streamable HTTP MCP endpoint.
package stdioproxy

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/modelcontextprotocol/go-sdk/jsonrpc"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// Options configures the stdio-to-HTTP proxy.
type Options struct {
	URL        string
	Token      string
	In         io.Reader
	Out        io.Writer
	ErrOut     io.Writer
	HTTPClient *http.Client
}

type inputEvent struct {
	msg      jsonrpc.Message
	parseErr bool
	err      error
}

type remoteEvent struct {
	msg jsonrpc.Message
	err error
}

// Run proxies newline-delimited JSON-RPC messages between In/Out and the
// remote Streamable HTTP endpoint until In reaches EOF, the remote connection
// fails, or ctx is cancelled.
func Run(ctx context.Context, opts Options) error {
	if ctx == nil {
		ctx = context.Background()
	}
	endpoint, client, err := prepare(opts)
	if err != nil {
		return err
	}

	in := opts.In
	if in == nil {
		in = os.Stdin
	}
	out := opts.Out
	if out == nil {
		out = os.Stdout
	}

	runCtx, cancel := context.WithCancel(ctx)
	defer cancel()

	transport := &mcp.StreamableClientTransport{
		Endpoint:             endpoint,
		HTTPClient:           client,
		DisableStandaloneSSE: true,
	}
	conn, err := transport.Connect(runCtx)
	if err != nil {
		return fmt.Errorf("connect to MCP server: %w", err)
	}
	defer closeConnection(conn)

	inputCh := make(chan inputEvent, 16)
	go readInput(runCtx, in, inputCh)
	remoteCh := make(chan remoteEvent, 16)
	go readRemote(runCtx, conn, remoteCh)

	pending := make(map[string]jsonrpc.ID)

	failPending := func(cause error) {
		msg := "upstream connection closed"
		if cause != nil {
			msg = "upstream connection error: " + cause.Error()
		}
		for key, id := range pending {
			delete(pending, key)
			_ = writeJSONRPCError(out, id, jsonrpc.CodeInternalError, msg)
		}
	}

	handleRemote := func(ev remoteEvent) error {
		if ev.err != nil {
			return ev.err
		}
		if resp, ok := ev.msg.(*jsonrpc.Response); ok {
			delete(pending, idKey(resp.ID))
		}
		if err := writeMessage(out, ev.msg); err != nil {
			return fmt.Errorf("write stdout: %w", err)
		}
		return nil
	}

	for {
		select {
		case <-runCtx.Done():
			failPending(ctx.Err())
			return nil

		case ev := <-inputCh:
			if ev.err != nil {
				if errors.Is(ev.err, io.EOF) {
					return drainPending(runCtx, out, pending, remoteCh, handleRemote, failPending)
				}
				return fmt.Errorf("read stdin: %w", ev.err)
			}
			if ev.parseErr {
				if err := writeParseError(out); err != nil {
					return fmt.Errorf("write stdout: %w", err)
				}
				continue
			}

			msg := ev.msg
			req, isCall := asCall(msg)
			if isCall {
				pending[idKey(req.ID)] = req.ID
			}
			if err := conn.Write(runCtx, msg); err != nil {
				if isCall {
					delete(pending, idKey(req.ID))
					_ = writeJSONRPCError(out, req.ID, jsonrpc.CodeInternalError, "upstream request failed: "+err.Error())
				}
				return fmt.Errorf("write to upstream: %w", err)
			}

		case ev := <-remoteCh:
			if ev.err != nil {
				failPending(ev.err)
				return fmt.Errorf("read from upstream: %w", ev.err)
			}
			if err := handleRemote(ev); err != nil {
				return err
			}
		}
	}
}

func drainPending(
	ctx context.Context,
	out io.Writer,
	pending map[string]jsonrpc.ID,
	remoteCh <-chan remoteEvent,
	handleRemote func(remoteEvent) error,
	failPending func(error),
) error {
	if len(pending) == 0 {
		return nil
	}
	timer := time.NewTimer(5 * time.Second)
	defer timer.Stop()
	for len(pending) > 0 {
		select {
		case <-ctx.Done():
			failPending(ctx.Err())
			return nil
		case ev := <-remoteCh:
			if ev.err != nil {
				failPending(ev.err)
				return fmt.Errorf("read from upstream: %w", ev.err)
			}
			if err := handleRemote(ev); err != nil {
				return err
			}
		case <-timer.C:
			err := errors.New("timed out waiting for in-flight upstream responses")
			failPending(err)
			return err
		}
	}
	return nil
}

func prepare(opts Options) (string, *http.Client, error) {
	if strings.TrimSpace(opts.URL) == "" {
		return "", nil, errors.New("stdioproxy: URL must not be empty")
	}
	u, err := url.Parse(opts.URL)
	if err != nil {
		return "", nil, fmt.Errorf("stdioproxy: invalid URL: %w", err)
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
		return "", nil, errors.New("stdioproxy: URL scheme must be http or https")
	}
	if u.Host == "" || u.Hostname() == "" {
		return "", nil, errors.New("stdioproxy: URL must include a host")
	}
	if strings.TrimSpace(opts.Token) == "" {
		return "", nil, errors.New("stdioproxy: token must not be empty")
	}
	for _, r := range opts.Token {
		if unicode.IsControl(r) {
			return "", nil, errors.New("stdioproxy: token must not contain control characters")
		}
	}

	var (
		base    http.RoundTripper
		timeout time.Duration
		jar     http.CookieJar
	)
	if opts.HTTPClient != nil {
		base = opts.HTTPClient.Transport
		timeout = opts.HTTPClient.Timeout
		jar = opts.HTTPClient.Jar
	}
	if base == nil {
		base = http.DefaultTransport
	}

	client := &http.Client{
		Transport: &bearerTransport{base: base, token: opts.Token},
		Timeout:   timeout,
		Jar:       jar,
		// Never follow redirects: doing so could forward the bearer token to
		// an attacker-controlled redirect target.
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	return u.String(), client, nil
}

type bearerTransport struct {
	base  http.RoundTripper
	token string
}

func (t *bearerTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	clone := req.Clone(req.Context())
	if clone.Header == nil {
		clone.Header = make(http.Header)
	}
	clone.Header.Set("Authorization", "Bearer "+t.token)
	return t.base.RoundTrip(clone)
}

func readInput(ctx context.Context, r io.Reader, ch chan<- inputEvent) {
	br := bufio.NewReaderSize(r, 64*1024)
	send := func(ev inputEvent) bool {
		select {
		case ch <- ev:
			return true
		case <-ctx.Done():
			return false
		}
	}

	for {
		line, err := br.ReadBytes('\n')
		if len(line) > 0 {
			trimmed := bytes.TrimSpace(line)
			if len(trimmed) > 0 {
				msg, decErr := jsonrpc.DecodeMessage(trimmed)
				if decErr != nil {
					if !send(inputEvent{parseErr: true}) {
						return
					}
				} else if !send(inputEvent{msg: msg}) {
					return
				}
			}
		}
		if err != nil {
			send(inputEvent{err: err})
			return
		}
	}
}

func readRemote(ctx context.Context, conn mcp.Connection, ch chan<- remoteEvent) {
	for {
		msg, err := conn.Read(ctx)
		if err != nil {
			select {
			case ch <- remoteEvent{err: err}:
			case <-ctx.Done():
			}
			return
		}
		select {
		case ch <- remoteEvent{msg: msg}:
		case <-ctx.Done():
			return
		}
	}
}

func asCall(msg jsonrpc.Message) (*jsonrpc.Request, bool) {
	req, ok := msg.(*jsonrpc.Request)
	if !ok || !req.IsCall() {
		return nil, false
	}
	return req, true
}

func idKey(id jsonrpc.ID) string {
	switch v := id.Raw().(type) {
	case string:
		return "s:" + v
	case int64:
		return "i:" + strconv.FormatInt(v, 10)
	default:
		return fmt.Sprintf("o:%T:%v", v, v)
	}
}

func writeMessage(w io.Writer, msg jsonrpc.Message) error {
	data, err := jsonrpc.EncodeMessage(msg)
	if err != nil {
		return fmt.Errorf("encode JSON-RPC message: %w", err)
	}
	data = append(data, '\n')
	n, err := w.Write(data)
	if err != nil {
		return err
	}
	if n != len(data) {
		return io.ErrShortWrite
	}
	return nil
}

func writeJSONRPCError(w io.Writer, id jsonrpc.ID, code int64, message string) error {
	resp := &jsonrpc.Response{
		ID: id,
		Error: &jsonrpc.Error{
			Code:    code,
			Message: message,
		},
	}
	return writeMessage(w, resp)
}

func writeParseError(w io.Writer) error {
	line := fmt.Sprintf("{\"jsonrpc\":\"2.0\",\"id\":null,\"error\":{\"code\":%d,\"message\":\"parse error\"}}\n", jsonrpc.CodeParseError)
	n, err := io.WriteString(w, line)
	if err != nil {
		return err
	}
	if n != len(line) {
		return io.ErrShortWrite
	}
	return nil
}

func closeConnection(conn mcp.Connection) {
	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = conn.Close()
	}()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
	}
}

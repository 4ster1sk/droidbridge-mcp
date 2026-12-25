// Package tools implements the MCP tool surface for droidbridge-mcp.
package tools

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"sync"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"git.tomadoi.com/4sterisk/droidbridge-mcp/internal/adb"
	"git.tomadoi.com/4sterisk/droidbridge-mcp/internal/audit"
	"git.tomadoi.com/4sterisk/droidbridge-mcp/internal/config"
	"git.tomadoi.com/4sterisk/droidbridge-mcp/internal/device"
)

// Service holds the dependencies shared by all MCP tool handlers.
type Service struct {
	cfg     config.Config
	runner  *adb.Runner
	devices *device.Manager
	audit   *audit.Logger
}

// NewService constructs a Service. If devices is nil it is derived from
// runner.
func NewService(cfg config.Config, runner *adb.Runner, devices *device.Manager, auditLogger *audit.Logger) *Service {
	if devices == nil && runner != nil {
		devices = device.NewManager(runner)
	}
	return &Service{
		cfg:     cfg,
		runner:  runner,
		devices: devices,
		audit:   auditLogger,
	}
}

// RequestMeta carries HTTP/session metadata attached to a request context by
// the server transport layer (Phase 4).
type RequestMeta struct {
	Remote        string
	MCPSession    string
	ClientName    string
	ClientVersion string
}

type requestMetaKey struct{}

// WithRequestMeta returns a copy of ctx carrying meta.
func WithRequestMeta(ctx context.Context, meta RequestMeta) context.Context {
	if ctx == nil {
		ctx = context.Background()
	}
	return context.WithValue(ctx, requestMetaKey{}, meta)
}

// RequestMetaFromContext returns the request metadata attached to ctx, if any.
func RequestMetaFromContext(ctx context.Context) RequestMeta {
	if ctx == nil {
		return RequestMeta{}
	}
	meta, _ := ctx.Value(requestMetaKey{}).(RequestMeta)
	return meta
}

// errDenied marks a policy denial so the audit wrapper can classify it as
// result="denied".
var errDenied = errors.New("operation denied")

type recorderKey struct{}

// callRecorder collects adb invocation metadata and explicit overrides for a
// single MCP tool call.
type callRecorder struct {
	mu               sync.Mutex
	serial           string
	last             adb.Result
	hasLast          bool
	screenshotSHA256 string
	suppressPreview  bool
	opErr            error
}

func withRecorder(ctx context.Context, rec *callRecorder) context.Context {
	return context.WithValue(ctx, recorderKey{}, rec)
}

func recorderFromContext(ctx context.Context) *callRecorder {
	if ctx == nil {
		return nil
	}
	rec, _ := ctx.Value(recorderKey{}).(*callRecorder)
	return rec
}

func (r *callRecorder) setSerial(serial string) {
	r.mu.Lock()
	r.serial = serial
	r.mu.Unlock()
}

func (r *callRecorder) setAdbResult(res adb.Result) {
	r.mu.Lock()
	r.last = res
	r.hasLast = true
	r.mu.Unlock()
}

func (r *callRecorder) setScreenshotSHA256(hash string) {
	r.mu.Lock()
	r.screenshotSHA256 = hash
	r.suppressPreview = true
	r.mu.Unlock()
}

func (r *callRecorder) setSuppressPreview() {
	r.mu.Lock()
	r.suppressPreview = true
	r.mu.Unlock()
}

func (r *callRecorder) setError(err error) {
	r.mu.Lock()
	r.opErr = err
	r.mu.Unlock()
}

// redactSecret removes secret from any recorded adb metadata so it cannot be
// persisted by the audit logger.
func (r *callRecorder) redactSecret(secret string) {
	if secret == "" {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if !r.hasLast {
		return
	}
	r.last.Stdout = []byte(strings.ReplaceAll(string(r.last.Stdout), secret, "[REDACTED]"))
	r.last.Stderr = []byte(strings.ReplaceAll(string(r.last.Stderr), secret, "[REDACTED]"))
	for i, a := range r.last.Args {
		r.last.Args[i] = strings.ReplaceAll(a, secret, "[REDACTED]")
	}
}

func (r *callRecorder) snapshot() (serial string, last adb.Result, hasLast bool, screenshotSHA string, suppressPreview bool, opErr error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.serial, r.last, r.hasLast, r.screenshotSHA256, r.suppressPreview, r.opErr
}

func (s *Service) recordAdbResult(ctx context.Context, res adb.Result) {
	if rec := recorderFromContext(ctx); rec != nil {
		rec.setAdbResult(res)
	}
}

func (s *Service) runAdb(ctx context.Context, serial string, args []string, stdin io.Reader) (adb.Result, error) {
	res, err := s.runner.Run(ctx, serial, args, stdin)
	s.recordAdbResult(ctx, res)
	return res, err
}

func (s *Service) runAdbWithTimeout(ctx context.Context, timeout time.Duration, serial string, args []string, stdin io.Reader) (adb.Result, error) {
	var (
		res adb.Result
		err error
	)
	if timeout > 0 {
		res, err = s.runner.RunWithTimeout(ctx, timeout, serial, args, stdin)
	} else {
		res, err = s.runner.Run(ctx, serial, args, stdin)
	}
	s.recordAdbResult(ctx, res)
	return res, err
}

func (s *Service) runAdbWithLimits(ctx context.Context, timeout time.Duration, serial string, args []string, stdin io.Reader, maxOutputBytes int) (adb.Result, error) {
	res, err := s.runner.RunWithLimits(ctx, timeout, serial, args, stdin, maxOutputBytes)
	s.recordAdbResult(ctx, res)
	return res, err
}

func (s *Service) resolveSerial(ctx context.Context, requested string) (string, error) {
	serial, err := s.devices.ResolveSerial(ctx, requested)
	if err != nil {
		return "", err
	}
	if rec := recorderFromContext(ctx); rec != nil {
		rec.setSerial(serial)
	}
	return serial, nil
}

// runTool is the shared wrapper for every MCP tool call. It measures duration,
// classifies the outcome, and writes one audit record with redacted arguments
// and adb metadata.
func (s *Service) runTool(
	ctx context.Context,
	req *mcp.CallToolRequest,
	tool string,
	requestedSerial string,
	args map[string]any,
	fn func(context.Context) (*mcp.CallToolResult, error),
) (*mcp.CallToolResult, any, error) {
	start := time.Now()
	rec := &callRecorder{}
	ctx = withRecorder(ctx, rec)

	res, err := fn(ctx)
	duration := time.Since(start)

	status := "ok"
	errMsg := ""
	if err != nil {
		if errors.Is(err, errDenied) {
			status = "denied"
		} else {
			status = "error"
		}
		errMsg = err.Error()
	} else if res != nil && res.IsError {
		status = "error"
		errMsg = resultErrorText(res)
	}

	serial, last, hasLast, screenshotSHA, suppressPreview, opErr := rec.snapshot()
	if status == "ok" && opErr != nil {
		status = "error"
		errMsg = opErr.Error()
	}
	if serial == "" {
		serial = requestedSerial
	}

	meta := RequestMetaFromContext(ctx)
	if req != nil && req.Session != nil {
		if meta.MCPSession == "" {
			meta.MCPSession = req.Session.ID()
		}
		if (meta.ClientName == "" || meta.ClientVersion == "") && req.Session.InitializeParams() != nil {
			if ci := req.Session.InitializeParams().ClientInfo; ci != nil {
				if meta.ClientName == "" {
					meta.ClientName = ci.Name
				}
				if meta.ClientVersion == "" {
					meta.ClientVersion = ci.Version
				}
			}
		}
	}

	record := audit.Record{
		Event:      "tool_call",
		MCPSession: meta.MCPSession,
		Remote:     meta.Remote,
		ClientInfo: audit.ClientInfo{Name: meta.ClientName, Version: meta.ClientVersion},
		Tool:       tool,
		Serial:     serial,
		Args:       args,
		Result:     status,
		DurationMs: duration.Milliseconds(),
		Error:      errMsg,
	}
	if hasLast {
		record.ADBArgs = last.Args
		record.ExitCode = last.ExitCode
		record.StdoutBytes = last.StdoutBytes
		if !suppressPreview {
			record.StdoutPreview = string(last.Stdout)
		}
		record.Stderr = string(last.Stderr)
		record.ScreenshotSHA256 = screenshotSHA
	} else if screenshotSHA != "" {
		record.ScreenshotSHA256 = screenshotSHA
	}
	if s.audit != nil {
		if logErr := s.audit.Log(record); logErr != nil && err == nil {
			err = fmt.Errorf("write audit record: %w", logErr)
			res = nil
		}
	}

	if err != nil {
		return nil, nil, err
	}
	return res, nil, nil
}

func resultErrorText(res *mcp.CallToolResult) string {
	if res == nil {
		return ""
	}
	for _, c := range res.Content {
		if tc, ok := c.(*mcp.TextContent); ok {
			return tc.Text
		}
	}
	return "tool returned an error"
}

// toArgsMap converts a typed tool input into a plain map for audit logging.
func toArgsMap(v any) map[string]any {
	if v == nil {
		return nil
	}
	if m, ok := v.(map[string]any); ok {
		return m
	}
	data, err := json.Marshal(v)
	if err != nil {
		return map[string]any{"error": "marshal args"}
	}
	var m map[string]any
	if err := json.Unmarshal(data, &m); err != nil {
		return map[string]any{"error": "unmarshal args"}
	}
	return m
}

func jsonResult(v any) (*mcp.CallToolResult, error) {
	data, err := json.Marshal(v)
	if err != nil {
		return nil, fmt.Errorf("marshal result: %w", err)
	}
	return &mcp.CallToolResult{
		Content: []mcp.Content{&mcp.TextContent{Text: string(data)}},
	}, nil
}

func textResult(text string) *mcp.CallToolResult {
	return &mcp.CallToolResult{
		Content: []mcp.Content{&mcp.TextContent{Text: text}},
	}
}

// Package httpserver exposes the droidbridge MCP service over the Streamable
// HTTP transport with host, origin, bearer token, request size, and
// concurrency protections.
package httpserver

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"git.tomadoi.com/4sterisk/droidbridge-mcp/internal/audit"
	"git.tomadoi.com/4sterisk/droidbridge-mcp/internal/config"
	"git.tomadoi.com/4sterisk/droidbridge-mcp/internal/tools"
)

const (
	mcpPath               = "/mcp"
	healthPath            = "/healthz"
	defaultSessionTimeout = 30 * time.Minute
	bodyReadTimeout       = 30 * time.Second
	denyAuditBurst        = 30
	denyAuditRefill       = time.Second
)

type denyAuditLimiter struct {
	mu     sync.Mutex
	tokens float64
	last   time.Time
	now    func() time.Time
}

func newDenyAuditLimiter() *denyAuditLimiter {
	nowFn := time.Now
	return &denyAuditLimiter{
		tokens: denyAuditBurst,
		last:   nowFn(),
		now:    nowFn,
	}
}

func (l *denyAuditLimiter) allow() bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.now()
	if elapsed := now.Sub(l.last); elapsed > 0 {
		l.tokens += float64(elapsed) / float64(denyAuditRefill)
		if l.tokens > denyAuditBurst {
			l.tokens = denyAuditBurst
		}
		l.last = now
	}
	if l.tokens < 1 {
		return false
	}
	l.tokens--
	return true
}

func newStreamableHTTPOptions() *mcp.StreamableHTTPOptions {
	return &mcp.StreamableHTTPOptions{
		SessionTimeout: defaultSessionTimeout,
		// Host and Origin validation is performed by this package's
		// middleware against cfg.AllowedHosts, so disable the SDK's
		// localhost-only heuristic.
		DisableLocalhostProtection: true,
	}
}

// Server wraps an *http.Server and a StreamableHTTPHandler with request
// validation middleware.
type Server struct {
	cfg          config.Config
	tokenHash    [sha256.Size]byte
	allowedHosts map[string]struct{}
	audit        *audit.Logger
	mcpHandler   *mcp.StreamableHTTPHandler
	httpServer   *http.Server
	sem          chan struct{}
	denyLimiter  *denyAuditLimiter
}

// New constructs a Server. It rejects an empty token and an empty allowed host
// list. The returned Server is ready to be used as an http.Handler via Handler
// or to serve directly via ListenAndServe.
func New(cfg config.Config, token string, svc *tools.Service, auditLogger *audit.Logger, version string) (*Server, error) {
	if err := config.ValidateToken(token); err != nil {
		return nil, fmt.Errorf("bearer %w", err)
	}
	if svc == nil {
		return nil, errors.New("tools service must not be nil")
	}

	allowedHosts := make(map[string]struct{}, len(cfg.AllowedHosts))
	for _, raw := range cfg.AllowedHosts {
		host := strings.ToLower(strings.TrimSpace(raw))
		if host != "" {
			allowedHosts[host] = struct{}{}
		}
	}
	if len(allowedHosts) == 0 {
		return nil, errors.New("allowedHosts must not be empty")
	}

	hasCert := cfg.TLS.CertFile != ""
	hasKey := cfg.TLS.KeyFile != ""
	if hasCert != hasKey {
		return nil, errors.New("tls.certFile and tls.keyFile must both be set or both be empty")
	}

	defaults := config.Default()
	if cfg.Limits.MaxConcurrent <= 0 {
		cfg.Limits.MaxConcurrent = defaults.Limits.MaxConcurrent
	}
	if cfg.Limits.MaxRequestBytes <= 0 {
		cfg.Limits.MaxRequestBytes = defaults.Limits.MaxRequestBytes
	}

	mcpServer := tools.NewServer(svc, version)
	mcpHandler := mcp.NewStreamableHTTPHandler(
		func(*http.Request) *mcp.Server { return mcpServer },
		newStreamableHTTPOptions(),
	)

	s := &Server{
		cfg:          cfg,
		allowedHosts: allowedHosts,
		audit:        auditLogger,
		mcpHandler:   mcpHandler,
		sem:          make(chan struct{}, cfg.Limits.MaxConcurrent),
		denyLimiter:  newDenyAuditLimiter(),
	}
	s.tokenHash = sha256.Sum256([]byte(token))
	s.httpServer = &http.Server{
		Addr:              cfg.Listen,
		Handler:           s,
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       120 * time.Second,
	}
	return s, nil
}

// Handler returns the root HTTP handler. It is exported so tests and callers
// can mount the server on an arbitrary listener.
func (s *Server) Handler() http.Handler {
	return s
}

// ServeHTTP routes only /mcp and /healthz.
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	switch r.URL.Path {
	case mcpPath:
		s.serveMCP(w, r)
	case healthPath:
		s.serveHealthz(w, r)
	default:
		http.NotFound(w, r)
	}
}

func (s *Server) serveHealthz(w http.ResponseWriter, r *http.Request) {
	if !s.checkHost(w, r) {
		return
	}
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
	if r.Method != http.MethodHead {
		_, _ = w.Write([]byte("{\"status\":\"ok\"}\n"))
	}
}

func (s *Server) serveMCP(w http.ResponseWriter, r *http.Request) {
	remote := remoteIP(r.RemoteAddr)
	sessionID := r.Header.Get("Mcp-Session-Id")

	// 1. Host and Origin validation protects against DNS rebinding and CSRF.
	if !s.hostAllowed(r.Host) {
		s.deny("host_rejected", remote, sessionID, "disallowed Host header")
		http.Error(w, "forbidden: disallowed Host header", http.StatusForbidden)
		return
	}
	if origins := r.Header.Values("Origin"); len(origins) > 0 {
		for _, origin := range origins {
			if !s.originAllowed(origin) {
				s.deny("host_rejected", remote, sessionID, "disallowed Origin header")
				http.Error(w, "forbidden: disallowed Origin header", http.StatusForbidden)
				return
			}
		}
	}

	// 2. Bearer authentication is mandatory for every /mcp request.
	if !s.authorized(r.Header.Get("Authorization")) {
		s.deny("auth_failed", remote, sessionID, "invalid bearer token")
		w.Header().Set("WWW-Authenticate", "Bearer")
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}

	// 3. Request metadata is exposed to tool handlers via context.
	meta := tools.RequestMeta{
		Remote:     remote,
		MCPSession: sessionID,
	}
	r = r.WithContext(tools.WithRequestMeta(r.Context(), meta))

	// 4. Limit concurrent non-SSE POST requests. GET SSE streams and DELETE
	// requests are not gated by this semaphore so they cannot deadlock tool
	// calls. Acquire the slot before reading/buffering the request body so
	// rejected requests do not consume MaxRequestBytes each.
	if r.Method == http.MethodPost {
		select {
		case s.sem <- struct{}{}:
			defer func() { <-s.sem }()
		default:
			w.Header().Set("Retry-After", "1")
			http.Error(w, "too many concurrent requests", http.StatusTooManyRequests)
			return
		}
	}

	// 5. Enforce the maximum request body size and return 413 cleanly.
	if !s.enforceBodyLimit(w, r) {
		return
	}

	s.mcpHandler.ServeHTTP(w, r)
}

func (s *Server) enforceBodyLimit(w http.ResponseWriter, r *http.Request) bool {
	if r.Method != http.MethodPost && r.Method != http.MethodPut {
		return true
	}
	maxBytes := s.cfg.Limits.MaxRequestBytes
	if r.Body == nil {
		r.Body = http.NoBody
		return true
	}
	if r.ContentLength > maxBytes {
		_ = r.Body.Close()
		http.Error(w, "request body too large", http.StatusRequestEntityTooLarge)
		return false
	}
	rc := http.NewResponseController(w)
	_ = rc.SetReadDeadline(time.Now().Add(bodyReadTimeout))
	defer func() { _ = rc.SetReadDeadline(time.Time{}) }()

	r.Body = http.MaxBytesReader(w, r.Body, maxBytes)
	body, err := io.ReadAll(r.Body)
	_ = r.Body.Close()
	if err != nil {
		var maxErr *http.MaxBytesError
		if errors.As(err, &maxErr) {
			http.Error(w, "request body too large", http.StatusRequestEntityTooLarge)
		} else {
			http.Error(w, "failed to read request body", http.StatusBadRequest)
		}
		return false
	}
	r.Body = io.NopCloser(bytes.NewReader(body))
	r.ContentLength = int64(len(body))
	return true
}

func (s *Server) checkHost(w http.ResponseWriter, r *http.Request) bool {
	if !s.hostAllowed(r.Host) {
		s.deny("host_rejected", remoteIP(r.RemoteAddr), r.Header.Get("Mcp-Session-Id"), "disallowed Host header")
		http.Error(w, "forbidden: disallowed Host header", http.StatusForbidden)
		return false
	}
	return true
}

func (s *Server) hostAllowed(host string) bool {
	host = strings.ToLower(strings.TrimSpace(host))
	if host == "" || strings.ContainsAny(host, " \t\r\n") {
		return false
	}
	_, ok := s.allowedHosts[host]
	return ok
}

func (s *Server) originAllowed(origin string) bool {
	origin = strings.TrimSpace(origin)
	if origin == "" {
		return false
	}
	u, err := url.Parse(origin)
	if err != nil || u.Opaque != "" || u.User != nil || u.Host == "" {
		return false
	}
	if scheme := strings.ToLower(u.Scheme); scheme != "http" && scheme != "https" {
		return false
	}
	if u.Path != "" || u.RawQuery != "" || u.Fragment != "" {
		return false
	}
	return s.hostAllowed(u.Host)
}

func (s *Server) authorized(header string) bool {
	const prefix = "bearer "
	if len(header) < len(prefix) || !strings.EqualFold(header[:len(prefix)], prefix) {
		return false
	}
	candidate := header[len(prefix):]
	if candidate == "" {
		return false
	}
	digest := sha256.Sum256([]byte(candidate))
	return subtle.ConstantTimeCompare(digest[:], s.tokenHash[:]) == 1
}

func (s *Server) deny(event, remote, session, msg string) {
	if s.denyLimiter != nil && !s.denyLimiter.allow() {
		return
	}
	s.logAudit(audit.Record{
		Event:      event,
		MCPSession: session,
		Remote:     remote,
		Result:     "denied",
		Error:      msg,
	})
}

func (s *Server) logAudit(rec audit.Record) {
	if s.audit == nil {
		return
	}
	_ = s.audit.Log(rec)
}

func remoteIP(addr string) string {
	host, _, err := net.SplitHostPort(addr)
	if err == nil {
		return host
	}
	return addr
}

// ListenAndServe starts the HTTP or HTTPS server and shuts it down gracefully
// when ctx is cancelled.
func (s *Server) ListenAndServe(ctx context.Context) error {
	if ctx == nil {
		ctx = context.Background()
	}
	srv := s.httpServer

	ln, err := net.Listen("tcp", srv.Addr)
	if err != nil {
		return fmt.Errorf("listen on %s: %w", srv.Addr, err)
	}

	useTLS := s.cfg.TLS.CertFile != "" && s.cfg.TLS.KeyFile != ""
	if useTLS {
		cert, err := tls.LoadX509KeyPair(s.cfg.TLS.CertFile, s.cfg.TLS.KeyFile)
		if err != nil {
			_ = ln.Close()
			return fmt.Errorf("load TLS certificate: %w", err)
		}
		srv.TLSConfig = &tls.Config{
			Certificates: []tls.Certificate{cert},
			MinVersion:   tls.VersionTLS12,
		}
	}

	s.logAudit(audit.Record{
		Event:  "server_start",
		Result: "ok",
		Extra: map[string]any{
			"listen": s.cfg.Listen,
			"tls":    useTLS,
		},
	})

	errCh := make(chan error, 1)
	go func() {
		if useTLS {
			errCh <- srv.ServeTLS(ln, "", "")
		} else {
			errCh <- srv.Serve(ln)
		}
	}()

	select {
	case serveErr := <-errCh:
		if errors.Is(serveErr, http.ErrServerClosed) {
			serveErr = nil
		}
		s.logServerStop(serveErr)
		return serveErr

	case <-ctx.Done():
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		shutdownErr := srv.Shutdown(shutdownCtx)
		if shutdownErr != nil {
			_ = srv.Close()
		}
		serveErr := <-errCh
		if errors.Is(serveErr, http.ErrServerClosed) {
			serveErr = nil
		}
		finalErr := shutdownErr
		if finalErr == nil {
			finalErr = serveErr
		}
		s.logServerStop(finalErr)
		return finalErr
	}
}

func (s *Server) logServerStop(err error) {
	rec := audit.Record{
		Event:  "server_stop",
		Result: "ok",
		Extra: map[string]any{
			"listen": s.cfg.Listen,
			"tls":    s.cfg.TLS.CertFile != "" && s.cfg.TLS.KeyFile != "",
		},
	}
	if err != nil {
		rec.Result = "error"
		rec.Error = err.Error()
	}
	s.logAudit(rec)
}

// Package admin implements a minimal Unix domain socket listener that accepts
// only host viewer lifecycle events and records them in the audit log.
package admin

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"git.tomadoi.com/4sterisk/droidbridge-mcp/internal/audit"
)

const (
	// EventViewerStart is emitted when a host viewer starts.
	EventViewerStart = "viewer_start"
	// EventViewerStop is emitted when a host viewer exits.
	EventViewerStop = "viewer_stop"

	// DefaultMaxMessageBytes is the maximum JSON line size accepted.
	DefaultMaxMessageBytes = 4 << 10
	// DefaultReadTimeout bounds how long a client may stay idle per line.
	DefaultReadTimeout = 5 * time.Second
	// DefaultMaxConnections bounds concurrent client connections.
	DefaultMaxConnections = 16
	// DefaultSendTimeout bounds SendEvent dial, write, and acknowledgement.
	DefaultSendTimeout = 2 * time.Second

	socketMode = 0o660
	viewGroup  = "droidbridge-view"
)

// ViewerEvent is the only payload accepted by the admin socket. It describes a
// host-side viewer process without carrying any device commands or authority.
type ViewerEvent struct {
	Event      string `json:"event"`
	Serial     string `json:"serial,omitempty"`
	User       string `json:"user,omitempty"`
	PID        int    `json:"pid,omitempty"`
	Control    bool   `json:"control"`
	ExitCode   int    `json:"exitCode"`
	DurationMs int64  `json:"durationMs,omitempty"`
	Error      string `json:"error,omitempty"`
}

var (
	errLineTooLong = errors.New("admin: message exceeds maximum size")
)

// ValidateEventType returns nil only for viewer_start and viewer_stop.
func ValidateEventType(event string) error {
	switch event {
	case EventViewerStart, EventViewerStop:
		return nil
	default:
		return fmt.Errorf("admin: event type %q is not allowed", event)
	}
}

// Server is a minimal Unix socket server that accepts viewer events and writes
// them to an *audit.Logger.
type Server struct {
	socketPath      string
	audit           *audit.Logger
	maxMessageBytes int
	readTimeout     time.Duration
	maxConns        int

	mu     sync.Mutex
	ln     *net.UnixListener
	conns  map[net.Conn]struct{}
	sem    chan struct{}
	closed bool
	wg     sync.WaitGroup
}

// NewServer validates arguments and returns a Server. Call Start to bind and
// begin accepting connections.
func NewServer(socketPath string, logger *audit.Logger) (*Server, error) {
	if strings.TrimSpace(socketPath) == "" {
		return nil, errors.New("admin: socket path must not be empty")
	}
	if strings.ContainsRune(socketPath, 0) {
		return nil, errors.New("admin: socket path contains NUL byte")
	}
	if !filepath.IsAbs(socketPath) {
		return nil, errors.New("admin: socket path must be absolute")
	}
	if logger == nil {
		return nil, errors.New("admin: audit logger must not be nil")
	}
	return &Server{
		socketPath:      socketPath,
		audit:           logger,
		maxMessageBytes: DefaultMaxMessageBytes,
		readTimeout:     DefaultReadTimeout,
		maxConns:        DefaultMaxConnections,
	}, nil
}

// Start removes a stale socket (never a regular file), binds the Unix socket,
// sets its permissions to 0660, and starts accepting connections.
func (s *Server) Start() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return errors.New("admin: server is closed")
	}
	if s.ln != nil {
		return errors.New("admin: server already started")
	}

	dir := filepath.Dir(s.socketPath)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return fmt.Errorf("admin: create socket directory %s: %w", dir, err)
	}

	info, err := os.Lstat(s.socketPath)
	switch {
	case err == nil:
		if info.Mode()&os.ModeSocket == 0 {
			return fmt.Errorf("admin: refusing to remove non-socket file %s", s.socketPath)
		}
		if err := os.Remove(s.socketPath); err != nil {
			return fmt.Errorf("admin: remove stale socket %s: %w", s.socketPath, err)
		}
	case errors.Is(err, os.ErrNotExist):
		// Nothing to remove.
	default:
		return fmt.Errorf("admin: stat socket %s: %w", s.socketPath, err)
	}

	addr := &net.UnixAddr{Name: s.socketPath, Net: "unix"}
	ln, err := net.ListenUnix("unix", addr)
	if err != nil {
		return fmt.Errorf("admin: listen on %s: %w", s.socketPath, err)
	}
	ln.SetUnlinkOnClose(true)

	if err := os.Chmod(s.socketPath, socketMode); err != nil {
		_ = ln.Close()
		_ = os.Remove(s.socketPath)
		return fmt.Errorf("admin: chmod socket %s: %w", s.socketPath, err)
	}
	// Best-effort: make the socket group-accessible to droidbridge-view so
	// viewer group members can report events without audit directory access.
	if grp, lookupErr := user.LookupGroup(viewGroup); lookupErr == nil {
		if gid, convErr := strconv.Atoi(grp.Gid); convErr == nil {
			_ = os.Chown(s.socketPath, -1, gid)
		}
	}

	s.ln = ln
	s.conns = make(map[net.Conn]struct{})
	maxConns := s.maxConns
	if maxConns <= 0 {
		maxConns = DefaultMaxConnections
	}
	s.sem = make(chan struct{}, maxConns)
	s.wg.Add(1)
	go s.acceptLoop(ln)
	return nil
}

// Close closes the listener and active connections, waits for handlers to
// finish, and removes the socket file if it is still a socket.
func (s *Server) Close() error {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return nil
	}
	s.closed = true
	ln := s.ln
	conns := make([]net.Conn, 0, len(s.conns))
	for c := range s.conns {
		conns = append(conns, c)
	}
	s.mu.Unlock()

	var closeErr error
	if ln != nil {
		if err := ln.Close(); err != nil && !errors.Is(err, net.ErrClosed) {
			closeErr = err
		}
	}
	for _, c := range conns {
		_ = c.Close()
	}
	s.wg.Wait()

	if s.socketPath != "" {
		if info, err := os.Lstat(s.socketPath); err == nil && info.Mode()&os.ModeSocket != 0 {
			_ = os.Remove(s.socketPath)
		}
	}
	return closeErr
}

func (s *Server) acceptLoop(ln *net.UnixListener) {
	defer s.wg.Done()
	for {
		conn, err := ln.AcceptUnix()
		if err != nil {
			s.mu.Lock()
			closed := s.closed
			s.mu.Unlock()
			if closed || errors.Is(err, net.ErrClosed) {
				return
			}
			// Transient accept error; avoid spinning at full speed.
			time.Sleep(10 * time.Millisecond)
			continue
		}
		s.startConn(conn)
	}
}

func (s *Server) startConn(conn *net.UnixConn) {
	select {
	case s.sem <- struct{}{}:
	default:
		// Too many concurrent connections.
		_ = conn.Close()
		return
	}

	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		<-s.sem
		_ = conn.Close()
		return
	}
	s.conns[conn] = struct{}{}
	s.wg.Add(1)
	s.mu.Unlock()

	go func() {
		defer s.wg.Done()
		defer func() { <-s.sem }()
		defer func() {
			s.mu.Lock()
			delete(s.conns, conn)
			s.mu.Unlock()
		}()
		s.handleConn(conn)
	}()
}

func (s *Server) handleConn(conn net.Conn) {
	defer conn.Close()

	maxMessage := s.maxMessageBytes
	if maxMessage <= 0 {
		maxMessage = DefaultMaxMessageBytes
	}
	readTimeout := s.readTimeout
	if readTimeout <= 0 {
		readTimeout = DefaultReadTimeout
	}

	reader := bufio.NewReaderSize(conn, maxMessage+2)
	for {
		_ = conn.SetReadDeadline(time.Now().Add(readTimeout))
		line, err := readLineLimited(reader, maxMessage)
		if err != nil {
			// Invalid, oversized, timed out, or EOF: close silently.
			return
		}
		line = bytes.TrimSpace(line)
		if len(line) == 0 {
			continue
		}

		var ev ViewerEvent
		if err := json.Unmarshal(line, &ev); err != nil {
			return
		}
		if err := ValidateEventType(ev.Event); err != nil {
			return
		}
		if err := s.logEvent(ev); err != nil {
			return
		}
		_ = conn.SetWriteDeadline(time.Now().Add(readTimeout))
		if _, err := io.WriteString(conn, "ok\n"); err != nil {
			return
		}
	}
}

func readLineLimited(br *bufio.Reader, max int) ([]byte, error) {
	var line []byte
	for {
		frag, err := br.ReadSlice('\n')
		line = append(line, frag...)
		// Allow one extra byte for the trailing newline.
		if len(line) > max+1 {
			return nil, errLineTooLong
		}
		if errors.Is(err, bufio.ErrBufferFull) {
			continue
		}
		if err != nil {
			if errors.Is(err, io.EOF) && len(line) == 0 {
				return nil, io.EOF
			}
			// Require a newline-terminated frame.
			return nil, err
		}
		line = line[:len(line)-1]
		line = bytes.TrimSuffix(line, []byte("\r"))
		if len(line) > max {
			return nil, errLineTooLong
		}
		return line, nil
	}
}

func (s *Server) logEvent(ev ViewerEvent) error {
	rec := audit.Record{
		Event:      ev.Event,
		Serial:     ev.Serial,
		Result:     "ok",
		ExitCode:   ev.ExitCode,
		DurationMs: ev.DurationMs,
		Error:      ev.Error,
		Extra: map[string]any{
			"user":    ev.User,
			"pid":     ev.PID,
			"control": ev.Control,
			"source":  "viewer",
		},
	}
	if ev.Error != "" {
		rec.Result = "error"
	}
	return s.audit.Log(rec)
}

// SendEvent sends one ViewerEvent to the admin socket using a short timeout.
func SendEvent(ctx context.Context, socketPath string, ev ViewerEvent) error {
	if strings.TrimSpace(socketPath) == "" {
		return errors.New("admin: socket path must not be empty")
	}
	if err := ValidateEventType(ev.Event); err != nil {
		return err
	}
	data, err := json.Marshal(ev)
	if err != nil {
		return fmt.Errorf("admin: marshal viewer event: %w", err)
	}
	if len(data) > DefaultMaxMessageBytes {
		return errLineTooLong
	}
	if ctx == nil {
		ctx = context.Background()
	}
	sendCtx, cancel := context.WithTimeout(ctx, DefaultSendTimeout)
	defer cancel()

	var dialer net.Dialer
	conn, err := dialer.DialContext(sendCtx, "unix", socketPath)
	if err != nil {
		return fmt.Errorf("admin: dial %s: %w", socketPath, err)
	}
	defer conn.Close()

	if deadline, ok := sendCtx.Deadline(); ok {
		_ = conn.SetWriteDeadline(deadline)
		_ = conn.SetReadDeadline(deadline)
	}
	data = append(data, '\n')
	if _, err := conn.Write(data); err != nil {
		return fmt.Errorf("admin: write event: %w", err)
	}
	if uconn, ok := conn.(*net.UnixConn); ok {
		// Signal end of stream so the server can process and close.
		_ = uconn.CloseWrite()
	}
	// Read explicit acknowledgement from the server. On parse error, rejection,
	// audit write failure, or connection limit overflow, the server closes
	// without writing "ok\n".
	resp, err := io.ReadAll(io.LimitReader(conn, 64))
	if err != nil {
		return fmt.Errorf("admin: wait for acknowledgement: %w", err)
	}
	if strings.TrimSpace(string(resp)) != "ok" {
		return fmt.Errorf("admin: wait for acknowledgement: unexpected response %q", strings.TrimSpace(string(resp)))
	}
	return nil
}

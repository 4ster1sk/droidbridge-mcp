package admin

import (
	"context"
	"encoding/json"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"git.tomadoi.com/4sterisk/droidbridge-mcp/internal/audit"
)

func newTestLogger(t *testing.T, dir string) *audit.Logger {
	t.Helper()
	logger, err := audit.NewLoggerWithOptions(dir, audit.Options{
		RetentionDays:           90,
		ScreenshotRetentionDays: 30,
		SaveScreenshots:         true,
	})
	if err != nil {
		t.Fatalf("new audit logger: %v", err)
	}
	t.Cleanup(func() { _ = logger.Close() })
	return logger
}

func rawSend(t *testing.T, socketPath, payload string) {
	t.Helper()
	conn, err := net.DialTimeout("unix", socketPath, 2*time.Second)
	if err != nil {
		t.Fatalf("dial admin socket: %v", err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
	_, _ = conn.Write([]byte(payload))
	if uconn, ok := conn.(*net.UnixConn); ok {
		_ = uconn.CloseWrite()
	}
	_, _ = io.Copy(io.Discard, conn)
}

func TestAdminServerPersistsViewerEvents(t *testing.T) {
	root := t.TempDir()
	auditDir := filepath.Join(root, "audit")
	logger := newTestLogger(t, auditDir)
	socketPath := filepath.Join(root, "run", "admin.sock")

	srv, err := NewServer(socketPath, logger)
	if err != nil {
		t.Fatalf("new server: %v", err)
	}
	if err := srv.Start(); err != nil {
		t.Fatalf("start server: %v", err)
	}
	t.Cleanup(func() { _ = srv.Close() })

	info, err := os.Stat(socketPath)
	if err != nil {
		t.Fatalf("stat socket: %v", err)
	}
	if info.Mode()&os.ModeSocket == 0 {
		t.Fatalf("expected a socket, got mode %v", info.Mode())
	}
	if perm := info.Mode().Perm(); perm != 0o660 {
		t.Fatalf("socket permissions = %04o, want 0660", perm)
	}

	ctx := context.Background()
	if err := SendEvent(ctx, socketPath, ViewerEvent{
		Event:   EventViewerStart,
		Serial:  "SERIAL123",
		User:    "alice",
		PID:     4242,
		Control: true,
	}); err != nil {
		t.Fatalf("send start event: %v", err)
	}
	if err := SendEvent(ctx, socketPath, ViewerEvent{
		Event:      EventViewerStop,
		Serial:     "SERIAL123",
		User:       "alice",
		PID:        4242,
		Control:    true,
		ExitCode:   0,
		DurationMs: 1234,
	}); err != nil {
		t.Fatalf("send stop event: %v", err)
	}

	records, err := audit.Query(auditDir, audit.QueryOptions{})
	if err != nil {
		t.Fatalf("query audit log: %v", err)
	}
	if len(records) != 2 {
		t.Fatalf("got %d audit records, want 2: %+v", len(records), records)
	}
	if records[0].Event != EventViewerStart || records[0].Serial != "SERIAL123" {
		t.Fatalf("unexpected first record: %+v", records[0])
	}
	if records[1].Event != EventViewerStop || records[1].DurationMs != 1234 {
		t.Fatalf("unexpected second record: %+v", records[1])
	}
	results, err := audit.VerifyDir(auditDir)
	if err != nil {
		t.Fatalf("verify dir: %v", err)
	}
	if len(results) != 1 || !results[0].OK || results[0].Count != 2 {
		t.Fatalf("unexpected verify results: %+v", results)
	}
}

func TestAdminServerRejectsInvalidEventsAndOversizedFrames(t *testing.T) {
	root := t.TempDir()
	auditDir := filepath.Join(root, "audit")
	logger := newTestLogger(t, auditDir)
	socketPath := filepath.Join(root, "admin.sock")

	srv, err := NewServer(socketPath, logger)
	if err != nil {
		t.Fatalf("new server: %v", err)
	}
	if err := srv.Start(); err != nil {
		t.Fatalf("start server: %v", err)
	}
	t.Cleanup(func() { _ = srv.Close() })

	if err := SendEvent(context.Background(), socketPath, ViewerEvent{Event: "tool_call"}); err == nil {
		t.Fatal("SendEvent accepted an invalid event type")
	}

	rawSend(t, socketPath, "{\"event\":\"shell\",\"serial\":\"SERIAL123\"}\n")
	rawSend(t, socketPath, "{\"event\":\"viewer_start\",\"serial\":\"SERIAL123\"}\n")
	oversized := `{"event":"viewer_start","serial":"` + strings.Repeat("A", 5000) + `"}` + "\n"
	rawSend(t, socketPath, oversized)

	// Give any erroneous handler time to write.
	time.Sleep(50 * time.Millisecond)
	records, err := audit.Query(auditDir, audit.QueryOptions{})
	if err != nil {
		t.Fatalf("query audit log: %v", err)
	}
	if len(records) != 1 {
		t.Fatalf("got %d records, want only the one valid event: %+v", len(records), records)
	}
	if records[0].Event != EventViewerStart {
		t.Fatalf("unexpected record: %+v", records[0])
	}
}

func TestAdminServerDoesNotDeleteNonSocketFile(t *testing.T) {
	root := t.TempDir()
	auditDir := filepath.Join(root, "audit")
	logger := newTestLogger(t, auditDir)
	socketPath := filepath.Join(root, "admin.sock")
	if err := os.WriteFile(socketPath, []byte("important data"), 0o600); err != nil {
		t.Fatalf("write regular file: %v", err)
	}

	srv, err := NewServer(socketPath, logger)
	if err != nil {
		t.Fatalf("new server: %v", err)
	}
	if err := srv.Start(); err == nil {
		_ = srv.Close()
		t.Fatal("Start succeeded even though socket path is a regular file")
	}
	data, err := os.ReadFile(socketPath)
	if err != nil {
		t.Fatalf("regular file was removed or unreadable: %v", err)
	}
	if string(data) != "important data" {
		t.Fatalf("regular file contents changed: %q", data)
	}
}

func TestAdminServerRemovesStaleSocket(t *testing.T) {
	root := t.TempDir()
	auditDir := filepath.Join(root, "audit")
	logger := newTestLogger(t, auditDir)
	socketPath := filepath.Join(root, "admin.sock")

	stale, err := net.ListenUnix("unix", &net.UnixAddr{Name: socketPath, Net: "unix"})
	if err != nil {
		t.Fatalf("listen stale socket: %v", err)
	}
	stale.SetUnlinkOnClose(false)
	if err := stale.Close(); err != nil {
		t.Fatalf("close stale listener: %v", err)
	}

	srv, err := NewServer(socketPath, logger)
	if err != nil {
		t.Fatalf("new server: %v", err)
	}
	if err := srv.Start(); err != nil {
		t.Fatalf("start over stale socket: %v", err)
	}
	t.Cleanup(func() { _ = srv.Close() })

	if err := SendEvent(context.Background(), socketPath, ViewerEvent{Event: EventViewerStart}); err != nil {
		t.Fatalf("send event: %v", err)
	}
	records, err := audit.Query(auditDir, audit.QueryOptions{})
	if err != nil {
		t.Fatalf("query audit: %v", err)
	}
	if len(records) != 1 {
		t.Fatalf("got %d records, want 1", len(records))
	}
	raw, err := json.Marshal(records[0])
	if err != nil || len(raw) == 0 {
		t.Fatalf("marshal record: %v", err)
	}
}

func TestSendEventReturnsErrorWithoutAcknowledgement(t *testing.T) {
	root := t.TempDir()
	socketPath := filepath.Join(root, "admin.sock")
	ln, err := net.ListenUnix("unix", &net.UnixAddr{Name: socketPath, Net: "unix"})
	if err != nil {
		t.Fatalf("listen fake admin socket: %v", err)
	}

	accepted := make(chan struct{})
	release := make(chan struct{})
	done := make(chan struct{})
	var releaseOnce sync.Once
	unblock := func() { releaseOnce.Do(func() { close(release) }) }
	go func() {
		defer close(done)
		conn, err := ln.AcceptUnix()
		if err != nil {
			return
		}
		defer conn.Close()
		// Read the event until the client half-closes, then hold the connection
		// open without closing it so no acknowledgement can be observed.
		_, _ = io.Copy(io.Discard, conn)
		close(accepted)
		<-release
	}()
	t.Cleanup(func() {
		unblock()
		_ = ln.Close()
		<-done
	})

	ctx, cancel := context.WithTimeout(context.Background(), 150*time.Millisecond)
	defer cancel()
	err = SendEvent(ctx, socketPath, ViewerEvent{Event: EventViewerStart, Serial: "SERIAL123"})
	if err == nil {
		t.Fatal("SendEvent succeeded without server acknowledgement")
	}
	if !strings.Contains(err.Error(), "acknowledgement") {
		t.Fatalf("SendEvent error = %v, want acknowledgement error", err)
	}
	select {
	case <-accepted:
	case <-time.After(time.Second):
		t.Fatal("fake admin server did not receive the event")
	}

	unblock()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("fake admin server goroutine did not exit")
	}
}

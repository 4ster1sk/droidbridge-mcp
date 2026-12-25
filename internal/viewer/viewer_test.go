package viewer

import (
	"bufio"
	"context"
	"encoding/json"
	"io"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"git.tomadoi.com/4sterisk/droidbridge-mcp/internal/admin"
	"git.tomadoi.com/4sterisk/droidbridge-mcp/internal/audit"
)

type fakeScrcpy struct {
	path     string
	argsPath string
	envPath  string
}

func newFakeScrcpy(t *testing.T, dir string, exitCode int) fakeScrcpy {
	t.Helper()
	argsPath := filepath.Join(dir, "args.txt")
	envPath := filepath.Join(dir, "env.txt")
	script := "#!/bin/sh\n" +
		"printf '%s\\n' \"$@\" > '" + argsPath + "'\n" +
		"{\n" +
		"  printf 'ADB=%s\\n' \"$ADB\"\n" +
		"  printf 'ADB_SERVER_SOCKET=%s\\n' \"$ADB_SERVER_SOCKET\"\n" +
		"  printf 'ANDROID_ADB_SERVER_PORT=%s\\n' \"$ANDROID_ADB_SERVER_PORT\"\n" +
		"  printf 'DISPLAY=%s\\n' \"$DISPLAY\"\n" +
		"  printf 'WAYLAND_DISPLAY=%s\\n' \"$WAYLAND_DISPLAY\"\n" +
		"  printf 'XDG_RUNTIME_DIR=%s\\n' \"$XDG_RUNTIME_DIR\"\n" +
		"} > '" + envPath + "'\n" +
		"exit " + strconv.Itoa(exitCode) + "\n"
	path := filepath.Join(dir, "fake-scrcpy.sh")
	if err := os.WriteFile(path, []byte(script), 0o755); err != nil {
		t.Fatalf("write fake scrcpy: %v", err)
	}
	return fakeScrcpy{path: path, argsPath: argsPath, envPath: envPath}
}

func readNonEmptyLines(t *testing.T, path string) []string {
	t.Helper()
	f, err := os.Open(path)
	if err != nil {
		t.Fatalf("open %s: %v", path, err)
	}
	defer f.Close()
	var lines []string
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := sc.Text()
		if line != "" {
			lines = append(lines, line)
		}
	}
	if err := sc.Err(); err != nil {
		t.Fatalf("scan %s: %v", path, err)
	}
	return lines
}

func readEnvMap(t *testing.T, path string) map[string]string {
	t.Helper()
	out := make(map[string]string)
	for _, line := range readNonEmptyLines(t, path) {
		key, value, ok := strings.Cut(line, "=")
		if ok {
			out[key] = value
		}
	}
	return out
}

func containsLine(lines []string, want string) bool {
	for _, line := range lines {
		if line == want {
			return true
		}
	}
	return false
}

func TestRunDefaultUsesNoControlAndReportsToAdmin(t *testing.T) {
	root := t.TempDir()
	t.Setenv("DISPLAY", ":99")
	t.Setenv("WAYLAND_DISPLAY", "wayland-test")
	t.Setenv("XDG_RUNTIME_DIR", "/run/user/1000")

	fake := newFakeScrcpy(t, root, 0)
	auditDir := filepath.Join(root, "audit")
	logger, err := audit.NewLoggerWithOptions(auditDir, audit.Options{
		RetentionDays:           90,
		ScreenshotRetentionDays: 30,
		SaveScreenshots:         true,
	})
	if err != nil {
		t.Fatalf("new audit logger: %v", err)
	}
	t.Cleanup(func() { _ = logger.Close() })

	socketPath := filepath.Join(root, "admin.sock")
	srv, err := admin.NewServer(socketPath, logger)
	if err != nil {
		t.Fatalf("new admin server: %v", err)
	}
	if err := srv.Start(); err != nil {
		t.Fatalf("start admin server: %v", err)
	}
	t.Cleanup(func() { _ = srv.Close() })

	fallbackDir := filepath.Join(root, "fallback")
	err = Run(context.Background(), Options{
		ScrcpyPath:     fake.path,
		ADBPath:        "/usr/bin/adb",
		ADBServerPort:  5038,
		Serial:         "SERIAL123",
		AdminSocket:    socketPath,
		FallbackLogDir: fallbackDir,
	})
	if err != nil {
		t.Fatalf("viewer.Run: %v", err)
	}

	args := readNonEmptyLines(t, fake.argsPath)
	if !containsLine(args, "--no-control") {
		t.Fatalf("default invocation missing --no-control: %v", args)
	}
	if !containsLine(args, "-s") || !containsLine(args, "SERIAL123") {
		t.Fatalf("missing serial args: %v", args)
	}
	env := readEnvMap(t, fake.envPath)
	if env["ADB_SERVER_SOCKET"] != "tcp:127.0.0.1:5038" {
		t.Fatalf("ADB_SERVER_SOCKET = %q", env["ADB_SERVER_SOCKET"])
	}
	if env["ANDROID_ADB_SERVER_PORT"] != "5038" {
		t.Fatalf("ANDROID_ADB_SERVER_PORT = %q", env["ANDROID_ADB_SERVER_PORT"])
	}
	if env["ADB"] != "/usr/bin/adb" {
		t.Fatalf("ADB = %q", env["ADB"])
	}
	if env["DISPLAY"] != ":99" || env["WAYLAND_DISPLAY"] != "wayland-test" || env["XDG_RUNTIME_DIR"] != "/run/user/1000" {
		t.Fatalf("display env not preserved: %v", env)
	}

	records, err := audit.Query(auditDir, audit.QueryOptions{})
	if err != nil {
		t.Fatalf("query audit: %v", err)
	}
	if len(records) != 2 {
		t.Fatalf("got %d audit records, want 2: %+v", len(records), records)
	}
	if records[0].Event != admin.EventViewerStart || records[0].Serial != "SERIAL123" {
		t.Fatalf("unexpected start record: %+v", records[0])
	}
	if records[1].Event != admin.EventViewerStop || records[1].Serial != "SERIAL123" || records[1].ExitCode != 0 {
		t.Fatalf("unexpected stop record: %+v", records[1])
	}
	if _, err := os.Stat(filepath.Join(fallbackDir, "viewer.jsonl")); !os.IsNotExist(err) {
		t.Fatalf("fallback log should not exist when admin socket works: %v", err)
	}
}

func TestRunControlOmitsNoControl(t *testing.T) {
	root := t.TempDir()
	fake := newFakeScrcpy(t, root, 0)
	fallbackDir := filepath.Join(root, "fallback")

	err := Run(context.Background(), Options{
		ScrcpyPath:     fake.path,
		ADBPath:        "/usr/bin/adb",
		ADBServerPort:  5038,
		Serial:         "SERIAL123",
		Control:        true,
		AdminSocket:    filepath.Join(root, "missing.sock"),
		FallbackLogDir: fallbackDir,
	})
	if err != nil {
		t.Fatalf("viewer.Run: %v", err)
	}
	args := readNonEmptyLines(t, fake.argsPath)
	if containsLine(args, "--no-control") {
		t.Fatalf("control invocation must not pass --no-control: %v", args)
	}
	if !containsLine(args, "SERIAL123") {
		t.Fatalf("missing serial: %v", args)
	}
}

func TestRunFallsBackToViewerJSONL(t *testing.T) {
	root := t.TempDir()
	fake := newFakeScrcpy(t, root, 3)
	fallbackDir := filepath.Join(root, "fallback")
	socketPath := filepath.Join(root, "unavailable.sock")

	err := Run(context.Background(), Options{
		ScrcpyPath:     fake.path,
		ADBPath:        "/usr/bin/adb",
		ADBServerPort:  5038,
		Serial:         "SERIAL123",
		AdminSocket:    socketPath,
		FallbackLogDir: fallbackDir,
	})
	if err == nil {
		t.Fatal("expected error for non-zero scrcpy exit")
	}

	logPath := filepath.Join(fallbackDir, "viewer.jsonl")
	info, err := os.Stat(logPath)
	if err != nil {
		t.Fatalf("stat fallback log: %v", err)
	}
	if perm := info.Mode().Perm(); perm != 0o600 {
		t.Fatalf("fallback log permissions = %04o, want 0600", perm)
	}
	lines := readNonEmptyLines(t, logPath)
	if len(lines) != 2 {
		t.Fatalf("got %d fallback lines, want 2: %v", len(lines), lines)
	}
	var events []fallbackViewerEvent
	for _, line := range lines {
		var ev fallbackViewerEvent
		if err := json.Unmarshal([]byte(line), &ev); err != nil {
			t.Fatalf("decode fallback line: %v", err)
		}
		if ev.Timestamp == "" {
			t.Fatalf("fallback line missing ts: %s", line)
		}
		if _, err := time.Parse(time.RFC3339Nano, ev.Timestamp); err != nil {
			t.Fatalf("invalid fallback ts %q: %v", ev.Timestamp, err)
		}
		events = append(events, ev)
	}
	if events[0].Event != admin.EventViewerStart || events[0].Serial != "SERIAL123" {
		t.Fatalf("unexpected start event: %+v", events[0])
	}
	if events[1].Event != admin.EventViewerStop || events[1].ExitCode != 3 {
		t.Fatalf("unexpected stop event: %+v", events[1])
	}
}

func TestRunFallsBackWhenAdminRejectsConnection(t *testing.T) {
	root := t.TempDir()
	fake := newFakeScrcpy(t, root, 0)
	socketPath := filepath.Join(root, "reject.sock")
	ln, err := net.ListenUnix("unix", &net.UnixAddr{Name: socketPath, Net: "unix"})
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer ln.Close()
	go func() {
		for {
			conn, err := ln.AcceptUnix()
			if err != nil {
				return
			}
			// Close without writing "ok\n" to simulate rejection/failure.
			_, _ = io.Copy(io.Discard, conn)
			_ = conn.Close()
		}
	}()

	fallbackDir := filepath.Join(root, "fallback")
	if err := Run(context.Background(), Options{
		ScrcpyPath:     fake.path,
		ADBPath:        "/usr/bin/adb",
		ADBServerPort:  5038,
		Serial:         "SERIAL123",
		AdminSocket:    socketPath,
		FallbackLogDir: fallbackDir,
	}); err != nil {
		t.Fatalf("viewer.Run: %v", err)
	}
	lines := readNonEmptyLines(t, filepath.Join(fallbackDir, "viewer.jsonl"))
	if len(lines) != 2 {
		t.Fatalf("fallback lines = %d, want 2", len(lines))
	}
}

func TestRunContextCancellationStopsChild(t *testing.T) {
	root := t.TempDir()
	startedFile := filepath.Join(root, "started")
	fakePath := filepath.Join(root, "slow-scrcpy.sh")
	script := "#!/bin/sh\n" +
		"touch '" + startedFile + "'\n" +
		"exec sleep 30\n"
	if err := os.WriteFile(fakePath, []byte(script), 0o755); err != nil {
		t.Fatalf("write slow scrcpy: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	errCh := make(chan error, 1)
	go func() {
		errCh <- Run(ctx, Options{
			ScrcpyPath:     fakePath,
			ADBPath:        "/usr/bin/adb",
			ADBServerPort:  5038,
			Serial:         "SERIAL123",
			AdminSocket:    "",
			FallbackLogDir: filepath.Join(root, "fallback"),
		})
	}()

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if _, err := os.Stat(startedFile); err == nil {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	cancel()

	select {
	case err := <-errCh:
		if err == nil {
			t.Fatal("expected error when child terminated by context cancellation")
		}
	case <-time.After(3 * time.Second):
		t.Fatal("viewer.Run did not terminate child on context cancellation")
	}
}

func TestRunResolvesSingleOnlineDevice(t *testing.T) {
	root := t.TempDir()
	fake := newFakeScrcpy(t, root, 0)

	adbEnvPath := filepath.Join(root, "adb-env.txt")
	fakeADB := filepath.Join(root, "fake-adb.sh")
	script := "#!/bin/sh\n" +
		"printf '%s\\n' \"$ADB_SERVER_SOCKET\" > '" + adbEnvPath + "'\n" +
		"if [ \"$1\" = \"devices\" ]; then\n" +
		"  printf 'List of devices attached\\nRESOLVED42 device product:pixel model:Pixel device:panther transport_id:1\\n'\n" +
		"  exit 0\n" +
		"fi\n" +
		"exit 0\n"
	if err := os.WriteFile(fakeADB, []byte(script), 0o755); err != nil {
		t.Fatalf("write fake adb: %v", err)
	}

	fallbackDir := filepath.Join(root, "fallback")
	err := Run(context.Background(), Options{
		ScrcpyPath:     fake.path,
		ADBPath:        fakeADB,
		ADBServerPort:  5039,
		ADBHome:        filepath.Join(root, "adb-home"),
		Serial:         "",
		AdminSocket:    filepath.Join(root, "missing.sock"),
		FallbackLogDir: fallbackDir,
	})
	if err != nil {
		t.Fatalf("viewer.Run with resolution: %v", err)
	}
	args := readNonEmptyLines(t, fake.argsPath)
	if !containsLine(args, "RESOLVED42") {
		t.Fatalf("expected resolved serial in args: %v", args)
	}
	if got := strings.TrimSpace(readNonEmptyLines(t, adbEnvPath)[0]); got != "tcp:127.0.0.1:5039" {
		t.Fatalf("resolution adb ADB_SERVER_SOCKET = %q", got)
	}
}

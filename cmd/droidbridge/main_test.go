package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"git.tomadoi.com/4sterisk/droidbridge-mcp/internal/audit"
	"git.tomadoi.com/4sterisk/droidbridge-mcp/internal/config"
)

func runCLI(t *testing.T, args ...string) (int, string, string) {
	t.Helper()
	var stdout, stderr bytes.Buffer
	code := run(args, &stdout, &stderr)
	return code, stdout.String(), stderr.String()
}

func TestVersionFlags(t *testing.T) {
	for _, args := range [][]string{{"--version"}, {"version"}} {
		code, stdout, stderr := runCLI(t, args...)
		if code != 0 {
			t.Fatalf("%v: exit code = %d, stderr = %s", args, code, stderr)
		}
		if got := strings.TrimSpace(stdout); got != version {
			t.Fatalf("%v: output = %q, want %q", args, got, version)
		}
	}
}

func TestTokenGenerate(t *testing.T) {
	configHome := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", configHome)

	code, stdout, stderr := runCLI(t, "token", "generate")
	if code != 0 {
		t.Fatalf("token generate failed: code=%d stderr=%s", code, stderr)
	}
	lines := strings.Split(strings.TrimSpace(stdout), "\n")
	if len(lines) < 1 {
		t.Fatalf("unexpected output: %q", stdout)
	}
	token := strings.TrimSpace(lines[0])
	if len(token) != 43 {
		t.Fatalf("token length = %d, want 43: %q", len(token), token)
	}
	if !strings.Contains(stdout, filepath.Join(configHome, "droidbridge", "token")) {
		t.Fatalf("output does not mention token path: %q", stdout)
	}

	tokenPath := filepath.Join(configHome, "droidbridge", "token")
	info, err := os.Stat(tokenPath)
	if err != nil {
		t.Fatalf("stat token file: %v", err)
	}
	if perm := info.Mode().Perm(); perm != 0o600 {
		t.Fatalf("token permissions = %04o, want 0600", perm)
	}
	loaded, err := config.LoadToken(tokenPath)
	if err != nil {
		t.Fatalf("LoadToken: %v", err)
	}
	if loaded != token {
		t.Fatalf("loaded token = %q, printed = %q", loaded, token)
	}

	// Existing file must not be overwritten without --force.
	code, _, _ = runCLI(t, "token", "generate")
	if code == 0 {
		t.Fatal("token generate overwrote existing token without --force")
	}
	code, stdout, stderr = runCLI(t, "token", "generate", "--force")
	if code != 0 {
		t.Fatalf("token generate --force failed: code=%d stderr=%s", code, stderr)
	}
	lines = strings.Split(strings.TrimSpace(stdout), "\n")
	newToken := strings.TrimSpace(lines[0])
	if newToken == token || len(newToken) != 43 {
		t.Fatalf("unexpected regenerated token: %q", newToken)
	}
}

func TestCheckCommand(t *testing.T) {
	root := t.TempDir()
	fakeADB := filepath.Join(root, "fake-adb.sh")
	if err := os.WriteFile(fakeADB, []byte("#!/bin/sh\necho 'Android Debug Bridge version 1.0.41'\nexit 0\n"), 0o755); err != nil {
		t.Fatalf("write fake adb: %v", err)
	}
	tokenPath := filepath.Join(root, "token")
	if err := os.WriteFile(tokenPath, []byte("0123456789abcdefghijklmnopqrstuvwxyzABCDEFG\n"), 0o600); err != nil {
		t.Fatalf("write token: %v", err)
	}

	cfg := config.Default()
	cfg.Listen = "127.0.0.1:8765"
	cfg.TokenFile = tokenPath
	cfg.ADB.Path = fakeADB
	cfg.Audit.Dir = filepath.Join(root, "audit")
	cfg.Viewer.ScrcpyPath = filepath.Join(root, "missing-scrcpy")
	cfg.Viewer.AdminSocket = filepath.Join(root, "admin.sock")
	if err := cfg.Validate(); err != nil {
		t.Fatalf("validate config: %v", err)
	}
	data, err := json.Marshal(cfg)
	if err != nil {
		t.Fatalf("marshal config: %v", err)
	}
	configPath := filepath.Join(root, "config.json")
	if err := os.WriteFile(configPath, data, 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}

	code, stdout, stderr := runCLI(t, "check", "--config", configPath)
	if code != 0 {
		t.Fatalf("check failed: code=%d stdout=%s stderr=%s", code, stdout, stderr)
	}
	if !strings.Contains(stdout, "[OK]   adb:") {
		t.Fatalf("missing adb OK line: %s", stdout)
	}
	if !strings.Contains(stdout, "[WARN] scrcpy:") {
		t.Fatalf("missing scrcpy warning: %s", stdout)
	}

	if err := os.Chmod(tokenPath, 0o644); err != nil {
		t.Fatalf("chmod token: %v", err)
	}
	code, stdout, _ = runCLI(t, "check", "--config", configPath)
	if code == 0 {
		t.Fatal("check succeeded with insecure token permissions")
	}
	if !strings.Contains(stdout, "[FAIL] token permissions:") {
		t.Fatalf("missing token permission failure: %s", stdout)
	}
}

func TestLogsAndLogsVerify(t *testing.T) {
	dir := t.TempDir()
	logger, err := audit.NewLoggerWithOptions(dir, audit.Options{
		RetentionDays:           90,
		ScreenshotRetentionDays: 30,
		SaveScreenshots:         true,
	})
	if err != nil {
		t.Fatalf("new logger: %v", err)
	}
	now := time.Now().UTC()
	if err := logger.Log(audit.Record{Event: "tool_call", Tool: "list_devices", Serial: "SERIAL1", Result: "ok", Timestamp: now.Format(time.RFC3339Nano)}); err != nil {
		t.Fatalf("log record 1: %v", err)
	}
	if err := logger.Log(audit.Record{Event: "tool_call", Tool: "screenshot", Serial: "SERIAL1", Result: "ok", Timestamp: now.Add(time.Second).Format(time.RFC3339Nano)}); err != nil {
		t.Fatalf("log record 2: %v", err)
	}
	if err := logger.Log(audit.Record{Event: "viewer_start", Serial: "SERIAL1", Result: "ok", Timestamp: now.Add(2 * time.Second).Format(time.RFC3339Nano)}); err != nil {
		t.Fatalf("log record 3: %v", err)
	}
	if err := logger.Close(); err != nil {
		t.Fatalf("close logger: %v", err)
	}

	code, stdout, stderr := runCLI(t, "logs", "--dir", dir, "--json")
	if code != 0 {
		t.Fatalf("logs --json failed: code=%d stderr=%s", code, stderr)
	}
	var records []audit.Record
	if err := json.Unmarshal([]byte(stdout), &records); err != nil {
		t.Fatalf("decode logs json: %v\n%s", err, stdout)
	}
	if len(records) != 3 {
		t.Fatalf("got %d records, want 3", len(records))
	}

	code, stdout, stderr = runCLI(t, "logs", "--dir", dir, "--event", "viewer_start", "--json")
	if code != 0 {
		t.Fatalf("logs filtered failed: code=%d stderr=%s", code, stderr)
	}
	records = nil
	if err := json.Unmarshal([]byte(stdout), &records); err != nil {
		t.Fatalf("decode filtered logs json: %v", err)
	}
	if len(records) != 1 || records[0].Event != "viewer_start" {
		t.Fatalf("unexpected filtered records: %+v", records)
	}

	code, stdout, stderr = runCLI(t, "logs", "verify", "--dir", dir)
	if code != 0 {
		t.Fatalf("logs verify failed: code=%d stdout=%s stderr=%s", code, stdout, stderr)
	}
	if !strings.Contains(stdout, "all OK") {
		t.Fatalf("unexpected verify output: %s", stdout)
	}

	// Corrupt the second record without fixing hashes.
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("read dir: %v", err)
	}
	var auditPath string
	for _, entry := range entries {
		if strings.HasPrefix(entry.Name(), "audit-") && strings.HasSuffix(entry.Name(), ".jsonl") {
			auditPath = filepath.Join(dir, entry.Name())
		}
	}
	if auditPath == "" {
		t.Fatal("audit file not found")
	}
	raw, err := os.ReadFile(auditPath)
	if err != nil {
		t.Fatalf("read audit file: %v", err)
	}
	tampered := strings.Replace(string(raw), `"tool":"screenshot"`, `"tool":"tampered"`, 1)
	if tampered == string(raw) {
		t.Fatal("failed to tamper audit file")
	}
	if err := os.WriteFile(auditPath, []byte(tampered), 0o600); err != nil {
		t.Fatalf("write tampered audit file: %v", err)
	}
	code, stdout, stderr = runCLI(t, "logs", "verify", "--dir", dir)
	if code == 0 {
		t.Fatalf("logs verify succeeded on tampered file: stdout=%s stderr=%s", stdout, stderr)
	}
	if !strings.Contains(stdout, "FAIL") {
		t.Fatalf("expected FAIL output: %s", stdout)
	}
}

func TestStdioProxyRejectsTokenFlag(t *testing.T) {
	t.Setenv("DROIDBRIDGE_TOKEN", "")
	code, stdout, stderr := runCLI(t, "stdio-proxy", "--url", "http://127.0.0.1:1/mcp", "--token", "supersecrettoken12345")
	if code == 0 {
		t.Fatalf("stdio-proxy accepted --token: stdout=%s", stdout)
	}
	if strings.Contains(stdout, "supersecrettoken12345") || strings.Contains(stderr, "supersecrettoken12345") {
		t.Fatal("--token value was echoed in output")
	}
}

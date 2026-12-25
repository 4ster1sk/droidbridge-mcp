package main

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"git.tomadoi.com/4sterisk/droidbridge-mcp/internal/audit"
	"git.tomadoi.com/4sterisk/droidbridge-mcp/internal/config"
	"git.tomadoi.com/4sterisk/droidbridge-mcp/internal/testutil"
)

func TestMain(m *testing.M) {
	os.Exit(testutil.RunWithFakeADB(m))
}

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

func writeFakeADBConfigFile(t *testing.T, stateDir string, fc testutil.FakeConfig) string {
	t.Helper()
	t.Setenv("XDG_STATE_HOME", stateDir)
	adbHome := filepath.Join(stateDir, "droidbridge", "adb")
	if err := os.MkdirAll(adbHome, 0o700); err != nil {
		t.Fatalf("mkdir adb home: %v", err)
	}
	testutil.WriteFakeConfig(t, adbHome, fc)

	cfg := config.Default()
	cfg.ADB.Path = testutil.FakeADBPath()
	cfg.Audit.Dir = filepath.Join(stateDir, "audit")
	cfg.Viewer.AdminSocket = ""
	if err := cfg.Validate(); err != nil {
		t.Fatalf("validate config: %v", err)
	}
	data, err := json.Marshal(cfg)
	if err != nil {
		t.Fatalf("marshal config: %v", err)
	}
	cfgPath := filepath.Join(stateDir, "config.json")
	if err := os.WriteFile(cfgPath, data, 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}
	return cfgPath
}

func TestParsePositionalFlags(t *testing.T) {
	pos, cfgPath, port, help, err := parsePositionalFlags([]string{"192.168.1.42:5555", "-adb-port=5040", "--config=/tmp/c.json"})
	if err != nil {
		t.Fatalf("parsePositionalFlags: %v", err)
	}
	if help || len(pos) != 1 || pos[0] != "192.168.1.42:5555" || cfgPath != "/tmp/c.json" || port != 5040 {
		t.Fatalf("unexpected parse result: pos=%v cfg=%q port=%d help=%v", pos, cfgPath, port, help)
	}
	if _, _, _, _, err := parsePositionalFlags([]string{"-adb-port=notanumber"}); err == nil {
		t.Fatal("invalid -adb-port= should fail")
	}
}

func TestDevicesConnectAndPairCommands(t *testing.T) {
	t.Run("devices lists connected devices", func(t *testing.T) {
		cfgPath := writeFakeADBConfigFile(t, t.TempDir(), testutil.FakeConfig{Devices: testutil.DefaultDevices})
		code, stdout, stderr := runCLI(t, "devices", "--config", cfgPath)
		if code != 0 {
			t.Fatalf("devices failed: code=%d stderr=%s", code, stderr)
		}
		if !strings.Contains(stdout, "emulator-5554") || !strings.Contains(stdout, "SERIAL") {
			t.Fatalf("unexpected devices output: %s", stdout)
		}
	})

	t.Run("connect succeeds and rejects bad address", func(t *testing.T) {
		cfgPath := writeFakeADBConfigFile(t, t.TempDir(), testutil.FakeConfig{})
		code, stdout, stderr := runCLI(t, "connect", "192.168.1.42:5555", "--config", cfgPath)
		if code != 0 {
			t.Fatalf("connect failed: code=%d stderr=%s", code, stderr)
		}
		if !strings.Contains(stdout, "connected to 192.168.1.42:5555") {
			t.Fatalf("unexpected connect output: %s", stdout)
		}
		code, _, _ = runCLI(t, "connect", "not-an-ip:5555", "--config", cfgPath)
		if code == 0 {
			t.Fatal("connect accepted hostname instead of IP literal")
		}
	})

	t.Run("pair succeeds and redacts code on failure", func(t *testing.T) {
		cfgPath := writeFakeADBConfigFile(t, t.TempDir(), testutil.FakeConfig{})
		code, stdout, stderr := runCLI(t, "pair", "192.168.1.42:37000", "123456", "--config", cfgPath)
		if code != 0 {
			t.Fatalf("pair failed: code=%d stderr=%s", code, stderr)
		}
		if !strings.Contains(stdout, "Successfully paired") {
			t.Fatalf("unexpected pair output: %s", stdout)
		}

		failCfg := writeFakeADBConfigFile(t, t.TempDir(), testutil.FakeConfig{
			Rules: []testutil.FakeRule{{
				Subcommand: "pair",
				Stdout:     "failed pairing 987654\n",
				Stderr:     "bad code 987654\n",
				ExitCode:   1,
			}},
		})
		code, stdout, stderr = runCLI(t, "pair", "192.168.1.42:37000", "987654", "--config", failCfg)
		if code == 0 {
			t.Fatal("expected pair failure")
		}
		if strings.Contains(stdout, "987654") || strings.Contains(stderr, "987654") {
			t.Fatalf("pair failure leaked pairing code: stdout=%q stderr=%q", stdout, stderr)
		}
		if !strings.Contains(stderr, "[REDACTED]") {
			t.Fatalf("pair failure should contain [REDACTED]: stderr=%q", stderr)
		}
	})
}

func TestStdioProxyTokenSources(t *testing.T) {
	// Missing token in both env and --token-file fails.
	t.Setenv("DROIDBRIDGE_TOKEN", "")
	if code, _, _ := runCLI(t, "stdio-proxy", "--url", "http://127.0.0.1:1/mcp"); code == 0 {
		t.Fatal("stdio-proxy succeeded without token")
	}

	// Short token in DROIDBRIDGE_TOKEN fails.
	t.Setenv("DROIDBRIDGE_TOKEN", "short")
	if code, _, _ := runCLI(t, "stdio-proxy", "--url", "http://127.0.0.1:1/mcp"); code == 0 {
		t.Fatal("stdio-proxy accepted short DROIDBRIDGE_TOKEN")
	}

	// Missing --token-file fails.
	if code, _, _ := runCLI(t, "stdio-proxy", "--url", "http://127.0.0.1:1/mcp", "--token-file", filepath.Join(t.TempDir(), "missing")); code == 0 {
		t.Fatal("stdio-proxy accepted missing --token-file")
	}

	// Valid --token-file and DROIDBRIDGE_TOKEN exit cleanly on stdin EOF.
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	defer ts.Close()

	tokenPath := filepath.Join(t.TempDir(), "token")
	const validToken = "0123456789abcdef0123456789abcdef"
	if err := os.WriteFile(tokenPath, []byte(validToken+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	origStdin := os.Stdin
	defer func() { os.Stdin = origStdin }()

	for _, tc := range []struct {
		name string
		env  string
		args []string
	}{
		{"token-file", "", []string{"stdio-proxy", "--url", ts.URL + "/mcp", "--token-file", tokenPath}},
		{"env-var", validToken, []string{"stdio-proxy", "--url", ts.URL + "/mcp"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r, w, err := os.Pipe()
			if err != nil {
				t.Fatal(err)
			}
			_ = w.Close()
			os.Stdin = r
			defer r.Close()
			t.Setenv("DROIDBRIDGE_TOKEN", tc.env)
			code, _, stderr := runCLI(t, tc.args...)
			if code != 0 {
				t.Fatalf("stdio-proxy (%s) failed: code=%d stderr=%s", tc.name, code, stderr)
			}
		})
	}
}

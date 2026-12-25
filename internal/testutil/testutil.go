// Package testutil provides shared test helpers for building fake-adb,
// configuring fake-adb fixtures, and inspecting audit logs.
package testutil

import (
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"

	"git.tomadoi.com/4sterisk/droidbridge-mcp/internal/audit"
)

// DefaultDevices is a standard `adb devices -l` fixture with one online and one
// unauthorized device.
const DefaultDevices = `List of devices attached
emulator-5554          device product:sdk_gphone64_x86_64 model:Pixel_7 device:panther transport_id:1
R58M123456A            unauthorized usb:1-1 transport_id:3
`

// FakeRule overrides fake-adb's built-in response for matching invocations.
type FakeRule struct {
	Subcommand  string   `json:"subcommand,omitempty"`
	Match       string   `json:"match,omitempty"`
	Args        []string `json:"args,omitempty"`
	Stdout      string   `json:"stdout,omitempty"`
	Stderr      string   `json:"stderr,omitempty"`
	ExitCode    int      `json:"exitCode,omitempty"`
	DelayMs     int      `json:"delayMs,omitempty"`
	StdoutBytes int      `json:"stdoutBytes,omitempty"`
	StderrBytes int      `json:"stderrBytes,omitempty"`
	RepeatChar  string   `json:"repeatChar,omitempty"`
	StdinEcho   bool     `json:"stdinEcho,omitempty"`
}

// FakeConfig controls fake-adb's built-in responses.
type FakeConfig struct {
	Devices          string            `json:"devices,omitempty"`
	PhysicalSize     string            `json:"physicalSize,omitempty"`
	OverrideSize     string            `json:"overrideSize,omitempty"`
	Orientation      int               `json:"orientation,omitempty"`
	Battery          string            `json:"battery,omitempty"`
	Packages         []string          `json:"packages,omitempty"`
	Properties       map[string]string `json:"properties,omitempty"`
	UIAutomatorXML   string            `json:"uiautomatorXml,omitempty"`
	Logcat           string            `json:"logcat,omitempty"`
	Files            map[string]string `json:"files,omitempty"`
	ScreenshotBase64 string            `json:"screenshotBase64,omitempty"`
	DelayMs          int               `json:"delayMs,omitempty"`
	Rules            []FakeRule        `json:"rules,omitempty"`
}

// FakeLogEntry is one JSONL record written by fake-adb.
type FakeLogEntry struct {
	Args            []string          `json:"args"`
	Serial          string            `json:"serial"`
	Subcommand      string            `json:"subcommand"`
	Env             map[string]string `json:"env"`
	ADBServerSocket string            `json:"adbServerSocket"`
	StdinBytes      int               `json:"stdinBytes"`
	StdinSHA256     string            `json:"stdinSha256"`
	StdinText       string            `json:"stdinText"`
}

var (
	fakeADBMu   sync.Mutex
	fakeADBPath string
)

// RunWithFakeADB builds testdata/fake-adb into a temporary directory, runs m,
// and cleans up the temporary directory before returning the exit code.
func RunWithFakeADB(m *testing.M) int {
	dir, err := os.MkdirTemp("", "droidbridge-fake-adb-")
	if err != nil {
		panic(err)
	}
	defer func() { _ = os.RemoveAll(dir) }()

	bin := filepath.Join(dir, "fake-adb")
	goBin, err := exec.LookPath("go")
	if err != nil {
		goBin = filepath.Join(runtime.GOROOT(), "bin", "go")
	}
	_, thisFile, _, ok := runtime.Caller(0)
	if !ok {
		panic("resolve testutil source path")
	}
	fakeADBDir := filepath.Join(filepath.Dir(thisFile), "..", "..", "testdata", "fake-adb")
	cmd := exec.Command(goBin, "build", "-o", bin, ".")
	cmd.Dir = fakeADBDir
	if out, err := cmd.CombinedOutput(); err != nil {
		panic("build fake-adb: " + err.Error() + "\n" + string(out))
	}

	fakeADBMu.Lock()
	fakeADBPath = bin
	fakeADBMu.Unlock()

	return m.Run()
}

// FakeADBPath returns the path to the compiled fake-adb binary built by
// RunWithFakeADB.
func FakeADBPath() string {
	fakeADBMu.Lock()
	defer fakeADBMu.Unlock()
	return fakeADBPath
}

// WriteFakeConfig writes fake-adb-config.json into home.
func WriteFakeConfig(t testing.TB, home string, cfg FakeConfig) {
	t.Helper()
	data, err := json.Marshal(cfg)
	if err != nil {
		t.Fatalf("marshal fake config: %v", err)
	}
	if err := os.WriteFile(filepath.Join(home, "fake-adb-config.json"), data, 0o600); err != nil {
		t.Fatalf("write fake config: %v", err)
	}
}

// ReadFakeLog reads fake-adb-log.jsonl from home.
func ReadFakeLog(t testing.TB, home string) []FakeLogEntry {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(home, "fake-adb-log.jsonl"))
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		t.Fatalf("read fake log: %v", err)
	}
	var entries []FakeLogEntry
	for _, line := range strings.Split(strings.TrimSpace(string(data)), "\n") {
		if line == "" {
			continue
		}
		var entry FakeLogEntry
		if err := json.Unmarshal([]byte(line), &entry); err != nil {
			t.Fatalf("decode fake log line %q: %v", line, err)
		}
		entries = append(entries, entry)
	}
	return entries
}

// AuditRecords returns all audit records in dir.
func AuditRecords(t testing.TB, dir string) []audit.Record {
	t.Helper()
	records, err := audit.Query(dir, audit.QueryOptions{})
	if err != nil {
		t.Fatalf("audit.Query: %v", err)
	}
	return records
}

// RawAuditLog concatenates all audit-*.jsonl files in dir.
func RawAuditLog(t testing.TB, dir string) string {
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

// VerifyAudit verifies that dir contains at least one audit file and that all
// files pass hash-chain verification.
func VerifyAudit(t testing.TB, dir string) {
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

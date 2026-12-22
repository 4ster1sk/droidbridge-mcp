package adb

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"image/png"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"
)

var fakeADBPath string

func TestMain(m *testing.M) {
	dir, err := os.MkdirTemp("", "droidbridge-fake-adb-")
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
		os.RemoveAll(dir)
		panic("build fake-adb: " + err.Error() + "\n" + string(out))
	}
	fakeADBPath = bin
	code := m.Run()
	_ = os.RemoveAll(dir)
	os.Exit(code)
}

type fakeRule struct {
	Subcommand  string `json:"subcommand,omitempty"`
	Match       string `json:"match,omitempty"`
	Stdout      string `json:"stdout,omitempty"`
	Stderr      string `json:"stderr,omitempty"`
	ExitCode    int    `json:"exitCode,omitempty"`
	DelayMs     int    `json:"delayMs,omitempty"`
	StdoutBytes int    `json:"stdoutBytes,omitempty"`
	StderrBytes int    `json:"stderrBytes,omitempty"`
	RepeatChar  string `json:"repeatChar,omitempty"`
	StdinEcho   bool   `json:"stdinEcho,omitempty"`
}

type fakeConfig struct {
	Devices        string            `json:"devices,omitempty"`
	PhysicalSize   string            `json:"physicalSize,omitempty"`
	OverrideSize   string            `json:"overrideSize,omitempty"`
	Packages       []string          `json:"packages,omitempty"`
	Properties     map[string]string `json:"properties,omitempty"`
	UIAutomatorXML string            `json:"uiautomatorXml,omitempty"`
	Logcat         string            `json:"logcat,omitempty"`
	Files          map[string]string `json:"files,omitempty"`
	DelayMs        int               `json:"delayMs,omitempty"`
	Rules          []fakeRule        `json:"rules,omitempty"`
}

type fakeLogEntry struct {
	Args            []string          `json:"args"`
	Serial          string            `json:"serial"`
	Subcommand      string            `json:"subcommand"`
	Env             map[string]string `json:"env"`
	ADBServerSocket string            `json:"adbServerSocket"`
	StdinBytes      int               `json:"stdinBytes"`
	StdinSHA256     string            `json:"stdinSha256"`
	StdinText       string            `json:"stdinText"`
}

func writeFakeConfig(t *testing.T, home string, cfg fakeConfig) {
	t.Helper()
	data, err := json.Marshal(cfg)
	if err != nil {
		t.Fatalf("marshal fake config: %v", err)
	}
	if err := os.WriteFile(filepath.Join(home, "fake-adb-config.json"), data, 0o600); err != nil {
		t.Fatalf("write fake config: %v", err)
	}
}

func readFakeLog(t *testing.T, home string) []fakeLogEntry {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(home, "fake-adb-log.jsonl"))
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		t.Fatalf("read fake log: %v", err)
	}
	var entries []fakeLogEntry
	for _, line := range strings.Split(strings.TrimSpace(string(data)), "\n") {
		if line == "" {
			continue
		}
		var entry fakeLogEntry
		if err := json.Unmarshal([]byte(line), &entry); err != nil {
			t.Fatalf("decode fake log line %q: %v", line, err)
		}
		entries = append(entries, entry)
	}
	return entries
}

func newTestRunner(t *testing.T, cfg *fakeConfig, mutate func(*RunnerOptions)) (*Runner, string) {
	t.Helper()
	home := t.TempDir()
	if cfg != nil {
		writeFakeConfig(t, home, *cfg)
	}
	opts := RunnerOptions{
		Path:           fakeADBPath,
		ServerPort:     5038,
		Home:           home,
		Timeout:        2 * time.Second,
		MaxOutputBytes: 4096,
		MaxStderrBytes: 1024,
	}
	if mutate != nil {
		mutate(&opts)
	}
	r, err := NewRunner(opts)
	if err != nil {
		t.Fatalf("NewRunner: %v", err)
	}
	return r, home
}

func TestForbiddenSubcommandsRejectedWithoutSpawning(t *testing.T) {
	r, home := newTestRunner(t, nil, nil)
	forbidden := []string{
		"forward", "reverse", "backup", "restore", "pull", "push",
		"install", "kill-server", "-a", "-H", "-P", "-L",
	}
	for _, sub := range forbidden {
		sub := sub
		t.Run(sub, func(t *testing.T) {
			res, err := r.Run(context.Background(), "emulator-5554", []string{sub}, nil)
			if !errors.Is(err, ErrSubcommandNotAllowed) {
				t.Fatalf("subcommand %q: got err %v, want ErrSubcommandNotAllowed", sub, err)
			}
			if res.ExitCode != -1 {
				t.Fatalf("exit code = %d, want -1", res.ExitCode)
			}
		})
	}
	if entries := readFakeLog(t, home); len(entries) != 0 {
		t.Fatalf("forbidden subcommands spawned fake adb: %#v", entries)
	}
}

func TestLogcatAllowed(t *testing.T) {
	r, home := newTestRunner(t, nil, nil)
	res, err := r.Run(context.Background(), "emulator-5554", []string{"logcat", "-d", "-t", "10"}, nil)
	if err != nil {
		t.Fatalf("logcat: %v", err)
	}
	if len(res.Stdout) == 0 {
		t.Fatal("logcat returned no output")
	}
	entries := readFakeLog(t, home)
	if len(entries) != 1 {
		t.Fatalf("log entries = %d, want 1", len(entries))
	}
	want := []string{"-s", "emulator-5554", "logcat", "-d", "-t", "10"}
	if strings.Join(entries[0].Args, " ") != strings.Join(want, " ") {
		t.Fatalf("adb args = %#v, want %#v", entries[0].Args, want)
	}
}

func TestRunWithLimitsOverride(t *testing.T) {
	cfg := fakeConfig{
		Rules: []fakeRule{
			{Subcommand: "shell", Match: "big", StdoutBytes: 500, RepeatChar: "B"},
		},
	}
	r, _ := newTestRunner(t, &cfg, func(opts *RunnerOptions) {
		opts.MaxOutputBytes = 10
	})
	res, err := r.RunWithLimits(context.Background(), 0, "emulator-5554", []string{"shell", "--", "big"}, nil, 100)
	if err != nil {
		t.Fatalf("RunWithLimits: %v", err)
	}
	if len(res.Stdout) != 100 || res.StdoutBytes != 500 || !res.StdoutTruncated {
		t.Fatalf("unexpected limited result: len=%d total=%d truncated=%v", len(res.Stdout), res.StdoutBytes, res.StdoutTruncated)
	}
	res, err = r.Run(context.Background(), "emulator-5554", []string{"shell", "--", "big"}, nil)
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if len(res.Stdout) != 10 {
		t.Fatalf("default limit stdout len = %d, want 10", len(res.Stdout))
	}
}

func TestSerialValidation(t *testing.T) {
	r, home := newTestRunner(t, nil, nil)
	badSerials := []string{
		"-s",
		"; rm -rf /",
		"serial with spaces",
		strings.Repeat("a", 129),
		"bad/slash",
		"bad\nnewline",
	}
	for _, serial := range badSerials {
		for _, args := range [][]string{{"shell", "id"}, {"devices", "-l"}} {
			_, err := r.Run(context.Background(), serial, args, nil)
			if !errors.Is(err, ErrInvalidSerial) {
				t.Fatalf("serial %q args %v: got err %v, want ErrInvalidSerial", serial, args, err)
			}
		}
	}
	for _, sub := range []string{"shell", "exec-out", "exec-in", "uninstall", "reboot"} {
		args := []string{sub}
		if sub == "shell" {
			args = append(args, "id")
		}
		_, err := r.Run(context.Background(), "", args, nil)
		if !errors.Is(err, ErrInvalidSerial) {
			t.Fatalf("empty serial for %q: got err %v, want ErrInvalidSerial", sub, err)
		}
	}
	if entries := readFakeLog(t, home); len(entries) != 0 {
		t.Fatalf("invalid serials spawned fake adb: %#v", entries)
	}

	valid := []string{"emulator-5554", "192.168.1.42:5555", "R58M123456A", "abc_def.1:2", strings.Repeat("a", 128)}
	for _, serial := range valid {
		if err := ValidateSerial(serial); err != nil {
			t.Fatalf("ValidateSerial(%q) unexpected error: %v", serial, err)
		}
	}
}

func TestShellInjectionPayloadIsSingleLiteralArg(t *testing.T) {
	r, home := newTestRunner(t, nil, nil)
	payloads := []string{
		"; rm -rf ~",
		"$(id)",
		"-s evil",
		"foo && touch /tmp/should-not-exist",
		"`uname -a`",
	}
	for _, payload := range payloads {
		res, err := r.Run(context.Background(), "emulator-5554", []string{"shell", "--", payload}, nil)
		if err != nil {
			t.Fatalf("Run payload %q: %v", payload, err)
		}
		want := []string{"-s", "emulator-5554", "shell", "--", payload}
		if len(res.Args) != len(want) {
			t.Fatalf("Result.Args = %#v, want %#v", res.Args, want)
		}
		for i := range want {
			if res.Args[i] != want[i] {
				t.Fatalf("Result.Args = %#v, want %#v", res.Args, want)
			}
		}
	}
	entries := readFakeLog(t, home)
	if len(entries) != len(payloads) {
		t.Fatalf("log has %d entries, want %d", len(entries), len(payloads))
	}
	for i, payload := range payloads {
		got := entries[i].Args
		want := []string{"-s", "emulator-5554", "shell", "--", payload}
		if len(got) != len(want) {
			t.Fatalf("logged argv = %#v, want %#v", got, want)
		}
		for j := range want {
			if got[j] != want[j] {
				t.Fatalf("logged argv = %#v, want %#v", got, want)
			}
		}
	}
}

func TestCleanEnvironment(t *testing.T) {
	t.Setenv("SECRET_HOST_VAR", "do-not-leak")
	t.Setenv("ADB_SERVER_SOCKET", "tcp:203.0.113.1:9999")
	const port = 5123
	r, home := newTestRunner(t, nil, func(opts *RunnerOptions) {
		opts.ServerPort = port
	})
	if err := r.EnsureServer(context.Background()); err != nil {
		t.Fatalf("EnsureServer: %v", err)
	}
	entries := readFakeLog(t, home)
	if len(entries) != 1 {
		t.Fatalf("log entries = %d, want 1", len(entries))
	}
	entry := entries[0]
	if len(entry.Args) != 1 || entry.Args[0] != "start-server" {
		t.Fatalf("args = %#v, want [start-server]", entry.Args)
	}
	wantSocket := "tcp:127.0.0.1:5123"
	if entry.ADBServerSocket != wantSocket {
		t.Fatalf("ADB_SERVER_SOCKET = %q, want %q", entry.ADBServerSocket, wantSocket)
	}
	if entry.Env["ADB_SERVER_SOCKET"] != wantSocket {
		t.Fatalf("env ADB_SERVER_SOCKET = %q, want %q", entry.Env["ADB_SERVER_SOCKET"], wantSocket)
	}
	if entry.Env["ANDROID_ADB_SERVER_PORT"] != strconv.Itoa(port) {
		t.Fatalf("env ANDROID_ADB_SERVER_PORT = %q", entry.Env["ANDROID_ADB_SERVER_PORT"])
	}
	if entry.Env["HOME"] != home {
		t.Fatalf("env HOME = %q, want %q", entry.Env["HOME"], home)
	}
	if entry.Env["PATH"] != "/usr/bin:/bin" {
		t.Fatalf("env PATH = %q, want /usr/bin:/bin", entry.Env["PATH"])
	}
	if _, ok := entry.Env["SECRET_HOST_VAR"]; ok {
		t.Fatalf("host secret leaked into adb env: %#v", entry.Env)
	}
	if len(entry.Env) != 4 {
		t.Fatalf("expected exactly 4 env vars, got %#v", entry.Env)
	}
}

func TestDefaultServerPort(t *testing.T) {
	r, err := NewRunner(RunnerOptions{Path: fakeADBPath, Home: t.TempDir()})
	if err != nil {
		t.Fatalf("NewRunner: %v", err)
	}
	if r.serverPort != 5038 {
		t.Fatalf("default port = %d, want 5038", r.serverPort)
	}
	if r.timeout <= 0 || r.maxOutputBytes <= 0 || r.maxStderrBytes <= 0 {
		t.Fatalf("defaults not populated: %+v", r)
	}
}

func TestTimeout(t *testing.T) {
	r, home := newTestRunner(t, nil, nil)
	start := time.Now()
	res, err := r.RunWithTimeout(context.Background(), 150*time.Millisecond, "emulator-5554", []string{"shell", "--", "sleep 5"}, nil)
	elapsed := time.Since(start)
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("err = %v, want context.DeadlineExceeded", err)
	}
	if !res.TimedOut {
		t.Fatal("Result.TimedOut = false, want true")
	}
	if elapsed > 3*time.Second {
		t.Fatalf("timeout took too long: %v", elapsed)
	}
	if entries := readFakeLog(t, home); len(entries) != 1 {
		t.Fatalf("expected invocation to be logged before timeout, got %d entries", len(entries))
	}
}

func TestOutputTruncationAndByteCounts(t *testing.T) {
	cfg := fakeConfig{
		Rules: []fakeRule{
			{
				Subcommand:  "shell",
				Match:       "large-output",
				StdoutBytes: 10000,
				StderrBytes: 5000,
				RepeatChar:  "A",
			},
			{
				Subcommand: "shell",
				Match:      "small-output",
				Stdout:     "ok\n",
				Stderr:     "warn\n",
			},
		},
	}
	r, _ := newTestRunner(t, &cfg, func(opts *RunnerOptions) {
		opts.MaxOutputBytes = 100
		opts.MaxStderrBytes = 50
	})

	res, err := r.Run(context.Background(), "emulator-5554", []string{"shell", "--", "large-output"}, nil)
	if err != nil {
		t.Fatalf("Run large-output: %v", err)
	}
	if len(res.Stdout) != 100 {
		t.Fatalf("len(Stdout) = %d, want 100", len(res.Stdout))
	}
	if res.StdoutBytes != 10000 {
		t.Fatalf("StdoutBytes = %d, want 10000", res.StdoutBytes)
	}
	if !res.StdoutTruncated {
		t.Fatal("StdoutTruncated = false, want true")
	}
	if len(res.Stderr) != 50 {
		t.Fatalf("len(Stderr) = %d, want 50", len(res.Stderr))
	}
	if res.StderrBytes != 5000 {
		t.Fatalf("StderrBytes = %d, want 5000", res.StderrBytes)
	}
	if !res.StderrTruncated {
		t.Fatal("StderrTruncated = false, want true")
	}

	res, err = r.Run(context.Background(), "emulator-5554", []string{"shell", "--", "small-output"}, nil)
	if err != nil {
		t.Fatalf("Run small-output: %v", err)
	}
	if string(res.Stdout) != "ok\n" || string(res.Stderr) != "warn\n" {
		t.Fatalf("unexpected output: stdout=%q stderr=%q", res.Stdout, res.Stderr)
	}
	if res.StdoutBytes != 3 || res.StderrBytes != 5 {
		t.Fatalf("byte counts = (%d,%d), want (3,5)", res.StdoutBytes, res.StderrBytes)
	}
	if res.StdoutTruncated || res.StderrTruncated {
		t.Fatal("small output marked truncated")
	}
}

func TestStdinStreamingExecIn(t *testing.T) {
	r, home := newTestRunner(t, nil, func(opts *RunnerOptions) {
		opts.MaxOutputBytes = 4096
	})
	payload := []byte(strings.Repeat("apk-data-", 2000))
	res, err := r.Run(context.Background(), "emulator-5554",
		[]string{"exec-in", "cmd", "package", "install", "-S", strconv.Itoa(len(payload))},
		bytes.NewReader(payload))
	if err != nil {
		t.Fatalf("exec-in: %v, stderr=%q", err, res.Stderr)
	}
	if string(res.Stdout) != "Success\n" {
		t.Fatalf("stdout = %q, want Success", res.Stdout)
	}
	entries := readFakeLog(t, home)
	if len(entries) != 1 {
		t.Fatalf("log entries = %d, want 1", len(entries))
	}
	sum := sha256.Sum256(payload)
	if entries[0].StdinBytes != len(payload) {
		t.Fatalf("logged stdin bytes = %d, want %d", entries[0].StdinBytes, len(payload))
	}
	if entries[0].StdinSHA256 != hex.EncodeToString(sum[:]) {
		t.Fatalf("logged stdin sha256 = %q", entries[0].StdinSHA256)
	}
	if entries[0].StdinText != string(payload) {
		t.Fatal("logged stdin text does not match payload")
	}
}

func TestListDevicesParsing(t *testing.T) {
	devicesOutput := strings.Join([]string{
		"* daemon started successfully",
		"List of devices attached",
		"emulator-5554          device product:sdk_gphone64_x86_64 model:sdk_gphone64_x86_64 device:emu64xa transport_id:1",
		"192.168.1.42:5555      device product:pixel_7 model:Pixel_7 device:panther transport_id:2",
		"R58M123456A            unauthorized usb:1-1 transport_id:3",
		"ZY22OFFLINE            offline transport_id:4",
		"",
	}, "\n")
	r, _ := newTestRunner(t, &fakeConfig{Devices: devicesOutput}, nil)
	devices, err := r.ListDevices(context.Background())
	if err != nil {
		t.Fatalf("ListDevices: %v", err)
	}
	if len(devices) != 4 {
		t.Fatalf("devices = %#v, want 4 entries", devices)
	}
	usb := devices[0]
	if usb.Serial != "emulator-5554" || usb.State != "device" ||
		usb.Product != "sdk_gphone64_x86_64" || usb.Model != "sdk_gphone64_x86_64" ||
		usb.Device != "emu64xa" || usb.TransportID != "1" || usb.Raw == "" {
		t.Fatalf("unexpected USB entry: %+v", usb)
	}
	wireless := devices[1]
	if wireless.Serial != "192.168.1.42:5555" || wireless.State != "device" ||
		wireless.Product != "pixel_7" || wireless.Model != "Pixel_7" ||
		wireless.Device != "panther" || wireless.TransportID != "2" {
		t.Fatalf("unexpected wireless entry: %+v", wireless)
	}
	if devices[2].State != "unauthorized" || devices[3].State != "offline" {
		t.Fatalf("unexpected states: %+v %+v", devices[2], devices[3])
	}
}

func TestExecOutFixtures(t *testing.T) {
	cfg := fakeConfig{
		UIAutomatorXML: "<hierarchy><node text=\"sample\"/></hierarchy>\n",
		Files:          map[string]string{"/sdcard/test.txt": "file-content"},
	}
	r, _ := newTestRunner(t, &cfg, nil)

	res, err := r.Run(context.Background(), "emulator-5554", []string{"exec-out", "screencap", "-p"}, nil)
	if err != nil {
		t.Fatalf("screencap: %v", err)
	}
	if _, err := png.Decode(bytes.NewReader(res.Stdout)); err != nil {
		t.Fatalf("screencap output is not a valid PNG: %v", err)
	}

	res, err = r.Run(context.Background(), "emulator-5554", []string{"exec-out", "uiautomator", "dump", "/dev/tty"}, nil)
	if err != nil {
		t.Fatalf("uiautomator: %v", err)
	}
	if string(res.Stdout) != cfg.UIAutomatorXML {
		t.Fatalf("uiautomator output = %q", res.Stdout)
	}

	res, err = r.Run(context.Background(), "emulator-5554", []string{"exec-out", "cat", "/sdcard/test.txt"}, nil)
	if err != nil {
		t.Fatalf("cat: %v", err)
	}
	if string(res.Stdout) != "file-content" {
		t.Fatalf("cat output = %q", res.Stdout)
	}
}

func TestShellEscapeArg(t *testing.T) {
	cases := map[string]string{
		"":            "''",
		"simple":      "'simple'",
		"hello world": "'hello world'",
		"it's":        `'it'\''s'`,
		"a;b":         "'a;b'",
	}
	for in, want := range cases {
		if got := ShellEscapeArg(in); got != want {
			t.Errorf("ShellEscapeArg(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestInputTextEscape(t *testing.T) {
	cases := map[string]string{
		"hello world":  "hello%sworld",
		"a&b;c":        `a\&b\;c`,
		"$HOME":        `\$HOME`,
		"say \"hi\"":   `say%s\"hi\"`,
		"a'b`c":        "a\\'b\\`c",
		"plain-text_1": "plain-text_1",
	}
	for in, want := range cases {
		if got := InputTextEscape(in); got != want {
			t.Errorf("InputTextEscape(%q) = %q, want %q", in, got, want)
		}
	}
}

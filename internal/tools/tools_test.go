package tools

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"image"
	"image/color"
	"image/jpeg"
	"image/png"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"git.tomadoi.com/4sterisk/droidbridge-mcp/internal/adb"
	"git.tomadoi.com/4sterisk/droidbridge-mcp/internal/audit"
	"git.tomadoi.com/4sterisk/droidbridge-mcp/internal/config"
	"git.tomadoi.com/4sterisk/droidbridge-mcp/internal/device"
	"git.tomadoi.com/4sterisk/droidbridge-mcp/internal/testutil"
)

func TestMain(m *testing.M) {
	os.Exit(testutil.RunWithFakeADB(m))
}

type testEnv struct {
	t             *testing.T
	cfg           config.Config
	svc           *Service
	home          string
	auditDir      string
	logger        *audit.Logger
	clientSession *mcp.ClientSession
	serverSession *mcp.ServerSession
}

func newTestEnv(t *testing.T, mutateFake func(*testutil.FakeConfig), mutateCfg func(*config.Config)) *testEnv {
	t.Helper()
	home := t.TempDir()
	fc := testutil.FakeConfig{
		Devices: testutil.DefaultDevices,
		Packages: []string{
			"com.android.settings",
			"com.example.app",
			"com.other.app",
		},
		Files: map[string]string{"/sdcard/test.txt": "file-content"},
	}
	if mutateFake != nil {
		mutateFake(&fc)
	}
	testutil.WriteFakeConfig(t, home, fc)

	auditDir := filepath.Join(t.TempDir(), "audit")
	cfg := config.Default()
	cfg.ADB.Path = testutil.FakeADBPath()
	cfg.ADB.ServerPort = 5038
	cfg.Audit.Dir = auditDir
	cfg.Audit.SaveScreenshots = true
	cfg.Wireless.AllowCIDRs = []string{
		"192.168.0.0/16",
		"10.0.0.0/8",
		"172.16.0.0/12",
	}
	cfg.Limits.MaxOutputBytes = 4096
	if mutateCfg != nil {
		mutateCfg(&cfg)
	}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("validate config: %v", err)
	}

	runner, err := adb.NewRunner(adb.RunnerOptions{
		Path:           testutil.FakeADBPath(),
		ServerPort:     5038,
		Home:           home,
		Timeout:        5 * time.Second,
		MaxOutputBytes: 4096,
		MaxStderrBytes: 1024,
	})
	if err != nil {
		t.Fatalf("NewRunner: %v", err)
	}
	logger, err := audit.NewLogger(auditDir, cfg)
	if err != nil {
		t.Fatalf("NewLogger: %v", err)
	}
	t.Cleanup(func() { _ = logger.Close() })

	devices := device.NewManager(runner)
	svc := NewService(cfg, runner, devices, logger)
	server := NewServer(svc, "test-version")

	ctx := context.Background()
	ct, st := mcp.NewInMemoryTransports()
	serverSession, err := server.Connect(ctx, st, nil)
	if err != nil {
		t.Fatalf("server.Connect: %v", err)
	}
	client := mcp.NewClient(&mcp.Implementation{Name: "test-client", Version: "1.0.0"}, nil)
	clientSession, err := client.Connect(ctx, ct, nil)
	if err != nil {
		t.Fatalf("client.Connect: %v", err)
	}
	t.Cleanup(func() {
		_ = clientSession.Close()
		_ = serverSession.Close()
	})

	return &testEnv{
		t:             t,
		cfg:           cfg,
		svc:           svc,
		home:          home,
		auditDir:      auditDir,
		logger:        logger,
		clientSession: clientSession,
		serverSession: serverSession,
	}
}

func (e *testEnv) call(name string, args map[string]any) *mcp.CallToolResult {
	e.t.Helper()
	res, err := e.clientSession.CallTool(context.Background(), &mcp.CallToolParams{
		Name:      name,
		Arguments: args,
	})
	if err != nil {
		e.t.Fatalf("CallTool(%s): %v", name, err)
	}
	return res
}

func (e *testEnv) callError(name string, args map[string]any) *mcp.CallToolResult {
	e.t.Helper()
	res := e.call(name, args)
	if !res.IsError {
		e.t.Fatalf("CallTool(%s) succeeded, want tool error; content=%s", name, resultText(e.t, res))
	}
	return res
}

func resultText(t *testing.T, res *mcp.CallToolResult) string {
	t.Helper()
	for _, c := range res.Content {
		if tc, ok := c.(*mcp.TextContent); ok {
			return tc.Text
		}
	}
	t.Fatalf("result has no TextContent: %#v", res.Content)
	return ""
}

func sha256Hex(raw []byte) string {
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

func assertNoForbiddenSubcommands(t *testing.T, entries []testutil.FakeLogEntry) {
	t.Helper()
	forbidden := map[string]bool{
		"forward": true,
		"reverse": true,
		"backup":  true,
		"pull":    true,
		"push":    true,
		"install": true,
		"-a":      true,
	}
	for _, entry := range entries {
		if forbidden[entry.Subcommand] {
			t.Fatalf("fake-adb invocation used forbidden subcommand: %#v", entry)
		}
		for _, a := range entry.Args {
			if a == "-a" {
				t.Fatalf("fake-adb invocation used forbidden -a flag: %#v", entry)
			}
		}
	}
}

func TestRequestMetaContext(t *testing.T) {
	want := RequestMeta{
		Remote:        "192.0.2.10:12345",
		MCPSession:    "session-1",
		ClientName:    "client",
		ClientVersion: "9.9.9",
	}
	ctx := WithRequestMeta(context.Background(), want)
	if got := RequestMetaFromContext(ctx); got != want {
		t.Fatalf("RequestMetaFromContext = %+v, want %+v", got, want)
	}
	if got := RequestMetaFromContext(context.Background()); got != (RequestMeta{}) {
		t.Fatalf("empty context meta = %+v, want zero", got)
	}
	ctx = WithRequestMeta(nil, want)
	if got := RequestMetaFromContext(ctx); got != want {
		t.Fatalf("WithRequestMeta(nil) meta = %+v, want %+v", got, want)
	}
}

func TestAllToolsRegisteredAndCallable(t *testing.T) {
	env := newTestEnv(t, func(fc *testutil.FakeConfig) {
		fc.UIAutomatorXML = `<?xml version='1.0' encoding='UTF-8'?><hierarchy rotation="0"><node text="Hi"/></hierarchy>` + "\nUI hierchary dumped to: /dev/stdout\n"
	}, func(cfg *config.Config) {
		cfg.AllowDestructive = true
	})

	listed, err := env.clientSession.ListTools(context.Background(), &mcp.ListToolsParams{})
	if err != nil {
		t.Fatalf("ListTools: %v", err)
	}
	wantTools := []string{
		"list_devices", "device_info",
		"connect_wireless", "pair_wireless", "disconnect_wireless",
		"screenshot", "ui_dump",
		"tap", "long_press", "swipe", "input_text", "key_event",
		"shell", "logcat", "list_packages",
		"launch_app", "stop_app", "install_apk", "uninstall_app",
		"push_file", "pull_file", "reboot",
	}
	got := make(map[string]bool, len(listed.Tools))
	for _, tool := range listed.Tools {
		got[tool.Name] = true
		if strings.TrimSpace(tool.Description) == "" {
			t.Errorf("tool %s has empty description", tool.Name)
		}
	}
	if len(listed.Tools) != len(wantTools) {
		t.Fatalf("registered %d tools, want %d: %#v", len(listed.Tools), len(wantTools), got)
	}
	for _, name := range wantTools {
		if !got[name] {
			t.Errorf("tool %s not registered", name)
		}
	}

	// list_devices
	res := env.call("list_devices", map[string]any{})
	if res.IsError {
		t.Fatalf("list_devices error: %s", resultText(t, res))
	}
	var devicesOut []deviceListItem
	if err := json.Unmarshal([]byte(resultText(t, res)), &devicesOut); err != nil {
		t.Fatalf("decode list_devices: %v", err)
	}
	if len(devicesOut) != 2 || devicesOut[0].Serial != "emulator-5554" || devicesOut[1].State != "unauthorized" {
		t.Fatalf("unexpected list_devices result: %+v", devicesOut)
	}

	// device_info
	res = env.call("device_info", map[string]any{})
	if res.IsError {
		t.Fatalf("device_info error: %s", resultText(t, res))
	}
	var info deviceInfoResult
	if err := json.Unmarshal([]byte(resultText(t, res)), &info); err != nil {
		t.Fatalf("decode device_info: %v", err)
	}
	if info.Serial != "emulator-5554" || info.Model != "Pixel 7" || info.Manufacturer != "Google" ||
		info.AndroidVersion != "14" || info.SDK != "34" || info.ScreenWidth != 1080 || info.ScreenHeight != 2400 ||
		info.BatteryLevel != 87 || info.BatteryStatus != "charging" {
		t.Fatalf("unexpected device_info: %+v", info)
	}

	// wireless tools
	res = env.call("connect_wireless", map[string]any{"address": "192.168.1.50:5555"})
	if res.IsError {
		t.Fatalf("connect_wireless error: %s", resultText(t, res))
	}
	res = env.call("pair_wireless", map[string]any{"address": "192.168.1.51:5555", "code": "975310"})
	if res.IsError {
		t.Fatalf("pair_wireless error: %s", resultText(t, res))
	}
	res = env.call("disconnect_wireless", map[string]any{"address": "192.168.1.50:5555"})
	if res.IsError {
		t.Fatalf("disconnect_wireless error: %s", resultText(t, res))
	}

	// screenshot
	res = env.call("screenshot", map[string]any{})
	if res.IsError {
		t.Fatalf("screenshot error: %s", resultText(t, res))
	}
	var gotImage bool
	for _, c := range res.Content {
		if ic, ok := c.(*mcp.ImageContent); ok {
			if ic.MIMEType != "image/png" {
				t.Fatalf("screenshot MIME = %q, want image/png", ic.MIMEType)
			}
			cfg, err := png.DecodeConfig(bytes.NewReader(ic.Data))
			if err != nil {
				t.Fatalf("decode screenshot: %v", err)
			}
			if cfg.Width != 2 || cfg.Height != 2 {
				t.Fatalf("screenshot size = %dx%d, want 2x2", cfg.Width, cfg.Height)
			}
			gotImage = true
		}
	}
	if !gotImage {
		t.Fatal("screenshot result missing ImageContent")
	}

	// ui_dump
	res = env.call("ui_dump", map[string]any{})
	if res.IsError {
		t.Fatalf("ui_dump error: %s", resultText(t, res))
	}
	ui := resultText(t, res)
	if !strings.Contains(ui, "<hierarchy") || strings.Contains(ui, "dumped to:") {
		t.Fatalf("unexpected ui_dump result: %q", ui)
	}

	// input tools
	for _, call := range []struct {
		name string
		args map[string]any
	}{
		{"tap", map[string]any{"x": 10, "y": 20}},
		{"long_press", map[string]any{"x": 10, "y": 20}},
		{"swipe", map[string]any{"x1": 1, "y1": 2, "x2": 3, "y2": 4}},
		{"input_text", map[string]any{"text": "hello world"}},
		{"key_event", map[string]any{"key": "HOME"}},
		{"key_event", map[string]any{"key": "KEYCODE_BACK"}},
	} {
		res = env.call(call.name, call.args)
		if res.IsError {
			t.Fatalf("%s error: %s", call.name, resultText(t, res))
		}
	}

	// shell
	res = env.call("shell", map[string]any{"command": "wm size"})
	if res.IsError {
		t.Fatalf("shell error: %s", resultText(t, res))
	}
	var shellOut shellResult
	if err := json.Unmarshal([]byte(resultText(t, res)), &shellOut); err != nil {
		t.Fatalf("decode shell: %v", err)
	}
	if shellOut.ExitCode != 0 || !strings.Contains(shellOut.Stdout, "Physical size") {
		t.Fatalf("unexpected shell result: %+v", shellOut)
	}

	// logcat
	res = env.call("logcat", map[string]any{"lines": 10, "tag": "FakeLog", "level": "D"})
	if res.IsError {
		t.Fatalf("logcat error: %s", resultText(t, res))
	}
	if !strings.Contains(resultText(t, res), "ActivityManager") {
		t.Fatalf("unexpected logcat output: %q", resultText(t, res))
	}

	// list_packages filtering is done in Go
	res = env.call("list_packages", map[string]any{"filter": "example"})
	if res.IsError {
		t.Fatalf("list_packages error: %s", resultText(t, res))
	}
	var pkgs []string
	if err := json.Unmarshal([]byte(resultText(t, res)), &pkgs); err != nil {
		t.Fatalf("decode list_packages: %v", err)
	}
	if len(pkgs) != 1 || pkgs[0] != "com.example.app" {
		t.Fatalf("unexpected list_packages: %#v", pkgs)
	}

	// app lifecycle
	res = env.call("launch_app", map[string]any{"package": "com.example.app"})
	if res.IsError {
		t.Fatalf("launch_app error: %s", resultText(t, res))
	}
	res = env.call("stop_app", map[string]any{"package": "com.example.app"})
	if res.IsError {
		t.Fatalf("stop_app error: %s", resultText(t, res))
	}

	// install_apk
	apkPayload := []byte("fake-apk-binary-payload-0123456789")
	apkBase64 := base64.StdEncoding.EncodeToString(apkPayload)
	res = env.call("install_apk", map[string]any{"apkBase64": apkBase64})
	if res.IsError {
		t.Fatalf("install_apk error: %s", resultText(t, res))
	}

	// uninstall_app (allowed)
	res = env.call("uninstall_app", map[string]any{"package": "com.example.app"})
	if res.IsError {
		t.Fatalf("uninstall_app error: %s", resultText(t, res))
	}

	// push_file / pull_file
	pushPayload := []byte("hello-device-file")
	res = env.call("push_file", map[string]any{
		"devicePath": "/sdcard/upload.bin",
		"dataBase64": base64.StdEncoding.EncodeToString(pushPayload),
	})
	if res.IsError {
		t.Fatalf("push_file error: %s", resultText(t, res))
	}
	res = env.call("pull_file", map[string]any{"devicePath": "/sdcard/test.txt"})
	if res.IsError {
		t.Fatalf("pull_file error: %s", resultText(t, res))
	}
	var pulled struct {
		Path       string `json:"path"`
		Bytes      int    `json:"bytes"`
		SHA256     string `json:"sha256"`
		DataBase64 string `json:"dataBase64"`
	}
	if err := json.Unmarshal([]byte(resultText(t, res)), &pulled); err != nil {
		t.Fatalf("decode pull_file: %v", err)
	}
	pulledData, err := base64.StdEncoding.DecodeString(pulled.DataBase64)
	if err != nil || string(pulledData) != "file-content" || pulled.Bytes != len("file-content") || pulled.SHA256 != sha256Hex(pulledData) {
		t.Fatalf("unexpected pull_file result: %+v data=%q err=%v", pulled, pulledData, err)
	}

	// reboot (allowed)
	res = env.call("reboot", map[string]any{"mode": "recovery"})
	if res.IsError {
		t.Fatalf("reboot error: %s", resultText(t, res))
	}

	// Verify fake adb invocations.
	entries := testutil.ReadFakeLog(t, env.home)
	if len(entries) == 0 {
		t.Fatal("fake-adb log is empty")
	}
	assertNoForbiddenSubcommands(t, entries)
	var sawInstall, sawPush, sawUIDump bool
	for _, entry := range entries {
		joined := strings.Join(entry.Args, " ")
		if entry.Subcommand == "exec-out" && strings.Contains(joined, "uiautomator dump /dev/stdout") {
			sawUIDump = true
		}
		if entry.Subcommand == "exec-in" && strings.Contains(joined, "cmd package install -S") {
			sawInstall = true
			if entry.StdinBytes != len(apkPayload) || entry.StdinSHA256 != sha256Hex(apkPayload) {
				t.Fatalf("install_apk stdin mismatch: %+v", entry)
			}
		}
		if entry.Subcommand == "exec-in" && strings.Contains(joined, "cat > '/sdcard/upload.bin'") {
			sawPush = true
			if entry.StdinBytes != len(pushPayload) || entry.StdinSHA256 != sha256Hex(pushPayload) {
				t.Fatalf("push_file stdin mismatch: %+v", entry)
			}
		}
	}
	if !sawInstall || !sawPush || !sawUIDump {
		t.Fatalf("missing invocations: install=%v push=%v ui_dump=%v", sawInstall, sawPush, sawUIDump)
	}

	// Verify audit log contents and hash chain.
	records := testutil.AuditRecords(t, env.auditDir)
	if len(records) == 0 {
		t.Fatal("audit log has no records")
	}
	seenTools := make(map[string]bool)
	for _, rec := range records {
		if rec.Event != "tool_call" {
			t.Errorf("record event = %q, want tool_call", rec.Event)
		}
		if rec.Result != "ok" && rec.Result != "error" && rec.Result != "denied" {
			t.Errorf("record result = %q", rec.Result)
		}
		if rec.ClientInfo.Name != "test-client" || rec.ClientInfo.Version != "1.0.0" {
			t.Errorf("record client info = %+v", rec.ClientInfo)
		}
		if rec.Tool != "" {
			seenTools[rec.Tool] = true
		}
	}
	for _, name := range wantTools {
		if !seenTools[name] {
			t.Errorf("audit log missing record for tool %s", name)
		}
	}
	raw := testutil.RawAuditLog(t, env.auditDir)
	if strings.Contains(raw, apkBase64) {
		t.Fatal("audit log contains raw apkBase64 payload")
	}
	if strings.Contains(raw, base64.StdEncoding.EncodeToString(pushPayload)) {
		t.Fatal("audit log contains raw push dataBase64 payload")
	}
	if strings.Contains(raw, "975310") {
		t.Fatal("audit log contains raw pairing code")
	}
	testutil.VerifyAudit(t, env.auditDir)
}

func TestWirelessValidationAndPairRedaction(t *testing.T) {
	env := newTestEnv(t, nil, func(cfg *config.Config) {
		cfg.Wireless.AllowCIDRs = []string{"192.168.1.0/24"}
	})

	badAddresses := []string{
		"127.0.0.1:5555",
		"169.254.1.1:5555",
		"::1",
		"[::1]:5555",
		"example.com:5555",
		"192.168.2.10:5555",
		"10.0.0.10:5555",
		"8.8.8.8:5555",
		"-s:5555",
	}
	for _, addr := range badAddresses {
		env.callError("connect_wireless", map[string]any{"address": addr})
		env.callError("pair_wireless", map[string]any{"address": addr, "code": "123456"})
		env.callError("disconnect_wireless", map[string]any{"address": addr})
	}
	badCodes := []string{"", "123", "1234567890123", "12ab", "1234 56"}
	for _, code := range badCodes {
		env.callError("pair_wireless", map[string]any{"address": "192.168.1.42:5555", "code": code})
	}
	if entries := testutil.ReadFakeLog(t, env.home); len(entries) != 0 {
		t.Fatalf("rejected wireless calls invoked adb: %#v", entries)
	}

	res := env.call("connect_wireless", map[string]any{"address": "192.168.1.42:5555"})
	if res.IsError || !strings.Contains(resultText(t, res), "connected to 192.168.1.42:5555") {
		t.Fatalf("connect_wireless failed: %s", resultText(t, res))
	}
	res = env.call("disconnect_wireless", map[string]any{"address": "192.168.1.42:5555"})
	if res.IsError || !strings.Contains(resultText(t, res), "disconnected 192.168.1.42:5555") {
		t.Fatalf("disconnect_wireless failed: %s", resultText(t, res))
	}
	const code = "654321"
	res = env.call("pair_wireless", map[string]any{"address": "192.168.1.42:5555", "code": code})
	if res.IsError {
		t.Fatalf("pair_wireless failed: %s", resultText(t, res))
	}
	if raw := testutil.RawAuditLog(t, env.auditDir); strings.Contains(raw, code) {
		t.Fatalf("raw audit log contains pairing code %s", code)
	}
	records := testutil.AuditRecords(t, env.auditDir)
	var pairRec *audit.Record
	for i := range records {
		if records[i].Tool == "pair_wireless" && records[i].Result == "ok" {
			pairRec = &records[i]
		}
	}
	if pairRec == nil {
		t.Fatal("missing successful pair_wireless audit record")
	}
	if got := pairRec.Args["code"]; got != "[REDACTED]" {
		t.Fatalf("audit args code = %#v, want [REDACTED]", got)
	}
	foundRedactedArg := false
	for _, a := range pairRec.ADBArgs {
		if a == "[REDACTED]" {
			foundRedactedArg = true
		}
		if a == code {
			t.Fatal("audit adbArgs contains pairing code")
		}
	}
	if !foundRedactedArg {
		t.Fatalf("audit adbArgs = %#v, want redacted pairing code", pairRec.ADBArgs)
	}

	// Ensure a failing adb pair response also cannot leak the code into audit.
	testutil.WriteFakeConfig(t, env.home, testutil.FakeConfig{
		Devices: testutil.DefaultDevices,
		Rules: []testutil.FakeRule{{
			Subcommand: "pair",
			Stdout:     "failed pairing 112233\n",
			Stderr:     "bad code 112233\n",
			ExitCode:   1,
		}},
	})
	env.callError("pair_wireless", map[string]any{"address": "192.168.1.42:5555", "code": "112233"})
	if raw := testutil.RawAuditLog(t, env.auditDir); strings.Contains(raw, "112233") {
		t.Fatal("raw audit log leaks pairing code from failed pair call")
	}
	testutil.VerifyAudit(t, env.auditDir)
}

func TestPullFileQuotesDevicePath(t *testing.T) {
	files := map[string]string{
		"/sdcard/a b;id":     "spaced-semicolon",
		"/sdcard/x$(id)":     "command-substitution",
		"/sdcard/o'neil.txt": "single-quote",
	}
	paths := []string{"/sdcard/a b;id", "/sdcard/x$(id)", "/sdcard/o'neil.txt"}
	env := newTestEnv(t, func(fc *testutil.FakeConfig) {
		fc.Files = files
	}, nil)

	for _, path := range paths {
		res := env.call("pull_file", map[string]any{"devicePath": path})
		if res.IsError {
			t.Fatalf("pull_file %q failed: %s", path, resultText(t, res))
		}
		var pulled struct {
			Path       string `json:"path"`
			Bytes      int    `json:"bytes"`
			SHA256     string `json:"sha256"`
			DataBase64 string `json:"dataBase64"`
		}
		if err := json.Unmarshal([]byte(resultText(t, res)), &pulled); err != nil {
			t.Fatalf("decode pull_file: %v", err)
		}
		data, err := base64.StdEncoding.DecodeString(pulled.DataBase64)
		if err != nil {
			t.Fatalf("decode pull_file data: %v", err)
		}
		if pulled.Path != path || string(data) != files[path] || pulled.Bytes != len(files[path]) || pulled.SHA256 != sha256Hex(data) {
			t.Fatalf("unexpected pull_file result for %q: %+v data=%q", path, pulled, data)
		}
	}

	var catArgs []string
	for _, entry := range testutil.ReadFakeLog(t, env.home) {
		if entry.Subcommand != "exec-out" {
			continue
		}
		execOutIdx := -1
		for i, a := range entry.Args {
			if a == "exec-out" {
				execOutIdx = i
				break
			}
		}
		if execOutIdx < 0 || execOutIdx+2 >= len(entry.Args) || entry.Args[execOutIdx+1] != "cat" {
			t.Fatalf("unexpected exec-out invocation args: %#v", entry.Args)
		}
		if len(entry.Args) != execOutIdx+3 {
			t.Fatalf("exec-out cat received extra arguments (unquoted split): %#v", entry.Args)
		}
		catArgs = append(catArgs, entry.Args[execOutIdx+2])
	}
	if len(catArgs) != len(paths) {
		t.Fatalf("exec-out cat invocations = %d, want %d", len(catArgs), len(paths))
	}
	for i, path := range paths {
		want := adb.ShellEscapeArg(path)
		if catArgs[i] != want {
			t.Fatalf("exec-out cat arg for %q = %q, want %q", path, catArgs[i], want)
		}
	}
	testutil.VerifyAudit(t, env.auditDir)
}

func TestDestructivePermissions(t *testing.T) {
	denied := newTestEnv(t, nil, func(cfg *config.Config) {
		cfg.AllowDestructive = false
	})
	denied.callError("uninstall_app", map[string]any{"package": "com.example.app"})
	denied.callError("reboot", map[string]any{})
	denied.callError("reboot", map[string]any{"mode": "bootloader"})
	if entries := testutil.ReadFakeLog(t, denied.home); len(entries) != 0 {
		t.Fatalf("denied destructive calls invoked adb: %#v", entries)
	}
	records := testutil.AuditRecords(t, denied.auditDir)
	if len(records) != 3 {
		t.Fatalf("denied audit records = %d, want 3", len(records))
	}
	for _, rec := range records {
		if rec.Result != "denied" {
			t.Errorf("record %s result = %q, want denied", rec.Tool, rec.Result)
		}
		if rec.Error == "" {
			t.Errorf("record %s missing denial error", rec.Tool)
		}
	}
	testutil.VerifyAudit(t, denied.auditDir)

	allowed := newTestEnv(t, nil, func(cfg *config.Config) {
		cfg.AllowDestructive = true
	})
	res := allowed.call("uninstall_app", map[string]any{"package": "com.example.app"})
	if res.IsError {
		t.Fatalf("allowed uninstall failed: %s", resultText(t, res))
	}
	res = allowed.call("reboot", map[string]any{"mode": "recovery"})
	if res.IsError {
		t.Fatalf("allowed reboot failed: %s", resultText(t, res))
	}
	for _, rec := range testutil.AuditRecords(t, allowed.auditDir) {
		if rec.Result != "ok" {
			t.Errorf("allowed record %s result = %q, want ok", rec.Tool, rec.Result)
		}
	}
	sawUninstall := false
	sawRecovery := false
	for _, entry := range testutil.ReadFakeLog(t, allowed.home) {
		if entry.Subcommand == "uninstall" {
			sawUninstall = true
		}
		if entry.Subcommand == "reboot" && strings.Contains(strings.Join(entry.Args, " "), "recovery") {
			sawRecovery = true
		}
	}
	if !sawUninstall || !sawRecovery {
		t.Fatalf("allowed destructive adb calls missing: uninstall=%v recovery=%v", sawUninstall, sawRecovery)
	}
	testutil.VerifyAudit(t, allowed.auditDir)
}

func TestPathValidationAndNoHostTempFiles(t *testing.T) {
	env := newTestEnv(t, nil, nil)
	badPaths := []string{
		"/etc/passwd",
		"/sdcard/../etc/passwd",
		"/data/local/tmp/../etc/passwd",
		"/sdcard/a\nb",
		"relative/file.txt",
	}
	for _, path := range badPaths {
		env.callError("push_file", map[string]any{
			"devicePath": path,
			"dataBase64": base64.StdEncoding.EncodeToString([]byte("x")),
		})
		env.callError("pull_file", map[string]any{"devicePath": path})
	}
	if entries := testutil.ReadFakeLog(t, env.home); len(entries) != 0 {
		t.Fatalf("rejected paths invoked adb: %#v", entries)
	}

	baseTmp := t.TempDir()
	isolatedTmp := filepath.Join(baseTmp, "isolated")
	if err := os.Mkdir(isolatedTmp, 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("TMPDIR", isolatedTmp)

	pushPayload := []byte("secret-file-data")
	res := env.call("push_file", map[string]any{
		"devicePath": "/sdcard/upload.bin",
		"dataBase64": base64.StdEncoding.EncodeToString(pushPayload),
	})
	if res.IsError {
		t.Fatalf("push_file failed: %s", resultText(t, res))
	}
	apkPayload := []byte("apk-binary-data-0123456789")
	res = env.call("install_apk", map[string]any{
		"apkBase64": base64.StdEncoding.EncodeToString(apkPayload),
	})
	if res.IsError {
		t.Fatalf("install_apk failed: %s", resultText(t, res))
	}

	tmpEntries, err := os.ReadDir(isolatedTmp)
	if err != nil {
		t.Fatal(err)
	}
	if len(tmpEntries) != 0 {
		t.Fatalf("temp dir unexpectedly contains files: %#v", tmpEntries)
	}
	homeEntries, err := os.ReadDir(env.home)
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range homeEntries {
		if entry.Name() != "fake-adb-config.json" && entry.Name() != "fake-adb-log.jsonl" {
			t.Fatalf("unexpected file created in runner home: %s", entry.Name())
		}
	}

	entries := testutil.ReadFakeLog(t, env.home)
	assertNoForbiddenSubcommands(t, entries)
	var sawPush, sawInstall bool
	for _, entry := range entries {
		if entry.Subcommand == "exec-in" && strings.Contains(strings.Join(entry.Args, " "), "cat > '/sdcard/upload.bin'") {
			sawPush = true
			if entry.StdinText != string(pushPayload) || entry.StdinBytes != len(pushPayload) {
				t.Fatalf("push stdin mismatch: %+v", entry)
			}
		}
		if entry.Subcommand == "exec-in" && strings.Contains(strings.Join(entry.Args, " "), "cmd package install -S") {
			sawInstall = true
			if entry.StdinText != string(apkPayload) || entry.StdinBytes != len(apkPayload) {
				t.Fatalf("install stdin mismatch: %+v", entry)
			}
		}
	}
	if !sawPush || !sawInstall {
		t.Fatalf("missing streaming calls: push=%v install=%v", sawPush, sawInstall)
	}
	testutil.VerifyAudit(t, env.auditDir)
}

func TestTransferLimits(t *testing.T) {
	env := newTestEnv(t, func(fc *testutil.FakeConfig) {
		fc.Files = map[string]string{
			"/sdcard/big.txt":  "file-content",
			"/sdcard/four.txt": "abcd",
		}
	}, func(cfg *config.Config) {
		cfg.Limits.MaxTransferBytes = 4
	})

	tooBig := []byte("12345")
	env.callError("install_apk", map[string]any{"apkBase64": base64.StdEncoding.EncodeToString(tooBig)})
	env.callError("push_file", map[string]any{
		"devicePath": "/sdcard/too-big.bin",
		"dataBase64": base64.StdEncoding.EncodeToString(tooBig),
	})
	res := env.callError("pull_file", map[string]any{"devicePath": "/sdcard/big.txt"})
	if !strings.Contains(resultText(t, res), "maximum transfer size") {
		t.Fatalf("pull_file oversize error = %q", resultText(t, res))
	}

	res = env.call("pull_file", map[string]any{"devicePath": "/sdcard/four.txt"})
	if res.IsError {
		t.Fatalf("pull_file within limit failed: %s", resultText(t, res))
	}
	res = env.call("push_file", map[string]any{
		"devicePath": "/sdcard/four.bin",
		"dataBase64": base64.StdEncoding.EncodeToString([]byte("abcd")),
	})
	if res.IsError {
		t.Fatalf("push_file within limit failed: %s", resultText(t, res))
	}
	res = env.call("install_apk", map[string]any{
		"apkBase64": base64.StdEncoding.EncodeToString([]byte("abcd")),
	})
	if res.IsError {
		t.Fatalf("install_apk within limit failed: %s", resultText(t, res))
	}
	testutil.VerifyAudit(t, env.auditDir)
}

func TestShellLiteralArguments(t *testing.T) {
	env := newTestEnv(t, nil, nil)
	payloads := []string{
		"; rm -rf ~",
		"-s evil",
		"$(id)",
		"`uname -a`",
	}
	for _, payload := range payloads {
		res := env.call("shell", map[string]any{"command": payload})
		if res.IsError {
			t.Fatalf("shell %q failed: %s", payload, resultText(t, res))
		}
	}
	var shellEntries []testutil.FakeLogEntry
	for _, entry := range testutil.ReadFakeLog(t, env.home) {
		if entry.Subcommand == "shell" {
			shellEntries = append(shellEntries, entry)
		}
	}
	if len(shellEntries) != len(payloads) {
		t.Fatalf("shell log entries = %d, want %d", len(shellEntries), len(payloads))
	}
	for i, payload := range payloads {
		want := []string{"-s", "emulator-5554", "shell", "--", payload}
		got := shellEntries[i].Args
		if len(got) != len(want) {
			t.Fatalf("args = %#v, want %#v", got, want)
		}
		for j := range want {
			if got[j] != want[j] {
				t.Fatalf("args = %#v, want %#v", got, want)
			}
		}
	}
	assertNoForbiddenSubcommands(t, testutil.ReadFakeLog(t, env.home))
	testutil.VerifyAudit(t, env.auditDir)
}

func TestTouchBounds(t *testing.T) {
	env := newTestEnv(t, func(fc *testutil.FakeConfig) {
		fc.PhysicalSize = "100x200"
	}, nil)

	env.callError("tap", map[string]any{"x": -1, "y": 0})
	env.callError("tap", map[string]any{"x": 100, "y": 0})
	env.callError("tap", map[string]any{"x": 0, "y": 200})
	env.callError("long_press", map[string]any{"x": 0, "y": 200})
	env.callError("swipe", map[string]any{"x1": 0, "y1": 0, "x2": 100, "y2": 0})
	env.callError("swipe", map[string]any{"x1": -1, "y1": 0, "x2": 10, "y2": 10})

	for _, entry := range testutil.ReadFakeLog(t, env.home) {
		joined := strings.Join(entry.Args, " ")
		if strings.Contains(joined, "input tap") || strings.Contains(joined, "input swipe") {
			t.Fatalf("out-of-bounds call invoked input command: %#v", entry)
		}
	}

	res := env.call("tap", map[string]any{"x": 99, "y": 199})
	if res.IsError {
		t.Fatalf("valid tap failed: %s", resultText(t, res))
	}
	res = env.call("long_press", map[string]any{"x": 50, "y": 60, "durationMs": 500})
	if res.IsError {
		t.Fatalf("valid long_press failed: %s", resultText(t, res))
	}
	res = env.call("swipe", map[string]any{"x1": 0, "y1": 0, "x2": 99, "y2": 199, "durationMs": 200})
	if res.IsError {
		t.Fatalf("valid swipe failed: %s", resultText(t, res))
	}
	testutil.VerifyAudit(t, env.auditDir)
}

func makeNoisePNG(t *testing.T, width, height int) []byte {
	t.Helper()
	img := image.NewRGBA(image.Rect(0, 0, width, height))
	state := uint32(0x12345678)
	for y := 0; y < height; y++ {
		for x := 0; x < width; x++ {
			state = state*1664525 + 1013904223
			img.SetRGBA(x, y, color.RGBA{
				R: uint8(state >> 24),
				G: uint8(state >> 16),
				B: uint8(state >> 8),
				A: 0xff,
			})
		}
	}
	var buf bytes.Buffer
	if err := png.Encode(&buf, img); err != nil {
		t.Fatalf("encode noise png: %v", err)
	}
	return buf.Bytes()
}

func TestScreenshotDownscaleAndFormats(t *testing.T) {
	rawPNG := makeNoisePNG(t, 200, 100)
	if len(rawPNG) <= 4096 {
		t.Fatalf("test PNG unexpectedly small: %d bytes", len(rawPNG))
	}
	env := newTestEnv(t, func(fc *testutil.FakeConfig) {
		fc.ScreenshotBase64 = base64.StdEncoding.EncodeToString(rawPNG)
	}, nil)

	// PNG downscale: 200x100 with maxWidth=100 -> 100x50.
	res := env.call("screenshot", map[string]any{"maxWidth": 100, "format": "png"})
	if res.IsError {
		t.Fatalf("screenshot png failed: %s", resultText(t, res))
	}
	var imageContent *mcp.ImageContent
	var metaText string
	for _, c := range res.Content {
		switch v := c.(type) {
		case *mcp.ImageContent:
			imageContent = v
		case *mcp.TextContent:
			metaText = v.Text
		}
	}
	if imageContent == nil {
		t.Fatal("screenshot png missing ImageContent")
	}
	if imageContent.MIMEType != "image/png" {
		t.Fatalf("png MIME = %q", imageContent.MIMEType)
	}
	cfg, err := png.DecodeConfig(bytes.NewReader(imageContent.Data))
	if err != nil {
		t.Fatalf("decode png config: %v", err)
	}
	if cfg.Width != 100 || cfg.Height != 50 {
		t.Fatalf("downscaled png = %dx%d, want 100x50", cfg.Width, cfg.Height)
	}
	var meta screenshotResult
	if err := json.Unmarshal([]byte(metaText), &meta); err != nil {
		t.Fatalf("decode screenshot metadata: %v", err)
	}
	wantSHA := sha256Hex(imageContent.Data)
	if meta.Width != 100 || meta.Height != 50 || meta.Format != "png" || meta.SHA256 != wantSHA || meta.Bytes != len(imageContent.Data) {
		t.Fatalf("unexpected png metadata: %+v (want sha %s, bytes %d)", meta, wantSHA, len(imageContent.Data))
	}
	capturePath := filepath.Join(env.auditDir, "captures", wantSHA+".png")
	if _, err := os.Stat(capturePath); err != nil {
		t.Fatalf("png capture not saved at %s: %v", capturePath, err)
	}

	// JPEG downscale with quality setting.
	res = env.call("screenshot", map[string]any{"maxWidth": 100, "format": "jpeg", "quality": 60})
	if res.IsError {
		t.Fatalf("screenshot jpeg failed: %s", resultText(t, res))
	}
	imageContent = nil
	metaText = ""
	for _, c := range res.Content {
		switch v := c.(type) {
		case *mcp.ImageContent:
			imageContent = v
		case *mcp.TextContent:
			metaText = v.Text
		}
	}
	if imageContent == nil || imageContent.MIMEType != "image/jpeg" {
		t.Fatalf("unexpected jpeg image content: %+v", imageContent)
	}
	jcfg, err := jpeg.DecodeConfig(bytes.NewReader(imageContent.Data))
	if err != nil {
		t.Fatalf("decode jpeg config: %v", err)
	}
	if jcfg.Width != 100 || jcfg.Height != 50 {
		t.Fatalf("downscaled jpeg = %dx%d, want 100x50", jcfg.Width, jcfg.Height)
	}
	meta = screenshotResult{}
	if err := json.Unmarshal([]byte(metaText), &meta); err != nil {
		t.Fatalf("decode jpeg metadata: %v", err)
	}
	wantJPEGSHA := sha256Hex(imageContent.Data)
	if meta.Format != "jpeg" || meta.SHA256 != wantJPEGSHA || meta.Width != 100 || meta.Height != 50 {
		t.Fatalf("unexpected jpeg metadata: %+v", meta)
	}
	capturePath = filepath.Join(env.auditDir, "captures", wantJPEGSHA+".jpg")
	if _, err := os.Stat(capturePath); err != nil {
		t.Fatalf("jpeg capture not saved at %s: %v", capturePath, err)
	}

	records := testutil.AuditRecords(t, env.auditDir)
	var screenshotRecords []audit.Record
	for _, rec := range records {
		if rec.Tool == "screenshot" {
			screenshotRecords = append(screenshotRecords, rec)
		}
	}
	if len(screenshotRecords) != 2 {
		t.Fatalf("screenshot audit records = %d, want 2", len(screenshotRecords))
	}
	if screenshotRecords[0].ScreenshotSHA256 != wantSHA || screenshotRecords[1].ScreenshotSHA256 != wantJPEGSHA {
		t.Fatalf("screenshot audit sha mismatch: %+v", screenshotRecords)
	}
	raw := testutil.RawAuditLog(t, env.auditDir)
	if strings.Contains(raw, base64.StdEncoding.EncodeToString(imageContent.Data)) {
		t.Fatal("audit log contains raw screenshot base64")
	}
	testutil.VerifyAudit(t, env.auditDir)
}

func TestPullFileSuppressesAuditPreview(t *testing.T) {
	const secretBody = "TOP-SECRET-FILE-BODY-DO-NOT-AUDIT"
	env := newTestEnv(t, func(fc *testutil.FakeConfig) {
		fc.Files = map[string]string{"/sdcard/secret.txt": secretBody}
	}, nil)

	res := env.call("pull_file", map[string]any{"devicePath": "/sdcard/secret.txt"})
	if res.IsError {
		t.Fatalf("pull_file failed: %s", resultText(t, res))
	}
	records := testutil.AuditRecords(t, env.auditDir)
	if len(records) != 1 {
		t.Fatalf("audit records = %d, want 1", len(records))
	}
	if records[0].StdoutPreview != "" {
		t.Fatalf("pull_file audit StdoutPreview = %q, want empty", records[0].StdoutPreview)
	}
	if raw := testutil.RawAuditLog(t, env.auditDir); strings.Contains(raw, secretBody) {
		t.Fatal("audit log leaked pull_file body")
	}
	testutil.VerifyAudit(t, env.auditDir)
}

func TestInstallAPKExitZeroFailureIsError(t *testing.T) {
	env := newTestEnv(t, func(fc *testutil.FakeConfig) {
		fc.Rules = []testutil.FakeRule{{
			Subcommand: "exec-in",
			Match:      "cmd package install",
			Stdout:     "Failure [INSTALL_FAILED_VERSION_DOWNGRADE]\n",
			ExitCode:   0,
		}}
	}, nil)

	res := env.callError("install_apk", map[string]any{
		"apkBase64": base64.StdEncoding.EncodeToString([]byte("apk-bytes")),
	})
	if !strings.Contains(resultText(t, res), "INSTALL_FAILED_VERSION_DOWNGRADE") {
		t.Fatalf("unexpected error text: %s", resultText(t, res))
	}
	testutil.VerifyAudit(t, env.auditDir)
}

func TestShellNonZeroExitReturnsStructuredResult(t *testing.T) {
	env := newTestEnv(t, func(fc *testutil.FakeConfig) {
		fc.Rules = []testutil.FakeRule{{
			Subcommand: "shell",
			Match:      "false",
			Stdout:     "partial output\n",
			Stderr:     "failed\n",
			ExitCode:   42,
		}}
	}, nil)

	res := env.callError("shell", map[string]any{"command": "false"})
	var out shellResult
	if err := json.Unmarshal([]byte(resultText(t, res)), &out); err != nil {
		t.Fatalf("decode shellResult: %v", err)
	}
	if out.ExitCode != 42 || out.Stdout != "partial output\n" || out.Stderr != "failed\n" {
		t.Fatalf("unexpected shellResult: %+v", out)
	}
	testutil.VerifyAudit(t, env.auditDir)
}

func TestToolInputValidationAndOptions(t *testing.T) {
	env := newTestEnv(t, nil, nil)

	// input_text: control characters and > 1024 runes rejected.
	env.callError("input_text", map[string]any{"text": ""})
	env.callError("input_text", map[string]any{"text": "line1\nline2"})
	env.callError("input_text", map[string]any{"text": "bad\x00char"})
	env.callError("input_text", map[string]any{"text": strings.Repeat("a", maxInputTextRunes+1)})

	// key_event: disallowed key rejected.
	env.callError("key_event", map[string]any{"key": "NOT_A_KEY"})
	env.callError("key_event", map[string]any{"key": "HOME;id"})

	// logcat: invalid lines, tag, and level rejected.
	env.callError("logcat", map[string]any{"lines": 0})
	env.callError("logcat", map[string]any{"lines": 5001})
	env.callError("logcat", map[string]any{"tag": "bad tag!"})
	env.callError("logcat", map[string]any{"level": "X"})

	// screenshot: invalid maxWidth, format, quality rejected.
	env.callError("screenshot", map[string]any{"maxWidth": 32})
	env.callError("screenshot", map[string]any{"maxWidth": 8192})
	env.callError("screenshot", map[string]any{"format": "gif"})
	env.callError("screenshot", map[string]any{"quality": 0})
	env.callError("screenshot", map[string]any{"quality": 101})

	// list_packages with thirdPartyOnly=true passes -3 to pm list packages.
	res := env.call("list_packages", map[string]any{"thirdPartyOnly": true})
	if res.IsError {
		t.Fatalf("list_packages thirdPartyOnly failed: %s", resultText(t, res))
	}
	sawThirdPartyFlag := false
	for _, entry := range testutil.ReadFakeLog(t, env.home) {
		if entry.Subcommand == "shell" && strings.Contains(strings.Join(entry.Args, " "), "pm list packages -3") {
			sawThirdPartyFlag = true
		}
	}
	if !sawThirdPartyFlag {
		t.Fatal("list_packages with thirdPartyOnly=true did not pass -3")
	}
	testutil.VerifyAudit(t, env.auditDir)
}

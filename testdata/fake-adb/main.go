// Command fake-adb is a deterministic, configurable stand-in for the adb
// binary used by tests. It records every invocation under $HOME/fake-adb-log.jsonl
// and reads optional configuration from $HOME/fake-adb-config.json.
package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"image"
	"image/color"
	"image/png"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

// Response describes stdout, stderr, exit status, and optional delay/volume for
// a matched command.
type Response struct {
	Stdout      string `json:"stdout,omitempty"`
	Stderr      string `json:"stderr,omitempty"`
	ExitCode    int    `json:"exitCode,omitempty"`
	DelayMs     int    `json:"delayMs,omitempty"`
	StdoutBytes int    `json:"stdoutBytes,omitempty"`
	StderrBytes int    `json:"stderrBytes,omitempty"`
	RepeatChar  string `json:"repeatChar,omitempty"`
	StdinEcho   bool   `json:"stdinEcho,omitempty"`
}

// Rule overrides the built-in response for matching invocations. Matching is
// evaluated in order; the first matching rule wins.
type Rule struct {
	Subcommand string   `json:"subcommand,omitempty"`
	Match      string   `json:"match,omitempty"`
	Args       []string `json:"args,omitempty"`
	Response
}

// Config controls fake-adb's built-in responses.
type Config struct {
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
	Rules            []Rule            `json:"rules,omitempty"`
}

// LogEntry is one JSONL record of an adb invocation.
type LogEntry struct {
	Args            []string          `json:"args"`
	Serial          string            `json:"serial,omitempty"`
	Subcommand      string            `json:"subcommand,omitempty"`
	Env             map[string]string `json:"env"`
	ADBServerSocket string            `json:"adbServerSocket"`
	StdinBytes      int               `json:"stdinBytes"`
	StdinSHA256     string            `json:"stdinSha256"`
	StdinText       string            `json:"stdinText,omitempty"`
}

func main() {
	home := os.Getenv("HOME")
	if home == "" {
		home = os.TempDir()
	}
	cfg := loadConfig(filepath.Join(home, "fake-adb-config.json"))

	rawArgs := os.Args[1:]
	serial, restart := parseSerial(rawArgs)
	subcommand := ""
	if len(restart) > 0 {
		subcommand = restart[0]
	}
	args := make([]string, 0, len(restart))
	if len(restart) > 1 {
		args = append(args, restart[1:]...)
	}

	stdin, _ := io.ReadAll(os.Stdin)
	writeLog(filepath.Join(home, "fake-adb-log.jsonl"), LogEntry{
		Args:            rawArgs,
		Serial:          serial,
		Subcommand:      subcommand,
		Env:             envMap(),
		ADBServerSocket: os.Getenv("ADB_SERVER_SOCKET"),
		StdinBytes:      len(stdin),
		StdinSHA256:     sha256Hex(stdin),
		StdinText:       stdinText(stdin),
	})

	if cfg.DelayMs > 0 {
		time.Sleep(time.Duration(cfg.DelayMs) * time.Millisecond)
	}

	joined := strings.Join(restart, " ")
	for i := range cfg.Rules {
		rule := &cfg.Rules[i]
		if ruleMatches(rule, subcommand, args, restart, joined) {
			emit(rule.Response, stdin)
			return
		}
	}

	resp := builtin(cfg, serial, subcommand, args, len(stdin))
	emit(resp, stdin)
}

func parseSerial(raw []string) (string, []string) {
	if len(raw) >= 2 && raw[0] == "-s" {
		return raw[1], raw[2:]
	}
	return "", raw
}

func ruleMatches(rule *Rule, subcommand string, args, restart []string, joined string) bool {
	if rule.Subcommand != "" && rule.Subcommand != subcommand {
		return false
	}
	if len(rule.Args) > 0 {
		if len(restart) != len(rule.Args) {
			return false
		}
		for i := range restart {
			if restart[i] != rule.Args[i] {
				return false
			}
		}
	}
	if rule.Match != "" && !strings.Contains(joined, rule.Match) {
		return false
	}
	return rule.Subcommand != "" || len(rule.Args) > 0 || rule.Match != ""
}

func loadConfig(path string) Config {
	data, err := os.ReadFile(path)
	if err != nil {
		return Config{}
	}
	var cfg Config
	if err := json.Unmarshal(data, &cfg); err != nil {
		fmt.Fprintf(os.Stderr, "fake-adb: invalid config: %v\n", err)
		os.Exit(2)
	}
	return cfg
}

func envMap() map[string]string {
	out := make(map[string]string)
	for _, kv := range os.Environ() {
		k, v, ok := strings.Cut(kv, "=")
		if ok {
			out[k] = v
		}
	}
	return out
}

func sha256Hex(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

func stdinText(data []byte) string {
	if len(data) == 0 || len(data) > 64<<10 || !utf8.Valid(data) {
		return ""
	}
	return string(data)
}

func writeLog(path string, entry LogEntry) {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return
	}
	line, err := json.Marshal(entry)
	if err != nil {
		return
	}
	line = append(line, '\n')
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return
	}
	defer f.Close()
	_, _ = f.Write(line)
}

func emit(resp Response, stdin []byte) {
	if resp.DelayMs > 0 {
		time.Sleep(time.Duration(resp.DelayMs) * time.Millisecond)
	}
	repeat := byte('A')
	if resp.RepeatChar != "" {
		repeat = resp.RepeatChar[0]
	}
	if resp.StdoutBytes > 0 {
		writeRepeated(os.Stdout, repeat, resp.StdoutBytes)
	}
	if resp.StderrBytes > 0 {
		writeRepeated(os.Stderr, repeat, resp.StderrBytes)
	}
	if resp.StdinEcho {
		_, _ = os.Stdout.Write(stdin)
	}
	if resp.Stdout != "" {
		_, _ = io.WriteString(os.Stdout, resp.Stdout)
	}
	if resp.Stderr != "" {
		_, _ = io.WriteString(os.Stderr, resp.Stderr)
	}
	os.Exit(resp.ExitCode)
}

func writeRepeated(w *os.File, ch byte, total int) {
	chunk := bytes.Repeat([]byte{ch}, 4096)
	for total > 0 {
		n := len(chunk)
		if n > total {
			n = total
		}
		if _, err := w.Write(chunk[:n]); err != nil {
			return
		}
		total -= n
	}
}

func builtin(cfg Config, serial, subcommand string, args []string, stdinLen int) Response {
	switch subcommand {
	case "start-server":
		return Response{}

	case "devices":
		if cfg.Devices != "" {
			return Response{Stdout: cfg.Devices}
		}
		return Response{Stdout: strings.Join([]string{
			"List of devices attached",
			"emulator-5554          device product:sdk_gphone64_x86_64 model:sdk_gphone64_x86_64 device:emu64xa transport_id:1",
			"192.168.1.42:5555      device product:pixel_7 model:Pixel_7 device:panther transport_id:2",
			"R58M123456A            unauthorized usb:1-1 transport_id:3",
			"ZY22OFFLINE            offline transport_id:4",
			"",
		}, "\n")}

	case "shell":
		return shellBuiltin(cfg, serial, args)

	case "exec-out":
		return execOutBuiltin(cfg, args)

	case "exec-in":
		return execInBuiltin(args, stdinLen)

	case "logcat":
		return Response{Stdout: logcatOutput(cfg)}

	case "connect":
		if len(args) == 0 {
			return Response{Stderr: "error: no address specified\n", ExitCode: 1}
		}
		return Response{Stdout: "connected to " + args[0] + "\n"}

	case "pair":
		if len(args) < 2 {
			return Response{Stderr: "error: pairing requires address and code\n", ExitCode: 1}
		}
		return Response{Stdout: "Successfully paired to " + args[0] + " [guid=adb-fake]\n"}

	case "disconnect":
		if len(args) == 0 {
			return Response{Stdout: "disconnected everything\n"}
		}
		return Response{Stdout: "disconnected " + args[0] + "\n"}

	case "uninstall":
		return Response{Stdout: "Success\n"}

	case "reboot":
		return Response{}

	default:
		return Response{Stderr: "fake-adb: unsupported subcommand " + subcommand + "\n", ExitCode: 1}
	}
}

func stripDashDash(args []string) []string {
	if len(args) > 0 && args[0] == "--" {
		return args[1:]
	}
	return args
}

func shellBuiltin(cfg Config, serial string, rawArgs []string) Response {
	parts := stripDashDash(rawArgs)
	cmd := strings.Join(parts, " ")
	trimmed := strings.TrimSpace(cmd)

	switch {
	case trimmed == "":
		return Response{}

	case strings.HasPrefix(trimmed, "getprop"):
		fields := strings.Fields(trimmed)
		if len(fields) >= 2 {
			key := fields[1]
			if v, ok := cfg.Properties[key]; ok {
				return Response{Stdout: v + "\n"}
			}
			if v, ok := defaultProperties(serial)[key]; ok {
				return Response{Stdout: v + "\n"}
			}
			return Response{Stdout: "\n"}
		}
		var b strings.Builder
		props := defaultProperties(serial)
		for k, v := range cfg.Properties {
			props[k] = v
		}
		for k, v := range props {
			fmt.Fprintf(&b, "[%s]: [%s]\n", k, v)
		}
		return Response{Stdout: b.String()}

	case trimmed == "wm size":
		physical := cfg.PhysicalSize
		if physical == "" {
			physical = "1080x2400"
		}
		out := "Physical size: " + physical + "\n"
		if cfg.OverrideSize != "" {
			out += "Override size: " + cfg.OverrideSize + "\n"
		}
		return Response{Stdout: out}

	case strings.HasPrefix(trimmed, "wm size "):
		physical := cfg.PhysicalSize
		if physical == "" {
			physical = "1080x2400"
		}
		return Response{Stdout: "Physical size: " + physical + "\n"}

	case strings.HasPrefix(trimmed, "dumpsys input"):
		return Response{Stdout: fmt.Sprintf("  SurfaceOrientation: %d\n", cfg.Orientation)}

	case strings.HasPrefix(trimmed, "dumpsys battery"):
		if cfg.Battery != "" {
			return Response{Stdout: cfg.Battery}
		}
		return Response{Stdout: strings.Join([]string{
			"Current Battery Service state:",
			"  AC powered: false",
			"  USB powered: true",
			"  status: 2",
			"  health: 2",
			"  present: true",
			"  level: 87",
			"  scale: 100",
			"  voltage: 4200",
			"  temperature: 300",
			"",
		}, "\n")}

	case strings.HasPrefix(trimmed, "input "):
		return Response{}

	case strings.HasPrefix(trimmed, "pm list packages"):
		pkgs := cfg.Packages
		if len(pkgs) == 0 {
			pkgs = []string{"com.android.settings", "com.example.app"}
		}
		filter := ""
		fields := strings.Fields(trimmed)
		if len(fields) > 3 {
			filter = fields[len(fields)-1]
		}
		var b strings.Builder
		for _, pkg := range pkgs {
			if filter != "" && !strings.Contains(pkg, filter) {
				continue
			}
			b.WriteString("package:" + pkg + "\n")
		}
		return Response{Stdout: b.String()}

	case strings.HasPrefix(trimmed, "monkey"):
		return Response{Stdout: "Events injected: 1\n"}

	case strings.HasPrefix(trimmed, "am force-stop"):
		return Response{}

	case strings.HasPrefix(trimmed, "logcat"):
		return Response{Stdout: logcatOutput(cfg)}

	case strings.HasPrefix(trimmed, "sleep-ms "):
		if fields := strings.Fields(trimmed); len(fields) >= 2 {
			if ms, err := strconv.Atoi(fields[1]); err == nil && ms > 0 {
				time.Sleep(time.Duration(ms) * time.Millisecond)
			}
		}
		return Response{}

	case strings.HasPrefix(trimmed, "sleep "):
		if fields := strings.Fields(trimmed); len(fields) >= 2 {
			if secs, err := strconv.ParseFloat(fields[1], 64); err == nil && secs > 0 {
				time.Sleep(time.Duration(secs * float64(time.Second)))
			}
		}
		return Response{}

	case strings.HasPrefix(trimmed, "cat "):
		path := strings.TrimSpace(strings.TrimPrefix(trimmed, "cat "))
		if content, ok := cfg.Files[path]; ok {
			return Response{Stdout: content}
		}
		return Response{Stderr: "cat: " + path + ": No such file or directory\n", ExitCode: 1}

	default:
		return Response{}
	}
}

func defaultProperties(serial string) map[string]string {
	serialNo := serial
	if serialNo == "" {
		serialNo = "emulator-5554"
	}
	return map[string]string{
		"ro.product.model":         "Pixel 7",
		"ro.product.manufacturer":  "Google",
		"ro.product.device":        "panther",
		"ro.build.version.release": "14",
		"ro.build.version.sdk":     "34",
		"ro.serialno":              serialNo,
	}
}

func execOutBuiltin(cfg Config, rawArgs []string) Response {
	parts := stripDashDash(rawArgs)
	cmd := strings.Join(parts, " ")
	trimmed := strings.TrimSpace(cmd)

	switch {
	case strings.HasPrefix(trimmed, "screencap") && strings.Contains(trimmed, "-p"):
		pngBytes := defaultPNG()
		if cfg.ScreenshotBase64 != "" {
			if decoded, err := base64.StdEncoding.DecodeString(cfg.ScreenshotBase64); err == nil {
				pngBytes = decoded
			}
		}
		return Response{Stdout: string(pngBytes)}

	case strings.HasPrefix(trimmed, "uiautomator dump"):
		xml := cfg.UIAutomatorXML
		if xml == "" {
			xml = `<?xml version='1.0' encoding='UTF-8' standalone='yes' ?><hierarchy rotation="0"><node index="0" text="Hello" resource-id="com.example:id/button" class="android.widget.Button" package="com.example" content-desc="" checkable="false" checked="false" clickable="true" enabled="true" focusable="true" focused="false" scrollable="false" long-clickable="false" password="false" selected="false" bounds="[10,20][110,80]" /></hierarchy>` + "\n"
		}
		return Response{Stdout: xml}

	case strings.HasPrefix(trimmed, "cat "):
		path := unquoteShellSingleArg(strings.TrimSpace(strings.TrimPrefix(trimmed, "cat ")))
		if content, ok := cfg.Files[path]; ok {
			return Response{Stdout: content}
		}
		return Response{Stderr: "cat: " + path + ": No such file or directory\n", ExitCode: 1}

	default:
		return Response{}
	}
}

// unquoteShellSingleArg reverses POSIX single-quote shell escaping for a single
// argument, including embedded quotes escaped as '\”.
func unquoteShellSingleArg(s string) string {
	if len(s) >= 2 && s[0] == '\'' && s[len(s)-1] == '\'' {
		s = s[1 : len(s)-1]
		return strings.ReplaceAll(s, `'\''`, `'`)
	}
	return s
}

func execInBuiltin(rawArgs []string, stdinLen int) Response {
	parts := stripDashDash(rawArgs)
	cmd := strings.Join(parts, " ")
	trimmed := strings.TrimSpace(cmd)
	// The caller's stdin has already been consumed and logged.
	switch {
	case strings.HasPrefix(trimmed, "cmd package install") || strings.HasPrefix(trimmed, "pm install"):
		fields := strings.Fields(trimmed)
		expected := -1
		for i := 0; i+1 < len(fields); i++ {
			if fields[i] == "-S" {
				if n, err := strconv.Atoi(fields[i+1]); err == nil {
					expected = n
				}
			}
		}
		if expected >= 0 && expected != stdinLen {
			return Response{Stdout: "Failure [INSTALL_FAILED_INVALID_APK]\n", ExitCode: 1}
		}
		return Response{Stdout: "Success\n"}
	case strings.HasPrefix(trimmed, "cat >") || strings.HasPrefix(trimmed, "sh -c") || len(parts) > 0:
		return Response{}
	default:
		return Response{}
	}
}

func logcatOutput(cfg Config) string {
	if cfg.Logcat != "" {
		return cfg.Logcat
	}
	return "12-23 12:00:00.000  1000  1000 I ActivityManager: Start proc com.example\n" +
		"12-23 12:00:01.000  1000  1000 D FakeLog: hello\n"
}

func defaultPNG() []byte {
	img := image.NewRGBA(image.Rect(0, 0, 2, 2))
	img.Set(0, 0, color.RGBA{R: 0xff, G: 0x00, B: 0x00, A: 0xff})
	img.Set(1, 0, color.RGBA{R: 0x00, G: 0xff, B: 0x00, A: 0xff})
	img.Set(0, 1, color.RGBA{R: 0x00, G: 0x00, B: 0xff, A: 0xff})
	img.Set(1, 1, color.RGBA{R: 0xff, G: 0xff, B: 0xff, A: 0xff})
	var buf bytes.Buffer
	_ = png.Encode(&buf, img)
	return buf.Bytes()
}

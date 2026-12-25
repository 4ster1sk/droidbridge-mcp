package audit

import (
	"bufio"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"git.tomadoi.com/4sterisk/droidbridge-mcp/internal/config"
)

func testOptions(now func() time.Time) Options {
	return Options{
		RetentionDays:           90,
		ScreenshotRetentionDays: 30,
		SaveScreenshots:         true,
		Now:                     now,
	}
}

func sha256Hex(raw []byte) string {
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

func readLines(t *testing.T, path string) []string {
	t.Helper()
	f, err := os.Open(path)
	if err != nil {
		t.Fatalf("open %s: %v", path, err)
	}
	defer f.Close()
	var lines []string
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 64*1024), 4*1024*1024)
	for sc.Scan() {
		lines = append(lines, sc.Text())
	}
	if err := sc.Err(); err != nil {
		t.Fatalf("scan %s: %v", path, err)
	}
	return lines
}

func decodeLines(t *testing.T, lines []string) []Record {
	t.Helper()
	out := make([]Record, len(lines))
	for i, line := range lines {
		if err := json.Unmarshal([]byte(line), &out[i]); err != nil {
			t.Fatalf("line %d: %v", i+1, err)
		}
	}
	return out
}

func writeLinesFile(t *testing.T, dir, name string, lines []string) string {
	t.Helper()
	path := filepath.Join(dir, name)
	content := ""
	if len(lines) > 0 {
		content = strings.Join(lines, "\n") + "\n"
	}
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatalf("write %s: %v", path, err)
	}
	return path
}

func TestLogHashChainAndReopen(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "audit")
	now := time.Date(2026, 1, 2, 12, 0, 0, 0, time.UTC)
	clock := func() time.Time { return now }

	l, err := NewLoggerWithOptions(dir, testOptions(clock))
	if err != nil {
		t.Fatalf("NewLoggerWithOptions: %v", err)
	}
	dirInfo, err := os.Stat(dir)
	if err != nil {
		t.Fatal(err)
	}
	if dirInfo.Mode().Perm() != 0o700 {
		t.Fatalf("audit dir mode = %o, want 700", dirInfo.Mode().Perm())
	}

	for i := 0; i < 3; i++ {
		err := l.Log(Record{
			Event:      "tool_call",
			Tool:       "shell",
			Serial:     "device-1",
			Args:       map[string]any{"cmd": "echo hello", "index": i},
			Result:     "ok",
			ExitCode:   i,
			DurationMs: int64(i * 10),
			Extra:      map[string]any{"user": "tester"},
		})
		if err != nil {
			t.Fatalf("Log %d: %v", i, err)
		}
	}
	if err := l.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}

	path := filepath.Join(dir, "audit-2026-01-02.jsonl")
	info, err := os.Stat(path)
	if err != nil {
		t.Fatalf("stat audit file: %v", err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("audit file mode = %o, want 600", info.Mode().Perm())
	}

	lines := readLines(t, path)
	if len(lines) != 3 {
		t.Fatalf("got %d lines, want 3", len(lines))
	}
	recs := decodeLines(t, lines)
	for i, rec := range recs {
		if rec.Seq != uint64(i+1) {
			t.Fatalf("line %d seq = %d, want %d", i+1, rec.Seq, i+1)
		}
		if rec.Timestamp == "" {
			t.Fatal("timestamp missing")
		}
		if _, err := time.Parse(time.RFC3339Nano, rec.Timestamp); err != nil {
			t.Fatalf("invalid timestamp %q: %v", rec.Timestamp, err)
		}
	}
	if recs[0].Prev != "" {
		t.Fatalf("first prev = %q, want empty", recs[0].Prev)
	}
	for i := 1; i < len(recs); i++ {
		if want := sha256Hex([]byte(lines[i-1])); recs[i].Prev != want {
			t.Fatalf("line %d prev = %q, want %q", i+1, recs[i].Prev, want)
		}
	}
	if count, err := VerifyFile(path); err != nil || count != 3 {
		t.Fatalf("VerifyFile = (%d, %v), want (3, nil)", count, err)
	}

	// Reopening resumes the sequence and hash chain.
	l2, err := NewLoggerWithOptions(dir, testOptions(clock))
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	if err := l2.Log(Record{Event: "viewer_start", Serial: "device-1"}); err != nil {
		t.Fatalf("Log after reopen: %v", err)
	}
	if err := l2.Close(); err != nil {
		t.Fatal(err)
	}

	lines2 := readLines(t, path)
	if len(lines2) != 4 {
		t.Fatalf("after reopen got %d lines, want 4", len(lines2))
	}
	recs2 := decodeLines(t, lines2)
	if recs2[3].Seq != 4 {
		t.Fatalf("reopened seq = %d, want 4", recs2[3].Seq)
	}
	if recs2[3].Prev != sha256Hex([]byte(lines2[2])) {
		t.Fatalf("reopened prev hash mismatch")
	}
	if count, err := VerifyFile(path); err != nil || count != 4 {
		t.Fatalf("VerifyFile after reopen = (%d, %v), want (4, nil)", count, err)
	}
}

func TestNewLoggerConfigAndNewFromConfig(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "auditcfg")
	cfg := config.Default()
	cfg.Audit.Dir = dir
	cfg.Audit.RetentionDays = 45
	cfg.Audit.ScreenshotRetentionDays = 15
	cfg.Audit.SaveScreenshots = true
	l, err := NewFromConfig(cfg)
	if err != nil {
		t.Fatalf("NewFromConfig: %v", err)
	}
	defer l.Close()
	if err := l.Log(Record{Event: "server_start"}); err != nil {
		t.Fatalf("Log: %v", err)
	}
	date := time.Now().UTC().Format("2006-01-02")
	path := filepath.Join(dir, "audit-"+date+".jsonl")
	if count, err := VerifyFile(path); err != nil || count != 1 {
		t.Fatalf("VerifyFile = (%d, %v)", count, err)
	}

	l2, err := NewLogger(dir, cfg)
	if err != nil {
		t.Fatalf("NewLogger: %v", err)
	}
	if err := l2.Close(); err != nil {
		t.Fatal(err)
	}
}

func TestDailyRotationAndResume(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "audit")
	now := time.Date(2026, 1, 1, 8, 0, 0, 0, time.UTC)
	clock := func() time.Time { return now }

	l, err := NewLoggerWithOptions(dir, testOptions(clock))
	if err != nil {
		t.Fatal(err)
	}
	if err := l.Log(Record{Event: "tool_call", Tool: "a"}); err != nil {
		t.Fatal(err)
	}
	now = now.Add(1 * time.Hour)
	if err := l.Log(Record{Event: "tool_call", Tool: "b"}); err != nil {
		t.Fatal(err)
	}
	now = time.Date(2026, 1, 2, 9, 0, 0, 0, time.UTC)
	if err := l.Log(Record{Event: "tool_call", Tool: "c"}); err != nil {
		t.Fatal(err)
	}
	now = time.Date(2026, 1, 3, 10, 0, 0, 0, time.UTC)
	if err := l.Log(Record{Event: "tool_call", Tool: "d"}); err != nil {
		t.Fatal(err)
	}
	if err := l.Close(); err != nil {
		t.Fatal(err)
	}

	dayFiles := []struct {
		name  string
		count int
	}{
		{"audit-2026-01-01.jsonl", 2},
		{"audit-2026-01-02.jsonl", 1},
		{"audit-2026-01-03.jsonl", 1},
	}
	for _, df := range dayFiles {
		path := filepath.Join(dir, df.name)
		lines := readLines(t, path)
		if len(lines) != df.count {
			t.Fatalf("%s lines = %d, want %d", df.name, len(lines), df.count)
		}
		recs := decodeLines(t, lines)
		if recs[0].Seq != 1 || recs[0].Prev != "" {
			t.Fatalf("%s first record seq/prev = %d/%q", df.name, recs[0].Seq, recs[0].Prev)
		}
		if count, err := VerifyFile(path); err != nil || count != df.count {
			t.Fatalf("VerifyFile(%s) = (%d, %v)", df.name, count, err)
		}
	}

	results, err := VerifyDir(dir)
	if err != nil {
		t.Fatalf("VerifyDir: %v", err)
	}
	if len(results) != 3 {
		t.Fatalf("VerifyDir results = %d, want 3", len(results))
	}
	for i, res := range results {
		if !res.OK || res.Err != nil || res.Count != dayFiles[i].count {
			t.Fatalf("result %d = %+v", i, res)
		}
	}

	// Reopen the date that rotated earlier and continue its chain.
	now = time.Date(2026, 1, 2, 11, 0, 0, 0, time.UTC)
	l2, err := NewLoggerWithOptions(dir, testOptions(clock))
	if err != nil {
		t.Fatal(err)
	}
	if err := l2.Log(Record{Event: "tool_call", Tool: "e"}); err != nil {
		t.Fatal(err)
	}
	if err := l2.Close(); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "audit-2026-01-02.jsonl")
	lines := readLines(t, path)
	if len(lines) != 2 {
		t.Fatalf("resumed day lines = %d, want 2", len(lines))
	}
	recs := decodeLines(t, lines)
	if recs[1].Seq != 2 || recs[1].Prev != sha256Hex([]byte(lines[0])) {
		t.Fatalf("resumed record seq/prev mismatch: %+v", recs[1])
	}
}

func TestTamperDetection(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "audit")
	now := time.Date(2026, 2, 1, 12, 0, 0, 0, time.UTC)
	l, err := NewLoggerWithOptions(dir, testOptions(func() time.Time { return now }))
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 4; i++ {
		if err := l.Log(Record{Event: "tool_call", Tool: "shell", Serial: "dev", Args: map[string]any{"i": i}}); err != nil {
			t.Fatal(err)
		}
	}
	if err := l.Close(); err != nil {
		t.Fatal(err)
	}
	goodPath := filepath.Join(dir, "audit-2026-02-01.jsonl")
	lines := readLines(t, goodPath)
	if len(lines) != 4 {
		t.Fatalf("expected 4 lines, got %d", len(lines))
	}

	cases := []struct {
		name  string
		lines []string
	}{
		{
			name: "modified line",
			lines: func() []string {
				cp := append([]string(nil), lines...)
				cp[1] = strings.Replace(cp[1], `"shell"`, `"shell2"`, 1)
				return cp
			}(),
		},
		{
			name:  "deleted middle line",
			lines: append(append([]string(nil), lines[0]), lines[2:]...),
		},
		{
			name:  "deleted first line",
			lines: append([]string(nil), lines[1:]...),
		},
		{
			name:  "reordered lines",
			lines: []string{lines[1], lines[0], lines[2], lines[3]},
		},
		{
			name:  "duplicated line",
			lines: []string{lines[0], lines[1], lines[1], lines[2], lines[3]},
		},
		{
			name:  "invalid json",
			lines: append(append([]string(nil), lines...), `{"broken":`),
		},
		{
			name:  "blank line",
			lines: []string{lines[0], "", lines[1], lines[2], lines[3]},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			p := writeLinesFile(t, t.TempDir(), "tampered.jsonl", tc.lines)
			if _, err := VerifyFile(p); err == nil {
				t.Fatalf("expected verification failure for %s", tc.name)
			}
		})
	}

	// VerifyDir reports per-file status without aborting the directory scan.
	vdir := filepath.Join(t.TempDir(), "verifydir")
	if err := os.MkdirAll(vdir, 0o700); err != nil {
		t.Fatal(err)
	}
	writeLinesFile(t, vdir, "audit-2026-02-01.jsonl", lines)
	badLines := append([]string(nil), lines...)
	badLines[0] = strings.Replace(badLines[0], `"shell"`, `"evil"`, 1)
	writeLinesFile(t, vdir, "audit-2026-02-02.jsonl", badLines)
	results, err := VerifyDir(vdir)
	if err != nil {
		t.Fatalf("VerifyDir: %v", err)
	}
	if len(results) != 2 {
		t.Fatalf("results = %d, want 2", len(results))
	}
	if !results[0].OK || results[0].Count != 4 {
		t.Fatalf("first result = %+v", results[0])
	}
	if results[1].OK || results[1].Err == nil || results[1].Error == "" {
		t.Fatalf("second result should fail: %+v", results[1])
	}
	if _, err := VerifyDir(filepath.Join(t.TempDir(), "missing")); err == nil {
		t.Fatal("VerifyDir on missing dir should fail")
	}
}

func TestRedaction(t *testing.T) {
	rawPayload := []byte("payload data to digest")
	encoded := base64.StdEncoding.EncodeToString(rawPayload)
	rawAPK := []byte("apk bytes")
	encodedAPK := base64.StdEncoding.EncodeToString(rawAPK)
	args := map[string]any{
		"serial":     "device-1",
		"code":       "123456",
		"dataBase64": encoded,
		"apkBase64":  encodedAPK,
		"header":     "Authorization: Bearer supersecrettoken",
		"nested": map[string]any{
			"pairingCode": "654321",
			"note":        "Bearer nestedtoken",
			"safe":        "keep me",
		},
		"list": []any{"Bearer listsecret", map[string]any{"token": "hidden-token"}},
	}

	out := RedactArgs("pair", args)
	if args["code"] != "123456" {
		t.Fatal("RedactArgs mutated the input map")
	}
	if out["serial"] != "device-1" {
		t.Fatalf("safe arg changed: %#v", out["serial"])
	}
	if out["code"] != redactedValue {
		t.Fatalf("code not masked: %#v", out["code"])
	}
	ds, ok := out["dataBase64"].(map[string]any)
	if !ok {
		t.Fatalf("dataBase64 not summarized: %#v", out["dataBase64"])
	}
	if ds["sha256"] != sha256Hex(rawPayload) || ds["bytes"] != len(rawPayload) {
		t.Fatalf("dataBase64 summary = %#v", ds)
	}
	as, ok := out["apkBase64"].(map[string]any)
	if !ok {
		t.Fatalf("apkBase64 not summarized: %#v", out["apkBase64"])
	}
	if as["sha256"] != sha256Hex(rawAPK) || as["bytes"] != len(rawAPK) {
		t.Fatalf("apkBase64 summary = %#v", as)
	}
	nested := out["nested"].(map[string]any)
	if nested["pairingCode"] != redactedValue || nested["safe"] != "keep me" {
		t.Fatalf("nested map = %#v", nested)
	}
	list := out["list"].([]any)
	if list[0] != "Bearer "+redactedValue {
		t.Fatalf("list bearer not redacted: %#v", list[0])
	}
	if list[1].(map[string]any)["token"] != redactedValue {
		t.Fatalf("nested token not masked: %#v", list[1])
	}

	serialized, err := json.Marshal(out)
	if err != nil {
		t.Fatal(err)
	}
	// RedactArgs should not leak bearer tokens or raw payloads; note the
	// base64 payload is intentionally replaced by its digest, not included.
	for _, secret := range []string{"123456", "654321", "supersecrettoken", "nestedtoken", "listsecret", "hidden-token", encoded, encodedAPK} {
		if strings.Contains(string(serialized), secret) {
			t.Fatalf("redacted output leaked %q: %s", secret, serialized)
		}
	}
	if !strings.Contains(string(serialized), "Bearer [REDACTED]") {
		t.Fatalf("expected bearer marker in output: %s", serialized)
	}

	if RedactArgs("pair_wireless", nil) != nil {
		t.Fatal("nil args should stay nil")
	}
}

func TestRedactAdbArgs(t *testing.T) {
	in := []string{"-s", "serial", "pair", "192.168.1.5:37000", "123456"}
	out := RedactAdbArgs(in)
	if len(out) != len(in) || out[4] != redactedValue {
		t.Fatalf("pairing code not masked: %#v", out)
	}
	if out[3] != "192.168.1.5:37000" {
		t.Fatalf("host:port changed: %#v", out)
	}
	if in[4] != "123456" {
		t.Fatal("input slice mutated")
	}

	out = RedactAdbArgs([]string{"pair", "192.168.1.5:37000", "654321"})
	if out[2] != redactedValue {
		t.Fatalf("bare pair code not masked: %#v", out)
	}
	out = RedactAdbArgs([]string{"shell", "echo", "Authorization: Bearer adbtoken"})
	for _, a := range out {
		if strings.Contains(a, "adbtoken") {
			t.Fatalf("bearer token leaked in adb args: %#v", out)
		}
	}
	if RedactAdbArgs(nil) != nil {
		t.Fatal("nil slice should stay nil")
	}
}

func TestLogRedactsAndTruncates(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "audit")
	now := time.Date(2026, 3, 5, 1, 2, 3, 4, time.UTC)
	l, err := NewLoggerWithOptions(dir, testOptions(func() time.Time { return now }))
	if err != nil {
		t.Fatal(err)
	}
	payload := []byte("secret payload")
	encoded := base64.StdEncoding.EncodeToString(payload)
	err = l.Log(Record{
		Event:         "tool_call",
		Tool:          "pair",
		Serial:        "dev",
		Args:          map[string]any{"code": "123456", "dataBase64": encoded, "note": "Bearer tok123"},
		ADBArgs:       []string{"pair", "192.168.1.5:37000", "999888"},
		StdoutPreview: "Bearer previewsecret " + strings.Repeat("a", 5000),
		Stderr:        "Bearer stderrsecret " + strings.Repeat("b", 3000),
		Error:         "Authorization: Bearer errsecret",
		Extra:         map[string]any{"authorization": "Bearer extrasecret", "pid": 42},
		Result:        "ok",
		ExitCode:      7,
		DurationMs:    123,
		StdoutBytes:   9999,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := l.Close(); err != nil {
		t.Fatal(err)
	}

	path := filepath.Join(dir, "audit-2026-03-05.jsonl")
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, secret := range []string{"123456", "999888", "tok123", "previewsecret", "stderrsecret", "errsecret", "extrasecret", encoded} {
		if strings.Contains(string(raw), secret) {
			t.Fatalf("audit file leaked %q", secret)
		}
	}
	recs := decodeLines(t, readLines(t, path))
	rec := recs[0]
	if len(rec.StdoutPreview) > maxStdoutPreviewBytes {
		t.Fatalf("stdout preview too long: %d", len(rec.StdoutPreview))
	}
	if len(rec.Stderr) > maxStderrBytes {
		t.Fatalf("stderr too long: %d", len(rec.Stderr))
	}
	if !strings.Contains(rec.StdoutPreview, "Bearer [REDACTED]") {
		t.Fatalf("stdout bearer not redacted: %q", rec.StdoutPreview[:min(len(rec.StdoutPreview), 80)])
	}
	if rec.ExitCode != 7 || rec.DurationMs != 123 || rec.StdoutBytes != 9999 || rec.Result != "ok" {
		t.Fatalf("record fields changed unexpectedly: %+v", rec)
	}
	if rec.Args["code"] != redactedValue || rec.ADBArgs[2] != redactedValue {
		t.Fatalf("args not redacted on log: %#v %#v", rec.Args, rec.ADBArgs)
	}
	if rec.Extra["pid"] != float64(42) {
		t.Fatalf("extra pid = %#v", rec.Extra["pid"])
	}
}

func TestSaveScreenshot(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "audit")
	now := time.Date(2026, 4, 1, 0, 0, 0, 0, time.UTC)
	l, err := NewLoggerWithOptions(dir, testOptions(func() time.Time { return now }))
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()

	data := []byte("fake screenshot bytes")
	wantHash := sha256Hex(data)
	got, err := l.SaveScreenshot(data, "png")
	if err != nil {
		t.Fatalf("SaveScreenshot: %v", err)
	}
	if got != wantHash {
		t.Fatalf("hash = %q, want %q", got, wantHash)
	}
	capturesDir := filepath.Join(dir, "captures")
	cpath := filepath.Join(capturesDir, wantHash+".png")
	info, err := os.Stat(cpath)
	if err != nil {
		t.Fatalf("stat capture: %v", err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("capture mode = %o, want 600", info.Mode().Perm())
	}
	capturesInfo, err := os.Stat(capturesDir)
	if err != nil {
		t.Fatal(err)
	}
	if capturesInfo.Mode().Perm() != 0o700 {
		t.Fatalf("captures dir mode = %o, want 700", capturesInfo.Mode().Perm())
	}
	stored, err := os.ReadFile(cpath)
	if err != nil || string(stored) != string(data) {
		t.Fatalf("stored capture mismatch: %q %v", stored, err)
	}

	// Existing capture is not rewritten (dedup no-op).
	oldTime := time.Date(2025, 1, 1, 0, 0, 0, 0, time.UTC)
	if err := os.Chtimes(cpath, oldTime, oldTime); err != nil {
		t.Fatal(err)
	}
	got2, err := l.SaveScreenshot(data, ".png")
	if err != nil || got2 != wantHash {
		t.Fatalf("second SaveScreenshot = (%q, %v)", got2, err)
	}
	info2, err := os.Stat(cpath)
	if err != nil {
		t.Fatal(err)
	}
	if !info2.ModTime().Equal(oldTime) {
		t.Fatalf("existing capture was rewritten, modtime = %v", info2.ModTime())
	}

	if _, err := l.SaveScreenshot(data, "jpg"); err != nil {
		t.Fatalf("jpg capture failed: %v", err)
	}
	if _, err := os.Stat(filepath.Join(capturesDir, wantHash+".jpg")); err != nil {
		t.Fatalf("jpg capture missing: %v", err)
	}
	if _, err := l.SaveScreenshot(data, "../evil"); err == nil {
		t.Fatal("path traversal extension should be rejected")
	}

	// Disabled screenshot saving still computes the hash but writes nothing.
	dir2 := filepath.Join(t.TempDir(), "nosave")
	opts := testOptions(func() time.Time { return now })
	opts.SaveScreenshots = false
	l2, err := NewLoggerWithOptions(dir2, opts)
	if err != nil {
		t.Fatal(err)
	}
	defer l2.Close()
	got3, err := l2.SaveScreenshot(data, "png")
	if err != nil || got3 != wantHash {
		t.Fatalf("disabled SaveScreenshot = (%q, %v)", got3, err)
	}
	if _, err := os.Stat(filepath.Join(dir2, "captures", wantHash+".png")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("capture should not exist when disabled: %v", err)
	}
}

func TestPrune(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "audit")
	now := time.Date(2026, 3, 1, 12, 0, 0, 0, time.UTC)
	opts := Options{
		RetentionDays:           30,
		ScreenshotRetentionDays: 10,
		SaveScreenshots:         true,
		Now:                     func() time.Time { return now },
	}
	l, err := NewLoggerWithOptions(dir, opts)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	if err := l.Log(Record{Event: "server_start"}); err != nil {
		t.Fatal(err)
	}

	oldAudit := filepath.Join(dir, "audit-2026-01-01.jsonl")
	recentAudit := filepath.Join(dir, "audit-2026-02-15.jsonl")
	otherFile := filepath.Join(dir, "notes.txt")
	for _, p := range []string{oldAudit, recentAudit, otherFile} {
		if err := os.WriteFile(p, []byte("{}\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	capturesDir := filepath.Join(dir, "captures")
	if err := os.MkdirAll(capturesDir, 0o700); err != nil {
		t.Fatal(err)
	}
	oldCapture := filepath.Join(capturesDir, "old.png")
	recentCapture := filepath.Join(capturesDir, "recent.png")
	for _, p := range []string{oldCapture, recentCapture} {
		if err := os.WriteFile(p, []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	oldTime := now.Add(-15 * 24 * time.Hour)
	recentTime := now.Add(-5 * 24 * time.Hour)
	if err := os.Chtimes(oldCapture, oldTime, oldTime); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(recentCapture, recentTime, recentTime); err != nil {
		t.Fatal(err)
	}

	if err := l.Prune(now); err != nil {
		t.Fatalf("Prune: %v", err)
	}
	if _, err := os.Stat(oldAudit); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("old audit file should be removed: %v", err)
	}
	for _, p := range []string{recentAudit, otherFile, filepath.Join(dir, "audit-2026-03-01.jsonl"), recentCapture} {
		if _, err := os.Stat(p); err != nil {
			t.Errorf("expected %s to remain: %v", p, err)
		}
	}
	if _, err := os.Stat(oldCapture); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("old capture should be removed: %v", err)
	}

	// Current audit file is still valid after pruning.
	if count, err := VerifyFile(filepath.Join(dir, "audit-2026-03-01.jsonl")); err != nil || count != 1 {
		t.Fatalf("current audit file invalid after prune: (%d, %v)", count, err)
	}

	// Exact boundary: 30 days before 2026-03-01 is 2026-01-30 (kept), 2026-01-29 (removed).
	boundaryKeep := filepath.Join(dir, "audit-2026-01-30.jsonl")
	boundaryDrop := filepath.Join(dir, "audit-2026-01-29.jsonl")
	for _, p := range []string{boundaryKeep, boundaryDrop} {
		if err := os.WriteFile(p, []byte("{}\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := l.Prune(now); err != nil {
		t.Fatalf("Prune boundary: %v", err)
	}
	if _, err := os.Stat(boundaryKeep); err != nil {
		t.Fatalf("boundary file %s should be kept: %v", boundaryKeep, err)
	}
	if _, err := os.Stat(boundaryDrop); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expired boundary file %s should be removed: %v", boundaryDrop, err)
	}
}

func TestQuery(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "audit")
	now := time.Date(2026, 2, 1, 10, 0, 0, 0, time.UTC)
	clock := func() time.Time { return now }
	l, err := NewLoggerWithOptions(dir, testOptions(clock))
	if err != nil {
		t.Fatal(err)
	}
	logRec := func(rec Record) {
		t.Helper()
		if err := l.Log(rec); err != nil {
			t.Fatalf("Log: %v", err)
		}
	}
	logRec(Record{Event: "tool_call", Tool: "shell", Serial: "dev1"})
	now = now.Add(time.Hour)
	logRec(Record{Event: "tool_call", Tool: "shell", Serial: "dev2"})
	now = time.Date(2026, 2, 2, 11, 0, 0, 0, time.UTC)
	logRec(Record{Event: "auth_failed", Error: "bad token"})
	now = now.Add(time.Hour)
	logRec(Record{Event: "viewer_start", Tool: "viewer", Serial: "dev1"})
	if err := l.Close(); err != nil {
		t.Fatal(err)
	}

	all, err := Query(dir, QueryOptions{})
	if err != nil {
		t.Fatalf("Query all: %v", err)
	}
	if len(all) != 4 {
		t.Fatalf("Query all len = %d, want 4", len(all))
	}
	if all[0].Seq != 1 || all[1].Seq != 2 || all[2].Seq != 1 || all[3].Seq != 2 {
		t.Fatalf("unexpected sequence order: %+v", all)
	}

	since := time.Date(2026, 2, 1, 11, 0, 0, 0, time.UTC)
	sinceRecs, err := Query(dir, QueryOptions{Since: since})
	if err != nil {
		t.Fatal(err)
	}
	if len(sinceRecs) != 3 {
		t.Fatalf("Since len = %d, want 3", len(sinceRecs))
	}

	byTool, err := Query(dir, QueryOptions{Tool: "shell"})
	if err != nil || len(byTool) != 2 {
		t.Fatalf("Tool shell = %d, %v", len(byTool), err)
	}
	bySerial, err := Query(dir, QueryOptions{Serial: "dev1"})
	if err != nil || len(bySerial) != 2 {
		t.Fatalf("Serial dev1 = %d, %v", len(bySerial), err)
	}
	byEvent, err := Query(dir, QueryOptions{Event: "auth_failed"})
	if err != nil || len(byEvent) != 1 || byEvent[0].Tool != "" {
		t.Fatalf("Event auth_failed = %+v, %v", byEvent, err)
	}
	limited, err := Query(dir, QueryOptions{Limit: 2})
	if err != nil || len(limited) != 2 || limited[0].Event != "tool_call" || limited[1].Serial != "dev2" {
		t.Fatalf("Limit 2 = %+v, %v", limited, err)
	}
	combo, err := Query(dir, QueryOptions{Tool: "shell", Serial: "dev2"})
	if err != nil || len(combo) != 1 || combo[0].Serial != "dev2" {
		t.Fatalf("combo = %+v, %v", combo, err)
	}
	limitedSince, err := Query(dir, QueryOptions{Since: since, Limit: 1})
	if err != nil || len(limitedSince) != 1 || limitedSince[0].Serial != "dev2" {
		t.Fatalf("Since+Limit = %+v, %v", limitedSince, err)
	}
	if _, err := Query(filepath.Join(t.TempDir(), "missing"), QueryOptions{}); err == nil {
		t.Fatal("Query on missing dir should fail")
	}
}

func TestConcurrentWrites(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "audit")
	now := time.Date(2026, 5, 1, 0, 0, 0, 0, time.UTC)
	l, err := NewLoggerWithOptions(dir, testOptions(func() time.Time { return now }))
	if err != nil {
		t.Fatal(err)
	}

	const workers = 8
	const perWorker = 25
	var wg sync.WaitGroup
	errCh := make(chan error, workers*perWorker+4)
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func(w int) {
			defer wg.Done()
			for i := 0; i < perWorker; i++ {
				if err := l.Log(Record{
					Event:  "tool_call",
					Tool:   "shell",
					Serial: "dev",
					Args:   map[string]any{"worker": w, "i": i},
				}); err != nil {
					errCh <- err
				}
			}
		}(w)
	}
	for g := 0; g < 4; g++ {
		wg.Add(1)
		go func(g int) {
			defer wg.Done()
			data := []byte{byte(g), byte(g + 1)}
			if _, err := l.SaveScreenshot(data, "png"); err != nil {
				errCh <- err
			}
		}(g)
	}
	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Fatalf("concurrent operation failed: %v", err)
	}
	if err := l.Close(); err != nil {
		t.Fatal(err)
	}

	path := filepath.Join(dir, "audit-2026-05-01.jsonl")
	count, err := VerifyFile(path)
	if err != nil {
		t.Fatalf("VerifyFile: %v", err)
	}
	if count != workers*perWorker {
		t.Fatalf("verify count = %d, want %d", count, workers*perWorker)
	}
	recs, err := Query(dir, QueryOptions{Event: "tool_call"})
	if err != nil {
		t.Fatal(err)
	}
	if len(recs) != workers*perWorker {
		t.Fatalf("query count = %d", len(recs))
	}
	seen := make(map[uint64]bool)
	for _, rec := range recs {
		if seen[rec.Seq] {
			t.Fatalf("duplicate seq %d", rec.Seq)
		}
		seen[rec.Seq] = true
	}
}

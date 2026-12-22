package device

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"git.tomadoi.com/4sterisk/droidbridge-mcp/internal/adb"
)

var fakeADBPath string

func TestMain(m *testing.M) {
	dir, err := os.MkdirTemp("", "droidbridge-device-fake-adb-")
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
		_ = os.RemoveAll(dir)
		panic("build fake-adb: " + err.Error() + "\n" + string(out))
	}
	fakeADBPath = bin
	code := m.Run()
	_ = os.RemoveAll(dir)
	os.Exit(code)
}

type fakeConfig struct {
	Devices      string `json:"devices,omitempty"`
	PhysicalSize string `json:"physicalSize,omitempty"`
	OverrideSize string `json:"overrideSize,omitempty"`
}

type fakeLogEntry struct {
	Args       []string `json:"args"`
	Subcommand string   `json:"subcommand"`
}

func newTestManager(t *testing.T, cfg *fakeConfig) (*Manager, string) {
	t.Helper()
	home := t.TempDir()
	if cfg != nil {
		data, err := json.Marshal(cfg)
		if err != nil {
			t.Fatalf("marshal fake config: %v", err)
		}
		if err := os.WriteFile(filepath.Join(home, "fake-adb-config.json"), data, 0o600); err != nil {
			t.Fatalf("write fake config: %v", err)
		}
	}
	runner, err := adb.NewRunner(adb.RunnerOptions{
		Path:       fakeADBPath,
		ServerPort: 5038,
		Home:       home,
		Timeout:    2 * time.Second,
	})
	if err != nil {
		t.Fatalf("NewRunner: %v", err)
	}
	return NewManager(runner), home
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
			t.Fatalf("decode fake log: %v", err)
		}
		entries = append(entries, entry)
	}
	return entries
}

const sampleDevices = `List of devices attached
emulator-5554          device product:sdk model:Pixel_7 device:panther transport_id:1
192.168.1.42:5555      device product:pixel_7 model:Pixel_7 device:panther transport_id:2
R58M123456A            unauthorized usb:1-1 transport_id:3
ZY22OFFLINE            offline transport_id:4
`

func TestResolveSerial(t *testing.T) {
	t.Run("auto-select single online device", func(t *testing.T) {
		single := `List of devices attached
emulator-5554          device product:sdk model:Pixel_7 device:panther transport_id:1
R58M123456A            unauthorized usb:1-1 transport_id:3
ZY22OFFLINE            offline transport_id:4
`
		m, _ := newTestManager(t, &fakeConfig{Devices: single})
		serial, err := m.ResolveSerial(context.Background(), "")
		if err != nil {
			t.Fatalf("ResolveSerial: %v", err)
		}
		if serial != "emulator-5554" {
			t.Fatalf("serial = %q, want emulator-5554", serial)
		}
		serial, err = m.ResolveSerial(context.Background(), "emulator-5554")
		if err != nil || serial != "emulator-5554" {
			t.Fatalf("ResolveSerial(explicit) = %q, %v", serial, err)
		}
	})

	t.Run("error with zero online devices", func(t *testing.T) {
		offlineOnly := `List of devices attached
R58M123456A            unauthorized usb:1-1 transport_id:3
ZY22OFFLINE            offline transport_id:4
`
		m, _ := newTestManager(t, &fakeConfig{Devices: offlineOnly})
		_, err := m.ResolveSerial(context.Background(), "")
		if !errors.Is(err, ErrNoOnlineDevices) {
			t.Fatalf("err = %v, want ErrNoOnlineDevices", err)
		}
	})

	t.Run("error with multiple online devices", func(t *testing.T) {
		m, _ := newTestManager(t, &fakeConfig{Devices: sampleDevices})
		_, err := m.ResolveSerial(context.Background(), "")
		if !errors.Is(err, ErrMultipleDevices) {
			t.Fatalf("err = %v, want ErrMultipleDevices", err)
		}
		if !strings.Contains(strings.ToLower(err.Error()), "serial") {
			t.Fatalf("error should ask caller to specify serial: %v", err)
		}
		serial, err := m.ResolveSerial(context.Background(), "192.168.1.42:5555")
		if err != nil || serial != "192.168.1.42:5555" {
			t.Fatalf("explicit wireless serial = %q, %v", serial, err)
		}
	})

	t.Run("reject unknown serial", func(t *testing.T) {
		m, _ := newTestManager(t, &fakeConfig{Devices: sampleDevices})
		_, err := m.ResolveSerial(context.Background(), "not-a-real-device")
		if !errors.Is(err, ErrDeviceNotFound) {
			t.Fatalf("err = %v, want ErrDeviceNotFound", err)
		}
	})

	t.Run("reject unauthorized and offline serials", func(t *testing.T) {
		m, _ := newTestManager(t, &fakeConfig{Devices: sampleDevices})
		for _, serial := range []string{"R58M123456A", "ZY22OFFLINE"} {
			_, err := m.ResolveSerial(context.Background(), serial)
			if !errors.Is(err, ErrDeviceNotFound) {
				t.Fatalf("serial %q: err = %v, want ErrDeviceNotFound", serial, err)
			}
		}
	})

	t.Run("reject malformed serial before invoking adb", func(t *testing.T) {
		m, home := newTestManager(t, &fakeConfig{Devices: sampleDevices})
		_, err := m.ResolveSerial(context.Background(), "; rm -rf /")
		if !errors.Is(err, adb.ErrInvalidSerial) {
			t.Fatalf("err = %v, want ErrInvalidSerial", err)
		}
		if entries := readFakeLog(t, home); len(entries) != 0 {
			t.Fatalf("malformed serial invoked adb: %#v", entries)
		}
	})
}

func TestWithDeviceLockSerializesSameSerial(t *testing.T) {
	m := NewManager(nil)
	var active int32
	var maxActive int32
	var wg sync.WaitGroup
	const workers = 8
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			err := m.WithDeviceLock(context.Background(), "emulator-5554", func() error {
				cur := atomic.AddInt32(&active, 1)
				for {
					old := atomic.LoadInt32(&maxActive)
					if cur <= old || atomic.CompareAndSwapInt32(&maxActive, old, cur) {
						break
					}
				}
				time.Sleep(15 * time.Millisecond)
				atomic.AddInt32(&active, -1)
				return nil
			})
			if err != nil {
				t.Errorf("WithDeviceLock: %v", err)
			}
		}()
	}
	wg.Wait()
	if got := atomic.LoadInt32(&maxActive); got != 1 {
		t.Fatalf("max concurrent holders of same serial = %d, want 1", got)
	}
}

func TestWithDeviceLockAllowsDifferentSerialsInParallel(t *testing.T) {
	m := NewManager(nil)
	entered := make(chan string, 2)
	release := make(chan struct{})
	done := make(chan error, 2)
	for _, serial := range []string{"serial-a", "serial-b"} {
		serial := serial
		go func() {
			done <- m.WithDeviceLock(context.Background(), serial, func() error {
				entered <- serial
				<-release
				return nil
			})
		}()
	}
	seen := map[string]bool{}
	timeout := time.After(time.Second)
	for len(seen) < 2 {
		select {
		case serial := <-entered:
			seen[serial] = true
		case <-timeout:
			close(release)
			t.Fatalf("different serials did not enter in parallel; saw %v", seen)
		}
	}
	close(release)
	for i := 0; i < 2; i++ {
		if err := <-done; err != nil {
			t.Fatalf("WithDeviceLock: %v", err)
		}
	}
}

func TestWithDeviceLockRespectsContextCancellation(t *testing.T) {
	m := NewManager(nil)
	entered := make(chan struct{})
	release := make(chan struct{})
	holderDone := make(chan error, 1)
	go func() {
		holderDone <- m.WithDeviceLock(context.Background(), "emulator-5554", func() error {
			close(entered)
			<-release
			return nil
		})
	}()
	<-entered

	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	var ran int32
	start := time.Now()
	err := m.WithDeviceLock(ctx, "emulator-5554", func() error {
		atomic.AddInt32(&ran, 1)
		return nil
	})
	elapsed := time.Since(start)
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("err = %v, want context.DeadlineExceeded", err)
	}
	if elapsed > time.Second {
		t.Fatalf("blocked lock did not respect context promptly: %v", elapsed)
	}
	if atomic.LoadInt32(&ran) != 0 {
		t.Fatal("fn ran despite cancelled wait")
	}
	close(release)
	if err := <-holderDone; err != nil {
		t.Fatalf("holder: %v", err)
	}

	if err := m.WithDeviceLock(context.Background(), "-bad", func() error { return nil }); !errors.Is(err, adb.ErrInvalidSerial) {
		t.Fatalf("invalid serial lock err = %v, want ErrInvalidSerial", err)
	}
}

func TestGetScreenSizePhysicalAndOverride(t *testing.T) {
	t.Run("physical only", func(t *testing.T) {
		m, home := newTestManager(t, &fakeConfig{PhysicalSize: "1080x2400"})
		w, h, err := m.GetScreenSize(context.Background(), "emulator-5554")
		if err != nil {
			t.Fatalf("GetScreenSize: %v", err)
		}
		if w != 1080 || h != 2400 {
			t.Fatalf("size = %dx%d, want 1080x2400", w, h)
		}
		entries := readFakeLog(t, home)
		if len(entries) != 1 {
			t.Fatalf("expected 1 adb invocation, got %d", len(entries))
		}
		want := []string{"-s", "emulator-5554", "shell", "wm", "size"}
		if strings.Join(entries[0].Args, " ") != strings.Join(want, " ") {
			t.Fatalf("adb args = %#v, want %#v", entries[0].Args, want)
		}
	})

	t.Run("prefer override", func(t *testing.T) {
		m, _ := newTestManager(t, &fakeConfig{PhysicalSize: "1080x2400", OverrideSize: "720x1600"})
		w, h, err := m.GetScreenSize(context.Background(), "emulator-5554")
		if err != nil {
			t.Fatalf("GetScreenSize: %v", err)
		}
		if w != 720 || h != 1600 {
			t.Fatalf("size = %dx%d, want override 720x1600", w, h)
		}
	})
}

func TestGetScreenSizeCacheAndExpiry(t *testing.T) {
	m, home := newTestManager(t, &fakeConfig{PhysicalSize: "1080x2400"})
	base := time.Now()
	current := base
	m.now = func() time.Time { return current }

	if w, h, err := m.GetScreenSize(context.Background(), "emulator-5554"); err != nil || w != 1080 || h != 2400 {
		t.Fatalf("first GetScreenSize = %dx%d, %v", w, h, err)
	}
	if w, h, err := m.GetScreenSize(context.Background(), "emulator-5554"); err != nil || w != 1080 || h != 2400 {
		t.Fatalf("cached GetScreenSize = %dx%d, %v", w, h, err)
	}
	if entries := readFakeLog(t, home); len(entries) != 1 {
		t.Fatalf("cache hit should not invoke adb; log entries = %d", len(entries))
	}

	current = base.Add(31 * time.Second)
	if _, _, err := m.GetScreenSize(context.Background(), "emulator-5554"); err != nil {
		t.Fatalf("expired GetScreenSize: %v", err)
	}
	if entries := readFakeLog(t, home); len(entries) != 2 {
		t.Fatalf("expired cache should query adb again; log entries = %d", len(entries))
	}

	m.InvalidateScreenSize("emulator-5554")
	if _, _, err := m.GetScreenSize(context.Background(), "emulator-5554"); err != nil {
		t.Fatalf("GetScreenSize after invalidate: %v", err)
	}
	if entries := readFakeLog(t, home); len(entries) != 3 {
		t.Fatalf("invalidate should force query; log entries = %d", len(entries))
	}
}

func TestValidateDevicePath(t *testing.T) {
	prefixes := []string{"/sdcard/", "/data/local/tmp/"}
	allowed := map[string]string{
		"/sdcard/foo.txt":          "/sdcard/foo.txt",
		"/sdcard/sub/dir/file.png": "/sdcard/sub/dir/file.png",
		"/data/local/tmp/app.apk":  "/data/local/tmp/app.apk",
		"/sdcard//double/slash":    "/sdcard/double/slash",
	}
	for input, want := range allowed {
		got, err := ValidateDevicePath(input, prefixes)
		if err != nil {
			t.Errorf("ValidateDevicePath(%q) unexpected error: %v", input, err)
			continue
		}
		if got != want {
			t.Errorf("ValidateDevicePath(%q) = %q, want %q", input, got, want)
		}
	}
	rejected := []string{
		"",
		"/etc/passwd",
		"/sdcard/../etc/passwd",
		"/sdcard/a/../../etc/passwd",
		"/data/local/tmp2/file",
		"/sdcard/a\nb",
		"/sdcard/a\rb",
		"/sdcard/a\x00b",
		"/sdcard/a\x1bb",
		"relative/file.txt",
		"/sdcard/",
		"/sdcard/foo..bar",
	}
	for _, input := range rejected {
		if got, err := ValidateDevicePath(input, prefixes); err == nil {
			t.Errorf("ValidateDevicePath(%q) = %q, want error", input, got)
		}
	}
	if _, err := ValidateDevicePath("/sdcard/foo.txt", nil); err == nil {
		t.Fatal("empty allowed prefixes should reject all paths")
	}
}

func TestValidatePackageName(t *testing.T) {
	valid := []string{
		"com.example",
		"com.example.app",
		"com.android.settings",
		"com.example.App_2",
		"a.b",
		"com." + strings.Repeat("a", 251), // 255 chars total
	}
	for _, pkg := range valid {
		if err := ValidatePackageName(pkg); err != nil {
			t.Errorf("ValidatePackageName(%q) unexpected error: %v", pkg, err)
		}
	}
	invalid := []string{
		"",
		"example",
		"com..example",
		".com.example",
		"com.example.",
		"1com.example",
		"com.1example",
		"com.example-app",
		"com.example app",
		"com.example/app",
		"com._example",
		"COM.Example!",
		"com." + strings.Repeat("a", 252), // 256 chars total
	}
	for _, pkg := range invalid {
		if err := ValidatePackageName(pkg); err == nil {
			t.Errorf("ValidatePackageName(%q) = nil, want error", pkg)
		}
	}
}

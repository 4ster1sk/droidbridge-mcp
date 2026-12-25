package device

import (
	"context"
	"errors"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"git.tomadoi.com/4sterisk/droidbridge-mcp/internal/adb"
	"git.tomadoi.com/4sterisk/droidbridge-mcp/internal/testutil"
)

func TestMain(m *testing.M) {
	os.Exit(testutil.RunWithFakeADB(m))
}

func newTestManager(t *testing.T, cfg *testutil.FakeConfig) (*Manager, string) {
	t.Helper()
	home := t.TempDir()
	if cfg != nil {
		testutil.WriteFakeConfig(t, home, *cfg)
	}
	runner, err := adb.NewRunner(adb.RunnerOptions{
		Path:       testutil.FakeADBPath(),
		ServerPort: 5038,
		Home:       home,
		Timeout:    2 * time.Second,
	})
	if err != nil {
		t.Fatalf("NewRunner: %v", err)
	}
	return NewManager(runner), home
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
		m, _ := newTestManager(t, &testutil.FakeConfig{Devices: single})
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
		m, _ := newTestManager(t, &testutil.FakeConfig{Devices: offlineOnly})
		_, err := m.ResolveSerial(context.Background(), "")
		if !errors.Is(err, ErrNoOnlineDevices) {
			t.Fatalf("err = %v, want ErrNoOnlineDevices", err)
		}
	})

	t.Run("error with multiple online devices", func(t *testing.T) {
		m, _ := newTestManager(t, &testutil.FakeConfig{Devices: sampleDevices})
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
		m, _ := newTestManager(t, &testutil.FakeConfig{Devices: sampleDevices})
		_, err := m.ResolveSerial(context.Background(), "not-a-real-device")
		if !errors.Is(err, ErrDeviceNotFound) {
			t.Fatalf("err = %v, want ErrDeviceNotFound", err)
		}
	})

	t.Run("reject unauthorized and offline serials", func(t *testing.T) {
		m, _ := newTestManager(t, &testutil.FakeConfig{Devices: sampleDevices})
		for _, serial := range []string{"R58M123456A", "ZY22OFFLINE"} {
			_, err := m.ResolveSerial(context.Background(), serial)
			if !errors.Is(err, ErrDeviceNotFound) {
				t.Fatalf("serial %q: err = %v, want ErrDeviceNotFound", serial, err)
			}
		}
	})

	t.Run("reject malformed serial before invoking adb", func(t *testing.T) {
		m, home := newTestManager(t, &testutil.FakeConfig{Devices: sampleDevices})
		_, err := m.ResolveSerial(context.Background(), "; rm -rf /")
		if !errors.Is(err, adb.ErrInvalidSerial) {
			t.Fatalf("err = %v, want ErrInvalidSerial", err)
		}
		if entries := testutil.ReadFakeLog(t, home); len(entries) != 0 {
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
		m, home := newTestManager(t, &testutil.FakeConfig{PhysicalSize: "1080x2400"})
		w, h, err := m.GetScreenSize(context.Background(), "emulator-5554")
		if err != nil {
			t.Fatalf("GetScreenSize: %v", err)
		}
		if w != 1080 || h != 2400 {
			t.Fatalf("size = %dx%d, want 1080x2400", w, h)
		}
		entries := testutil.ReadFakeLog(t, home)
		if len(entries) != 2 {
			t.Fatalf("expected 2 adb invocations (wm size + dumpsys input), got %d", len(entries))
		}
		want := []string{"-s", "emulator-5554", "shell", "wm", "size"}
		if strings.Join(entries[0].Args, " ") != strings.Join(want, " ") {
			t.Fatalf("adb args = %#v, want %#v", entries[0].Args, want)
		}
	})

	t.Run("prefer override", func(t *testing.T) {
		m, _ := newTestManager(t, &testutil.FakeConfig{PhysicalSize: "1080x2400", OverrideSize: "720x1600"})
		w, h, err := m.GetScreenSize(context.Background(), "emulator-5554")
		if err != nil {
			t.Fatalf("GetScreenSize: %v", err)
		}
		if w != 720 || h != 1600 {
			t.Fatalf("size = %dx%d, want override 720x1600", w, h)
		}
	})

	t.Run("landscape rotation 90 and 270 swaps dimensions", func(t *testing.T) {
		for _, rot := range []int{1, 3} {
			m, _ := newTestManager(t, &testutil.FakeConfig{PhysicalSize: "1080x2400", Orientation: rot})
			w, h, err := m.GetScreenSize(context.Background(), "emulator-5554")
			if err != nil {
				t.Fatalf("rot=%d GetScreenSize: %v", rot, err)
			}
			if w != 2400 || h != 1080 {
				t.Fatalf("rot=%d size = %dx%d, want 2400x1080", rot, w, h)
			}
		}
		m, _ := newTestManager(t, &testutil.FakeConfig{PhysicalSize: "1080x2400", Orientation: 2})
		w, h, err := m.GetScreenSize(context.Background(), "emulator-5554")
		if err != nil || w != 1080 || h != 2400 {
			t.Fatalf("rot=2 size = %dx%d err=%v, want 1080x2400", w, h, err)
		}
	})

	t.Run("fallback when orientation query fails", func(t *testing.T) {
		m, _ := newTestManager(t, &testutil.FakeConfig{
			PhysicalSize: "1080x2400",
			Rules: []testutil.FakeRule{
				{Subcommand: "shell", Match: "dumpsys input", ExitCode: 1, Stderr: "error\n"},
			},
		})
		w, h, err := m.GetScreenSize(context.Background(), "emulator-5554")
		if err != nil {
			t.Fatalf("GetScreenSize fallback: %v", err)
		}
		if w != 1080 || h != 2400 {
			t.Fatalf("size = %dx%d, want 1080x2400", w, h)
		}
	})
}

func TestGetScreenSizeCacheAndExpiry(t *testing.T) {
	m, home := newTestManager(t, &testutil.FakeConfig{PhysicalSize: "1080x2400"})
	base := time.Now()
	current := base
	m.now = func() time.Time { return current }

	if w, h, err := m.GetScreenSize(context.Background(), "emulator-5554"); err != nil || w != 1080 || h != 2400 {
		t.Fatalf("first GetScreenSize = %dx%d, %v", w, h, err)
	}
	if w, h, err := m.GetScreenSize(context.Background(), "emulator-5554"); err != nil || w != 1080 || h != 2400 {
		t.Fatalf("cached GetScreenSize = %dx%d, %v", w, h, err)
	}
	if entries := testutil.ReadFakeLog(t, home); len(entries) != 2 {
		t.Fatalf("cache hit should not invoke adb; log entries = %d, want 2", len(entries))
	}

	current = base.Add(31 * time.Second)
	if _, _, err := m.GetScreenSize(context.Background(), "emulator-5554"); err != nil {
		t.Fatalf("expired GetScreenSize: %v", err)
	}
	if entries := testutil.ReadFakeLog(t, home); len(entries) != 4 {
		t.Fatalf("expired cache should query adb again; log entries = %d, want 4", len(entries))
	}

	m.InvalidateScreenSize("emulator-5554")
	if _, _, err := m.GetScreenSize(context.Background(), "emulator-5554"); err != nil {
		t.Fatalf("GetScreenSize after invalidate: %v", err)
	}
	if entries := testutil.ReadFakeLog(t, home); len(entries) != 6 {
		t.Fatalf("invalidate should force query; log entries = %d, want 6", len(entries))
	}
}

func TestValidateDevicePath(t *testing.T) {
	prefixes := []string{"/sdcard/", "/data/local/tmp/"}
	allowed := map[string]string{
		"/sdcard/foo.txt":          "/sdcard/foo.txt",
		"/sdcard/foo..bar.txt":     "/sdcard/foo..bar.txt",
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
		"/sdcard/..",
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

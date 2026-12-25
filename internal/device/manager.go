// Package device provides higher-level device management on top of the safe
// adb runner: online device resolution, per-device locking, screen size
// caching, and device-side path/package validation.
package device

import (
	"context"
	"errors"
	"fmt"
	"path"
	"regexp"
	"strings"
	"sync"
	"time"
	"unicode"

	"git.tomadoi.com/4sterisk/droidbridge-mcp/internal/adb"
)

const defaultScreenSizeTTL = 30 * time.Second

var (
	// ErrNoOnlineDevices is returned when no device is in the online state.
	ErrNoOnlineDevices = errors.New("no online adb devices found")
	// ErrMultipleDevices is returned when a serial must be specified.
	ErrMultipleDevices = errors.New("multiple online adb devices found; specify serial")
	// ErrDeviceNotFound is returned when a requested serial is not online.
	ErrDeviceNotFound = errors.New("requested adb device is not online or not found")
)

var (
	packageNamePattern = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9_]*(\.[A-Za-z][A-Za-z0-9_]*)+$`)
	wmSizePattern      = regexp.MustCompile(`(?m)(Physical|Override)\s+size:\s*(\d+)x(\d+)`)
	orientationPattern = regexp.MustCompile(`SurfaceOrientation:\s*(\d+)`)
)

type screenSizeCacheEntry struct {
	width   int
	height  int
	expires time.Time
}

// Manager coordinates operations across adb devices.
type Manager struct {
	runner *adb.Runner

	lockMu      sync.Mutex
	deviceLocks map[string]chan struct{}

	cacheMu     sync.Mutex
	screenCache map[string]screenSizeCacheEntry
	screenTTL   time.Duration
	now         func() time.Time
}

// NewManager creates a Manager using runner.
func NewManager(runner *adb.Runner) *Manager {
	return &Manager{
		runner:      runner,
		deviceLocks: make(map[string]chan struct{}),
		screenCache: make(map[string]screenSizeCacheEntry),
		screenTTL:   defaultScreenSizeTTL,
		now:         time.Now,
	}
}

// ResolveSerial returns the serial to use for a command. With no requested
// serial it auto-selects the only online device. A requested serial must be
// syntactically valid and present as an online device in the live device list.
func (m *Manager) ResolveSerial(ctx context.Context, requested string) (string, error) {
	if requested != "" {
		if err := adb.ValidateSerial(requested); err != nil {
			return "", err
		}
	}
	devices, err := m.runner.ListDevices(ctx)
	if err != nil {
		return "", fmt.Errorf("list adb devices: %w", err)
	}
	online := make([]adb.DeviceEntry, 0, len(devices))
	for _, dev := range devices {
		if dev.State == "device" {
			online = append(online, dev)
		}
	}
	if requested != "" {
		for _, dev := range online {
			if dev.Serial == requested {
				return requested, nil
			}
		}
		return "", fmt.Errorf("%w: %s", ErrDeviceNotFound, requested)
	}
	switch len(online) {
	case 0:
		return "", ErrNoOnlineDevices
	case 1:
		return online[0].Serial, nil
	default:
		serials := make([]string, 0, len(online))
		for _, dev := range online {
			serials = append(serials, dev.Serial)
		}
		return "", fmt.Errorf("%w: %s", ErrMultipleDevices, strings.Join(serials, ", "))
	}
}

// WithDeviceLock runs fn while holding a per-serial semaphore. Waiting for the
// lock respects context cancellation. Operations on different serials proceed
// in parallel.
func (m *Manager) WithDeviceLock(ctx context.Context, serial string, fn func() error) error {
	if err := adb.ValidateSerial(serial); err != nil {
		return err
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return err
	}

	m.lockMu.Lock()
	sem := m.deviceLocks[serial]
	if sem == nil {
		sem = make(chan struct{}, 1)
		m.deviceLocks[serial] = sem
	}
	m.lockMu.Unlock()

	select {
	case sem <- struct{}{}:
		defer func() { <-sem }()
	case <-ctx.Done():
		return ctx.Err()
	}
	return fn()
}

// GetScreenSize returns the device screen width and height from `wm size`,
// preferring an Override size over the Physical size. Results are cached for a
// short TTL per serial.
func (m *Manager) GetScreenSize(ctx context.Context, serial string) (int, int, error) {
	if err := adb.ValidateSerial(serial); err != nil {
		return 0, 0, err
	}
	now := m.now()
	m.cacheMu.Lock()
	if entry, ok := m.screenCache[serial]; ok && now.Before(entry.expires) {
		m.cacheMu.Unlock()
		return entry.width, entry.height, nil
	}
	m.cacheMu.Unlock()

	res, err := m.runner.Run(ctx, serial, []string{"shell", "wm", "size"}, nil)
	if err != nil {
		return 0, 0, fmt.Errorf("query screen size: %w", err)
	}
	width, height, err := parseScreenSize(string(res.Stdout))
	if err != nil {
		return 0, 0, err
	}
	if orientRes, orientErr := m.runner.Run(ctx, serial, []string{"shell", "dumpsys", "input"}, nil); orientErr == nil {
		if rot, ok := parseSurfaceOrientation(string(orientRes.Stdout)); ok && (rot == 1 || rot == 3) {
			width, height = height, width
		}
	}

	ttl := m.screenTTL
	if ttl <= 0 {
		ttl = defaultScreenSizeTTL
	}
	m.cacheMu.Lock()
	m.screenCache[serial] = screenSizeCacheEntry{
		width:   width,
		height:  height,
		expires: now.Add(ttl),
	}
	m.cacheMu.Unlock()
	return width, height, nil
}

func parseScreenSize(out string) (int, int, error) {
	matches := wmSizePattern.FindAllStringSubmatch(out, -1)
	if len(matches) == 0 {
		return 0, 0, fmt.Errorf("could not parse wm size output")
	}
	var physicalW, physicalH, overrideW, overrideH int
	hasPhysical := false
	hasOverride := false
	for _, match := range matches {
		var w, h int
		if _, err := fmt.Sscanf(match[2]+"x"+match[3], "%dx%d", &w, &h); err != nil {
			continue
		}
		if w <= 0 || h <= 0 {
			continue
		}
		switch match[1] {
		case "Override":
			overrideW, overrideH = w, h
			hasOverride = true
		case "Physical":
			physicalW, physicalH = w, h
			hasPhysical = true
		}
	}
	if hasOverride {
		return overrideW, overrideH, nil
	}
	if hasPhysical {
		return physicalW, physicalH, nil
	}
	return 0, 0, fmt.Errorf("could not parse wm size output")
}

func parseSurfaceOrientation(out string) (int, bool) {
	m := orientationPattern.FindStringSubmatch(out)
	if len(m) != 2 {
		return 0, false
	}
	var rot int
	if _, err := fmt.Sscanf(m[1], "%d", &rot); err != nil {
		return 0, false
	}
	return rot, true
}

// InvalidateScreenSize removes any cached screen size for serial.
func (m *Manager) InvalidateScreenSize(serial string) {
	m.cacheMu.Lock()
	delete(m.screenCache, serial)
	m.cacheMu.Unlock()
}

// ValidateDevicePath validates a device-side path against allowedPrefixes and
// returns its cleaned form. It rejects empty paths, NUL bytes, control
// characters, ".." traversal, and paths outside the allowed prefixes.
func ValidateDevicePath(p string, allowedPrefixes []string) (string, error) {
	if p == "" {
		return "", errors.New("device path must not be empty")
	}
	for _, r := range p {
		if r == 0 {
			return "", errors.New("device path must not contain NUL bytes")
		}
		if unicode.IsControl(r) {
			return "", errors.New("device path must not contain control characters or newlines")
		}
	}
	for _, seg := range strings.Split(p, "/") {
		if seg == ".." {
			return "", errors.New("device path must not contain '..' traversal")
		}
	}
	cleaned := path.Clean(p)
	if cleaned == "." || cleaned == "/" {
		return "", errors.New("device path is not allowed")
	}
	for _, seg := range strings.Split(cleaned, "/") {
		if seg == ".." {
			return "", errors.New("device path is not allowed")
		}
	}
	if !strings.HasPrefix(cleaned, "/") {
		return "", errors.New("device path must be absolute")
	}
	for _, prefix := range allowedPrefixes {
		if prefix == "" {
			continue
		}
		if strings.HasPrefix(cleaned, prefix) {
			return cleaned, nil
		}
	}
	return "", fmt.Errorf("device path %q is outside allowed prefixes", cleaned)
}

// ValidatePackageName checks that pkg is a valid Android application package
// name and is at most 255 characters long.
func ValidatePackageName(pkg string) error {
	if pkg == "" {
		return errors.New("package name must not be empty")
	}
	if len(pkg) > 255 {
		return errors.New("package name must not exceed 255 characters")
	}
	if !packageNamePattern.MatchString(pkg) {
		return fmt.Errorf("invalid Android package name %q", pkg)
	}
	return nil
}

// Package adb wraps safe execution of the Android Debug Bridge (adb) binary.
//
// The runner never invokes a host shell, restricts adb to a small allowlist of
// subcommands, isolates adb's state directory, and runs each command in a clean
// environment so unrelated host secrets are never exposed to the child process.
package adb

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	// DefaultServerPort is the dedicated adb server port used unless overridden.
	DefaultServerPort = 5038
	// DefaultTimeout is the default per-command execution timeout.
	DefaultTimeout = 60 * time.Second
	// DefaultMaxOutputBytes is the default stdout capture limit.
	DefaultMaxOutputBytes = 1 << 20
	// DefaultMaxStderrBytes is the default stderr capture limit.
	DefaultMaxStderrBytes = 64 << 10
)

var (
	// ErrSubcommandNotAllowed is returned when the requested adb subcommand is
	// not in the strict allowlist.
	ErrSubcommandNotAllowed = errors.New("adb subcommand not allowed")
	// ErrInvalidSerial is returned when a device serial is malformed, starts
	// with a hyphen, or is missing where a device-targeting command requires it.
	ErrInvalidSerial = errors.New("invalid adb serial")
	// ErrInvalidArgument is returned when an adb argument contains a NUL byte.
	ErrInvalidArgument = errors.New("invalid adb argument")
)

var allowedSubcommands = map[string]bool{
	"devices":      true,
	"shell":        true,
	"exec-out":     true,
	"exec-in":      true,
	"logcat":       true,
	"connect":      true,
	"pair":         true,
	"disconnect":   true,
	"uninstall":    true,
	"reboot":       true,
	"start-server": true,
}

// Commands in this set target a single device and therefore require a serial.
var serialRequiredSubcommands = map[string]bool{
	"shell":     true,
	"exec-out":  true,
	"exec-in":   true,
	"logcat":    true,
	"uninstall": true,
	"reboot":    true,
}

var serialPattern = regexp.MustCompile(`^[A-Za-z0-9._:-]{1,128}$`)

// RunnerOptions configures a Runner.
type RunnerOptions struct {
	// Path is the adb executable. Defaults to /usr/bin/adb.
	Path string
	// ServerPort is the dedicated adb server port. Defaults to 5038.
	ServerPort int
	// Home is the isolated directory used for adb keys and state. When empty
	// a private directory under the system temp directory is used.
	Home string
	// Timeout is the default per-command timeout. Defaults to 60 seconds.
	Timeout time.Duration
	// MaxOutputBytes caps captured stdout. Non-positive values use the default.
	MaxOutputBytes int
	// MaxStderrBytes caps captured stderr. Non-positive values use the default.
	MaxStderrBytes int
}

// Result holds the captured outcome of one adb invocation.
type Result struct {
	Args            []string
	Stdout          []byte
	Stderr          []byte
	StdoutBytes     int
	StderrBytes     int
	StdoutTruncated bool
	StderrTruncated bool
	ExitCode        int
	Duration        time.Duration
	TimedOut        bool
}

// DeviceEntry is one device line parsed from `adb devices -l`.
type DeviceEntry struct {
	Serial      string
	State       string
	Product     string
	Model       string
	Device      string
	TransportID string
	Raw         string
}

// Runner executes adb with strict restrictions and isolated state.
type Runner struct {
	path           string
	serverPort     int
	home           string
	timeout        time.Duration
	maxOutputBytes int
	maxStderrBytes int
}

// NewRunner validates options and constructs a Runner. The isolated home
// directory is created with 0700 permissions if it does not exist.
func NewRunner(opts RunnerOptions) (*Runner, error) {
	if opts.Path == "" {
		opts.Path = "/usr/bin/adb"
	}
	if strings.ContainsRune(opts.Path, 0) {
		return nil, errors.New("adb path contains NUL byte")
	}
	if opts.ServerPort == 0 {
		opts.ServerPort = DefaultServerPort
	}
	if opts.ServerPort < 1 || opts.ServerPort > 65535 {
		return nil, fmt.Errorf("adb server port must be between 1 and 65535, got %d", opts.ServerPort)
	}
	if opts.Home == "" {
		opts.Home = filepath.Join(os.TempDir(), fmt.Sprintf("droidbridge-adb-home-%d", os.Getuid()))
	}
	if strings.ContainsRune(opts.Home, 0) {
		return nil, errors.New("adb home contains NUL byte")
	}
	if opts.Timeout <= 0 {
		opts.Timeout = DefaultTimeout
	}
	if opts.MaxOutputBytes <= 0 {
		opts.MaxOutputBytes = DefaultMaxOutputBytes
	}
	if opts.MaxStderrBytes <= 0 {
		opts.MaxStderrBytes = DefaultMaxStderrBytes
	}

	r := &Runner{
		path:           opts.Path,
		serverPort:     opts.ServerPort,
		home:           opts.Home,
		timeout:        opts.Timeout,
		maxOutputBytes: opts.MaxOutputBytes,
		maxStderrBytes: opts.MaxStderrBytes,
	}
	if err := r.ensureHome(); err != nil {
		return nil, err
	}
	return r, nil
}

func (r *Runner) ensureHome() error {
	if err := os.MkdirAll(r.home, 0o700); err != nil {
		return fmt.Errorf("create adb home %s: %w", r.home, err)
	}
	if err := os.Chmod(r.home, 0o700); err != nil {
		return fmt.Errorf("chmod adb home %s: %w", r.home, err)
	}
	return nil
}

func (r *Runner) env() []string {
	port := strconv.Itoa(r.serverPort)
	return []string{
		"ADB_SERVER_SOCKET=tcp:127.0.0.1:" + port,
		"HOME=" + r.home,
		"PATH=/usr/bin:/bin",
		"ANDROID_ADB_SERVER_PORT=" + port,
	}
}

// ValidateSerial checks that a serial has an accepted format and does not start
// with a hyphen.
func ValidateSerial(serial string) error {
	if serial == "" {
		return fmt.Errorf("%w: serial must not be empty", ErrInvalidSerial)
	}
	if len(serial) > 128 {
		return fmt.Errorf("%w: serial exceeds 128 bytes", ErrInvalidSerial)
	}
	if strings.HasPrefix(serial, "-") {
		return fmt.Errorf("%w: serial must not start with '-'", ErrInvalidSerial)
	}
	if !serialPattern.MatchString(serial) {
		return fmt.Errorf("%w: %q contains disallowed characters", ErrInvalidSerial, serial)
	}
	return nil
}

func (r *Runner) buildArgv(serial string, args []string) ([]string, error) {
	if len(args) == 0 {
		return nil, errors.New("adb: no subcommand provided")
	}
	sub := args[0]
	if !allowedSubcommands[sub] {
		return nil, fmt.Errorf("%w: %q", ErrSubcommandNotAllowed, sub)
	}
	if serial == "" {
		if serialRequiredSubcommands[sub] {
			return nil, fmt.Errorf("%w: a serial is required for %q", ErrInvalidSerial, sub)
		}
	} else if err := ValidateSerial(serial); err != nil {
		return nil, err
	}
	for _, a := range args {
		if strings.ContainsRune(a, 0) {
			return nil, fmt.Errorf("%w: argument contains NUL byte", ErrInvalidArgument)
		}
	}
	argv := make([]string, 0, len(args)+2)
	if serial != "" {
		argv = append(argv, "-s", serial)
	}
	argv = append(argv, args...)
	return argv, nil
}

// Run executes adb with the runner's default timeout.
func (r *Runner) Run(ctx context.Context, serial string, args []string, stdin io.Reader) (Result, error) {
	return r.RunWithTimeout(ctx, r.timeout, serial, args, stdin)
}

// RunWithTimeout executes adb with an explicit timeout. The command is invoked
// directly (never via a host shell) in a clean environment with cwd set to the
// isolated adb home.
func (r *Runner) RunWithTimeout(ctx context.Context, timeout time.Duration, serial string, args []string, stdin io.Reader) (Result, error) {
	return r.RunWithLimits(ctx, timeout, serial, args, stdin, 0)
}

// RunWithLimits executes adb with an explicit timeout and stdout capture limit.
// A non-positive maxOutputBytes uses the runner's default output limit. This is
// used for commands whose output can legitimately exceed the default cap, such
// as screenshots and file reads.
func (r *Runner) RunWithLimits(ctx context.Context, timeout time.Duration, serial string, args []string, stdin io.Reader, maxOutputBytes int) (Result, error) {
	argv, err := r.buildArgv(serial, args)
	res := Result{Args: argv, ExitCode: -1}
	if err != nil {
		return res, err
	}
	if timeout <= 0 {
		timeout = r.timeout
	}
	if maxOutputBytes <= 0 {
		maxOutputBytes = r.maxOutputBytes
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if err := r.ensureHome(); err != nil {
		return res, err
	}

	runCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	cmd := exec.CommandContext(runCtx, r.path, argv...)
	cmd.Dir = r.home
	cmd.Env = r.env()
	stdout := newCappedBuffer(maxOutputBytes)
	stderr := newCappedBuffer(r.maxStderrBytes)
	cmd.Stdout = stdout
	cmd.Stderr = stderr
	if stdin != nil {
		cmd.Stdin = stdin
	}

	start := time.Now()
	runErr := cmd.Run()
	res.Duration = time.Since(start)
	res.Stdout = stdout.Bytes()
	res.Stderr = stderr.Bytes()
	res.StdoutBytes = stdout.Total()
	res.StderrBytes = stderr.Total()
	res.StdoutTruncated = stdout.Truncated()
	res.StderrTruncated = stderr.Truncated()
	if cmd.ProcessState != nil {
		res.ExitCode = cmd.ProcessState.ExitCode()
	}

	if err := runCtx.Err(); err != nil {
		if errors.Is(err, context.DeadlineExceeded) {
			res.TimedOut = true
			return res, fmt.Errorf("adb %s timed out after %s: %w", strings.Join(argv, " "), timeout, context.DeadlineExceeded)
		}
		return res, err
	}
	if runErr != nil {
		return res, fmt.Errorf("adb %s: %w", strings.Join(argv, " "), runErr)
	}
	return res, nil
}

// EnsureServer starts the dedicated adb server.
func (r *Runner) EnsureServer(ctx context.Context) error {
	_, err := r.Run(ctx, "", []string{"start-server"}, nil)
	return err
}

// ListDevices runs `adb devices -l` and parses the device list.
func (r *Runner) ListDevices(ctx context.Context) ([]DeviceEntry, error) {
	res, err := r.Run(ctx, "", []string{"devices", "-l"}, nil)
	if err != nil {
		return nil, err
	}
	return ParseDevicesOutput(string(res.Stdout)), nil
}

// ParseDevicesOutput parses the stdout of `adb devices -l`.
func ParseDevicesOutput(out string) []DeviceEntry {
	devices := make([]DeviceEntry, 0)
	for _, rawLine := range strings.Split(out, "\n") {
		line := strings.TrimSpace(strings.TrimRight(rawLine, "\r"))
		if line == "" {
			continue
		}
		if strings.HasPrefix(line, "List of devices") ||
			strings.HasPrefix(line, "*") ||
			strings.HasPrefix(line, "adb server") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		entry := DeviceEntry{
			Serial: fields[0],
			State:  fields[1],
			Raw:    line,
		}
		for _, field := range fields[2:] {
			key, value, ok := strings.Cut(field, ":")
			if !ok {
				continue
			}
			switch key {
			case "product":
				entry.Product = value
			case "model":
				entry.Model = value
			case "device":
				entry.Device = value
			case "transport_id":
				entry.TransportID = value
			}
		}
		devices = append(devices, entry)
	}
	return devices
}

// ShellEscapeArg returns s quoted for a POSIX shell as a single literal
// argument. Single quotes inside s are escaped as '\”.
func ShellEscapeArg(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

// InputTextEscape prepares text for Android's `input text` command. Spaces are
// encoded as %s and characters special to the device-side shell are
// backslash-escaped.
func InputTextEscape(s string) string {
	const shellSpecial = " \t\n\\|&;<>()$*?[]{}!#~^`\"'"
	var b strings.Builder
	b.Grow(len(s))
	for _, r := range s {
		switch {
		case r == ' ':
			b.WriteString("%s")
		case strings.ContainsRune(shellSpecial, r):
			b.WriteByte('\\')
			b.WriteRune(r)
		default:
			b.WriteRune(r)
		}
	}
	return b.String()
}

// cappedBuffer captures at most limit bytes while counting every byte written.
// Excess bytes are discarded so a noisy or malicious child cannot exhaust
// memory or fail the write.
type cappedBuffer struct {
	mu        sync.Mutex
	limit     int
	buf       bytes.Buffer
	total     int
	truncated bool
}

func newCappedBuffer(limit int) *cappedBuffer {
	return &cappedBuffer{limit: limit}
}

func (b *cappedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.total += len(p)
	remaining := b.limit - b.buf.Len()
	if remaining > 0 {
		take := len(p)
		if take > remaining {
			take = remaining
		}
		_, _ = b.buf.Write(p[:take])
		if take < len(p) {
			b.truncated = true
		}
	} else if len(p) > 0 {
		b.truncated = true
	}
	return len(p), nil
}

func (b *cappedBuffer) Bytes() []byte {
	b.mu.Lock()
	defer b.mu.Unlock()
	out := make([]byte, b.buf.Len())
	copy(out, b.buf.Bytes())
	return out
}

func (b *cappedBuffer) Total() int {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.total
}

func (b *cappedBuffer) Truncated() bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.truncated
}

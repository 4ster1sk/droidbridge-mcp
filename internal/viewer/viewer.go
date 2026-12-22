// Package viewer launches the host-side scrcpy viewer against the dedicated
// adb server. It is view-only by default (--no-control) and reports viewer
// lifecycle events to the admin socket with a local JSONL fallback.
package viewer

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"os/signal"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"git.tomadoi.com/4sterisk/droidbridge-mcp/internal/adb"
	"git.tomadoi.com/4sterisk/droidbridge-mcp/internal/admin"
	"git.tomadoi.com/4sterisk/droidbridge-mcp/internal/device"
)

const (
	defaultScrcpyPath  = "/usr/bin/scrcpy"
	defaultADBPath     = "/usr/bin/adb"
	defaultADBPort     = 5038
	fallbackFileName   = "viewer.jsonl"
	fallbackLogDirName = "droidbridge"
)

// Options configures one host viewer run.
type Options struct {
	ScrcpyPath     string
	ADBPath        string
	ADBServerPort  int
	ADBHome        string
	Serial         string
	Control        bool
	AdminSocket    string
	FallbackLogDir string
	ExtraArgs      []string
}

// Run launches scrcpy, forwards termination signals to the child, and reports
// viewer_start/viewer_stop events. By default it passes --no-control so the
// host window cannot inject input into the device.
func Run(ctx context.Context, opts Options) error {
	if ctx == nil {
		ctx = context.Background()
	}
	applyDefaults(&opts)
	if err := validateOptions(opts); err != nil {
		return err
	}

	serial := opts.Serial
	if serial != "" {
		if err := adb.ValidateSerial(serial); err != nil {
			return err
		}
	} else {
		resolved, err := resolveSerial(ctx, opts)
		if err != nil {
			return err
		}
		serial = resolved
	}

	argv := buildScrcpyArgs(opts, serial)
	env := buildEnv(opts)

	startTime := time.Now()
	reportEvent(opts, admin.ViewerEvent{
		Event:   admin.EventViewerStart,
		Serial:  serial,
		User:    currentUser(),
		PID:     os.Getpid(),
		Control: opts.Control,
	})

	cmd := exec.Command(opts.ScrcpyPath, argv...)
	cmd.Env = env
	cmd.Stdin = os.Stdin
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr

	if err := cmd.Start(); err != nil {
		reportEvent(opts, admin.ViewerEvent{
			Event:      admin.EventViewerStop,
			Serial:     serial,
			User:       currentUser(),
			PID:        os.Getpid(),
			Control:    opts.Control,
			ExitCode:   1,
			DurationMs: time.Since(startTime).Milliseconds(),
			Error:      err.Error(),
		})
		return fmt.Errorf("start scrcpy: %w", err)
	}

	sigCh := make(chan os.Signal, 4)
	signal.Notify(sigCh, os.Interrupt, syscall.SIGTERM)
	defer signal.Stop(sigCh)

	stopCh := make(chan struct{})
	forwardDone := make(chan struct{})
	go func() {
		defer close(forwardDone)
		for {
			select {
			case sig := <-sigCh:
				if cmd.Process != nil {
					_ = cmd.Process.Signal(sig)
				}
			case <-ctx.Done():
				if cmd.Process != nil {
					_ = cmd.Process.Signal(os.Interrupt)
				}
				select {
				case <-stopCh:
					return
				case <-time.After(5 * time.Second):
					if cmd.Process != nil {
						_ = cmd.Process.Kill()
					}
					return
				}
			case <-stopCh:
				return
			}
		}
	}()

	waitErr := cmd.Wait()
	close(stopCh)
	<-forwardDone

	exitCode := 0
	errMsg := ""
	if waitErr != nil {
		var exitErr *exec.ExitError
		if errors.As(waitErr, &exitErr) {
			exitCode = exitErr.ExitCode()
		} else {
			exitCode = 1
		}
		errMsg = waitErr.Error()
	}

	reportEvent(opts, admin.ViewerEvent{
		Event:      admin.EventViewerStop,
		Serial:     serial,
		User:       currentUser(),
		PID:        os.Getpid(),
		Control:    opts.Control,
		ExitCode:   exitCode,
		DurationMs: time.Since(startTime).Milliseconds(),
		Error:      errMsg,
	})
	if waitErr != nil {
		return fmt.Errorf("scrcpy failed: %w", waitErr)
	}
	return nil
}

func applyDefaults(opts *Options) {
	if opts.ScrcpyPath == "" {
		opts.ScrcpyPath = defaultScrcpyPath
	}
	if opts.ADBPath == "" {
		opts.ADBPath = defaultADBPath
	}
	if opts.ADBServerPort == 0 {
		opts.ADBServerPort = defaultADBPort
	}
	if opts.FallbackLogDir == "" {
		opts.FallbackLogDir = defaultFallbackDir()
	}
}

func validateOptions(opts Options) error {
	if strings.TrimSpace(opts.ScrcpyPath) == "" {
		return errors.New("viewer: scrcpy path must not be empty")
	}
	if strings.ContainsRune(opts.ScrcpyPath, 0) {
		return errors.New("viewer: scrcpy path contains NUL byte")
	}
	if strings.TrimSpace(opts.ADBPath) == "" {
		return errors.New("viewer: adb path must not be empty")
	}
	if opts.ADBServerPort < 1 || opts.ADBServerPort > 65535 {
		return fmt.Errorf("viewer: adb server port must be between 1 and 65535, got %d", opts.ADBServerPort)
	}
	for _, arg := range opts.ExtraArgs {
		if strings.ContainsRune(arg, 0) {
			return errors.New("viewer: extra argument contains NUL byte")
		}
		if !opts.Control && arg == "--control" {
			return errors.New("viewer: --control is only allowed when Control is enabled")
		}
		if opts.Control && arg == "--no-control" {
			return errors.New("viewer: --no-control conflicts with Control")
		}
	}
	return nil
}

func resolveSerial(ctx context.Context, opts Options) (string, error) {
	runner, err := adb.NewRunner(adb.RunnerOptions{
		Path:       opts.ADBPath,
		ServerPort: opts.ADBServerPort,
		Home:       opts.ADBHome,
	})
	if err != nil {
		return "", fmt.Errorf("viewer: create adb runner: %w", err)
	}
	mgr := device.NewManager(runner)
	serial, err := mgr.ResolveSerial(ctx, "")
	if err != nil {
		return "", fmt.Errorf("viewer: resolve device serial: %w", err)
	}
	return serial, nil
}

func buildScrcpyArgs(opts Options, serial string) []string {
	args := make([]string, 0, len(opts.ExtraArgs)+3)
	if !opts.Control {
		args = append(args, "--no-control")
	}
	args = append(args, "-s", serial)
	args = append(args, opts.ExtraArgs...)
	return args
}

func buildEnv(opts Options) []string {
	port := strconv.Itoa(opts.ADBServerPort)
	preserve := []string{
		"DISPLAY",
		"WAYLAND_DISPLAY",
		"XDG_RUNTIME_DIR",
		"DBUS_SESSION_BUS_ADDRESS",
		"XAUTHORITY",
		"HOME",
		"PATH",
	}
	env := make([]string, 0, len(preserve)+3)
	hasPath := false
	for _, key := range preserve {
		if v, ok := os.LookupEnv(key); ok && v != "" {
			env = append(env, key+"="+v)
			if key == "PATH" {
				hasPath = true
			}
		}
	}
	if !hasPath {
		env = append(env, "PATH=/usr/bin:/bin")
	}
	env = append(env,
		"ADB="+opts.ADBPath,
		"ADB_SERVER_SOCKET=tcp:127.0.0.1:"+port,
		"ANDROID_ADB_SERVER_PORT="+port,
	)
	return env
}

func reportEvent(opts Options, ev admin.ViewerEvent) {
	if opts.AdminSocket != "" {
		ctx, cancel := context.WithTimeout(context.Background(), admin.DefaultSendTimeout)
		err := admin.SendEvent(ctx, opts.AdminSocket, ev)
		cancel()
		if err == nil {
			return
		}
	}
	if err := appendFallback(opts.FallbackLogDir, ev); err != nil {
		fmt.Fprintf(os.Stderr, "viewer: failed to record %s event: %v\n", ev.Event, err)
	}
}

func appendFallback(dir string, ev admin.ViewerEvent) error {
	if strings.TrimSpace(dir) == "" {
		return errors.New("viewer: fallback log dir must not be empty")
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("create fallback dir %s: %w", dir, err)
	}
	data, err := json.Marshal(ev)
	if err != nil {
		return fmt.Errorf("marshal viewer event: %w", err)
	}
	data = append(data, '\n')

	path := filepath.Join(dir, fallbackFileName)
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return fmt.Errorf("open fallback log %s: %w", path, err)
	}
	defer f.Close()
	if err := f.Chmod(0o600); err != nil {
		return fmt.Errorf("chmod fallback log %s: %w", path, err)
	}
	if _, err := f.Write(data); err != nil {
		return fmt.Errorf("write fallback log %s: %w", path, err)
	}
	return nil
}

func defaultFallbackDir() string {
	if xdg := os.Getenv("XDG_STATE_HOME"); xdg != "" {
		return filepath.Join(xdg, fallbackLogDirName)
	}
	home, err := os.UserHomeDir()
	if err != nil || home == "" {
		return filepath.Join(".local", "state", fallbackLogDirName)
	}
	return filepath.Join(home, ".local", "state", fallbackLogDirName)
}

func currentUser() string {
	if u, err := user.Current(); err == nil && u.Username != "" {
		return u.Username
	}
	return os.Getenv("USER")
}

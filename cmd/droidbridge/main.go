package main

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"text/tabwriter"
	"time"
	"unicode"

	"git.tomadoi.com/4sterisk/droidbridge-mcp/internal/adb"
	"git.tomadoi.com/4sterisk/droidbridge-mcp/internal/admin"
	"git.tomadoi.com/4sterisk/droidbridge-mcp/internal/audit"
	"git.tomadoi.com/4sterisk/droidbridge-mcp/internal/config"
	"git.tomadoi.com/4sterisk/droidbridge-mcp/internal/device"
	"git.tomadoi.com/4sterisk/droidbridge-mcp/internal/httpserver"
	"git.tomadoi.com/4sterisk/droidbridge-mcp/internal/stdioproxy"
	"git.tomadoi.com/4sterisk/droidbridge-mcp/internal/tools"
	"git.tomadoi.com/4sterisk/droidbridge-mcp/internal/viewer"
)

// version is overridden at build time via -ldflags "-X main.version=...".
var version = "dev"

var pairCodePattern = regexp.MustCompile(`^[0-9]{4,12}$`)

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		printTopUsage(stderr)
		return 2
	}
	switch args[0] {
	case "--version", "-version", "version":
		fmt.Fprintln(stdout, version)
		return 0
	case "--help", "-h", "help":
		printTopUsage(stdout)
		return 0
	case "serve":
		return cmdServe(args[1:], stdout, stderr)
	case "stdio-proxy":
		return cmdStdioProxy(args[1:], stdout, stderr)
	case "view":
		return cmdView(args[1:], stdout, stderr)
	case "token":
		return cmdToken(args[1:], stdout, stderr)
	case "check":
		return cmdCheck(args[1:], stdout, stderr)
	case "devices":
		return cmdDevices(args[1:], stdout, stderr)
	case "connect":
		return cmdConnect(args[1:], stdout, stderr)
	case "pair":
		return cmdPair(args[1:], stdout, stderr)
	case "logs":
		return cmdLogs(args[1:], stdout, stderr)
	default:
		fmt.Fprintf(stderr, "droidbridge: unknown command %q\n\n", args[0])
		printTopUsage(stderr)
		return 2
	}
}

func printTopUsage(w io.Writer) {
	fmt.Fprint(w, `droidbridge - MCP server for Android devices over a dedicated adb server

Usage:
  droidbridge <command> [options]

Commands:
  serve         Run the MCP HTTP server
  stdio-proxy   Bridge MCP over stdio to a remote HTTP endpoint
  view          Open the host scrcpy viewer (view-only by default)
  token         Manage bearer tokens (token generate)
  check         Validate configuration, token, adb, scrcpy, and audit dir
  devices       List devices on the dedicated adb server
  connect       Connect a wireless device via the dedicated adb server
  pair          Pair a wireless device via the dedicated adb server
  logs          Query audit logs (logs verify to check the hash chain)
  version       Print version (also --version)

Run "droidbridge <command> --help" for command-specific options.
`)
}

func newFlagSet(name string, stderr io.Writer, usageLine, description string) *flag.FlagSet {
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.Usage = func() {
		fmt.Fprintf(fs.Output(), "Usage: %s\n", usageLine)
		if description != "" {
			fmt.Fprintf(fs.Output(), "\n%s\n", description)
		}
		fmt.Fprintln(fs.Output(), "\nOptions:")
		fs.PrintDefaults()
	}
	return fs
}

func parseFlags(fs *flag.FlagSet, args []string) (int, bool) {
	err := fs.Parse(args)
	if err == nil {
		if fs.NArg() > 0 {
			fmt.Fprintf(fs.Output(), "unexpected argument: %s\n", fs.Arg(0))
			fs.Usage()
			return 2, false
		}
		return 0, true
	}
	if errors.Is(err, flag.ErrHelp) {
		return 0, false
	}
	return 2, false
}

func loadConfig(path string) (config.Config, error) {
	if strings.TrimSpace(path) == "" {
		cfg := config.Default()
		if err := cfg.Validate(); err != nil {
			return config.Config{}, fmt.Errorf("default config is invalid: %w", err)
		}
		return cfg, nil
	}
	return config.Load(path)
}

func defaultStateDir() string {
	if xdg := os.Getenv("XDG_STATE_HOME"); xdg != "" {
		return filepath.Join(xdg, "droidbridge")
	}
	home, err := os.UserHomeDir()
	if err != nil || home == "" {
		return filepath.Join(".local", "state", "droidbridge")
	}
	return filepath.Join(home, ".local", "state", "droidbridge")
}

func defaultTokenPath() string {
	if xdg := os.Getenv("XDG_CONFIG_HOME"); xdg != "" {
		return filepath.Join(xdg, "droidbridge", "token")
	}
	home, err := os.UserHomeDir()
	if err != nil || home == "" {
		return filepath.Join(".config", "droidbridge", "token")
	}
	return filepath.Join(home, ".config", "droidbridge", "token")
}

func validateADBPort(port int) error {
	if port < 1 || port > 65535 {
		return fmt.Errorf("adb port must be between 1 and 65535, got %d", port)
	}
	return nil
}

func resolvePort(cfg config.Config, override int) (int, error) {
	if override == 0 {
		return cfg.ADB.ServerPort, nil
	}
	if err := validateADBPort(override); err != nil {
		return 0, err
	}
	return override, nil
}

func newADBRunner(cfg config.Config, port int) (*adb.Runner, error) {
	return adb.NewRunner(adb.RunnerOptions{
		Path:           cfg.ADB.Path,
		ServerPort:     port,
		Home:           filepath.Join(defaultStateDir(), "adb"),
		Timeout:        time.Duration(cfg.Limits.ExecTimeoutSec) * time.Second,
		MaxOutputBytes: int(cfg.Limits.MaxOutputBytes),
	})
}

func cmdServe(args []string, stdout, stderr io.Writer) int {
	fs := newFlagSet("serve", stderr, "droidbridge serve [--config <path>]",
		"Run the MCP HTTP server with the dedicated adb server, admin socket, and audit logger.")
	configPath := fs.String("config", "", "path to JSON config file (defaults used when omitted)")
	if code, ok := parseFlags(fs, args); !ok {
		return code
	}

	cfg, err := loadConfig(*configPath)
	if err != nil {
		fmt.Fprintf(stderr, "droidbridge: %v\n", err)
		return 1
	}

	token, err := config.LoadToken(cfg.TokenFile)
	if err != nil {
		fmt.Fprintf(stderr, "droidbridge: load token: %v\n", err)
		return 1
	}
	if err := config.CheckTokenPermissions(cfg.TokenFile); err != nil {
		fmt.Fprintf(stderr, "warning: %v\n", err)
	}
	warnInsecureListen(cfg, stderr)

	logger, err := audit.NewFromConfig(cfg)
	if err != nil {
		fmt.Fprintf(stderr, "droidbridge: open audit log: %v\n", err)
		return 1
	}
	defer logger.Close()

	if err := logger.Prune(time.Now()); err != nil {
		fmt.Fprintf(stderr, "warning: initial audit prune failed: %v\n", err)
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	runner, err := newADBRunner(cfg, cfg.ADB.ServerPort)
	if err != nil {
		fmt.Fprintf(stderr, "droidbridge: create adb runner: %v\n", err)
		return 1
	}
	startCtx, startCancel := context.WithTimeout(ctx, 30*time.Second)
	err = runner.EnsureServer(startCtx)
	startCancel()
	if err != nil {
		fmt.Fprintf(stderr, "droidbridge: start dedicated adb server: %v\n", err)
		return 1
	}

	var adminSrv *admin.Server
	if strings.TrimSpace(cfg.Viewer.AdminSocket) != "" {
		srv, err := admin.NewServer(cfg.Viewer.AdminSocket, logger)
		if err != nil {
			fmt.Fprintf(stderr, "warning: admin socket disabled: %v\n", err)
		} else if err := srv.Start(); err != nil {
			fmt.Fprintf(stderr, "warning: admin socket disabled (%s): %v\n", cfg.Viewer.AdminSocket, err)
		} else {
			adminSrv = srv
		}
	}

	pruneCtx, pruneCancel := context.WithCancel(ctx)
	pruneDone := make(chan struct{})
	go func() {
		defer close(pruneDone)
		ticker := time.NewTicker(24 * time.Hour)
		defer ticker.Stop()
		for {
			select {
			case <-pruneCtx.Done():
				return
			case now := <-ticker.C:
				if err := logger.Prune(now); err != nil {
					fmt.Fprintf(stderr, "warning: periodic audit prune failed: %v\n", err)
				}
			}
		}
	}()

	devices := device.NewManager(runner)
	svc := tools.NewService(cfg, runner, devices, logger)
	httpSrv, err := httpserver.New(cfg, token, svc, logger, version)
	if err != nil {
		pruneCancel()
		<-pruneDone
		if adminSrv != nil {
			_ = adminSrv.Close()
		}
		fmt.Fprintf(stderr, "droidbridge: initialize HTTP server: %v\n", err)
		return 1
	}

	fmt.Fprintf(stderr, "droidbridge: serving MCP on %s (adb port %d)\n", cfg.Listen, cfg.ADB.ServerPort)
	serveErr := httpSrv.ListenAndServe(ctx)

	pruneCancel()
	<-pruneDone
	if adminSrv != nil {
		_ = adminSrv.Close()
	}
	_ = logger.Close()

	if serveErr != nil {
		fmt.Fprintf(stderr, "droidbridge: server error: %v\n", serveErr)
		return 1
	}
	return 0
}

func warnInsecureListen(cfg config.Config, stderr io.Writer) {
	if cfg.TLS.CertFile != "" && cfg.TLS.KeyFile != "" {
		return
	}
	host, _, err := net.SplitHostPort(cfg.Listen)
	if err != nil {
		return
	}
	host = strings.Trim(host, "[]")
	if host == "0.0.0.0" || host == "::" {
		fmt.Fprintf(stderr, "warning: listen %q binds to all interfaces without TLS; bearer tokens and MCP traffic will be plaintext\n", cfg.Listen)
	}
}

func validateTokenString(token string) error {
	if token == "" {
		return errors.New("token must not be empty")
	}
	if len(token) < 16 {
		return errors.New("token must be at least 16 bytes")
	}
	for _, r := range token {
		if unicode.IsControl(r) {
			return errors.New("token must not contain control characters or newlines")
		}
	}
	return nil
}

func cmdStdioProxy(args []string, stdout, stderr io.Writer) int {
	fs := newFlagSet("stdio-proxy", stderr, "droidbridge stdio-proxy --url <url> [--token-file <path>]",
		"Bridge MCP over stdio to a remote Streamable HTTP endpoint. The token is read from --token-file or DROIDBRIDGE_TOKEN; it is never accepted as a CLI flag.")
	url := fs.String("url", "", "remote MCP endpoint URL (http:// or https://)")
	tokenFile := fs.String("token-file", "", "path to bearer token file (overrides DROIDBRIDGE_TOKEN)")
	if code, ok := parseFlags(fs, args); !ok {
		return code
	}
	if strings.TrimSpace(*url) == "" {
		fmt.Fprintln(stderr, "droidbridge: --url is required")
		fs.Usage()
		return 2
	}

	var token string
	var err error
	if *tokenFile != "" {
		token, err = config.LoadToken(*tokenFile)
		if err != nil {
			fmt.Fprintf(stderr, "droidbridge: load token file: %v\n", err)
			return 1
		}
	} else {
		token = strings.TrimSpace(os.Getenv("DROIDBRIDGE_TOKEN"))
		if err := validateTokenString(token); err != nil {
			fmt.Fprintf(stderr, "droidbridge: DROIDBRIDGE_TOKEN: %v (or pass --token-file)\n", err)
			return 1
		}
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	err = stdioproxy.Run(ctx, stdioproxy.Options{
		URL:    *url,
		Token:  token,
		In:     os.Stdin,
		Out:    stdout,
		ErrOut: stderr,
	})
	if err != nil {
		fmt.Fprintf(stderr, "droidbridge: stdio-proxy: %v\n", err)
		return 1
	}
	return 0
}

func cmdView(args []string, stdout, stderr io.Writer) int {
	fs := newFlagSet("view", stderr, "droidbridge view [--config <path>] [--serial <serial>] [--control] [--scrcpy <path>] [--adb-port <port>]",
		"Open the host scrcpy viewer. View-only (--no-control) unless --control is given.")
	configPath := fs.String("config", "", "path to JSON config file")
	serial := fs.String("serial", "", "device serial (auto-selects the only online device when omitted)")
	control := fs.Bool("control", false, "enable input control from the host viewer (default: view-only)")
	scrcpyPath := fs.String("scrcpy", "", "path to scrcpy binary (overrides config)")
	adbPort := fs.Int("adb-port", 0, "dedicated adb server port (overrides config)")
	if code, ok := parseFlags(fs, args); !ok {
		return code
	}

	cfg, err := loadConfig(*configPath)
	if err != nil {
		fmt.Fprintf(stderr, "droidbridge: %v\n", err)
		return 1
	}
	port, err := resolvePort(cfg, *adbPort)
	if err != nil {
		fmt.Fprintf(stderr, "droidbridge: %v\n", err)
		return 2
	}
	scrcpy := cfg.Viewer.ScrcpyPath
	if strings.TrimSpace(*scrcpyPath) != "" {
		scrcpy = *scrcpyPath
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	err = viewer.Run(ctx, viewer.Options{
		ScrcpyPath:     scrcpy,
		ADBPath:        cfg.ADB.Path,
		ADBServerPort:  port,
		ADBHome:        filepath.Join(defaultStateDir(), "adb"),
		Serial:         *serial,
		Control:        *control,
		AdminSocket:    cfg.Viewer.AdminSocket,
		FallbackLogDir: defaultStateDir(),
	})
	if err != nil {
		fmt.Fprintf(stderr, "droidbridge: %v\n", err)
		return 1
	}
	return 0
}

func cmdToken(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprintln(stderr, "Usage: droidbridge token generate [--out <path>] [--force]")
		return 2
	}
	switch args[0] {
	case "--help", "-h", "help":
		fmt.Fprintln(stdout, "Usage: droidbridge token generate [--out <path>] [--force]")
		return 0
	case "generate":
		return cmdTokenGenerate(args[1:], stdout, stderr)
	default:
		fmt.Fprintf(stderr, "droidbridge: unknown token subcommand %q\n", args[0])
		fmt.Fprintln(stderr, "Usage: droidbridge token generate [--out <path>] [--force]")
		return 2
	}
}

func cmdTokenGenerate(args []string, stdout, stderr io.Writer) int {
	fs := newFlagSet("token generate", stderr, "droidbridge token generate [--out <path>] [--force]",
		"Generate a 32-byte random bearer token (base64url) and write it with mode 0600.")
	outPath := fs.String("out", "", "output path (default $XDG_CONFIG_HOME/droidbridge/token or ~/.config/droidbridge/token)")
	force := fs.Bool("force", false, "overwrite an existing token file")
	if code, ok := parseFlags(fs, args); !ok {
		return code
	}

	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		fmt.Fprintf(stderr, "droidbridge: generate token: %v\n", err)
		return 1
	}
	token := base64.RawURLEncoding.EncodeToString(raw)
	path := *outPath
	if strings.TrimSpace(path) == "" {
		path = defaultTokenPath()
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		fmt.Fprintf(stderr, "droidbridge: create token directory: %v\n", err)
		return 1
	}

	var f *os.File
	var err error
	if *force {
		if info, statErr := os.Lstat(path); statErr == nil && info.IsDir() {
			fmt.Fprintf(stderr, "droidbridge: %s is a directory\n", path)
			return 1
		}
		f, err = os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	} else {
		f, err = os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
		if errors.Is(err, os.ErrExist) {
			fmt.Fprintf(stderr, "droidbridge: %s already exists (use --force to overwrite)\n", path)
			return 1
		}
	}
	if err != nil {
		fmt.Fprintf(stderr, "droidbridge: open token file %s: %v\n", path, err)
		return 1
	}
	if err := f.Chmod(0o600); err != nil {
		_ = f.Close()
		fmt.Fprintf(stderr, "droidbridge: set token permissions: %v\n", err)
		return 1
	}
	if _, err := io.WriteString(f, token+"\n"); err != nil {
		_ = f.Close()
		fmt.Fprintf(stderr, "droidbridge: write token file: %v\n", err)
		return 1
	}
	if err := f.Close(); err != nil {
		fmt.Fprintf(stderr, "droidbridge: close token file: %v\n", err)
		return 1
	}

	fmt.Fprintln(stdout, token)
	fmt.Fprintf(stdout, "wrote token to %s\n", path)
	return 0
}

func cmdCheck(args []string, stdout, stderr io.Writer) int {
	fs := newFlagSet("check", stderr, "droidbridge check [--config <path>]",
		"Validate config, token file and permissions, adb, scrcpy (optional), and audit dir writability.")
	configPath := fs.String("config", "", "path to JSON config file")
	if code, ok := parseFlags(fs, args); !ok {
		return code
	}

	cfg, err := loadConfig(*configPath)
	if err != nil {
		fmt.Fprintf(stdout, "[FAIL] config: %v\n", err)
		fmt.Fprintln(stdout, "check failed")
		return 1
	}
	failed := false
	if strings.TrimSpace(*configPath) == "" {
		fmt.Fprintln(stdout, "[OK]   config: built-in defaults")
	} else {
		fmt.Fprintf(stdout, "[OK]   config: %s\n", *configPath)
	}

	if _, err := config.LoadToken(cfg.TokenFile); err != nil {
		fmt.Fprintf(stdout, "[FAIL] token file: %v\n", err)
		failed = true
	} else {
		fmt.Fprintf(stdout, "[OK]   token file: %s\n", cfg.TokenFile)
	}
	if err := config.CheckTokenPermissions(cfg.TokenFile); err != nil {
		fmt.Fprintf(stdout, "[FAIL] token permissions: %v\n", err)
		failed = true
	} else {
		fmt.Fprintf(stdout, "[OK]   token permissions: 0600-or-stricter\n")
	}

	if out, err := checkVersionCommand(cfg.ADB.Path); err != nil {
		fmt.Fprintf(stdout, "[FAIL] adb: %v\n", err)
		failed = true
	} else {
		fmt.Fprintf(stdout, "[OK]   adb: %s (%s)\n", cfg.ADB.Path, firstLine(out))
	}

	if out, err := checkVersionCommand(cfg.Viewer.ScrcpyPath); err != nil {
		fmt.Fprintf(stdout, "[WARN] scrcpy: %v (optional; host screen viewing will be unavailable)\n", err)
	} else {
		fmt.Fprintf(stdout, "[OK]   scrcpy: %s (%s)\n", cfg.Viewer.ScrcpyPath, firstLine(out))
	}

	auditDir := config.ResolveAuditDir(cfg)
	if err := checkDirWritable(auditDir); err != nil {
		fmt.Fprintf(stdout, "[FAIL] audit dir: %s: %v\n", auditDir, err)
		failed = true
	} else {
		fmt.Fprintf(stdout, "[OK]   audit dir writable: %s\n", auditDir)
	}

	if failed {
		fmt.Fprintln(stdout, "check failed")
		return 1
	}
	fmt.Fprintln(stdout, "all required checks passed")
	return 0
}

func checkVersionCommand(path string) (string, error) {
	if strings.TrimSpace(path) == "" {
		return "", errors.New("path is empty")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, path, "--version")
	out, err := cmd.CombinedOutput()
	if err != nil {
		return "", fmt.Errorf("%s --version failed: %w", path, err)
	}
	return strings.TrimSpace(string(out)), nil
}

func firstLine(s string) string {
	if i := strings.IndexByte(s, '\n'); i >= 0 {
		return strings.TrimSpace(s[:i])
	}
	return strings.TrimSpace(s)
}

func checkDirWritable(dir string) error {
	if strings.TrimSpace(dir) == "" {
		return errors.New("path is empty")
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	info, err := os.Stat(dir)
	if err != nil {
		return err
	}
	if !info.IsDir() {
		return errors.New("not a directory")
	}
	f, err := os.CreateTemp(dir, ".droidbridge-check-*")
	if err != nil {
		return err
	}
	name := f.Name()
	_ = f.Close()
	_ = os.Remove(name)
	return nil
}

func cmdDevices(args []string, stdout, stderr io.Writer) int {
	fs := newFlagSet("devices", stderr, "droidbridge devices [--config <path>] [--adb-port <port>]",
		"List devices known to the dedicated adb server.")
	configPath := fs.String("config", "", "path to JSON config file")
	adbPort := fs.Int("adb-port", 0, "dedicated adb server port (overrides config)")
	if code, ok := parseFlags(fs, args); !ok {
		return code
	}
	cfg, err := loadConfig(*configPath)
	if err != nil {
		fmt.Fprintf(stderr, "droidbridge: %v\n", err)
		return 1
	}
	port, err := resolvePort(cfg, *adbPort)
	if err != nil {
		fmt.Fprintf(stderr, "droidbridge: %v\n", err)
		return 2
	}
	runner, err := newADBRunner(cfg, port)
	if err != nil {
		fmt.Fprintf(stderr, "droidbridge: %v\n", err)
		return 1
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := runner.EnsureServer(ctx); err != nil {
		fmt.Fprintf(stderr, "droidbridge: start adb server: %v\n", err)
		return 1
	}
	entries, err := runner.ListDevices(ctx)
	if err != nil {
		fmt.Fprintf(stderr, "droidbridge: list devices: %v\n", err)
		return 1
	}
	if len(entries) == 0 {
		fmt.Fprintln(stdout, "no devices found")
		return 0
	}
	tw := tabwriter.NewWriter(stdout, 0, 4, 2, ' ', 0)
	fmt.Fprintln(tw, "SERIAL\tSTATE\tMODEL\tPRODUCT\tDEVICE\tTRANSPORT_ID")
	for _, entry := range entries {
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s\n",
			entry.Serial, entry.State, entry.Model, entry.Product, entry.Device, entry.TransportID)
	}
	_ = tw.Flush()
	return 0
}

// parsePositionalFlags parses the small flag set shared by connect and pair,
// allowing flags before or after positional arguments.
func parsePositionalFlags(args []string) (positionals []string, configPath string, adbPort int, help bool, err error) {
	for i := 0; i < len(args); i++ {
		arg := args[i]
		switch {
		case arg == "--help" || arg == "-h":
			help = true
		case arg == "--config" || arg == "-config":
			if i+1 >= len(args) {
				return nil, "", 0, false, errors.New("--config requires a value")
			}
			i++
			configPath = args[i]
		case strings.HasPrefix(arg, "--config="):
			configPath = strings.TrimPrefix(arg, "--config=")
		case strings.HasPrefix(arg, "-config="):
			configPath = strings.TrimPrefix(arg, "-config=")
		case arg == "--adb-port" || arg == "-adb-port":
			if i+1 >= len(args) {
				return nil, "", 0, false, errors.New("--adb-port requires a value")
			}
			i++
			port, convErr := strconv.Atoi(args[i])
			if convErr != nil {
				return nil, "", 0, false, fmt.Errorf("invalid --adb-port %q", args[i])
			}
			adbPort = port
		case strings.HasPrefix(arg, "--adb-port="):
			port, convErr := strconv.Atoi(strings.TrimPrefix(arg, "--adb-port="))
			if convErr != nil {
				return nil, "", 0, false, fmt.Errorf("invalid --adb-port value")
			}
			adbPort = port
		case arg == "--":
			positionals = append(positionals, args[i+1:]...)
			return positionals, configPath, adbPort, help, nil
		case strings.HasPrefix(arg, "-"):
			return nil, "", 0, false, fmt.Errorf("unknown flag %s", arg)
		default:
			positionals = append(positionals, arg)
		}
	}
	return positionals, configPath, adbPort, help, nil
}

func validateOperatorAddr(raw string) error {
	ap, err := netip.ParseAddrPort(raw)
	if err != nil {
		return fmt.Errorf("invalid address %q: must be an IP literal with port, e.g. 192.168.1.42:5555: %w", raw, err)
	}
	if ap.Port() < 1 {
		return fmt.Errorf("invalid address %q: port must be between 1 and 65535", raw)
	}
	return nil
}

func cmdConnect(args []string, stdout, stderr io.Writer) int {
	pos, configPath, adbPort, help, err := parsePositionalFlags(args)
	if help {
		fmt.Fprintln(stdout, "Usage: droidbridge connect <ip:port> [--config <path>] [--adb-port <port>]")
		fmt.Fprintln(stdout, "\nConnect a wireless adb device using the dedicated adb server (local operator action; wireless.allowCidrs does not apply).")
		return 0
	}
	if err != nil {
		fmt.Fprintf(stderr, "droidbridge: %v\n", err)
		return 2
	}
	if len(pos) != 1 {
		fmt.Fprintln(stderr, "Usage: droidbridge connect <ip:port> [--config <path>] [--adb-port <port>]")
		return 2
	}
	if err := validateOperatorAddr(pos[0]); err != nil {
		fmt.Fprintf(stderr, "droidbridge: %v\n", err)
		return 2
	}
	cfg, err := loadConfig(configPath)
	if err != nil {
		fmt.Fprintf(stderr, "droidbridge: %v\n", err)
		return 1
	}
	port, err := resolvePort(cfg, adbPort)
	if err != nil {
		fmt.Fprintf(stderr, "droidbridge: %v\n", err)
		return 2
	}
	runner, err := newADBRunner(cfg, port)
	if err != nil {
		fmt.Fprintf(stderr, "droidbridge: %v\n", err)
		return 1
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	res, err := runner.Run(ctx, "", []string{"connect", pos[0]}, nil)
	writeResultOutputs(stdout, stderr, res)
	if err != nil {
		fmt.Fprintf(stderr, "droidbridge: %v\n", err)
		return 1
	}
	return 0
}

func cmdPair(args []string, stdout, stderr io.Writer) int {
	pos, configPath, adbPort, help, err := parsePositionalFlags(args)
	if help {
		fmt.Fprintln(stdout, "Usage: droidbridge pair <ip:port> <code> [--config <path>] [--adb-port <port>]")
		fmt.Fprintln(stdout, "\nPair a wireless adb device using the dedicated adb server (local operator action; wireless.allowCidrs does not apply).")
		return 0
	}
	if err != nil {
		fmt.Fprintf(stderr, "droidbridge: %v\n", err)
		return 2
	}
	if len(pos) != 2 {
		fmt.Fprintln(stderr, "Usage: droidbridge pair <ip:port> <code> [--config <path>] [--adb-port <port>]")
		return 2
	}
	if err := validateOperatorAddr(pos[0]); err != nil {
		fmt.Fprintf(stderr, "droidbridge: %v\n", err)
		return 2
	}
	if !pairCodePattern.MatchString(pos[1]) {
		fmt.Fprintln(stderr, "droidbridge: pairing code must be 4 to 12 digits")
		return 2
	}
	cfg, err := loadConfig(configPath)
	if err != nil {
		fmt.Fprintf(stderr, "droidbridge: %v\n", err)
		return 1
	}
	port, err := resolvePort(cfg, adbPort)
	if err != nil {
		fmt.Fprintf(stderr, "droidbridge: %v\n", err)
		return 2
	}
	runner, err := newADBRunner(cfg, port)
	if err != nil {
		fmt.Fprintf(stderr, "droidbridge: %v\n", err)
		return 1
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	res, err := runner.Run(ctx, "", []string{"pair", pos[0], pos[1]}, nil)
	writeResultOutputs(stdout, stderr, res)
	if err != nil {
		fmt.Fprintf(stderr, "droidbridge: %v\n", err)
		return 1
	}
	return 0
}

func writeResultOutputs(stdout, stderr io.Writer, res adb.Result) {
	if len(res.Stdout) > 0 {
		_, _ = stdout.Write(res.Stdout)
		if res.Stdout[len(res.Stdout)-1] != '\n' {
			fmt.Fprintln(stdout)
		}
	}
	if len(res.Stderr) > 0 {
		_, _ = stderr.Write(res.Stderr)
		if res.Stderr[len(res.Stderr)-1] != '\n' {
			fmt.Fprintln(stderr)
		}
	}
}

func resolveLogDir(cfg config.Config, dir string) string {
	if strings.TrimSpace(dir) != "" {
		return dir
	}
	return config.ResolveAuditDir(cfg)
}

func cmdLogs(args []string, stdout, stderr io.Writer) int {
	if len(args) > 0 && args[0] == "verify" {
		return cmdLogsVerify(args[1:], stdout, stderr)
	}
	fs := newFlagSet("logs", stderr,
		"droidbridge logs [--config <path>] [--dir <dir>] [--since <duration>] [--tool <name>] [--serial <serial>] [--event <event>] [--limit <n>] [--json]",
		"Query audit log records. Use \"droidbridge logs verify\" to verify the hash chain.")
	configPath := fs.String("config", "", "path to JSON config file")
	dir := fs.String("dir", "", "audit directory (overrides config audit.dir)")
	since := fs.Duration("since", 0, "only show records newer than this duration (e.g. 24h)")
	tool := fs.String("tool", "", "filter by tool name")
	serial := fs.String("serial", "", "filter by device serial")
	event := fs.String("event", "", "filter by event name")
	limit := fs.Int("limit", 0, "maximum number of records (0 = unlimited)")
	asJSON := fs.Bool("json", false, "output records as a JSON array")
	if code, ok := parseFlags(fs, args); !ok {
		return code
	}
	if *since < 0 {
		fmt.Fprintln(stderr, "droidbridge: --since must not be negative")
		return 2
	}
	if *limit < 0 {
		fmt.Fprintln(stderr, "droidbridge: --limit must not be negative")
		return 2
	}
	cfg, err := loadConfig(*configPath)
	if err != nil {
		fmt.Fprintf(stderr, "droidbridge: %v\n", err)
		return 1
	}
	opts := audit.QueryOptions{
		Tool:   *tool,
		Serial: *serial,
		Event:  *event,
		Limit:  *limit,
	}
	if *since > 0 {
		opts.Since = time.Now().Add(-*since)
	}
	records, err := audit.Query(resolveLogDir(cfg, *dir), opts)
	if err != nil {
		fmt.Fprintf(stderr, "droidbridge: %v\n", err)
		return 1
	}
	if *asJSON {
		if records == nil {
			records = []audit.Record{}
		}
		enc := json.NewEncoder(stdout)
		enc.SetEscapeHTML(false)
		if err := enc.Encode(records); err != nil {
			fmt.Fprintf(stderr, "droidbridge: write json: %v\n", err)
			return 1
		}
		return 0
	}
	if len(records) == 0 {
		fmt.Fprintln(stdout, "no audit records found")
		return 0
	}
	tw := tabwriter.NewWriter(stdout, 0, 4, 2, ' ', 0)
	fmt.Fprintln(tw, "TIMESTAMP\tEVENT\tTOOL\tSERIAL\tRESULT\tEXIT\tDURATION_MS\tERROR")
	for _, rec := range records {
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%d\t%d\t%s\n",
			rec.Timestamp, rec.Event, rec.Tool, rec.Serial, rec.Result, rec.ExitCode, rec.DurationMs, rec.Error)
	}
	_ = tw.Flush()
	return 0
}

func cmdLogsVerify(args []string, stdout, stderr io.Writer) int {
	fs := newFlagSet("logs verify", stderr, "droidbridge logs verify [--config <path>] [--dir <dir>]",
		"Verify the SHA-256 hash chain of every audit log file in the directory.")
	configPath := fs.String("config", "", "path to JSON config file")
	dir := fs.String("dir", "", "audit directory (overrides config audit.dir)")
	if code, ok := parseFlags(fs, args); !ok {
		return code
	}
	cfg, err := loadConfig(*configPath)
	if err != nil {
		fmt.Fprintf(stderr, "droidbridge: %v\n", err)
		return 1
	}
	logDir := resolveLogDir(cfg, *dir)
	results, err := audit.VerifyDir(logDir)
	if err != nil {
		fmt.Fprintf(stderr, "droidbridge: %v\n", err)
		return 1
	}
	if len(results) == 0 {
		fmt.Fprintf(stdout, "no audit files found in %s\n", logDir)
		return 0
	}
	failed := false
	okCount := 0
	for _, res := range results {
		if res.OK {
			okCount++
			fmt.Fprintf(stdout, "OK   %s (%d records)\n", res.Name, res.Count)
		} else {
			failed = true
			fmt.Fprintf(stdout, "FAIL %s: %s\n", res.Name, res.Error)
		}
	}
	if failed {
		fmt.Fprintf(stdout, "verification failed: %d of %d files OK\n", okCount, len(results))
		return 1
	}
	fmt.Fprintf(stdout, "verified %d files: all OK\n", len(results))
	return 0
}

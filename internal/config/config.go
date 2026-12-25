// Package config defines the droidbridge-mcp configuration format, validation
// rules, and small helpers for loading security-sensitive values.
package config

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"unicode"
)

// TLSConfig holds optional TLS certificate paths.
type TLSConfig struct {
	CertFile string `json:"certFile"`
	KeyFile  string `json:"keyFile"`
}

// ADBConfig configures the adb binary and local adb server.
type ADBConfig struct {
	Path       string `json:"path"`
	ServerPort int    `json:"serverPort"`
}

// LimitsConfig bounds resource usage for MCP tool calls.
type LimitsConfig struct {
	MaxConcurrent    int   `json:"maxConcurrent"`
	ExecTimeoutSec   int   `json:"execTimeoutSec"`
	MaxOutputBytes   int64 `json:"maxOutputBytes"`
	MaxTransferBytes int64 `json:"maxTransferBytes"`
	MaxRequestBytes  int64 `json:"maxRequestBytes"`
}

// WirelessConfig controls which wireless ADB addresses are allowed.
type WirelessConfig struct {
	AllowCIDRs []string `json:"allowCidrs"`
}

// AuditConfig configures the append-only audit log and captures.
type AuditConfig struct {
	Dir                     string `json:"dir"`
	RetentionDays           int    `json:"retentionDays"`
	SaveScreenshots         bool   `json:"saveScreenshots"`
	ScreenshotRetentionDays int    `json:"screenshotRetentionDays"`
}

// ViewerConfig configures the scrcpy viewer integration.
type ViewerConfig struct {
	ScrcpyPath  string `json:"scrcpyPath"`
	AdminSocket string `json:"adminSocket"`
}

// Config is the complete droidbridge-mcp configuration.
type Config struct {
	Listen             string         `json:"listen"`
	AllowedHosts       []string       `json:"allowedHosts"`
	TokenFile          string         `json:"tokenFile"`
	TLS                TLSConfig      `json:"tls"`
	ADB                ADBConfig      `json:"adb"`
	Limits             LimitsConfig   `json:"limits"`
	Wireless           WirelessConfig `json:"wireless"`
	AllowDestructive   bool           `json:"allowDestructive"`
	DevicePathPrefixes []string       `json:"devicePathPrefixes"`
	Audit              AuditConfig    `json:"audit"`
	Viewer             ViewerConfig   `json:"viewer"`
}

const (
	maxConcurrentLimit    = 256
	maxExecTimeoutSec     = 3600
	maxOutputBytesLimit   = 64 << 20
	maxTransferBytesLimit = 1 << 30
	maxRequestBytesLimit  = 1 << 30
	maxRetentionDays      = 3650
)

var (
	allowedV4Prefixes = []netip.Prefix{
		netip.MustParsePrefix("10.0.0.0/8"),
		netip.MustParsePrefix("172.16.0.0/12"),
		netip.MustParsePrefix("192.168.0.0/16"),
	}
	allowedULA = netip.MustParsePrefix("fc00::/7")
)

// Default returns the safe default configuration.
func Default() Config {
	return Config{
		Listen:       "127.0.0.1:8765",
		AllowedHosts: []string{"127.0.0.1:8765", "localhost:8765"},
		TokenFile:    "/etc/droidbridge/token",
		TLS:          TLSConfig{},
		ADB: ADBConfig{
			Path:       "/usr/bin/adb",
			ServerPort: 5038,
		},
		Limits: LimitsConfig{
			MaxConcurrent:    4,
			ExecTimeoutSec:   60,
			MaxOutputBytes:   1048576,
			MaxTransferBytes: 8388608,
			MaxRequestBytes:  12582912,
		},
		Wireless:           WirelessConfig{AllowCIDRs: []string{}},
		AllowDestructive:   false,
		DevicePathPrefixes: []string{"/sdcard/", "/data/local/tmp/"},
		Audit: AuditConfig{
			Dir:                     "",
			RetentionDays:           90,
			SaveScreenshots:         true,
			ScreenshotRetentionDays: 30,
		},
		Viewer: ViewerConfig{
			ScrcpyPath:  "/usr/bin/scrcpy",
			AdminSocket: "/run/droidbridge/admin.sock",
		},
	}
}

// Load reads a JSON config file, merging its fields on top of Default().
// Unknown JSON fields are rejected. The resulting config is validated.
func Load(path string) (Config, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return Config{}, fmt.Errorf("read config %s: %w", path, err)
	}

	cfg := Default()
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&cfg); err != nil {
		return Config{}, fmt.Errorf("parse config %s: %w", path, err)
	}
	if err := dec.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		if err == nil {
			err = errors.New("multiple JSON values")
		}
		return Config{}, fmt.Errorf("parse config %s: trailing data: %w", path, err)
	}
	if err := cfg.Validate(); err != nil {
		return Config{}, fmt.Errorf("invalid config %s: %w", path, err)
	}
	return cfg, nil
}

// Validate checks the configuration and normalizes fields where appropriate.
func (c *Config) Validate() error {
	if err := validateListen(c.Listen); err != nil {
		return err
	}

	if len(c.AllowedHosts) == 0 {
		return errors.New("allowedHosts must not be empty")
	}
	normalizedHosts := make([]string, 0, len(c.AllowedHosts))
	for _, h := range c.AllowedHosts {
		h = strings.ToLower(strings.TrimSpace(h))
		if h == "" {
			return errors.New("allowedHosts must not contain empty entries")
		}
		for _, r := range h {
			if unicode.IsSpace(r) || unicode.IsControl(r) {
				return fmt.Errorf("allowedHosts entry %q contains whitespace or control characters", h)
			}
		}
		normalizedHosts = append(normalizedHosts, h)
	}
	c.AllowedHosts = normalizedHosts

	if strings.TrimSpace(c.TokenFile) == "" {
		return errors.New("tokenFile must not be empty")
	}

	hasCert := c.TLS.CertFile != ""
	hasKey := c.TLS.KeyFile != ""
	if hasCert != hasKey {
		return errors.New("tls.certFile and tls.keyFile must both be set or both be empty")
	}

	if strings.TrimSpace(c.ADB.Path) == "" {
		return errors.New("adb.path must not be empty")
	}
	if c.ADB.ServerPort < 1 || c.ADB.ServerPort > 65535 {
		return fmt.Errorf("adb.serverPort must be between 1 and 65535, got %d", c.ADB.ServerPort)
	}

	if err := validateLimits(c.Limits); err != nil {
		return err
	}

	for i, raw := range c.Wireless.AllowCIDRs {
		p, err := netip.ParsePrefix(raw)
		if err != nil {
			return fmt.Errorf("wireless.allowCidrs[%d]: invalid CIDR %q: %w", i, raw, err)
		}
		if !IsPrivatePrefix(p) {
			return fmt.Errorf("wireless.allowCidrs[%d]: %q is not strictly within RFC1918 or IPv6 ULA space", i, raw)
		}
		c.Wireless.AllowCIDRs[i] = p.Masked().String()
	}

	for _, prefix := range c.DevicePathPrefixes {
		if prefix == "" {
			return errors.New("devicePathPrefixes must not contain empty entries")
		}
		if !strings.HasPrefix(prefix, "/") || !strings.HasSuffix(prefix, "/") {
			return fmt.Errorf("devicePathPrefixes entry %q must start and end with '/'", prefix)
		}
		if strings.Contains(prefix, "..") {
			return fmt.Errorf("devicePathPrefixes entry %q must not contain '..'", prefix)
		}
		for _, r := range prefix {
			if unicode.IsControl(r) {
				return fmt.Errorf("devicePathPrefixes entry %q contains control characters", prefix)
			}
		}
	}

	if c.Audit.RetentionDays < 1 || c.Audit.RetentionDays > maxRetentionDays {
		return fmt.Errorf("audit.retentionDays must be between 1 and %d, got %d", maxRetentionDays, c.Audit.RetentionDays)
	}
	if c.Audit.ScreenshotRetentionDays < 1 || c.Audit.ScreenshotRetentionDays > maxRetentionDays {
		return fmt.Errorf("audit.screenshotRetentionDays must be between 1 and %d, got %d", maxRetentionDays, c.Audit.ScreenshotRetentionDays)
	}
	if strings.ContainsRune(c.Audit.Dir, '\x00') {
		return errors.New("audit.dir must not contain NUL bytes")
	}

	if strings.TrimSpace(c.Viewer.ScrcpyPath) == "" {
		return errors.New("viewer.scrcpyPath must not be empty")
	}
	if c.Viewer.AdminSocket != "" && (!strings.HasPrefix(c.Viewer.AdminSocket, "/") || strings.Contains(c.Viewer.AdminSocket, "..")) {
		return errors.New("viewer.adminSocket must be empty or an absolute path without '..'")
	}

	return nil
}

func validateListen(listen string) error {
	if strings.TrimSpace(listen) == "" {
		return errors.New("listen must not be empty")
	}
	host, portStr, err := net.SplitHostPort(listen)
	if err != nil {
		return fmt.Errorf("listen %q must be host:port: %w", listen, err)
	}
	if strings.TrimSpace(host) == "" {
		return fmt.Errorf("listen %q must include a host", listen)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 1 || port > 65535 {
		return fmt.Errorf("listen %q has invalid port %q", listen, portStr)
	}
	return nil
}

func validateLimits(l LimitsConfig) error {
	if l.MaxConcurrent < 1 || l.MaxConcurrent > maxConcurrentLimit {
		return fmt.Errorf("limits.maxConcurrent must be between 1 and %d, got %d", maxConcurrentLimit, l.MaxConcurrent)
	}
	if l.ExecTimeoutSec < 1 || l.ExecTimeoutSec > maxExecTimeoutSec {
		return fmt.Errorf("limits.execTimeoutSec must be between 1 and %d, got %d", maxExecTimeoutSec, l.ExecTimeoutSec)
	}
	if l.MaxOutputBytes < 1 || l.MaxOutputBytes > maxOutputBytesLimit {
		return fmt.Errorf("limits.maxOutputBytes must be between 1 and %d, got %d", maxOutputBytesLimit, l.MaxOutputBytes)
	}
	if l.MaxTransferBytes < 1 || l.MaxTransferBytes > maxTransferBytesLimit {
		return fmt.Errorf("limits.maxTransferBytes must be between 1 and %d, got %d", maxTransferBytesLimit, l.MaxTransferBytes)
	}
	if l.MaxRequestBytes < 1 || l.MaxRequestBytes > maxRequestBytesLimit {
		return fmt.Errorf("limits.maxRequestBytes must be between 1 and %d, got %d", maxRequestBytesLimit, l.MaxRequestBytes)
	}
	return nil
}

// IsPrivatePrefix reports whether the entire prefix is contained within
// RFC1918 IPv4 private space or the IPv6 unique local address range fc00::/7.
// Loopback, link-local, CGNAT, multicast, unspecified, public, IPv4-mapped,
// and supernets that overlap public space are all rejected.
func IsPrivatePrefix(p netip.Prefix) bool {
	if !p.IsValid() {
		return false
	}
	bits := p.Bits()
	if bits < 0 {
		return false
	}
	addr := p.Addr()
	if addr.Is4() {
		masked := p.Masked()
		for _, allowed := range allowedV4Prefixes {
			if bits >= allowed.Bits() && allowed.Contains(masked.Addr()) {
				return true
			}
		}
		return false
	}
	if addr.Is6() && !addr.Is4In6() {
		masked := p.Masked()
		return bits >= allowedULA.Bits() && allowedULA.Contains(masked.Addr())
	}
	return false
}

func isPrivateAddr(addr netip.Addr) bool {
	if !addr.IsValid() || addr.Zone() != "" {
		return false
	}
	if addr.Is4() {
		for _, allowed := range allowedV4Prefixes {
			if allowed.Contains(addr) {
				return true
			}
		}
		return false
	}
	if addr.Is6() && !addr.Is4In6() {
		return allowedULA.Contains(addr)
	}
	return false
}

// IsAllowedWirelessAddr parses a literal IP:port address (no hostnames),
// validates the port range, and requires the IP to be in private/ULA space.
func IsAllowedWirelessAddr(addrPort string) (netip.AddrPort, error) {
	ap, err := netip.ParseAddrPort(addrPort)
	if err != nil {
		return netip.AddrPort{}, fmt.Errorf("invalid wireless address %q: must be an IP literal with port: %w", addrPort, err)
	}
	if ap.Port() < 1 {
		return netip.AddrPort{}, fmt.Errorf("invalid wireless address %q: port must be between 1 and 65535", addrPort)
	}
	if ap.Addr().Zone() != "" {
		return netip.AddrPort{}, fmt.Errorf("invalid wireless address %q: zone identifiers are not allowed", addrPort)
	}
	if !isPrivateAddr(ap.Addr()) {
		return netip.AddrPort{}, fmt.Errorf("wireless address %q is not in private/ULA space", addrPort)
	}
	return ap, nil
}

// IsAllowedWirelessAddr checks that addrPort is a private/ULA literal address
// and is contained in one of the configured wireless.allowCidrs prefixes.
func (c Config) IsAllowedWirelessAddr(addrPort string) (netip.AddrPort, error) {
	ap, err := IsAllowedWirelessAddr(addrPort)
	if err != nil {
		return netip.AddrPort{}, err
	}
	for _, raw := range c.Wireless.AllowCIDRs {
		p, err := netip.ParsePrefix(raw)
		if err != nil || !IsPrivatePrefix(p) {
			continue
		}
		if p.Masked().Contains(ap.Addr()) {
			return ap, nil
		}
	}
	return netip.AddrPort{}, fmt.Errorf("wireless address %q is not in wireless.allowCidrs", addrPort)
}

// ValidateToken checks that a bearer token is non-empty, at least 16 bytes
// long, and contains no control characters.
func ValidateToken(token string) error {
	if token == "" || strings.TrimSpace(token) == "" {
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

// LoadToken reads a bearer token from path, trims surrounding whitespace, and
// rejects missing, short, or control-character-containing tokens.
func LoadToken(path string) (string, error) {
	if strings.TrimSpace(path) == "" {
		return "", errors.New("token path must not be empty")
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return "", fmt.Errorf("read token file %s: %w", path, err)
	}
	token := strings.TrimSpace(string(data))
	if err := ValidateToken(token); err != nil {
		return "", err
	}
	return token, nil
}

// CheckTokenPermissions verifies that the token file is not accessible by
// group or others. It is intended to be called at startup to warn operators.
func CheckTokenPermissions(path string) error {
	info, err := os.Stat(path)
	if err != nil {
		return fmt.Errorf("stat token file %s: %w", path, err)
	}
	if info.IsDir() {
		return fmt.Errorf("token file %s is a directory", path)
	}
	if mode := info.Mode().Perm(); mode&0o077 != 0 {
		return fmt.Errorf("token file %s has permissions %04o; tighten to 0600 or 0400", path, mode)
	}
	return nil
}

// ResolveAuditDir returns audit.dir when set, otherwise the XDG state location.
func ResolveAuditDir(cfg Config) string {
	if cfg.Audit.Dir != "" {
		return cfg.Audit.Dir
	}
	if xdg := os.Getenv("XDG_STATE_HOME"); xdg != "" {
		return filepath.Join(xdg, "droidbridge", "logs")
	}
	home, err := os.UserHomeDir()
	if err != nil || home == "" {
		return filepath.Join(".local", "state", "droidbridge", "logs")
	}
	return filepath.Join(home, ".local", "state", "droidbridge", "logs")
}

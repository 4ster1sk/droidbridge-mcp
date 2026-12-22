package config

import (
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func writeTempConfig(t *testing.T, content string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "config.json")
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}
	return path
}

func TestDefault(t *testing.T) {
	cfg := Default()
	if cfg.Listen != "127.0.0.1:8765" {
		t.Fatalf("unexpected listen: %q", cfg.Listen)
	}
	if len(cfg.AllowedHosts) != 2 || cfg.AllowedHosts[0] != "127.0.0.1:8765" || cfg.AllowedHosts[1] != "localhost:8765" {
		t.Fatalf("unexpected allowedHosts: %#v", cfg.AllowedHosts)
	}
	if cfg.TokenFile != "/etc/droidbridge/token" {
		t.Fatalf("unexpected tokenFile: %q", cfg.TokenFile)
	}
	if cfg.ADB.Path != "/usr/bin/adb" || cfg.ADB.ServerPort != 5038 {
		t.Fatalf("unexpected adb: %#v", cfg.ADB)
	}
	if cfg.Limits.MaxConcurrent != 4 || cfg.Limits.ExecTimeoutSec != 60 ||
		cfg.Limits.MaxOutputBytes != 1048576 || cfg.Limits.MaxTransferBytes != 8388608 ||
		cfg.Limits.MaxRequestBytes != 12582912 {
		t.Fatalf("unexpected limits: %#v", cfg.Limits)
	}
	if cfg.AllowDestructive {
		t.Fatal("allowDestructive should default to false")
	}
	if len(cfg.DevicePathPrefixes) != 2 || cfg.DevicePathPrefixes[0] != "/sdcard/" || cfg.DevicePathPrefixes[1] != "/data/local/tmp/" {
		t.Fatalf("unexpected devicePathPrefixes: %#v", cfg.DevicePathPrefixes)
	}
	if cfg.Audit.RetentionDays != 90 || !cfg.Audit.SaveScreenshots || cfg.Audit.ScreenshotRetentionDays != 30 {
		t.Fatalf("unexpected audit: %#v", cfg.Audit)
	}
	if cfg.Viewer.ScrcpyPath != "/usr/bin/scrcpy" || cfg.Viewer.AdminSocket != "/run/droidbridge/admin.sock" {
		t.Fatalf("unexpected viewer: %#v", cfg.Viewer)
	}
	if cfg.Wireless.AllowCIDRs == nil || len(cfg.Wireless.AllowCIDRs) != 0 {
		t.Fatalf("unexpected wireless allowCidrs: %#v", cfg.Wireless.AllowCIDRs)
	}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("default config should validate: %v", err)
	}
}

func TestLoadMergesDefaults(t *testing.T) {
	path := writeTempConfig(t, `{
		"listen": "127.0.0.1:9999",
		"allowedHosts": ["LOCALHOST:9999"],
		"limits": {"maxConcurrent": 8},
		"wireless": {"allowCidrs": ["192.168.1.5/24", "FD00::/8"]}
	}`)
	cfg, err := Load(path)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.Listen != "127.0.0.1:9999" {
		t.Fatalf("listen not applied: %q", cfg.Listen)
	}
	if len(cfg.AllowedHosts) != 1 || cfg.AllowedHosts[0] != "localhost:9999" {
		t.Fatalf("allowedHosts not normalized: %#v", cfg.AllowedHosts)
	}
	if cfg.Limits.MaxConcurrent != 8 {
		t.Fatalf("maxConcurrent not applied: %d", cfg.Limits.MaxConcurrent)
	}
	if cfg.Limits.ExecTimeoutSec != 60 || cfg.Limits.MaxOutputBytes != 1048576 {
		t.Fatalf("default limits not preserved: %#v", cfg.Limits)
	}
	if cfg.TokenFile != "/etc/droidbridge/token" {
		t.Fatalf("tokenFile default not preserved: %q", cfg.TokenFile)
	}
	if cfg.ADB.ServerPort != 5038 || cfg.Viewer.ScrcpyPath != "/usr/bin/scrcpy" {
		t.Fatalf("nested defaults not preserved: %#v %#v", cfg.ADB, cfg.Viewer)
	}
	if len(cfg.Wireless.AllowCIDRs) != 2 || cfg.Wireless.AllowCIDRs[0] != "192.168.1.0/24" || cfg.Wireless.AllowCIDRs[1] != "fd00::/8" {
		t.Fatalf("allowCidrs not normalized: %#v", cfg.Wireless.AllowCIDRs)
	}
}

func TestLoadRejectsUnknownFieldAndTrailingData(t *testing.T) {
	if _, err := Load(writeTempConfig(t, `{"doesNotExist": 1}`)); err == nil {
		t.Fatal("expected unknown field error")
	}
	if _, err := Load(writeTempConfig(t, `{"nested": {"unknown": true}}`)); err == nil {
		t.Fatal("expected unknown nested field error")
	}
	if _, err := Load(writeTempConfig(t, `{"listen":"127.0.0.1:8765"}{"listen":"127.0.0.1:8766"}`)); err == nil {
		t.Fatal("expected trailing data error")
	}
	if _, err := Load(writeTempConfig(t, `not json`)); err == nil {
		t.Fatal("expected parse error")
	}
	if _, err := Load(writeTempConfig(t, ``)); err == nil {
		t.Fatal("expected empty file error")
	}
	if _, err := Load(filepath.Join(t.TempDir(), "missing.json")); err == nil {
		t.Fatal("expected missing file error")
	}
}

func TestLoadValidates(t *testing.T) {
	if _, err := Load(writeTempConfig(t, `{"listen":"bad"}`)); err == nil {
		t.Fatal("expected validation error for invalid listen")
	}
	if _, err := Load(writeTempConfig(t, `{"allowedHosts":[]}`)); err == nil {
		t.Fatal("expected validation error for empty allowedHosts")
	}
	if _, err := Load(writeTempConfig(t, `{"wireless":{"allowCidrs":["10.0.0.0/8","127.0.0.0/8"]}}`)); err == nil {
		t.Fatal("expected validation error for loopback allowCidr")
	}
}

func TestValidateListen(t *testing.T) {
	valid := []string{"127.0.0.1:8765", "localhost:8765", "[::1]:8765", "0.0.0.0:1", "host:65535"}
	for _, listen := range valid {
		cfg := Default()
		cfg.Listen = listen
		if err := cfg.Validate(); err != nil {
			t.Errorf("listen %q should be valid: %v", listen, err)
		}
	}
	invalid := []string{"", "   ", "127.0.0.1", "127.0.0.1:", ":8765", "127.0.0.1:0", "127.0.0.1:65536", "127.0.0.1:abc", "[::1]"}
	for _, listen := range invalid {
		cfg := Default()
		cfg.Listen = listen
		if err := cfg.Validate(); err == nil {
			t.Errorf("listen %q should be invalid", listen)
		}
	}
}

func TestValidateAllowedHosts(t *testing.T) {
	cfg := Default()
	cfg.AllowedHosts = []string{" Example.COM:8765 ", "LOCALHOST:8765"}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("Validate: %v", err)
	}
	if cfg.AllowedHosts[0] != "example.com:8765" || cfg.AllowedHosts[1] != "localhost:8765" {
		t.Fatalf("hosts not normalized: %#v", cfg.AllowedHosts)
	}

	for _, hosts := range [][]string{nil, {}, {""}, {"   "}, {"a b"}, {"a\nb"}} {
		cfg := Default()
		cfg.AllowedHosts = hosts
		if err := cfg.Validate(); err == nil {
			t.Errorf("allowedHosts %#v should be rejected", hosts)
		}
	}
}

func TestValidateTLSAndTokenFile(t *testing.T) {
	cfg := Default()
	cfg.TLS.CertFile = "/cert.pem"
	if err := cfg.Validate(); err == nil {
		t.Fatal("cert without key should be rejected")
	}
	cfg = Default()
	cfg.TLS.KeyFile = "/key.pem"
	if err := cfg.Validate(); err == nil {
		t.Fatal("key without cert should be rejected")
	}
	cfg = Default()
	cfg.TLS.CertFile = "/cert.pem"
	cfg.TLS.KeyFile = "/key.pem"
	if err := cfg.Validate(); err != nil {
		t.Fatalf("matching cert/key should validate: %v", err)
	}

	for _, tokenFile := range []string{"", "   "} {
		cfg := Default()
		cfg.TokenFile = tokenFile
		if err := cfg.Validate(); err == nil {
			t.Errorf("tokenFile %q should be rejected", tokenFile)
		}
	}
}

func TestLoadToken(t *testing.T) {
	dir := t.TempDir()
	validPath := filepath.Join(dir, "valid")
	if err := os.WriteFile(validPath, []byte("0123456789abcdef\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	tok, err := LoadToken(validPath)
	if err != nil {
		t.Fatalf("LoadToken valid: %v", err)
	}
	if tok != "0123456789abcdef" {
		t.Fatalf("unexpected token: %q", tok)
	}

	cases := map[string]string{
		"short":       "0123456789abcde",
		"empty":       "",
		"whitespace":  "   \n\t",
		"newline":     "0123456789abc\ndef",
		"control":     "0123456789abc\x01def",
		"only16short": "0123456789abcde\n",
	}
	for name, content := range cases {
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := LoadToken(path); err == nil {
			t.Errorf("case %q should be rejected", name)
		}
	}
	if _, err := LoadToken(""); err == nil {
		t.Fatal("empty path should be rejected")
	}
	if _, err := LoadToken(filepath.Join(dir, "missing")); err == nil {
		t.Fatal("missing file should be rejected")
	}
}

func TestCheckTokenPermissions(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "token")
	if err := os.WriteFile(path, []byte("0123456789abcdef"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := CheckTokenPermissions(path); err != nil {
		t.Fatalf("0600 should pass: %v", err)
	}
	if err := os.Chmod(path, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := CheckTokenPermissions(path); err == nil {
		t.Fatal("0644 should be rejected")
	}
	if err := CheckTokenPermissions(dir); err == nil {
		t.Fatal("directory should be rejected")
	}
	if err := CheckTokenPermissions(filepath.Join(dir, "missing")); err == nil {
		t.Fatal("missing file should be rejected")
	}
}

func TestValidateADBAndLimits(t *testing.T) {
	cfg := Default()
	cfg.ADB.Path = ""
	if err := cfg.Validate(); err == nil {
		t.Fatal("empty adb.path should be rejected")
	}
	for _, port := range []int{-1, 0, 65536} {
		cfg := Default()
		cfg.ADB.ServerPort = port
		if err := cfg.Validate(); err == nil {
			t.Errorf("adb.serverPort %d should be rejected", port)
		}
	}
	for _, port := range []int{1, 65535} {
		cfg := Default()
		cfg.ADB.ServerPort = port
		if err := cfg.Validate(); err != nil {
			t.Errorf("adb.serverPort %d should be accepted: %v", port, err)
		}
	}

	mutations := []struct {
		name string
		fn   func(*Config)
	}{
		{"maxConcurrent zero", func(c *Config) { c.Limits.MaxConcurrent = 0 }},
		{"maxConcurrent negative", func(c *Config) { c.Limits.MaxConcurrent = -1 }},
		{"maxConcurrent huge", func(c *Config) { c.Limits.MaxConcurrent = maxConcurrentLimit + 1 }},
		{"execTimeout zero", func(c *Config) { c.Limits.ExecTimeoutSec = 0 }},
		{"execTimeout huge", func(c *Config) { c.Limits.ExecTimeoutSec = maxExecTimeoutSec + 1 }},
		{"maxOutput zero", func(c *Config) { c.Limits.MaxOutputBytes = 0 }},
		{"maxOutput huge", func(c *Config) { c.Limits.MaxOutputBytes = maxOutputBytesLimit + 1 }},
		{"maxTransfer zero", func(c *Config) { c.Limits.MaxTransferBytes = 0 }},
		{"maxTransfer huge", func(c *Config) { c.Limits.MaxTransferBytes = maxTransferBytesLimit + 1 }},
		{"maxRequest zero", func(c *Config) { c.Limits.MaxRequestBytes = 0 }},
		{"maxRequest huge", func(c *Config) { c.Limits.MaxRequestBytes = maxRequestBytesLimit + 1 }},
	}
	for _, tc := range mutations {
		cfg := Default()
		tc.fn(&cfg)
		if err := cfg.Validate(); err == nil {
			t.Errorf("%s should be rejected", tc.name)
		}
	}
}

func TestValidateDevicePathPrefixes(t *testing.T) {
	cfg := Default()
	cfg.DevicePathPrefixes = []string{"/sdcard/", "/data/local/tmp/", "/system/"}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("valid prefixes rejected: %v", err)
	}
	invalid := []string{"", "sdcard/", "/sdcard", "/sdcard/../etc/", "/a/../b/", "/bad\n/", "relative/"}
	for _, prefix := range invalid {
		cfg := Default()
		cfg.DevicePathPrefixes = []string{prefix}
		if err := cfg.Validate(); err == nil {
			t.Errorf("devicePathPrefixes %q should be rejected", prefix)
		}
	}
}

func TestValidateAuditAndViewer(t *testing.T) {
	cfg := Default()
	cfg.Audit.RetentionDays = 0
	if err := cfg.Validate(); err == nil {
		t.Fatal("retentionDays 0 should be rejected")
	}
	cfg = Default()
	cfg.Audit.RetentionDays = maxRetentionDays + 1
	if err := cfg.Validate(); err == nil {
		t.Fatal("retentionDays too large should be rejected")
	}
	cfg = Default()
	cfg.Audit.ScreenshotRetentionDays = 0
	if err := cfg.Validate(); err == nil {
		t.Fatal("screenshotRetentionDays 0 should be rejected")
	}
	cfg = Default()
	cfg.Audit.ScreenshotRetentionDays = maxRetentionDays + 1
	if err := cfg.Validate(); err == nil {
		t.Fatal("screenshotRetentionDays too large should be rejected")
	}
	cfg = Default()
	cfg.Audit.Dir = "/tmp/bad\x00dir"
	if err := cfg.Validate(); err == nil {
		t.Fatal("NUL in audit.dir should be rejected")
	}
	cfg = Default()
	cfg.Viewer.ScrcpyPath = ""
	if err := cfg.Validate(); err == nil {
		t.Fatal("empty scrcpyPath should be rejected")
	}
	for _, socket := range []string{"", "relative.sock", "/run/../admin.sock"} {
		cfg := Default()
		cfg.Viewer.AdminSocket = socket
		if err := cfg.Validate(); err == nil {
			t.Errorf("adminSocket %q should be rejected", socket)
		}
	}
}

func TestResolveAuditDir(t *testing.T) {
	cfg := Default()
	cfg.Audit.Dir = "/custom/audit"
	t.Setenv("XDG_STATE_HOME", "/xdg")
	if got := ResolveAuditDir(cfg); got != "/custom/audit" {
		t.Fatalf("explicit audit dir not used: %q", got)
	}

	cfg.Audit.Dir = ""
	if got := ResolveAuditDir(cfg); got != filepath.Join("/xdg", "droidbridge", "logs") {
		t.Fatalf("XDG dir not used: %q", got)
	}

	t.Setenv("XDG_STATE_HOME", "")
	home := t.TempDir()
	t.Setenv("HOME", home)
	want := filepath.Join(home, ".local", "state", "droidbridge", "logs")
	if got := ResolveAuditDir(cfg); got != want {
		t.Fatalf("HOME fallback: got %q want %q", got, want)
	}
}

func TestIsPrivatePrefix(t *testing.T) {
	cases := []struct {
		cidr string
		want bool
	}{
		{"10.0.0.0/8", true},
		{"10.12.34.0/24", true},
		{"10.255.255.255/32", true},
		{"172.16.0.0/12", true},
		{"172.16.0.0/16", true},
		{"172.31.255.0/24", true},
		{"192.168.0.0/16", true},
		{"192.168.1.5/24", true},
		{"192.168.255.255/32", true},
		{"172.15.0.0/16", false},
		{"172.32.0.0/16", false},
		{"11.0.0.0/8", false},
		{"9.0.0.0/8", false},
		{"127.0.0.0/8", false},
		{"127.0.0.1/32", false},
		{"169.254.0.0/16", false},
		{"169.254.1.1/32", false},
		{"100.64.0.0/10", false},
		{"0.0.0.0/0", false},
		{"0.0.0.0/8", false},
		{"224.0.0.0/4", false},
		{"239.255.255.0/24", false},
		{"8.8.8.0/24", false},
		{"192.168.0.0/15", false},
		{"172.16.0.0/11", false},
		{"10.0.0.0/7", false},
		{"192.0.0.0/2", false},
		{"fc00::/7", true},
		{"fc00::/8", true},
		{"fd00::/8", true},
		{"fd12:3456:789a::/48", true},
		{"fe80::/10", false},
		{"::1/128", false},
		{"::/0", false},
		{"2001:db8::/32", false},
		{"fc00::/6", false},
		{"::ffff:192.168.1.0/120", false},
		{"::ffff:10.0.0.0/104", false},
		{"ff00::/8", false},
	}
	for _, tc := range cases {
		p := netip.MustParsePrefix(tc.cidr)
		if got := IsPrivatePrefix(p); got != tc.want {
			t.Errorf("IsPrivatePrefix(%s) = %v, want %v", tc.cidr, got, tc.want)
		}
	}
	if IsPrivatePrefix(netip.Prefix{}) {
		t.Error("zero prefix should be rejected")
	}
}

func TestValidateWirelessAllowCIDRs(t *testing.T) {
	cfg := Default()
	cfg.Wireless.AllowCIDRs = []string{"10.1.0.0/16", "172.20.0.0/16", "192.168.10.0/24", "fd00:1234::/32"}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("valid CIDRs rejected: %v", err)
	}

	invalid := []string{
		"not-a-cidr", "192.168.1.1", "127.0.0.0/8", "127.0.0.1/32",
		"169.254.0.0/16", "100.64.0.0/10", "0.0.0.0/0", "::/0",
		"8.8.8.0/24", "192.168.0.0/15", "172.16.0.0/11", "10.0.0.0/7",
		"::1/128", "fe80::/10", "2001:db8::/32", "::ffff:192.168.0.0/112",
		"224.0.0.0/4", "ff00::/8",
	}
	for _, cidr := range invalid {
		cfg := Default()
		cfg.Wireless.AllowCIDRs = []string{cidr}
		if err := cfg.Validate(); err == nil {
			t.Errorf("wireless.allowCidrs %q should be rejected", cidr)
		}
	}
}

func TestIsAllowedWirelessAddr(t *testing.T) {
	valid := []string{
		"192.168.1.10:5555",
		"10.0.0.5:37000",
		"172.20.1.2:1",
		"192.168.1.10:65535",
		"[fd00::1]:5555",
		"[fc00::1234]:4242",
	}
	for _, addr := range valid {
		if _, err := IsAllowedWirelessAddr(addr); err != nil {
			t.Errorf("IsAllowedWirelessAddr(%q) should succeed: %v", addr, err)
		}
	}

	invalid := []string{
		"phone.local:5555",
		"localhost:5555",
		"192.168.1.10",
		"192.168.1.10:0",
		"192.168.1.10:65536",
		"127.0.0.1:5555",
		"169.254.1.1:5555",
		"100.64.0.1:5555",
		"8.8.8.8:5555",
		"0.0.0.0:5555",
		"224.0.0.1:5555",
		"[::1]:5555",
		"[fe80::1]:5555",
		"[2001:db8::1]:5555",
		"[::ffff:192.168.1.1]:5555",
		"[fe80::1%eth0]:5555",
		" 192.168.1.1:5555",
		"",
	}
	for _, addr := range invalid {
		if _, err := IsAllowedWirelessAddr(addr); err == nil {
			t.Errorf("IsAllowedWirelessAddr(%q) should fail", addr)
		}
	}
}

func TestConfigIsAllowedWirelessAddr(t *testing.T) {
	cfg := Default()
	cfg.Wireless.AllowCIDRs = []string{"192.168.1.0/24", "fd00:1234::/32"}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("Validate: %v", err)
	}
	for _, addr := range []string{"192.168.1.20:5555", "[fd00:1234::5]:5555"} {
		if _, err := cfg.IsAllowedWirelessAddr(addr); err != nil {
			t.Errorf("%q should be allowed: %v", addr, err)
		}
	}
	for _, addr := range []string{"192.168.2.20:5555", "10.0.0.5:5555", "8.8.8.8:5555", "[fd01::5]:5555"} {
		if _, err := cfg.IsAllowedWirelessAddr(addr); err == nil {
			t.Errorf("%q should not be allowed", addr)
		}
	}
	empty := Default()
	if _, err := empty.IsAllowedWirelessAddr("192.168.1.20:5555"); err == nil {
		t.Error("empty allowCidrs should reject all addresses")
	}
}

func TestValidateErrorsMentionField(t *testing.T) {
	cfg := Default()
	cfg.Limits.MaxConcurrent = 0
	err := cfg.Validate()
	if err == nil || !strings.Contains(err.Error(), "maxConcurrent") {
		t.Fatalf("expected error mentioning maxConcurrent, got %v", err)
	}
}

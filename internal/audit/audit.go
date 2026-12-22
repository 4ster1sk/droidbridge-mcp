// Package audit implements the append-only, hash-chained JSONL audit log,
// secret redaction, screenshot capture storage, verification, and querying.
package audit

import (
	"bufio"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"git.tomadoi.com/4sterisk/droidbridge-mcp/internal/config"
)

const (
	maxStdoutPreviewBytes = 4096
	maxStderrBytes        = 2048
	dateLayout            = "2006-01-02"
	auditFilePrefix       = "audit-"
	auditFileSuffix       = ".jsonl"
	redactedValue         = "[REDACTED]"
)

// ClientInfo identifies the MCP client that triggered an event.
type ClientInfo struct {
	Name    string `json:"name"`
	Version string `json:"version"`
}

// Record is one line in the daily audit JSONL file.
type Record struct {
	Timestamp        string         `json:"ts"`
	Seq              uint64         `json:"seq"`
	Prev             string         `json:"prev"`
	Event            string         `json:"event"`
	MCPSession       string         `json:"mcpSession,omitempty"`
	Remote           string         `json:"remote,omitempty"`
	ClientInfo       ClientInfo     `json:"clientInfo"`
	Tool             string         `json:"tool,omitempty"`
	Serial           string         `json:"serial,omitempty"`
	Args             map[string]any `json:"args,omitempty"`
	ADBArgs          []string       `json:"adbArgs,omitempty"`
	Result           string         `json:"result,omitempty"`
	ExitCode         int            `json:"exitCode"`
	DurationMs       int64          `json:"durationMs"`
	StdoutBytes      int            `json:"stdoutBytes"`
	StdoutPreview    string         `json:"stdoutPreview,omitempty"`
	Stderr           string         `json:"stderr,omitempty"`
	ScreenshotSHA256 string         `json:"screenshotSha256,omitempty"`
	Error            string         `json:"error,omitempty"`
	Extra            map[string]any `json:"extra,omitempty"`
}

// Options configures a Logger independently of the main config type.
type Options struct {
	RetentionDays           int
	ScreenshotRetentionDays int
	SaveScreenshots         bool
	// Now overrides the clock; it is primarily useful in tests.
	Now func() time.Time
}

// OptionsFromConfig builds Logger options from a Config.
func OptionsFromConfig(cfg config.Config) Options {
	return Options{
		RetentionDays:           cfg.Audit.RetentionDays,
		ScreenshotRetentionDays: cfg.Audit.ScreenshotRetentionDays,
		SaveScreenshots:         cfg.Audit.SaveScreenshots,
	}
}

// Logger appends records to daily JSONL files with a SHA-256 hash chain.
type Logger struct {
	mu     sync.Mutex
	dir    string
	opts   Options
	file   *os.File
	date   string
	seq    uint64
	prev   string
	closed bool
}

// NewLogger opens (creating if needed) the audit log for the current day.
func NewLogger(dir string, cfg config.Config) (*Logger, error) {
	return NewLoggerWithOptions(dir, OptionsFromConfig(cfg))
}

// NewLoggerWithOptions opens a Logger with explicit options.
func NewLoggerWithOptions(dir string, opts Options) (*Logger, error) {
	if strings.TrimSpace(dir) == "" {
		return nil, errors.New("audit dir must not be empty")
	}
	if opts.RetentionDays <= 0 {
		opts.RetentionDays = 90
	}
	if opts.ScreenshotRetentionDays <= 0 {
		opts.ScreenshotRetentionDays = 30
	}
	if opts.Now == nil {
		opts.Now = time.Now
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, fmt.Errorf("create audit dir %s: %w", dir, err)
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		return nil, fmt.Errorf("set audit dir permissions %s: %w", dir, err)
	}

	l := &Logger{dir: dir, opts: opts}
	date := opts.Now().UTC().Format(dateLayout)
	if err := l.openDayLocked(date); err != nil {
		return nil, err
	}
	return l, nil
}

// NewFromConfig opens the logger in config.ResolveAuditDir(cfg).
func NewFromConfig(cfg config.Config) (*Logger, error) {
	return NewLogger(config.ResolveAuditDir(cfg), cfg)
}

// New is an alias for NewLogger.
func New(dir string, cfg config.Config) (*Logger, error) {
	return NewLogger(dir, cfg)
}

// Close closes the current daily audit file.
func (l *Logger) Close() error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.closed {
		return nil
	}
	l.closed = true
	if l.file != nil {
		err := l.file.Close()
		l.file = nil
		return err
	}
	return nil
}

// Log appends a record, applying redaction and truncation first. Sequence
// numbers and the previous-line hash are assigned by the logger.
func (l *Logger) Log(rec Record) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.logLocked(rec)
}

// Append is an alias for Log.
func (l *Logger) Append(rec Record) error { return l.Log(rec) }

// Write is an alias for Log.
func (l *Logger) Write(rec Record) error { return l.Log(rec) }

func (l *Logger) logLocked(rec Record) error {
	if l.closed {
		return errors.New("audit logger is closed")
	}
	now := l.opts.Now()
	date := now.UTC().Format(dateLayout)
	if l.file == nil || date != l.date {
		if err := l.openDayLocked(date); err != nil {
			return err
		}
	}

	if rec.Timestamp == "" {
		rec.Timestamp = now.UTC().Format(time.RFC3339Nano)
	}
	rec.Seq = l.seq + 1
	rec.Prev = l.prev

	if rec.Args != nil {
		rec.Args = RedactArgs(rec.Tool, rec.Args)
	}
	if rec.ADBArgs != nil {
		rec.ADBArgs = RedactAdbArgs(rec.ADBArgs)
	}
	if rec.Extra != nil {
		rec.Extra = RedactArgs("", rec.Extra)
	}
	rec.StdoutPreview = truncateUTF8(redactBearer(rec.StdoutPreview), maxStdoutPreviewBytes)
	rec.Stderr = truncateUTF8(redactBearer(rec.Stderr), maxStderrBytes)
	rec.Error = redactBearer(rec.Error)

	raw, err := json.Marshal(rec)
	if err != nil {
		return fmt.Errorf("marshal audit record: %w", err)
	}
	line := make([]byte, 0, len(raw)+1)
	line = append(line, raw...)
	line = append(line, '\n')
	n, err := l.file.Write(line)
	if err != nil {
		return fmt.Errorf("write audit record: %w", err)
	}
	if n != len(line) {
		return fmt.Errorf("write audit record: %w", io.ErrShortWrite)
	}
	sum := sha256.Sum256(raw)
	l.seq = rec.Seq
	l.prev = hex.EncodeToString(sum[:])
	return nil
}

func (l *Logger) openDayLocked(date string) error {
	path := filepath.Join(l.dir, auditFilePrefix+date+auditFileSuffix)
	f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR|os.O_APPEND, 0o600)
	if err != nil {
		return fmt.Errorf("open audit file %s: %w", path, err)
	}
	if err := f.Chmod(0o600); err != nil {
		_ = f.Close()
		return fmt.Errorf("set audit file permissions %s: %w", path, err)
	}
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		_ = f.Close()
		return fmt.Errorf("seek audit file %s: %w", path, err)
	}
	_, lastSeq, lastHash, hasData, endsNewline, err := scanChain(bufio.NewReader(f))
	if err != nil {
		_ = f.Close()
		return fmt.Errorf("load audit file %s: %w", path, err)
	}
	if hasData && !endsNewline {
		if _, err := f.Write([]byte("\n")); err != nil {
			_ = f.Close()
			return fmt.Errorf("repair trailing newline in %s: %w", path, err)
		}
	}
	if l.file != nil {
		_ = l.file.Close()
	}
	l.file = f
	l.date = date
	l.seq = lastSeq
	l.prev = lastHash
	return nil
}

// Prune deletes audit files older than RetentionDays and capture files older
// than ScreenshotRetentionDays relative to now.
func (l *Logger) Prune(now time.Time) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.pruneLocked(now)
}

func (l *Logger) pruneLocked(now time.Time) error {
	var errs []error
	auditCutoff := now.UTC().AddDate(0, 0, -l.opts.RetentionDays)

	entries, err := os.ReadDir(l.dir)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("read audit dir: %w", err)
	}
	if err == nil {
		currentName := ""
		if l.date != "" {
			currentName = auditFilePrefix + l.date + auditFileSuffix
		}
		for _, entry := range entries {
			if entry.IsDir() {
				continue
			}
			name := entry.Name()
			fileDate, ok := parseAuditFileName(name)
			if !ok {
				continue
			}
			if name == currentName || !fileDate.Before(auditCutoff) {
				continue
			}
			if err := os.Remove(filepath.Join(l.dir, name)); err != nil && !errors.Is(err, os.ErrNotExist) {
				errs = append(errs, fmt.Errorf("remove audit file %s: %w", name, err))
			}
		}
	}

	capturesDir := filepath.Join(l.dir, "captures")
	captureEntries, err := os.ReadDir(capturesDir)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		errs = append(errs, fmt.Errorf("read captures dir: %w", err))
	} else if err == nil {
		captureCutoff := now.Add(-time.Duration(l.opts.ScreenshotRetentionDays) * 24 * time.Hour)
		for _, entry := range captureEntries {
			if entry.IsDir() {
				continue
			}
			info, err := entry.Info()
			if err != nil {
				if !errors.Is(err, os.ErrNotExist) {
					errs = append(errs, fmt.Errorf("stat capture %s: %w", entry.Name(), err))
				}
				continue
			}
			if info.ModTime().Before(captureCutoff) {
				if err := os.Remove(filepath.Join(capturesDir, entry.Name())); err != nil && !errors.Is(err, os.ErrNotExist) {
					errs = append(errs, fmt.Errorf("remove capture %s: %w", entry.Name(), err))
				}
			}
		}
	}
	return errors.Join(errs...)
}

func parseAuditFileName(name string) (time.Time, bool) {
	if !strings.HasPrefix(name, auditFilePrefix) || !strings.HasSuffix(name, auditFileSuffix) {
		return time.Time{}, false
	}
	dateStr := strings.TrimSuffix(strings.TrimPrefix(name, auditFilePrefix), auditFileSuffix)
	t, err := time.ParseInLocation(dateLayout, dateStr, time.UTC)
	if err != nil {
		return time.Time{}, false
	}
	return t, true
}

// SaveScreenshot computes the SHA-256 of data and, when configured, stores it
// atomically under <auditDir>/captures/<sha256>.<ext>. Existing captures are
// not rewritten.
func (l *Logger) SaveScreenshot(data []byte, ext string) (string, error) {
	l.mu.Lock()
	defer l.mu.Unlock()

	sum := sha256.Sum256(data)
	hash := hex.EncodeToString(sum[:])
	if !l.opts.SaveScreenshots {
		return hash, nil
	}
	ext = strings.TrimPrefix(strings.TrimSpace(ext), ".")
	ext = strings.ToLower(ext)
	if ext == "" || len(ext) > 16 {
		return "", fmt.Errorf("invalid screenshot extension %q", ext)
	}
	for _, r := range ext {
		if !(r >= 'a' && r <= 'z') && !(r >= '0' && r <= '9') {
			return "", fmt.Errorf("invalid screenshot extension %q", ext)
		}
	}

	capturesDir := filepath.Join(l.dir, "captures")
	if err := os.MkdirAll(capturesDir, 0o700); err != nil {
		return "", fmt.Errorf("create captures dir: %w", err)
	}
	if err := os.Chmod(capturesDir, 0o700); err != nil {
		return "", fmt.Errorf("set captures dir permissions: %w", err)
	}
	finalPath := filepath.Join(capturesDir, hash+"."+ext)
	if _, err := os.Stat(finalPath); err == nil {
		return hash, nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return "", fmt.Errorf("stat capture %s: %w", finalPath, err)
	}

	tmp, err := os.CreateTemp(capturesDir, ".capture-*.tmp")
	if err != nil {
		return "", fmt.Errorf("create capture temp file: %w", err)
	}
	tmpName := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpName)
		}
	}()
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return "", fmt.Errorf("set capture permissions: %w", err)
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return "", fmt.Errorf("write capture: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return "", fmt.Errorf("close capture: %w", err)
	}
	if err := os.Rename(tmpName, finalPath); err != nil {
		return "", fmt.Errorf("commit capture: %w", err)
	}
	cleanup = false
	return hash, nil
}

// FileVerifyResult reports the verification outcome for one audit file.
type FileVerifyResult struct {
	Path  string `json:"path"`
	File  string `json:"file"`
	Name  string `json:"name"`
	Count int    `json:"count"`
	OK    bool   `json:"ok"`
	Err   error  `json:"-"`
	Error string `json:"error,omitempty"`
}

// VerifyFile validates JSON syntax, monotonic sequence numbers, and the
// SHA-256 prev hash chain of one audit file.
func VerifyFile(path string) (int, error) {
	f, err := os.Open(path)
	if err != nil {
		return 0, fmt.Errorf("open audit file %s: %w", path, err)
	}
	defer f.Close()
	count, _, _, _, _, err := scanChain(bufio.NewReader(f))
	if err != nil {
		return count, fmt.Errorf("%s: %w", path, err)
	}
	return count, nil
}

// VerifyDir verifies every audit-*.jsonl file in dir, sorted by name. Errors
// per file are reported in the results; the returned error is only for
// directory read failures.
func VerifyDir(dir string) ([]FileVerifyResult, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, fmt.Errorf("read audit dir %s: %w", dir, err)
	}
	names := make([]string, 0, len(entries))
	for _, entry := range entries {
		if entry.IsDir() {
			continue
		}
		name := entry.Name()
		if strings.HasPrefix(name, auditFilePrefix) && strings.HasSuffix(name, auditFileSuffix) {
			names = append(names, name)
		}
	}
	sort.Strings(names)

	results := make([]FileVerifyResult, 0, len(names))
	for _, name := range names {
		path := filepath.Join(dir, name)
		count, err := VerifyFile(path)
		res := FileVerifyResult{Path: path, File: name, Name: name, Count: count, OK: err == nil, Err: err}
		if err != nil {
			res.Error = err.Error()
		}
		results = append(results, res)
	}
	return results, nil
}

// QueryOptions filters audit records for the logs command.
type QueryOptions struct {
	Since  time.Time
	Tool   string
	Serial string
	Event  string
	Limit  int
}

// Query reads audit-*.jsonl files in chronological filename order and returns
// matching records up to Limit (zero means unlimited).
func Query(dir string, opts QueryOptions) ([]Record, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, fmt.Errorf("read audit dir %s: %w", dir, err)
	}
	names := make([]string, 0, len(entries))
	for _, entry := range entries {
		if entry.IsDir() {
			continue
		}
		name := entry.Name()
		if strings.HasPrefix(name, auditFilePrefix) && strings.HasSuffix(name, auditFileSuffix) {
			names = append(names, name)
		}
	}
	sort.Strings(names)

	var out []Record
	for _, name := range names {
		path := filepath.Join(dir, name)
		f, err := os.Open(path)
		if err != nil {
			return nil, fmt.Errorf("open audit file %s: %w", path, err)
		}
		r := bufio.NewReader(f)
		lineNo := 0
		for {
			line, readErr := r.ReadBytes('\n')
			if len(line) == 0 && errors.Is(readErr, io.EOF) {
				break
			}
			if readErr != nil && !errors.Is(readErr, io.EOF) {
				_ = f.Close()
				return nil, fmt.Errorf("read audit file %s: %w", path, readErr)
			}
			lineNo++
			line = bytesTrimSuffixNewline(line)
			if len(line) == 0 {
				if errors.Is(readErr, io.EOF) {
					break
				}
				_ = f.Close()
				return nil, fmt.Errorf("%s:%d: empty log line", path, lineNo)
			}
			var rec Record
			if err := json.Unmarshal(line, &rec); err != nil {
				_ = f.Close()
				return nil, fmt.Errorf("%s:%d: decode audit record: %w", path, lineNo, err)
			}
			if !matchesQuery(rec, opts) {
				if errors.Is(readErr, io.EOF) {
					break
				}
				continue
			}
			out = append(out, rec)
			if opts.Limit > 0 && len(out) >= opts.Limit {
				_ = f.Close()
				return out, nil
			}
			if errors.Is(readErr, io.EOF) {
				break
			}
		}
		_ = f.Close()
	}
	return out, nil
}

func matchesQuery(rec Record, opts QueryOptions) bool {
	if !opts.Since.IsZero() {
		ts, err := time.Parse(time.RFC3339Nano, rec.Timestamp)
		if err != nil || ts.Before(opts.Since) {
			return false
		}
	}
	if opts.Tool != "" && rec.Tool != opts.Tool {
		return false
	}
	if opts.Serial != "" && rec.Serial != opts.Serial {
		return false
	}
	if opts.Event != "" && rec.Event != opts.Event {
		return false
	}
	return true
}

func bytesTrimSuffixNewline(b []byte) []byte {
	if len(b) > 0 && b[len(b)-1] == '\n' {
		return b[:len(b)-1]
	}
	return b
}

// scanChain reads JSONL records from r, verifying JSON validity, sequence
// order, and the prev hash chain. It returns the last record's sequence and
// raw-line SHA-256 hash so callers can continue appending.
func scanChain(r io.Reader) (count int, lastSeq uint64, lastHash string, hasData bool, endsNewline bool, err error) {
	br := bufio.NewReader(r)
	var expectedPrev string
	lineNo := 0
	for {
		line, readErr := br.ReadBytes('\n')
		if len(line) == 0 {
			if readErr == nil {
				continue
			}
			if errors.Is(readErr, io.EOF) {
				break
			}
			return count, lastSeq, lastHash, hasData, endsNewline, readErr
		}
		lineNo++
		hadNewline := line[len(line)-1] == '\n'
		raw := line
		if hadNewline {
			raw = line[:len(line)-1]
		}
		if len(raw) == 0 {
			return count, lastSeq, lastHash, hasData, endsNewline, fmt.Errorf("line %d: empty line", lineNo)
		}
		var rec Record
		if jerr := json.Unmarshal(raw, &rec); jerr != nil {
			return count, lastSeq, lastHash, hasData, endsNewline, fmt.Errorf("line %d: invalid JSON: %w", lineNo, jerr)
		}
		expectedSeq := uint64(count + 1)
		if rec.Seq != expectedSeq {
			return count, lastSeq, lastHash, hasData, endsNewline, fmt.Errorf("line %d: sequence mismatch: got %d, want %d", lineNo, rec.Seq, expectedSeq)
		}
		if rec.Prev != expectedPrev {
			return count, lastSeq, lastHash, hasData, endsNewline, fmt.Errorf("line %d: prev hash mismatch at seq %d", lineNo, rec.Seq)
		}
		sum := sha256.Sum256(raw)
		lastHash = hex.EncodeToString(sum[:])
		lastSeq = rec.Seq
		expectedPrev = lastHash
		hasData = true
		endsNewline = hadNewline
		count++
		if readErr != nil {
			if errors.Is(readErr, io.EOF) {
				break
			}
			return count, lastSeq, lastHash, hasData, endsNewline, readErr
		}
	}
	return count, lastSeq, lastHash, hasData, endsNewline, nil
}

// RedactArgs returns a deep-redacted copy of tool arguments. Pairing codes,
// passwords, tokens, and authorization values are masked; raw base64 payloads
// are replaced by a sha256/bytes summary; Bearer tokens are scrubbed from all
// strings.
func RedactArgs(tool string, args map[string]any) map[string]any {
	if args == nil {
		return nil
	}
	out := redactMap(args)
	if strings.EqualFold(tool, "pair") {
		for _, key := range []string{"args", "argv", "positional"} {
			if v, ok := out[key]; ok {
				switch s := v.(type) {
				case []any:
					if len(s) >= 3 {
						s = append([]any(nil), s...)
						s[2] = redactedValue
						out[key] = s
					}
				case []string:
					if len(s) >= 3 {
						cp := append([]string(nil), s...)
						cp[2] = redactedValue
						out[key] = cp
					}
				}
			}
		}
	}
	return out
}

var bearerPattern = regexp.MustCompile(`(?i)\b(bearer\s+)([^\s"',;]+)`)

func redactBearer(s string) string {
	if s == "" || !strings.Contains(strings.ToLower(s), "bearer") {
		return s
	}
	return bearerPattern.ReplaceAllString(s, "${1}"+redactedValue)
}

func normalizeKey(key string) string {
	key = strings.ToLower(key)
	replacer := strings.NewReplacer("_", "", "-", "", " ", "")
	return replacer.Replace(key)
}

func isSecretKey(norm string) bool {
	switch norm {
	case "code", "pairingcode", "paircode", "password", "passwd", "token", "accesstoken", "authorization", "secret", "clientsecret":
		return true
	}
	return false
}

func isBase64Key(norm string) bool {
	return norm == "database64" || norm == "apkbase64" || strings.HasSuffix(norm, "base64")
}

func redactMap(m map[string]any) map[string]any {
	if m == nil {
		return nil
	}
	out := make(map[string]any, len(m))
	for k, v := range m {
		norm := normalizeKey(k)
		if isSecretKey(norm) {
			out[k] = redactedValue
			continue
		}
		if isBase64Key(norm) {
			switch s := v.(type) {
			case string:
				out[k] = summarizeBase64(s)
			case []byte:
				out[k] = summarizeBytes(s)
			default:
				out[k] = redactValue(v)
			}
			continue
		}
		out[k] = redactValue(v)
	}
	return out
}

func redactValue(v any) any {
	switch x := v.(type) {
	case map[string]any:
		return redactMap(x)
	case []any:
		cp := make([]any, len(x))
		for i, item := range x {
			cp[i] = redactValue(item)
		}
		return cp
	case []string:
		cp := make([]string, len(x))
		for i, item := range x {
			cp[i] = redactBearer(item)
		}
		return cp
	case string:
		return redactBearer(x)
	default:
		return v
	}
}

func summarizeBase64(s string) map[string]any {
	encodings := []*base64.Encoding{
		base64.StdEncoding,
		base64.RawStdEncoding,
		base64.URLEncoding,
		base64.RawURLEncoding,
	}
	candidates := []string{s}
	cleaned := strings.Map(func(r rune) rune {
		switch r {
		case '\n', '\r', '\t', ' ':
			return -1
		}
		return r
	}, s)
	if cleaned != s {
		candidates = append(candidates, cleaned)
	}
	for _, candidate := range candidates {
		for _, enc := range encodings {
			if raw, err := enc.DecodeString(candidate); err == nil {
				return summarizeBytes(raw)
			}
		}
	}
	return summarizeBytes([]byte(s))
}

func summarizeBytes(raw []byte) map[string]any {
	sum := sha256.Sum256(raw)
	return map[string]any{
		"sha256": hex.EncodeToString(sum[:]),
		"bytes":  len(raw),
	}
}

// RedactArgs is a method alias for the package-level RedactArgs.
func (l *Logger) RedactArgs(tool string, args map[string]any) map[string]any {
	return RedactArgs(tool, args)
}

// RedactAdbArgs is a method alias for the package-level RedactAdbArgs.
func (l *Logger) RedactAdbArgs(args []string) []string {
	return RedactAdbArgs(args)
}

// RedactAdbArgs returns a copy of adb argv with pairing codes in `adb pair`
// commands and any Bearer tokens masked.
func RedactAdbArgs(args []string) []string {
	if args == nil {
		return nil
	}
	out := make([]string, len(args))
	for i, a := range args {
		out[i] = redactBearer(a)
	}
	for i, a := range args {
		if a == "pair" && i+2 < len(out) {
			out[i+2] = redactedValue
		}
	}
	return out
}

func truncateUTF8(s string, max int) string {
	if len(s) <= max {
		return s
	}
	s = s[:max]
	for len(s) > 0 && !utf8.ValidString(s) {
		s = s[:len(s)-1]
	}
	return s
}

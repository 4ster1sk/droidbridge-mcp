package tools

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"image"
	"image/jpeg"
	"image/png"
	"math"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	xdraw "golang.org/x/image/draw"

	"git.tomadoi.com/4sterisk/droidbridge-mcp/internal/adb"
	"git.tomadoi.com/4sterisk/droidbridge-mcp/internal/config"
	"git.tomadoi.com/4sterisk/droidbridge-mcp/internal/device"
)

const (
	maxScreenshotRawBytes     = 16 << 20
	maxScreenshotEncodedBytes = 4 << 20
	maxInputTextRunes         = 1024
	maxShellCommandRunes      = 16384
)

var (
	pairCodePattern = regexp.MustCompile(`^[0-9]{4,12}$`)
	logTagPattern   = regexp.MustCompile(`^[A-Za-z0-9._:/-]{1,128}$`)
	keycodePattern  = regexp.MustCompile(`^KEYCODE_[A-Z0-9_]{1,64}$`)

	batteryLevelPattern  = regexp.MustCompile(`(?m)^\s*level:\s*(\d+)`)
	batteryStatusPattern = regexp.MustCompile(`(?m)^\s*status:\s*(\d+)`)

	allowedKeyNames = map[string]bool{
		"HOME":             true,
		"BACK":             true,
		"ENTER":            true,
		"DEL":              true,
		"TAB":              true,
		"SPACE":            true,
		"ESCAPE":           true,
		"APP_SWITCH":       true,
		"POWER":            true,
		"WAKEUP":           true,
		"SLEEP":            true,
		"VOLUME_UP":        true,
		"VOLUME_DOWN":      true,
		"VOLUME_MUTE":      true,
		"DPAD_UP":          true,
		"DPAD_DOWN":        true,
		"DPAD_LEFT":        true,
		"DPAD_RIGHT":       true,
		"DPAD_CENTER":      true,
		"MENU":             true,
		"SEARCH":           true,
		"MEDIA_PLAY_PAUSE": true,
	}

	allowedLogLevels = map[string]bool{
		"V": true,
		"D": true,
		"I": true,
		"W": true,
		"E": true,
		"F": true,
		"S": true,
	}
)

func (s *Service) maxTransferBytes() int64 {
	if s.cfg.Limits.MaxTransferBytes > 0 {
		return s.cfg.Limits.MaxTransferBytes
	}
	return config.Default().Limits.MaxTransferBytes
}

func (s *Service) execTimeoutSec() int {
	if s.cfg.Limits.ExecTimeoutSec > 0 {
		return s.cfg.Limits.ExecTimeoutSec
	}
	return config.Default().Limits.ExecTimeoutSec
}

type deviceListItem struct {
	Serial      string `json:"serial"`
	State       string `json:"state"`
	Product     string `json:"product,omitempty"`
	Model       string `json:"model,omitempty"`
	Device      string `json:"device,omitempty"`
	TransportID string `json:"transportId,omitempty"`
	Raw         string `json:"raw,omitempty"`
}

func (s *Service) toolListDevices(ctx context.Context, req *mcp.CallToolRequest, in listDevicesInput) (*mcp.CallToolResult, any, error) {
	return s.runTool(ctx, req, "list_devices", "", toArgsMap(in), func(ctx context.Context) (*mcp.CallToolResult, error) {
		res, err := s.runAdb(ctx, "", []string{"devices", "-l"}, nil)
		if err != nil {
			return nil, err
		}
		entries := adb.ParseDevicesOutput(string(res.Stdout))
		out := make([]deviceListItem, 0, len(entries))
		for _, entry := range entries {
			out = append(out, deviceListItem{
				Serial:      entry.Serial,
				State:       entry.State,
				Product:     entry.Product,
				Model:       entry.Model,
				Device:      entry.Device,
				TransportID: entry.TransportID,
				Raw:         entry.Raw,
			})
		}
		return jsonResult(out)
	})
}

type deviceInfoResult struct {
	Serial            string `json:"serial"`
	Model             string `json:"model"`
	Manufacturer      string `json:"manufacturer"`
	AndroidVersion    string `json:"androidVersion"`
	SDK               string `json:"sdk"`
	ABI               string `json:"abi"`
	ScreenWidth       int    `json:"screenWidth"`
	ScreenHeight      int    `json:"screenHeight"`
	BatteryLevel      int    `json:"batteryLevel"`
	BatteryStatus     string `json:"batteryStatus"`
	BatteryStatusCode int    `json:"batteryStatusCode"`
}

func (s *Service) getProp(ctx context.Context, serial, name string) (string, error) {
	res, err := s.runAdb(ctx, serial, []string{"shell", "getprop", name}, nil)
	if err != nil {
		return "", err
	}
	return strings.TrimSpace(string(res.Stdout)), nil
}

func (s *Service) toolDeviceInfo(ctx context.Context, req *mcp.CallToolRequest, in deviceInfoInput) (*mcp.CallToolResult, any, error) {
	return s.runTool(ctx, req, "device_info", in.Serial, toArgsMap(in), func(ctx context.Context) (*mcp.CallToolResult, error) {
		serial, err := s.resolveSerial(ctx, in.Serial)
		if err != nil {
			return nil, err
		}
		model, err := s.getProp(ctx, serial, "ro.product.model")
		if err != nil {
			return nil, err
		}
		manufacturer, err := s.getProp(ctx, serial, "ro.product.manufacturer")
		if err != nil {
			return nil, err
		}
		version, err := s.getProp(ctx, serial, "ro.build.version.release")
		if err != nil {
			return nil, err
		}
		sdk, err := s.getProp(ctx, serial, "ro.build.version.sdk")
		if err != nil {
			return nil, err
		}
		abi, err := s.getProp(ctx, serial, "ro.product.cpu.abi")
		if err != nil {
			return nil, err
		}
		width, height, err := s.devices.GetScreenSize(ctx, serial)
		if err != nil {
			return nil, err
		}
		batteryRes, err := s.runAdb(ctx, serial, []string{"shell", "dumpsys", "battery"}, nil)
		if err != nil {
			return nil, err
		}

		out := deviceInfoResult{
			Serial:         serial,
			Model:          model,
			Manufacturer:   manufacturer,
			AndroidVersion: version,
			SDK:            sdk,
			ABI:            abi,
			ScreenWidth:    width,
			ScreenHeight:   height,
		}
		if m := batteryLevelPattern.FindSubmatch(batteryRes.Stdout); len(m) == 2 {
			if level, convErr := strconv.Atoi(string(m[1])); convErr == nil {
				out.BatteryLevel = level
			}
		}
		if m := batteryStatusPattern.FindSubmatch(batteryRes.Stdout); len(m) == 2 {
			if code, convErr := strconv.Atoi(string(m[1])); convErr == nil {
				out.BatteryStatusCode = code
				out.BatteryStatus = batteryStatusName(code)
			}
		}
		return jsonResult(out)
	})
}

func batteryStatusName(code int) string {
	switch code {
	case 1:
		return "unknown"
	case 2:
		return "charging"
	case 3:
		return "discharging"
	case 4:
		return "not-charging"
	case 5:
		return "full"
	default:
		return "unknown"
	}
}

func (s *Service) toolConnectWireless(ctx context.Context, req *mcp.CallToolRequest, in connectWirelessInput) (*mcp.CallToolResult, any, error) {
	return s.runTool(ctx, req, "connect_wireless", "", toArgsMap(in), func(ctx context.Context) (*mcp.CallToolResult, error) {
		ap, err := s.cfg.IsAllowedWirelessAddr(in.Address)
		if err != nil {
			return nil, err
		}
		addr := ap.String()
		res, err := s.runAdb(ctx, "", []string{"connect", addr}, nil)
		if err != nil {
			return nil, err
		}
		return jsonResult(map[string]any{
			"address": addr,
			"output":  strings.TrimSpace(string(res.Stdout)),
		})
	})
}

func (s *Service) toolPairWireless(ctx context.Context, req *mcp.CallToolRequest, in pairWirelessInput) (*mcp.CallToolResult, any, error) {
	return s.runTool(ctx, req, "pair_wireless", "", toArgsMap(in), func(ctx context.Context) (*mcp.CallToolResult, error) {
		ap, err := s.cfg.IsAllowedWirelessAddr(in.Address)
		if err != nil {
			return nil, err
		}
		if !pairCodePattern.MatchString(in.Code) {
			return nil, errors.New("pairing code must be 4 to 12 digits")
		}
		addr := ap.String()
		res, err := s.runAdb(ctx, "", []string{"pair", addr, in.Code}, nil)
		if rec := recorderFromContext(ctx); rec != nil {
			rec.redactSecret(in.Code)
		}
		if err != nil {
			return nil, fmt.Errorf("adb pair failed: %s", strings.ReplaceAll(err.Error(), in.Code, "[REDACTED]"))
		}
		return jsonResult(map[string]any{
			"address": addr,
			"output":  strings.TrimSpace(string(res.Stdout)),
		})
	})
}

func (s *Service) toolDisconnectWireless(ctx context.Context, req *mcp.CallToolRequest, in disconnectWirelessInput) (*mcp.CallToolResult, any, error) {
	return s.runTool(ctx, req, "disconnect_wireless", "", toArgsMap(in), func(ctx context.Context) (*mcp.CallToolResult, error) {
		ap, err := s.cfg.IsAllowedWirelessAddr(in.Address)
		if err != nil {
			return nil, err
		}
		addr := ap.String()
		res, err := s.runAdb(ctx, "", []string{"disconnect", addr}, nil)
		if err != nil {
			return nil, err
		}
		return jsonResult(map[string]any{
			"address": addr,
			"output":  strings.TrimSpace(string(res.Stdout)),
		})
	})
}

type screenshotResult struct {
	Width  int    `json:"width"`
	Height int    `json:"height"`
	Format string `json:"format"`
	SHA256 string `json:"sha256"`
	Bytes  int    `json:"bytes"`
}

func (s *Service) toolScreenshot(ctx context.Context, req *mcp.CallToolRequest, in screenshotInput) (*mcp.CallToolResult, any, error) {
	return s.runTool(ctx, req, "screenshot", in.Serial, toArgsMap(in), func(ctx context.Context) (*mcp.CallToolResult, error) {
		maxWidth := 1080
		if in.MaxWidth != nil {
			maxWidth = *in.MaxWidth
		}
		if maxWidth < 64 || maxWidth > 4096 {
			return nil, fmt.Errorf("maxWidth must be between 64 and 4096, got %d", maxWidth)
		}
		format := strings.ToLower(strings.TrimSpace(in.Format))
		if format == "" {
			format = "png"
		}
		if format != "png" && format != "jpeg" {
			return nil, fmt.Errorf("format must be png or jpeg, got %q", in.Format)
		}
		quality := 85
		if in.Quality != nil {
			quality = *in.Quality
		}
		if quality < 1 || quality > 100 {
			return nil, fmt.Errorf("quality must be between 1 and 100, got %d", quality)
		}

		serial, err := s.resolveSerial(ctx, in.Serial)
		if err != nil {
			return nil, err
		}
		res, err := s.runAdbWithLimits(ctx, 0, serial, []string{"exec-out", "screencap", "-p"}, nil, maxScreenshotRawBytes)
		if err != nil {
			return nil, err
		}
		if res.StdoutTruncated || res.StdoutBytes > maxScreenshotRawBytes {
			return nil, fmt.Errorf("screenshot exceeds maximum raw size of %d bytes", maxScreenshotRawBytes)
		}
		src, err := png.Decode(bytes.NewReader(res.Stdout))
		if err != nil {
			return nil, fmt.Errorf("decode screenshot PNG: %w", err)
		}

		width := src.Bounds().Dx()
		height := src.Bounds().Dy()
		outputImage := src
		if width > maxWidth {
			newWidth := maxWidth
			newHeight := int(math.Round(float64(height) * float64(maxWidth) / float64(width)))
			if newHeight < 1 {
				newHeight = 1
			}
			dst := image.NewRGBA(image.Rect(0, 0, newWidth, newHeight))
			xdraw.CatmullRom.Scale(dst, dst.Bounds(), src, src.Bounds(), xdraw.Src, nil)
			outputImage = dst
			width = newWidth
			height = newHeight
		}

		var buf bytes.Buffer
		ext := "png"
		mimeType := "image/png"
		if format == "png" {
			if err := png.Encode(&buf, outputImage); err != nil {
				return nil, fmt.Errorf("encode screenshot PNG: %w", err)
			}
		} else {
			ext = "jpg"
			mimeType = "image/jpeg"
			if err := jpeg.Encode(&buf, outputImage, &jpeg.Options{Quality: quality}); err != nil {
				return nil, fmt.Errorf("encode screenshot JPEG: %w", err)
			}
		}
		encoded := buf.Bytes()
		if len(encoded) > maxScreenshotEncodedBytes {
			return nil, fmt.Errorf("encoded screenshot exceeds maximum size of %d bytes", maxScreenshotEncodedBytes)
		}

		var hash string
		if s.audit != nil {
			hash, err = s.audit.SaveScreenshot(encoded, ext)
			if err != nil {
				return nil, fmt.Errorf("save screenshot: %w", err)
			}
		} else {
			sum := sha256.Sum256(encoded)
			hash = hex.EncodeToString(sum[:])
		}
		if rec := recorderFromContext(ctx); rec != nil {
			rec.setScreenshotSHA256(hash)
		}

		metaBytes, err := json.Marshal(screenshotResult{
			Width:  width,
			Height: height,
			Format: format,
			SHA256: hash,
			Bytes:  len(encoded),
		})
		if err != nil {
			return nil, err
		}
		return &mcp.CallToolResult{
			Content: []mcp.Content{
				&mcp.ImageContent{Data: encoded, MIMEType: mimeType},
				&mcp.TextContent{Text: string(metaBytes)},
			},
		}, nil
	})
}

func stripUIAutomatorTrailer(out string) string {
	trimmed := strings.TrimRight(out, "\r\n")
	if trimmed == "" {
		return out
	}
	lastLine := trimmed
	prefix := ""
	if idx := strings.LastIndex(trimmed, "\n"); idx >= 0 {
		lastLine = trimmed[idx+1:]
		prefix = trimmed[:idx+1]
	}
	line := strings.TrimSpace(lastLine)
	if strings.HasPrefix(line, "UI hierchary dumped to:") || strings.HasPrefix(line, "UI hierarchy dumped to:") {
		return prefix
	}
	return out
}

func (s *Service) toolUIDump(ctx context.Context, req *mcp.CallToolRequest, in uiDumpInput) (*mcp.CallToolResult, any, error) {
	return s.runTool(ctx, req, "ui_dump", in.Serial, toArgsMap(in), func(ctx context.Context) (*mcp.CallToolResult, error) {
		serial, err := s.resolveSerial(ctx, in.Serial)
		if err != nil {
			return nil, err
		}
		res, err := s.runAdb(ctx, serial, []string{"exec-out", "uiautomator", "dump", "/dev/stdout"}, nil)
		if err != nil {
			return nil, err
		}
		return textResult(stripUIAutomatorTrailer(string(res.Stdout))), nil
	})
}

func validatePoint(x, y, width, height int) error {
	if x < 0 || y < 0 || x >= width || y >= height {
		return fmt.Errorf("coordinates (%d,%d) are outside screen bounds %dx%d", x, y, width, height)
	}
	return nil
}

func (s *Service) toolTap(ctx context.Context, req *mcp.CallToolRequest, in tapInput) (*mcp.CallToolResult, any, error) {
	return s.runTool(ctx, req, "tap", in.Serial, toArgsMap(in), func(ctx context.Context) (*mcp.CallToolResult, error) {
		serial, err := s.resolveSerial(ctx, in.Serial)
		if err != nil {
			return nil, err
		}
		err = s.devices.WithDeviceLock(ctx, serial, func() error {
			width, height, err := s.devices.GetScreenSize(ctx, serial)
			if err != nil {
				return err
			}
			if err := validatePoint(in.X, in.Y, width, height); err != nil {
				return err
			}
			_, err = s.runAdb(ctx, serial, []string{"shell", "input", "tap", strconv.Itoa(in.X), strconv.Itoa(in.Y)}, nil)
			return err
		})
		if err != nil {
			return nil, err
		}
		return jsonResult(map[string]any{"ok": true, "x": in.X, "y": in.Y})
	})
}

func (s *Service) toolLongPress(ctx context.Context, req *mcp.CallToolRequest, in longPressInput) (*mcp.CallToolResult, any, error) {
	return s.runTool(ctx, req, "long_press", in.Serial, toArgsMap(in), func(ctx context.Context) (*mcp.CallToolResult, error) {
		durationMs := 800
		if in.DurationMs != nil {
			durationMs = *in.DurationMs
		}
		if durationMs < 100 || durationMs > 10000 {
			return nil, fmt.Errorf("durationMs must be between 100 and 10000, got %d", durationMs)
		}
		serial, err := s.resolveSerial(ctx, in.Serial)
		if err != nil {
			return nil, err
		}
		err = s.devices.WithDeviceLock(ctx, serial, func() error {
			width, height, err := s.devices.GetScreenSize(ctx, serial)
			if err != nil {
				return err
			}
			if err := validatePoint(in.X, in.Y, width, height); err != nil {
				return err
			}
			xs := strconv.Itoa(in.X)
			ys := strconv.Itoa(in.Y)
			_, err = s.runAdb(ctx, serial, []string{"shell", "input", "swipe", xs, ys, xs, ys, strconv.Itoa(durationMs)}, nil)
			return err
		})
		if err != nil {
			return nil, err
		}
		return jsonResult(map[string]any{"ok": true, "x": in.X, "y": in.Y, "durationMs": durationMs})
	})
}

func (s *Service) toolSwipe(ctx context.Context, req *mcp.CallToolRequest, in swipeInput) (*mcp.CallToolResult, any, error) {
	return s.runTool(ctx, req, "swipe", in.Serial, toArgsMap(in), func(ctx context.Context) (*mcp.CallToolResult, error) {
		durationMs := 300
		if in.DurationMs != nil {
			durationMs = *in.DurationMs
		}
		if durationMs < 50 || durationMs > 10000 {
			return nil, fmt.Errorf("durationMs must be between 50 and 10000, got %d", durationMs)
		}
		serial, err := s.resolveSerial(ctx, in.Serial)
		if err != nil {
			return nil, err
		}
		err = s.devices.WithDeviceLock(ctx, serial, func() error {
			width, height, err := s.devices.GetScreenSize(ctx, serial)
			if err != nil {
				return err
			}
			if err := validatePoint(in.X1, in.Y1, width, height); err != nil {
				return err
			}
			if err := validatePoint(in.X2, in.Y2, width, height); err != nil {
				return err
			}
			_, err = s.runAdb(ctx, serial, []string{
				"shell", "input", "swipe",
				strconv.Itoa(in.X1), strconv.Itoa(in.Y1),
				strconv.Itoa(in.X2), strconv.Itoa(in.Y2),
				strconv.Itoa(durationMs),
			}, nil)
			return err
		})
		if err != nil {
			return nil, err
		}
		return jsonResult(map[string]any{
			"ok": true, "x1": in.X1, "y1": in.Y1, "x2": in.X2, "y2": in.Y2, "durationMs": durationMs,
		})
	})
}

func (s *Service) toolInputText(ctx context.Context, req *mcp.CallToolRequest, in inputTextInput) (*mcp.CallToolResult, any, error) {
	return s.runTool(ctx, req, "input_text", in.Serial, toArgsMap(in), func(ctx context.Context) (*mcp.CallToolResult, error) {
		if in.Text == "" {
			return nil, errors.New("text must not be empty")
		}
		if utf8.RuneCountInString(in.Text) > maxInputTextRunes {
			return nil, fmt.Errorf("text must not exceed %d characters", maxInputTextRunes)
		}
		for _, r := range in.Text {
			if r == 0 || unicode.IsControl(r) {
				return nil, errors.New("text must not contain NUL or control characters")
			}
		}
		serial, err := s.resolveSerial(ctx, in.Serial)
		if err != nil {
			return nil, err
		}
		escaped := adb.InputTextEscape(in.Text)
		err = s.devices.WithDeviceLock(ctx, serial, func() error {
			_, err := s.runAdb(ctx, serial, []string{"shell", "input", "text", escaped}, nil)
			return err
		})
		if err != nil {
			return nil, err
		}
		return jsonResult(map[string]any{"ok": true, "length": utf8.RuneCountInString(in.Text)})
	})
}

func validKeyEvent(key string) bool {
	if allowedKeyNames[key] {
		return true
	}
	return keycodePattern.MatchString(key)
}

func (s *Service) toolKeyEvent(ctx context.Context, req *mcp.CallToolRequest, in keyEventInput) (*mcp.CallToolResult, any, error) {
	return s.runTool(ctx, req, "key_event", in.Serial, toArgsMap(in), func(ctx context.Context) (*mcp.CallToolResult, error) {
		if !validKeyEvent(in.Key) {
			return nil, fmt.Errorf("key event %q is not allowed", in.Key)
		}
		serial, err := s.resolveSerial(ctx, in.Serial)
		if err != nil {
			return nil, err
		}
		err = s.devices.WithDeviceLock(ctx, serial, func() error {
			_, err := s.runAdb(ctx, serial, []string{"shell", "input", "keyevent", in.Key}, nil)
			return err
		})
		if err != nil {
			return nil, err
		}
		return jsonResult(map[string]any{"ok": true, "key": in.Key})
	})
}

type shellResult struct {
	Stdout          string `json:"stdout"`
	Stderr          string `json:"stderr"`
	ExitCode        int    `json:"exitCode"`
	StdoutBytes     int    `json:"stdoutBytes"`
	StderrBytes     int    `json:"stderrBytes"`
	StdoutTruncated bool   `json:"stdoutTruncated"`
	StderrTruncated bool   `json:"stderrTruncated"`
}

func (s *Service) toolShell(ctx context.Context, req *mcp.CallToolRequest, in shellInput) (*mcp.CallToolResult, any, error) {
	return s.runTool(ctx, req, "shell", in.Serial, toArgsMap(in), func(ctx context.Context) (*mcp.CallToolResult, error) {
		if in.Command == "" {
			return nil, errors.New("command must not be empty")
		}
		if strings.ContainsRune(in.Command, 0) {
			return nil, errors.New("command must not contain NUL bytes")
		}
		if utf8.RuneCountInString(in.Command) > maxShellCommandRunes {
			return nil, fmt.Errorf("command must not exceed %d characters", maxShellCommandRunes)
		}
		maxTimeout := s.execTimeoutSec()
		timeoutSec := maxTimeout
		if in.TimeoutSec != nil {
			timeoutSec = *in.TimeoutSec
		}
		if timeoutSec < 1 || timeoutSec > maxTimeout {
			return nil, fmt.Errorf("timeoutSec must be between 1 and %d, got %d", maxTimeout, timeoutSec)
		}
		serial, err := s.resolveSerial(ctx, in.Serial)
		if err != nil {
			return nil, err
		}
		res, runErr := s.runAdbWithTimeout(ctx, time.Duration(timeoutSec)*time.Second, serial, []string{"shell", "--", in.Command}, nil)
		out := shellResult{
			Stdout:          string(res.Stdout),
			Stderr:          string(res.Stderr),
			ExitCode:        res.ExitCode,
			StdoutBytes:     res.StdoutBytes,
			StderrBytes:     res.StderrBytes,
			StdoutTruncated: res.StdoutTruncated,
			StderrTruncated: res.StderrTruncated,
		}
		if runErr != nil {
			if len(res.Args) > 0 && res.ExitCode >= 0 && !res.TimedOut {
				if rec := recorderFromContext(ctx); rec != nil {
					rec.setError(fmt.Errorf("command exited with status %d", res.ExitCode))
				}
				result, jerr := jsonResult(out)
				if jerr != nil {
					return nil, jerr
				}
				result.IsError = true
				return result, nil
			}
			return nil, runErr
		}
		return jsonResult(out)
	})
}

func (s *Service) toolLogcat(ctx context.Context, req *mcp.CallToolRequest, in logcatInput) (*mcp.CallToolResult, any, error) {
	return s.runTool(ctx, req, "logcat", in.Serial, toArgsMap(in), func(ctx context.Context) (*mcp.CallToolResult, error) {
		lines := 200
		if in.Lines != nil {
			lines = *in.Lines
		}
		if lines < 1 || lines > 5000 {
			return nil, fmt.Errorf("lines must be between 1 and 5000, got %d", lines)
		}
		tag := in.Tag
		if tag != "" && !logTagPattern.MatchString(tag) {
			return nil, errors.New("tag must match ^[A-Za-z0-9._:/-]{1,128}$")
		}
		level := in.Level
		if level != "" && !allowedLogLevels[level] {
			return nil, fmt.Errorf("level must be one of V, D, I, W, E, F, S; got %q", level)
		}
		serial, err := s.resolveSerial(ctx, in.Serial)
		if err != nil {
			return nil, err
		}
		args := []string{"logcat", "-d", "-t", strconv.Itoa(lines)}
		switch {
		case tag != "" && level != "":
			args = append(args, tag+":"+level, "*:S")
		case tag != "":
			args = append(args, tag+":V", "*:S")
		case level != "":
			args = append(args, "*:"+level)
		}
		res, err := s.runAdb(ctx, serial, args, nil)
		if err != nil {
			return nil, err
		}
		return textResult(string(res.Stdout)), nil
	})
}

func (s *Service) toolListPackages(ctx context.Context, req *mcp.CallToolRequest, in listPackagesInput) (*mcp.CallToolResult, any, error) {
	return s.runTool(ctx, req, "list_packages", in.Serial, toArgsMap(in), func(ctx context.Context) (*mcp.CallToolResult, error) {
		serial, err := s.resolveSerial(ctx, in.Serial)
		if err != nil {
			return nil, err
		}
		args := []string{"shell", "pm", "list", "packages"}
		if in.ThirdPartyOnly {
			args = append(args, "-3")
		}
		res, err := s.runAdb(ctx, serial, args, nil)
		if err != nil {
			return nil, err
		}
		packages := make([]string, 0)
		for _, rawLine := range strings.Split(string(res.Stdout), "\n") {
			line := strings.TrimSpace(strings.TrimRight(rawLine, "\r"))
			if !strings.HasPrefix(line, "package:") {
				continue
			}
			pkg := strings.TrimSpace(strings.TrimPrefix(line, "package:"))
			if pkg == "" {
				continue
			}
			if in.Filter != "" && !strings.Contains(pkg, in.Filter) {
				continue
			}
			packages = append(packages, pkg)
		}
		return jsonResult(packages)
	})
}

func (s *Service) toolLaunchApp(ctx context.Context, req *mcp.CallToolRequest, in launchAppInput) (*mcp.CallToolResult, any, error) {
	return s.runTool(ctx, req, "launch_app", in.Serial, toArgsMap(in), func(ctx context.Context) (*mcp.CallToolResult, error) {
		if err := device.ValidatePackageName(in.Package); err != nil {
			return nil, err
		}
		serial, err := s.resolveSerial(ctx, in.Serial)
		if err != nil {
			return nil, err
		}
		var res adb.Result
		err = s.devices.WithDeviceLock(ctx, serial, func() error {
			res, err = s.runAdb(ctx, serial, []string{
				"shell", "monkey", "-p", in.Package, "-c", "android.intent.category.LAUNCHER", "1",
			}, nil)
			return err
		})
		if err != nil {
			return nil, err
		}
		return jsonResult(map[string]any{
			"ok":      true,
			"package": in.Package,
			"output":  strings.TrimSpace(string(res.Stdout)),
		})
	})
}

func (s *Service) toolStopApp(ctx context.Context, req *mcp.CallToolRequest, in stopAppInput) (*mcp.CallToolResult, any, error) {
	return s.runTool(ctx, req, "stop_app", in.Serial, toArgsMap(in), func(ctx context.Context) (*mcp.CallToolResult, error) {
		if err := device.ValidatePackageName(in.Package); err != nil {
			return nil, err
		}
		serial, err := s.resolveSerial(ctx, in.Serial)
		if err != nil {
			return nil, err
		}
		err = s.devices.WithDeviceLock(ctx, serial, func() error {
			_, err := s.runAdb(ctx, serial, []string{"shell", "am", "force-stop", in.Package}, nil)
			return err
		})
		if err != nil {
			return nil, err
		}
		return jsonResult(map[string]any{"ok": true, "package": in.Package})
	})
}

func decodeBase64Limited(encoded string, maxBytes int64) ([]byte, error) {
	trimmed := strings.TrimSpace(encoded)
	if int64(base64.StdEncoding.DecodedLen(len(trimmed))) > maxBytes+3 {
		return nil, fmt.Errorf("decoded payload exceeds maximum transfer size of %d bytes", maxBytes)
	}
	raw, err := base64.StdEncoding.DecodeString(trimmed)
	if err != nil {
		return nil, errors.New("invalid base64 payload")
	}
	if int64(len(raw)) > maxBytes {
		return nil, fmt.Errorf("decoded payload exceeds maximum transfer size of %d bytes", maxBytes)
	}
	return raw, nil
}

func (s *Service) toolInstallAPK(ctx context.Context, req *mcp.CallToolRequest, in installAPKInput) (*mcp.CallToolResult, any, error) {
	return s.runTool(ctx, req, "install_apk", in.Serial, toArgsMap(in), func(ctx context.Context) (*mcp.CallToolResult, error) {
		raw, err := decodeBase64Limited(in.APKBase64, s.maxTransferBytes())
		if err != nil {
			return nil, err
		}
		if len(raw) == 0 {
			return nil, errors.New("apk payload must not be empty")
		}
		serial, err := s.resolveSerial(ctx, in.Serial)
		if err != nil {
			return nil, err
		}
		res, err := s.runAdb(ctx, serial, []string{
			"exec-in", "cmd", "package", "install", "-S", strconv.Itoa(len(raw)),
		}, bytes.NewReader(raw))
		if err != nil {
			return nil, err
		}
		out := strings.TrimSpace(string(res.Stdout))
		if strings.Contains(out, "Failure") && !strings.Contains(out, "Success") {
			return nil, fmt.Errorf("apk install failed: %s", out)
		}
		return jsonResult(map[string]any{
			"ok":     true,
			"bytes":  len(raw),
			"output": out,
		})
	})
}

func (s *Service) toolUninstallApp(ctx context.Context, req *mcp.CallToolRequest, in uninstallAppInput) (*mcp.CallToolResult, any, error) {
	return s.runTool(ctx, req, "uninstall_app", in.Serial, toArgsMap(in), func(ctx context.Context) (*mcp.CallToolResult, error) {
		if !s.cfg.AllowDestructive {
			return nil, fmt.Errorf("%w: uninstall_app requires allowDestructive=true", errDenied)
		}
		if err := device.ValidatePackageName(in.Package); err != nil {
			return nil, err
		}
		serial, err := s.resolveSerial(ctx, in.Serial)
		if err != nil {
			return nil, err
		}
		res, err := s.runAdb(ctx, serial, []string{"uninstall", in.Package}, nil)
		if err != nil {
			return nil, err
		}
		return jsonResult(map[string]any{
			"ok":      true,
			"package": in.Package,
			"output":  strings.TrimSpace(string(res.Stdout)),
		})
	})
}

func (s *Service) toolPushFile(ctx context.Context, req *mcp.CallToolRequest, in pushFileInput) (*mcp.CallToolResult, any, error) {
	return s.runTool(ctx, req, "push_file", in.Serial, toArgsMap(in), func(ctx context.Context) (*mcp.CallToolResult, error) {
		cleaned, err := device.ValidateDevicePath(in.DevicePath, s.cfg.DevicePathPrefixes)
		if err != nil {
			return nil, err
		}
		raw, err := decodeBase64Limited(in.DataBase64, s.maxTransferBytes())
		if err != nil {
			return nil, err
		}
		serial, err := s.resolveSerial(ctx, in.Serial)
		if err != nil {
			return nil, err
		}
		_, err = s.runAdb(ctx, serial, []string{"exec-in", "cat > " + adb.ShellEscapeArg(cleaned)}, bytes.NewReader(raw))
		if err != nil {
			return nil, err
		}
		sum := sha256.Sum256(raw)
		return jsonResult(map[string]any{
			"ok":     true,
			"path":   cleaned,
			"bytes":  len(raw),
			"sha256": hex.EncodeToString(sum[:]),
		})
	})
}

func (s *Service) toolPullFile(ctx context.Context, req *mcp.CallToolRequest, in pullFileInput) (*mcp.CallToolResult, any, error) {
	return s.runTool(ctx, req, "pull_file", in.Serial, toArgsMap(in), func(ctx context.Context) (*mcp.CallToolResult, error) {
		cleaned, err := device.ValidateDevicePath(in.DevicePath, s.cfg.DevicePathPrefixes)
		if err != nil {
			return nil, err
		}
		maxBytes := s.maxTransferBytes()
		serial, err := s.resolveSerial(ctx, in.Serial)
		if err != nil {
			return nil, err
		}
		if rec := recorderFromContext(ctx); rec != nil {
			rec.setSuppressPreview()
		}
		capBytes := int(maxBytes) + 1
		res, err := s.runAdbWithLimits(ctx, 0, serial, []string{"exec-out", "cat", adb.ShellEscapeArg(cleaned)}, nil, capBytes)
		if err != nil {
			return nil, err
		}
		if res.StdoutTruncated || int64(res.StdoutBytes) > maxBytes || int64(len(res.Stdout)) > maxBytes {
			return nil, fmt.Errorf("file exceeds maximum transfer size of %d bytes", maxBytes)
		}
		data := res.Stdout
		sum := sha256.Sum256(data)
		return jsonResult(map[string]any{
			"path":       cleaned,
			"bytes":      len(data),
			"sha256":     hex.EncodeToString(sum[:]),
			"dataBase64": base64.StdEncoding.EncodeToString(data),
		})
	})
}

func (s *Service) toolReboot(ctx context.Context, req *mcp.CallToolRequest, in rebootInput) (*mcp.CallToolResult, any, error) {
	return s.runTool(ctx, req, "reboot", in.Serial, toArgsMap(in), func(ctx context.Context) (*mcp.CallToolResult, error) {
		if !s.cfg.AllowDestructive {
			return nil, fmt.Errorf("%w: reboot requires allowDestructive=true", errDenied)
		}
		switch in.Mode {
		case "", "bootloader", "recovery":
		default:
			return nil, fmt.Errorf("mode must be empty, bootloader, or recovery; got %q", in.Mode)
		}
		serial, err := s.resolveSerial(ctx, in.Serial)
		if err != nil {
			return nil, err
		}
		args := []string{"reboot"}
		if in.Mode != "" {
			args = append(args, in.Mode)
		}
		if _, err := s.runAdb(ctx, serial, args, nil); err != nil {
			return nil, err
		}
		return jsonResult(map[string]any{"ok": true, "serial": serial, "mode": in.Mode})
	})
}

package tools

import (
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

type listDevicesInput struct {
	Serial string `json:"serial,omitempty" jsonschema:"Optional device serial; omitted selects the only online device"`
}

type deviceInfoInput struct {
	Serial string `json:"serial,omitempty" jsonschema:"Optional device serial; omitted selects the only online device"`
}

type connectWirelessInput struct {
	Address string `json:"address" jsonschema:"Wireless adb address as an IP literal and port, for example 192.168.1.42:5555"`
}

type pairWirelessInput struct {
	Address string `json:"address" jsonschema:"Wireless adb pairing address as an IP literal and port"`
	Code    string `json:"code" jsonschema:"Wireless pairing code consisting of 4 to 12 digits"`
}

type disconnectWirelessInput struct {
	Address string `json:"address" jsonschema:"Wireless adb address as an IP literal and port"`
}

type screenshotInput struct {
	Serial   string `json:"serial,omitempty" jsonschema:"Optional device serial; omitted selects the only online device"`
	MaxWidth *int   `json:"maxWidth,omitempty" jsonschema:"Maximum output width in pixels (default 1080, range 64-4096)"`
	Format   string `json:"format,omitempty" jsonschema:"Output image format: png or jpeg (default png)"`
	Quality  *int   `json:"quality,omitempty" jsonschema:"JPEG quality 1-100 (default 85)"`
}

type uiDumpInput struct {
	Serial string `json:"serial,omitempty" jsonschema:"Optional device serial; omitted selects the only online device"`
}

type tapInput struct {
	Serial string `json:"serial,omitempty" jsonschema:"Optional device serial; omitted selects the only online device"`
	X      int    `json:"x" jsonschema:"Horizontal pixel coordinate within the screen bounds"`
	Y      int    `json:"y" jsonschema:"Vertical pixel coordinate within the screen bounds"`
}

type longPressInput struct {
	Serial     string `json:"serial,omitempty" jsonschema:"Optional device serial; omitted selects the only online device"`
	X          int    `json:"x" jsonschema:"Horizontal pixel coordinate within the screen bounds"`
	Y          int    `json:"y" jsonschema:"Vertical pixel coordinate within the screen bounds"`
	DurationMs *int   `json:"durationMs,omitempty" jsonschema:"Press duration in milliseconds (default 800, range 100-10000)"`
}

type swipeInput struct {
	Serial     string `json:"serial,omitempty" jsonschema:"Optional device serial; omitted selects the only online device"`
	X1         int    `json:"x1" jsonschema:"Start horizontal pixel coordinate"`
	Y1         int    `json:"y1" jsonschema:"Start vertical pixel coordinate"`
	X2         int    `json:"x2" jsonschema:"End horizontal pixel coordinate"`
	Y2         int    `json:"y2" jsonschema:"End vertical pixel coordinate"`
	DurationMs *int   `json:"durationMs,omitempty" jsonschema:"Swipe duration in milliseconds (default 300, range 50-10000)"`
}

type inputTextInput struct {
	Serial string `json:"serial,omitempty" jsonschema:"Optional device serial; omitted selects the only online device"`
	Text   string `json:"text" jsonschema:"Text to type (non-empty, at most 1024 characters, no control characters)"`
}

type keyEventInput struct {
	Serial string `json:"serial,omitempty" jsonschema:"Optional device serial; omitted selects the only online device"`
	Key    string `json:"key" jsonschema:"Android key name such as HOME, BACK, ENTER, or KEYCODE_HOME"`
}

type shellInput struct {
	Serial     string `json:"serial,omitempty" jsonschema:"Optional device serial; omitted selects the only online device"`
	Command    string `json:"command" jsonschema:"Shell command passed to the device as a single literal argument after --"`
	TimeoutSec *int   `json:"timeoutSec,omitempty" jsonschema:"Command timeout in seconds (default execTimeoutSec, range 1-execTimeoutSec)"`
}

type logcatInput struct {
	Serial string `json:"serial,omitempty" jsonschema:"Optional device serial; omitted selects the only online device"`
	Lines  *int   `json:"lines,omitempty" jsonschema:"Number of lines to output (default 200, range 1-5000)"`
	Tag    string `json:"tag,omitempty" jsonschema:"Optional log tag filter"`
	Level  string `json:"level,omitempty" jsonschema:"Optional log level: V, D, I, W, E, F, or S"`
}

type listPackagesInput struct {
	Serial         string `json:"serial,omitempty" jsonschema:"Optional device serial; omitted selects the only online device"`
	ThirdPartyOnly bool   `json:"thirdPartyOnly,omitempty" jsonschema:"Only list third-party packages"`
	Filter         string `json:"filter,omitempty" jsonschema:"Optional substring filter applied in Go after listing packages"`
}

type launchAppInput struct {
	Serial  string `json:"serial,omitempty" jsonschema:"Optional device serial; omitted selects the only online device"`
	Package string `json:"package" jsonschema:"Android application package name to launch"`
}

type stopAppInput struct {
	Serial  string `json:"serial,omitempty" jsonschema:"Optional device serial; omitted selects the only online device"`
	Package string `json:"package" jsonschema:"Android application package name to force-stop"`
}

type installAPKInput struct {
	Serial    string `json:"serial,omitempty" jsonschema:"Optional device serial; omitted selects the only online device"`
	APKBase64 string `json:"apkBase64" jsonschema:"Base64-encoded APK payload streamed directly to the device"`
}

type uninstallAppInput struct {
	Serial  string `json:"serial,omitempty" jsonschema:"Optional device serial; omitted selects the only online device"`
	Package string `json:"package" jsonschema:"Android application package name to uninstall"`
}

type pushFileInput struct {
	Serial     string `json:"serial,omitempty" jsonschema:"Optional device serial; omitted selects the only online device"`
	DevicePath string `json:"devicePath" jsonschema:"Destination path on the device within the allowed prefixes"`
	DataBase64 string `json:"dataBase64" jsonschema:"Base64-encoded file data streamed directly to the device"`
}

type pullFileInput struct {
	Serial     string `json:"serial,omitempty" jsonschema:"Optional device serial; omitted selects the only online device"`
	DevicePath string `json:"devicePath" jsonschema:"Source path on the device within the allowed prefixes"`
}

type rebootInput struct {
	Serial string `json:"serial,omitempty" jsonschema:"Optional device serial; omitted selects the only online device"`
	Mode   string `json:"mode,omitempty" jsonschema:"Reboot mode: empty for normal reboot, bootloader, or recovery"`
}

// NewServer creates an MCP server with all droidbridge tools registered.
func NewServer(svc *Service, version string) *mcp.Server {
	if version == "" {
		version = "dev"
	}
	server := mcp.NewServer(&mcp.Implementation{
		Name:    "droidbridge-mcp",
		Version: version,
	}, &mcp.ServerOptions{
		Instructions: "Control Android devices through a restricted adb interface. All calls are audited.",
	})

	mcp.AddTool(server, &mcp.Tool{
		Name:        "list_devices",
		Description: "List adb devices with their connection state and properties.",
	}, svc.toolListDevices)

	mcp.AddTool(server, &mcp.Tool{
		Name:        "device_info",
		Description: "Return device model, manufacturer, Android version, SDK, ABI, screen size, and battery status.",
	}, svc.toolDeviceInfo)

	mcp.AddTool(server, &mcp.Tool{
		Name:        "connect_wireless",
		Description: "Connect to a wireless adb device at an allowed private IP literal and port.",
	}, svc.toolConnectWireless)

	mcp.AddTool(server, &mcp.Tool{
		Name:        "pair_wireless",
		Description: "Pair with a wireless adb device at an allowed private IP literal and port using a numeric pairing code.",
	}, svc.toolPairWireless)

	mcp.AddTool(server, &mcp.Tool{
		Name:        "disconnect_wireless",
		Description: "Disconnect from a wireless adb device at an IP literal and port.",
	}, svc.toolDisconnectWireless)

	mcp.AddTool(server, &mcp.Tool{
		Name:        "screenshot",
		Description: "Capture a device screenshot, optionally downscale it, and return it as PNG or JPEG image content.",
	}, svc.toolScreenshot)

	mcp.AddTool(server, &mcp.Tool{
		Name:        "ui_dump",
		Description: "Dump the current UI hierarchy XML using uiautomator.",
	}, svc.toolUIDump)

	mcp.AddTool(server, &mcp.Tool{
		Name:        "tap",
		Description: "Tap at screen coordinates after validating they are inside the display bounds.",
	}, svc.toolTap)

	mcp.AddTool(server, &mcp.Tool{
		Name:        "long_press",
		Description: "Long-press at screen coordinates for a duration after validating bounds.",
	}, svc.toolLongPress)

	mcp.AddTool(server, &mcp.Tool{
		Name:        "swipe",
		Description: "Swipe between two screen coordinates over a duration after validating bounds.",
	}, svc.toolSwipe)

	mcp.AddTool(server, &mcp.Tool{
		Name:        "input_text",
		Description: "Type text into the focused field with device-shell escaping.",
	}, svc.toolInputText)

	mcp.AddTool(server, &mcp.Tool{
		Name:        "key_event",
		Description: "Send an allowed Android key event such as HOME, BACK, ENTER, or KEYCODE_HOME.",
	}, svc.toolKeyEvent)

	mcp.AddTool(server, &mcp.Tool{
		Name:        "shell",
		Description: "Run a device shell command as a single literal argument after -- and return stdout, stderr, and exit status.",
	}, svc.toolShell)

	mcp.AddTool(server, &mcp.Tool{
		Name:        "logcat",
		Description: "Read recent logcat output non-destructively with optional tag and level filters.",
	}, svc.toolLogcat)

	mcp.AddTool(server, &mcp.Tool{
		Name:        "list_packages",
		Description: "List installed packages, optionally third-party only, with client-side substring filtering.",
	}, svc.toolListPackages)

	mcp.AddTool(server, &mcp.Tool{
		Name:        "launch_app",
		Description: "Launch an installed application by package name via the launcher intent.",
	}, svc.toolLaunchApp)

	mcp.AddTool(server, &mcp.Tool{
		Name:        "stop_app",
		Description: "Force-stop an application by package name.",
	}, svc.toolStopApp)

	mcp.AddTool(server, &mcp.Tool{
		Name:        "install_apk",
		Description: "Install an APK supplied as base64 by streaming it directly to the device without host temp files.",
	}, svc.toolInstallAPK)

	mcp.AddTool(server, &mcp.Tool{
		Name:        "uninstall_app",
		Description: "Uninstall an application by package name (requires allowDestructive).",
	}, svc.toolUninstallApp)

	mcp.AddTool(server, &mcp.Tool{
		Name:        "push_file",
		Description: "Push base64 file data to an allowed device path by streaming it directly without host temp files.",
	}, svc.toolPushFile)

	mcp.AddTool(server, &mcp.Tool{
		Name:        "pull_file",
		Description: "Read a file from an allowed device path and return base64 data with size and SHA-256.",
	}, svc.toolPullFile)

	mcp.AddTool(server, &mcp.Tool{
		Name:        "reboot",
		Description: "Reboot the device, optionally into bootloader or recovery mode (requires allowDestructive).",
	}, svc.toolReboot)

	return server
}

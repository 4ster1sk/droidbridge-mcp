# AGENTS.md

Developer guide for `droidbridge-mcp`, a host-local MCP server that exposes
Android device operations through a dedicated, isolated `adb` server.

## Architecture

| Package | Responsibility |
| --- | --- |
| `internal/config` | JSON config loading/validation, private/ULA wireless CIDR checks, token loading and permission checks. |
| `internal/adb` | Safe `adb` execution: strict subcommand allowlist, serial validation, clean environment, isolated `HOME`, output caps and timeouts. Always talks to the dedicated adb server (`ADB_SERVER_SOCKET=tcp:127.0.0.1:<port>`). |
| `internal/device` | Device resolution (single online device when serial omitted), per-serial locking, screen-size cache, device-path/package validation. |
| `internal/audit` | Append-only daily JSONL audit log with SHA-256 hash chain (`prev`/`seq`), secret redaction, screenshot capture storage, pruning, querying and verification. |
| `internal/tools` | MCP tool surface and handlers. Every tool call is wrapped with audit recording. Destructive tools require `allowDestructive`. |
| `internal/httpserver` | Streamable HTTP MCP endpoint (`/mcp`) and `/healthz`; Host/Origin validation, constant-time bearer auth, body limits, concurrency limits, optional TLS, graceful shutdown. |
| `internal/stdioproxy` | Local stdio JSON-RPC to remote Streamable HTTP bridge. Never puts tokens in argv. |
| `internal/admin` | Minimal Unix socket server that accepts only `viewer_start`/`viewer_stop` JSON lines and writes them to the audit logger. Socket mode `0660`; stale socket removal only for sockets; never deletes regular files. |
| `internal/viewer` | Host `scrcpy` launcher. Passes `--no-control` by default; only omits it when `--control` is explicitly requested. Reports viewer events to admin socket with `viewer.jsonl` fallback. |
| `cmd/droidbridge` | Full CLI: `serve`, `stdio-proxy`, `view`, `token generate`, `check`, `devices`, `connect`, `pair`, `logs`, `logs verify`, `version`. |
| `packaging/` | Example config, hardened systemd unit, udev rules, sysusers config. |

## Security boundaries and invariants

- **Host isolation**: the service runs as its own user (`droidbridge`) with a
  dedicated adb server on port 5038. It never uses the user's default adb
  server or host shell.
- **Bearer auth is mandatory** for every `/mcp` request. Host and Origin
  headers are checked against `allowedHosts` to block DNS rebinding/CSRF.
- **No token in argv**: `stdio-proxy` reads tokens from `--token-file` or
  `DROIDBRIDGE_TOKEN`; `--token` is intentionally undefined.
- **Wireless policy**: MCP `connect_wireless`/`pair_wireless` only accept
  private RFC1918/ULA IP literals matching `wireless.allowCidrs`. Operator CLI
  `droidbridge connect`/`pair` are local trusted actions and are not subject to
  `allowCidrs`, but still use the dedicated adb server and validate inputs.
- **Device paths** are restricted to `devicePathPrefixes` with traversal
  rejection. Pairing codes and bearer tokens are redacted from audit records.
- **Viewer is view-only by default** (`--no-control`). Input control is opt-in
  via `--control`.
- **Audit integrity**: every audit record links to the previous raw JSON line
  via SHA-256. `droidbridge logs verify` fails on tampering. The admin socket
  cannot write arbitrary audit events: only `viewer_start` and `viewer_stop`.
- **Admin socket hardening**: 4 KiB max frame, 5 s read timeout, 16 max
  concurrent connections, `0660` mode (best-effort group `droidbridge-view`),
  `Lstat` + `ModeSocket` check before removing stale sockets.
- **Viewer reporting**: if the admin socket is unreachable, events append to
  `<XDG_STATE_HOME>/droidbridge/viewer.jsonl` (mode `0600`).

## Build and test

```sh
gofmt -w .
go vet ./...
go test -race ./...
make build      # -> bin/droidbridge
make dist       # -> dist/droidbridge-linux-{amd64,arm64} + SHA256SUMS
```

## Conventions

- Code comments and identifiers in English; `README.md` is in Japanese.
- Keep dependencies minimal (standard library + MCP SDK + `x/image`).
- Never invoke a host shell for adb/scrcpy commands; use argv slices.
- New MCP tools must validate input, enforce limits, and flow through
  `Service.runTool` so audit logging is automatic.
- Tests should use temp directories and fake scripts/binaries, never real
  devices.

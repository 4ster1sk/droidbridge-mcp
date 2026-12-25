#!/usr/bin/env bash
# Build Debian 12+ (.deb) packages for droidbridge-mcp from compiled binaries.
set -euo pipefail

usage() {
  cat <<'EOF'
Usage: packaging/build-deb.sh --version <ver> --arch <amd64|arm64> --bin <path> [--out-dir <dir>]
EOF
}

VERSION=""
ARCH=""
BIN_PATH=""
OUT_DIR="dist"

while [ $# -gt 0 ]; do
  case "$1" in
    --version)
      VERSION="$2"
      shift 2
      ;;
    --arch)
      ARCH="$2"
      shift 2
      ;;
    --bin)
      BIN_PATH="$2"
      shift 2
      ;;
    --out-dir)
      OUT_DIR="$2"
      shift 2
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      echo "unknown argument: $1" >&2
      usage >&2
      exit 2
      ;;
  esac
done

if [ -z "$VERSION" ] || [ -z "$ARCH" ] || [ -z "$BIN_PATH" ]; then
  usage >&2
  exit 2
fi

case "$ARCH" in
  amd64|arm64) ;;
  *)
    echo "unsupported Debian architecture: $ARCH (expected amd64 or arm64)" >&2
    exit 2
    ;;
esac

if [ ! -f "$BIN_PATH" ]; then
  echo "binary not found: $BIN_PATH" >&2
  exit 2
fi

# Normalize git/tag version strings into valid Debian versions (must start with a digit).
normalize_deb_version() {
  local raw="$1"
  raw="${raw#v}"
  # Replace characters disallowed in Debian versions with '.'.
  raw="$(printf '%s' "$raw" | sed -E 's/[^0-9A-Za-z.+:~-]+/./g')"
  if [[ "$raw" =~ ^[0-9] ]]; then
    # Convert pre-release hyphens like 1.2.3-rc1 into 1.2.3~rc1 so releases sort newer.
    raw="$(printf '%s' "$raw" | sed -E 's/-((alpha|beta|rc)[0-9A-Za-z.]*)/~\1/')"
    printf '%s\n' "$raw"
  else
    printf '0.0.0~%s\n' "$raw"
  fi
}

DEB_VERSION="$(normalize_deb_version "$VERSION")"
if command -v dpkg >/dev/null 2>&1; then
  dpkg --validate-version "$DEB_VERSION"
fi

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"

STAGE="$(mktemp -d)"
trap 'rm -rf "$STAGE"' EXIT

PKG_ROOT="$STAGE/pkg"
install -d -m 0755 \
  "$PKG_ROOT/DEBIAN" \
  "$PKG_ROOT/usr/bin" \
  "$PKG_ROOT/usr/lib/systemd/system" \
  "$PKG_ROOT/usr/lib/sysusers.d" \
  "$PKG_ROOT/usr/lib/udev/rules.d" \
  "$PKG_ROOT/usr/share/doc/droidbridge-mcp" \
  "$PKG_ROOT/etc/droidbridge"

# Binary
install -m 0755 "$BIN_PATH" "$PKG_ROOT/usr/bin/droidbridge"

# Systemd unit adjusted for /usr/bin/droidbridge
sed 's|ExecStart=/usr/local/bin/droidbridge|ExecStart=/usr/bin/droidbridge|' \
  "$REPO_ROOT/packaging/droidbridge.service" \
  > "$PKG_ROOT/usr/lib/systemd/system/droidbridge.service"
chmod 0644 "$PKG_ROOT/usr/lib/systemd/system/droidbridge.service"

# sysusers & udev rules
install -m 0644 "$REPO_ROOT/packaging/sysusers.conf" \
  "$PKG_ROOT/usr/lib/sysusers.d/droidbridge.conf"
install -m 0644 "$REPO_ROOT/packaging/51-android.rules" \
  "$PKG_ROOT/usr/lib/udev/rules.d/51-droidbridge-android.rules"

# Default config (safe loopback default for fresh package installs)
cat > "$PKG_ROOT/etc/droidbridge/config.json" <<'EOF'
{
  "listen": "127.0.0.1:8765",
  "allowedHosts": [
    "127.0.0.1:8765",
    "localhost:8765"
  ],
  "tokenFile": "/etc/droidbridge/token",
  "tls": {
    "certFile": "",
    "keyFile": ""
  },
  "adb": {
    "path": "/usr/bin/adb",
    "serverPort": 5038
  },
  "limits": {
    "maxConcurrent": 4,
    "execTimeoutSec": 60,
    "maxOutputBytes": 1048576,
    "maxTransferBytes": 8388608,
    "maxRequestBytes": 12582912
  },
  "wireless": {
    "allowCidrs": []
  },
  "allowDestructive": false,
  "devicePathPrefixes": [
    "/sdcard/",
    "/data/local/tmp/"
  ],
  "audit": {
    "dir": "/var/lib/droidbridge/audit",
    "retentionDays": 90,
    "saveScreenshots": true,
    "screenshotRetentionDays": 30
  },
  "viewer": {
    "scrcpyPath": "/usr/bin/scrcpy",
    "adminSocket": "/run/droidbridge/admin.sock"
  }
}
EOF
chmod 0640 "$PKG_ROOT/etc/droidbridge/config.json"

# Documentation
install -m 0644 "$REPO_ROOT/README.md" \
  "$PKG_ROOT/usr/share/doc/droidbridge-mcp/README.md"
install -m 0644 "$REPO_ROOT/packaging/config.example.json" \
  "$PKG_ROOT/usr/share/doc/droidbridge-mcp/config.example.json"

INSTALLED_SIZE="$(du -sk "$PKG_ROOT/usr" "$PKG_ROOT/etc" | awk '{s+=$1} END {print s}')"

cat > "$PKG_ROOT/DEBIAN/control" <<EOF
Package: droidbridge-mcp
Version: ${DEB_VERSION}
Section: utils
Priority: optional
Architecture: ${ARCH}
Maintainer: droidbridge-mcp maintainers <noreply@users.noreply.github.com>
Depends: adb
Recommends: scrcpy, systemd
Installed-Size: ${INSTALLED_SIZE}
Homepage: https://github.com/4ster1sk/droidbridge-mcp
Description: Isolated Android debugging MCP server over ADB
 droidbridge-mcp exposes Android devices connected via USB or wireless ADB
 over Streamable HTTP MCP with strict host Linux isolation, a dedicated ADB
 server, hash-chained JSONL audit logging, and a separate scrcpy host viewer.
EOF

cat > "$PKG_ROOT/DEBIAN/conffiles" <<'EOF'
/etc/droidbridge/config.json
EOF

cat > "$PKG_ROOT/DEBIAN/postinst" <<'EOF'
#!/bin/sh
set -e

if [ "$1" = "configure" ]; then
  if command -v systemd-sysusers >/dev/null 2>&1; then
    systemd-sysusers /usr/lib/sysusers.d/droidbridge.conf || true
  fi

  # Fallback if systemd-sysusers did not create the accounts (e.g. minimal containers).
  if ! getent group plugdev >/dev/null 2>&1; then
    groupadd --system plugdev || true
  fi
  if ! getent group droidbridge >/dev/null 2>&1; then
    groupadd --system droidbridge || true
  fi
  if ! getent group droidbridge-view >/dev/null 2>&1; then
    groupadd --system droidbridge-view || true
  fi
  if ! getent passwd droidbridge >/dev/null 2>&1; then
    useradd --system --gid droidbridge --groups droidbridge-view \
      --home-dir /var/lib/droidbridge --no-create-home \
      --shell /usr/sbin/nologin droidbridge || true
  fi

  if getent group droidbridge-view >/dev/null 2>&1; then
    chown root:droidbridge-view /etc/droidbridge
    chmod 0750 /etc/droidbridge
    if [ -f /etc/droidbridge/config.json ]; then
      chown root:droidbridge-view /etc/droidbridge/config.json
      chmod 0640 /etc/droidbridge/config.json
    fi
  fi

  if [ -d /run/udev ] && command -v udevadm >/dev/null 2>&1; then
    udevadm control --reload-rules || true
  fi

  if [ -d /run/systemd/system ] && command -v systemctl >/dev/null 2>&1; then
    systemctl daemon-reload || true
  fi

  if [ ! -f /etc/droidbridge/token ]; then
    echo "droidbridge-mcp installed. Next steps:"
    echo "  1. Generate a bearer token:"
    echo "     sudo droidbridge token generate --out /etc/droidbridge/token"
    echo "     sudo chown droidbridge:droidbridge /etc/droidbridge/token"
    echo "  2. Review /etc/droidbridge/config.json and run:"
    echo "     sudo systemctl enable --now droidbridge.service"
  fi
fi

exit 0
EOF
chmod 0755 "$PKG_ROOT/DEBIAN/postinst"

cat > "$PKG_ROOT/DEBIAN/prerm" <<'EOF'
#!/bin/sh
set -e

if [ "$1" = "remove" ] || [ "$1" = "deconfigure" ]; then
  if [ -d /run/systemd/system ] && command -v systemctl >/dev/null 2>&1; then
    if systemctl is-active --quiet droidbridge.service; then
      systemctl stop droidbridge.service || true
    fi
  fi
fi

exit 0
EOF
chmod 0755 "$PKG_ROOT/DEBIAN/prerm"

cat > "$PKG_ROOT/DEBIAN/postrm" <<'EOF'
#!/bin/sh
set -e

if [ -d /run/systemd/system ] && command -v systemctl >/dev/null 2>&1; then
  systemctl daemon-reload || true
fi

if [ "$1" = "purge" ]; then
  rm -f /etc/droidbridge/token
  rmdir --ignore-fail-on-non-empty /etc/droidbridge 2>/dev/null || true
fi

exit 0
EOF
chmod 0755 "$PKG_ROOT/DEBIAN/postrm"

mkdir -p "$OUT_DIR"
OUT_FILE="${OUT_DIR}/droidbridge-mcp_${DEB_VERSION}_${ARCH}.deb"
# Use xz compression for broad Debian 12 (bookworm) and newer compatibility.
dpkg-deb --root-owner-group -Zxz --build "$PKG_ROOT" "$OUT_FILE"
echo "Built $OUT_FILE"

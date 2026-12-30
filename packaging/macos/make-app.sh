#!/usr/bin/env bash
# Package the compiled `omesh` binary into a clean, ad-hoc signed,
# double-clickable `Omamobile Chat.app` bundle for macOS, with optional
# LaunchAgent installation for background `omesh up`.

set -euo pipefail

usage() {
  cat <<'EOF'
Usage: make-app.sh [options]

Options:
  --binary <path>          Path to compiled `omesh` binary (auto-detected if omitted)
  --out <dir>              Output directory for "Omamobile Chat.app" (default: ./dist)
  --port <port>            Local omesh UI port (default: 7474)
  --version <ver>          CFBundleShortVersionString (default: 0.1.0)
  --install-launchagent    Also install ~/Library/LaunchAgents/org.omamobile.omesh.plist
  --uninstall-launchagent  Unload and remove ~/Library/LaunchAgents/org.omamobile.omesh.plist
  --no-sign                Skip ad-hoc codesign (useful on non-macOS CI)
  --allow-placeholder      Allow creating bundle without a built omesh binary (for testing)
  -h, --help               Show this help
EOF
}

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd)"

BINARY=""
OUT_DIR="${REPO_ROOT}/dist"
PORT="7474"
VERSION="0.1.0"
INSTALL_LA=0
UNINSTALL_LA=0
NO_SIGN=0
ALLOW_PLACEHOLDER=0

while [[ $# -gt 0 ]]; do
  case "$1" in
    --binary) BINARY="$2"; shift 2 ;;
    --out) OUT_DIR="$2"; shift 2 ;;
    --port) PORT="$2"; shift 2 ;;
    --version) VERSION="$2"; shift 2 ;;
    --install-launchagent) INSTALL_LA=1; shift ;;
    --uninstall-launchagent) UNINSTALL_LA=1; shift ;;
    --no-sign) NO_SIGN=1; shift ;;
    --allow-placeholder) ALLOW_PLACEHOLDER=1; shift ;;
    -h|--help) usage; exit 0 ;;
    *) echo "Unknown option: $1" >&2; usage >&2; exit 2 ;;
  esac
done

LA_PLIST="${HOME}/Library/LaunchAgents/org.omamobile.omesh.plist"

if [[ "$UNINSTALL_LA" -eq 1 ]]; then
  if [[ -f "$LA_PLIST" ]]; then
    if command -v launchctl >/dev/null 2>&1; then
      launchctl bootout "gui/$(id -u)" "$LA_PLIST" 2>/dev/null || true
    fi
    rm -f "$LA_PLIST"
    echo "Removed LaunchAgent: $LA_PLIST"
  else
    echo "LaunchAgent not installed: $LA_PLIST"
  fi
  exit 0
fi

if [[ -z "$BINARY" ]]; then
  for cand in \
    "${REPO_ROOT}/target/release/omesh" \
    "${REPO_ROOT}/target/debug/omesh" \
    "$(command -v omesh 2>/dev/null || true)"; do
    if [[ -n "$cand" && -x "$cand" ]]; then
      BINARY="$cand"
      break
    fi
  done
fi

if [[ -z "$BINARY" || ! -x "$BINARY" ]]; then
  if [[ "$ALLOW_PLACEHOLDER" -eq 0 ]]; then
    echo "error: compiled 'omesh' binary not found. Run 'cargo build --release --bin omesh' or pass --binary <path>." >&2
    exit 1
  fi
fi

mkdir -p "$OUT_DIR"
APP_DIR="${OUT_DIR}/Omamobile Chat.app"
CONTENTS="${APP_DIR}/Contents"
MACOS_DIR="${CONTENTS}/MacOS"
RES_DIR="${CONTENTS}/Resources"

rm -rf "$APP_DIR"
mkdir -p "$MACOS_DIR" "$RES_DIR"

if [[ -n "$BINARY" && -x "$BINARY" ]]; then
  cp -f "$BINARY" "${MACOS_DIR}/omesh"
  chmod 0755 "${MACOS_DIR}/omesh"
else
  cat > "${MACOS_DIR}/omesh" <<'EOF'
#!/usr/bin/env bash
echo "omesh binary placeholder — rebuild with cargo build --release --bin omesh" >&2
exit 1
EOF
  chmod 0755 "${MACOS_DIR}/omesh"
fi

# Clean minimalist dark-mode Session/Omamobile mesh icon (SVG)
cat > "${RES_DIR}/omamobile-chat.svg" <<'EOF'
<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 512 512">
  <defs>
    <linearGradient id="bg" x1="0%" y1="0%" x2="100%" y2="100%">
      <stop offset="0%" stop-color="#0b1014"/>
      <stop offset="100%" stop-color="#141e26"/>
    </linearGradient>
    <linearGradient id="accent" x1="0%" y1="0%" x2="100%" y2="100%">
      <stop offset="0%" stop-color="#00f782"/>
      <stop offset="100%" stop-color="#00b8d4"/>
    </linearGradient>
  </defs>
  <rect width="512" height="512" rx="112" fill="url(#bg)"/>
  <circle cx="256" cy="256" r="144" fill="none" stroke="url(#accent)" stroke-width="26"/>
  <circle cx="256" cy="144" r="24" fill="#00f782"/>
  <circle cx="160" cy="312" r="24" fill="#00d8ab"/>
  <circle cx="352" cy="312" r="24" fill="#00b8d4"/>
  <path d="M256 168 L178 294 M256 168 L334 294 M184 312 L328 312" stroke="url(#accent)" stroke-width="14" stroke-linecap="round"/>
  <circle cx="256" cy="256" r="34" fill="#0b1014" stroke="#00f782" stroke-width="14"/>
</svg>
EOF

# Generate a valid macOS AppIcon.icns using Python stdlib PNG+ICNS packing
# (works reliably with zero external image tools).
python3 - "${RES_DIR}/AppIcon.icns" <<'PYEOF'
import math, struct, sys, zlib
from pathlib import Path

def make_png(size: int) -> bytes:
    w = h = size
    cx = cy = size / 2.0
    r_outer = size * 0.36
    r_inner = size * 0.28
    r_dot = size * 0.11
    raw = bytearray()
    for y in range(h):
        raw.append(0)
        for x in range(w):
            dx = x - cx
            dy = y - cy
            d = math.hypot(dx, dy)
            # Rounded-square dark background
            edge = size * 0.44
            ax, ay = abs(dx), abs(dy)
            corner = size * 0.18
            if ax > edge - corner and ay > edge - corner:
                cd = math.hypot(ax - (edge - corner), ay - (edge - corner))
                inside = cd <= corner
            else:
                inside = ax <= edge and ay <= edge
            if not inside:
                raw.extend((0, 0, 0, 0))
            elif r_inner <= d <= r_outer or d <= r_dot:
                # Neon green -> cyan gradient
                t = max(0.0, min(1.0, (x + y) / (2.0 * size)))
                r = 0
                g = int(247 * (1.0 - t) + 184 * t)
                b = int(130 * (1.0 - t) + 212 * t)
                raw.extend((r, g, b, 255))
            else:
                raw.extend((14, 22, 29, 255))

    def chunk(tag: bytes, data: bytes) -> bytes:
        crc = zlib.crc32(tag + data) & 0xFFFFFFFF
        return struct.pack(">I", len(data)) + tag + data + struct.pack(">I", crc)

    ihdr = struct.pack(">IIBBBBB", w, h, 8, 6, 0, 0, 0)
    return (
        b"\x89PNG\r\n\x1a\n"
        + chunk(b"IHDR", ihdr)
        + chunk(b"IDAT", zlib.compress(bytes(raw), 6))
        + chunk(b"IEND", b"")
    )

# Pack 128x128 (ic07) and 256x256 (ic08) PNG icons inside an Apple ICNS container
entries = []
for icon_type, px in ((b"ic07", 128), (b"ic08", 256)):
    png = make_png(px)
    entries.append(icon_type + struct.pack(">I", 8 + len(png)) + png)
body = b"".join(entries)
icns = b"icns" + struct.pack(">I", 8 + len(body)) + body
Path(sys.argv[1]).write_bytes(icns)
PYEOF

# Launcher script: starts omesh daemon if not listening, then opens the Session-style dark UI
cat > "${MACOS_DIR}/omamobile-chat-launcher" <<EOF
#!/usr/bin/env bash
set -euo pipefail

DIR="\$(cd "\$(dirname "\${BASH_SOURCE[0]}")" && pwd)"
OMESH_BIN="\${DIR}/omesh"
PORT="\${OMESH_PORT:-${PORT}}"
URL="http://127.0.0.1:\${PORT}"
LOG_DIR="\${HOME}/Library/Logs"
LOG_FILE="\${LOG_DIR}/omamobile-omesh.log"
mkdir -p "\$LOG_DIR"

is_running() {
  if command -v nc >/dev/null 2>&1; then
    nc -z 127.0.0.1 "\$PORT" >/dev/null 2>&1
  else
    curl -fsS --max-time 1 "\$URL" >/dev/null 2>&1
  fi
}

if ! is_running; then
  nohup "\$OMESH_BIN" up --bind "127.0.0.1:\${PORT}" >>"\$LOG_FILE" 2>&1 </dev/null &
  for _ in \$(seq 1 25); do
    if is_running; then
      break
    fi
    sleep 0.2
  done
fi

# Prefer standalone app-mode Chromium window for clean Session-style dark UI
for app in \
  "/Applications/Brave Browser.app/Contents/MacOS/Brave Browser" \
  "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome" \
  "/Applications/Chromium.app/Contents/MacOS/Chromium"; do
  if [[ -x "\$app" ]]; then
    exec "\$app" --app="\$URL" --new-window >/dev/null 2>&1 &
    exit 0
  fi
done

open "\$URL"
EOF
chmod 0755 "${MACOS_DIR}/omamobile-chat-launcher"

cat > "${CONTENTS}/Info.plist" <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>CFBundleDevelopmentRegion</key>
  <string>en</string>
  <key>CFBundleDisplayName</key>
  <string>Omamobile Chat</string>
  <key>CFBundleExecutable</key>
  <string>omamobile-chat-launcher</string>
  <key>CFBundleIconFile</key>
  <string>AppIcon</string>
  <key>CFBundleIdentifier</key>
  <string>org.omamobile.chat</string>
  <key>CFBundleInfoDictionaryVersion</key>
  <string>6.0</string>
  <key>CFBundleName</key>
  <string>Omamobile Chat</string>
  <key>CFBundlePackageType</key>
  <string>APPL</string>
  <key>CFBundleShortVersionString</key>
  <string>${VERSION}</string>
  <key>CFBundleVersion</key>
  <string>${VERSION}</string>
  <key>LSMinimumSystemVersion</key>
  <string>13.0</string>
  <key>NSHighResolutionCapable</key>
  <true/>
  <key>CFBundleURLTypes</key>
  <array>
    <dict>
      <key>CFBundleURLName</key>
      <string>org.omamobile.omesh</string>
      <key>CFBundleURLSchemes</key>
      <array>
        <string>omesh</string>
      </array>
    </dict>
  </array>
</dict>
</plist>
EOF

if [[ "$NO_SIGN" -eq 0 ]] && command -v codesign >/dev/null 2>&1; then
  codesign --force --deep --sign - "$APP_DIR"
fi

echo "Built macOS app bundle: $APP_DIR"

if [[ "$INSTALL_LA" -eq 1 ]]; then
  mkdir -p "${HOME}/Library/LaunchAgents" "${HOME}/Library/Logs"
  ABS_OMESH="$(cd "${MACOS_DIR}" && pwd)/omesh"
  cat > "$LA_PLIST" <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key>
  <string>org.omamobile.omesh</string>
  <key>ProgramArguments</key>
  <array>
    <string>${ABS_OMESH}</string>
    <string>up</string>
    <string>--bind</string>
    <string>127.0.0.1:${PORT}</string>
  </array>
  <key>RunAtLoad</key>
  <true/>
  <key>KeepAlive</key>
  <true/>
  <key>StandardOutPath</key>
  <string>${HOME}/Library/Logs/omamobile-omesh.log</string>
  <key>StandardErrorPath</key>
  <string>${HOME}/Library/Logs/omamobile-omesh.log</string>
</dict>
</plist>
EOF
  echo "Installed LaunchAgent: $LA_PLIST"
  if command -v launchctl >/dev/null 2>&1; then
    launchctl bootout "gui/$(id -u)" "$LA_PLIST" 2>/dev/null || true
    launchctl bootstrap "gui/$(id -u)" "$LA_PLIST" || true
    echo "Loaded LaunchAgent org.omamobile.omesh"
  fi
fi

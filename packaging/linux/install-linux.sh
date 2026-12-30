#!/usr/bin/env bash
# User-local Linux installer for Omamobile `omesh` (~/.local/bin, desktop entry,
# file manager send action, icon, and systemd --user service).

set -euo pipefail

usage() {
  cat <<'EOF'
Usage: install-linux.sh [options]

Options:
  --binary <path>    Path to compiled `omesh` binary (auto-detected if omitted)
  --prefix <dir>     Install prefix (default: ~/.local)
  --no-enable        Do not run `systemctl --user enable --now omesh.service`
  --dry-run          Print install actions without modifying the filesystem
  -h, --help         Show this help
EOF
}

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd)"

BINARY=""
PREFIX="${HOME}/.local"
ENABLE_SERVICE=1
DRY_RUN=0

while [[ $# -gt 0 ]]; do
  case "$1" in
    --binary) BINARY="$2"; shift 2 ;;
    --prefix) PREFIX="$2"; shift 2 ;;
    --no-enable) ENABLE_SERVICE=0; shift ;;
    --dry-run) DRY_RUN=1; shift ;;
    -h|--help) usage; exit 0 ;;
    *) echo "Unknown option: $1" >&2; usage >&2; exit 2 ;;
  esac
done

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

if [[ "$DRY_RUN" -eq 0 && ( -z "$BINARY" || ! -x "$BINARY" ) ]]; then
  echo "error: compiled 'omesh' binary not found. Run 'cargo build --release --bin omesh' or pass --binary <path>." >&2
  exit 1
fi

BIN_DIR="${PREFIX}/bin"
APP_DIR="${PREFIX}/share/applications"
KIO_DIR="${PREFIX}/share/kio/servicemenus"
ICON_DIR="${PREFIX}/share/icons/hicolor/scalable/apps"
NAUTILUS_DIR="${PREFIX}/share/nautilus/scripts"
SYSTEMD_USER_DIR="${XDG_CONFIG_HOME:-${HOME}/.config}/systemd/user"

run() {
  if [[ "$DRY_RUN" -eq 1 ]]; then
    printf '[dry-run] '
    printf '%q ' "$@"
    printf '\n'
  else
    "$@"
  fi
}

run install -d "$BIN_DIR" "$APP_DIR" "$KIO_DIR" "$ICON_DIR" "$NAUTILUS_DIR" "$SYSTEMD_USER_DIR"
run install -m 0755 "${BINARY:-target/release/omesh}" "${BIN_DIR}/omesh"
run install -m 0644 "${SCRIPT_DIR}/org.omamobile.Chat.desktop" "${APP_DIR}/org.omamobile.Chat.desktop"
run install -m 0644 "${SCRIPT_DIR}/omesh-send-action.desktop" "${KIO_DIR}/omesh-send-action.desktop"

# Rewrite ExecStart in user unit to match chosen --prefix
if [[ "$DRY_RUN" -eq 1 ]]; then
  echo "[dry-run] install systemd user unit -> ${SYSTEMD_USER_DIR}/omesh.service (ExecStart=${BIN_DIR}/omesh up --bind 127.0.0.1:7474)"
  echo "[dry-run] install Nautilus script -> ${NAUTILUS_DIR}/Send via Omamobile Iroh"
  echo "[dry-run] install SVG icon -> ${ICON_DIR}/org.omamobile.Chat.svg"
else
  sed "s|%h/.local/bin/omesh|${BIN_DIR}/omesh|g" \
    "${SCRIPT_DIR}/omesh-user.service" > "${SYSTEMD_USER_DIR}/omesh.service"
  chmod 0644 "${SYSTEMD_USER_DIR}/omesh.service"

  cat > "${NAUTILUS_DIR}/Send via Omamobile Iroh" <<EOF
#!/usr/bin/env bash
exec "${BIN_DIR}/omesh" send-file "\$@"
EOF
  chmod 0755 "${NAUTILUS_DIR}/Send via Omamobile Iroh"

  cat > "${ICON_DIR}/org.omamobile.Chat.svg" <<'EOF'
<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 512 512">
  <rect width="512" height="512" rx="112" fill="#0e161d"/>
  <circle cx="256" cy="256" r="144" fill="none" stroke="#00f782" stroke-width="26"/>
  <circle cx="256" cy="256" r="36" fill="#00f782"/>
</svg>
EOF

  if command -v update-desktop-database >/dev/null 2>&1; then
    update-desktop-database "$APP_DIR" 2>/dev/null || true
  fi
fi

if [[ "$ENABLE_SERVICE" -eq 1 ]]; then
  if [[ "$DRY_RUN" -eq 1 ]]; then
    echo "[dry-run] systemctl --user daemon-reload && systemctl --user enable --now omesh.service"
  elif command -v systemctl >/dev/null 2>&1; then
    systemctl --user daemon-reload || true
    systemctl --user enable --now omesh.service || true
  fi
fi

echo "Installed Omamobile omesh into ${PREFIX}"

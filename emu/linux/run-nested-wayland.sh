#!/usr/bin/env bash
# Zero-VM nested Wayland preview for rapid mobile UI iteration on a Linux
# Wayland desktop. Launches nested Hyprland (omarchy-mobile) or phoc+phosh
# (phosh-mobile) in a portrait window (default 540x1200).

set -euo pipefail

usage() {
  cat <<'EOF'
Usage: run-nested-wayland.sh [options]

Options:
  --flavor <omarchy-mobile|phosh-mobile>  Session to preview (default: omarchy-mobile)
  --resolution <WxH>                      Portrait window size (default: 540x1200)
  --scale <N>                             Output scale factor (default: 1)
  --config <path>                         Extra/base compositor config to include
  --dry-run                               Print launch environment & command and exit 0
  -h, --help                              Show this help
EOF
}

FLAVOR="omarchy-mobile"
RESOLUTION="540x1200"
SCALE="1"
USER_CONFIG=""
DRY_RUN=0

while [[ $# -gt 0 ]]; do
  case "$1" in
    --flavor) FLAVOR="$2"; shift 2 ;;
    --resolution|--portrait) RESOLUTION="$2"; shift 2 ;;
    --scale) SCALE="$2"; shift 2 ;;
    --config) USER_CONFIG="$2"; shift 2 ;;
    --dry-run) DRY_RUN=1; shift ;;
    -h|--help) usage; exit 0 ;;
    *) echo "Unknown option: $1" >&2; usage >&2; exit 2 ;;
  esac
done

if [[ "$FLAVOR" != "omarchy-mobile" && "$FLAVOR" != "phosh-mobile" ]]; then
  echo "error: unsupported --flavor '$FLAVOR' (expected omarchy-mobile or phosh-mobile)" >&2
  exit 2
fi

if [[ ! "$RESOLUTION" =~ ^[0-9]+x[0-9]+$ ]]; then
  echo "error: invalid --resolution '$RESOLUTION' (expected WxH like 540x1200)" >&2
  exit 2
fi

WIDTH="${RESOLUTION%x*}"
HEIGHT="${RESOLUTION#*x}"

if [[ "$DRY_RUN" -eq 0 && -z "${WAYLAND_DISPLAY:-}" ]]; then
  echo "error: WAYLAND_DISPLAY is not set. Run this inside an active Linux Wayland session." >&2
  exit 1
fi

TMP_CONF=""
cleanup() {
  if [[ -n "$TMP_CONF" && -f "$TMP_CONF" ]]; then
    rm -f "$TMP_CONF"
  fi
}
trap cleanup EXIT

if [[ "$FLAVOR" == "omarchy-mobile" ]]; then
  if [[ "$DRY_RUN" -eq 0 ]] && ! command -v Hyprland >/dev/null 2>&1; then
    echo "error: Hyprland not found in PATH." >&2
    exit 1
  fi
  CONF_PATH="/tmp/omamobile-nested-hyprland.conf"
  if [[ "$DRY_RUN" -eq 0 ]]; then
    TMP_CONF="$(mktemp /tmp/omamobile-nested-hyprland.XXXXXX.conf)"
    CONF_PATH="$TMP_CONF"
    {
      echo "# Auto-generated nested portrait config for omarchy-mobile (${WIDTH}x${HEIGHT})"
      echo "monitor=WL-1,${WIDTH}x${HEIGHT}@60,0x0,${SCALE}"
      if [[ -n "$USER_CONFIG" && -f "$USER_CONFIG" ]]; then
        echo "source = ${USER_CONFIG}"
      fi
    } > "$CONF_PATH"
  fi
  ENV_CMD=(
    env
    "WLR_BACKENDS=wayland"
    "AQ_BACKENDS=wayland"
    "QT_QPA_PLATFORM=wayland"
    "GDK_BACKEND=wayland"
    "OMAMOBILE_NESTED=1"
  )
  RUN_CMD=(Hyprland -c "$CONF_PATH")
else
  if [[ "$DRY_RUN" -eq 0 ]]; then
    if ! command -v phoc >/dev/null 2>&1; then
      echo "error: phoc not found in PATH." >&2
      exit 1
    fi
    if ! command -v phosh >/dev/null 2>&1; then
      echo "error: phosh not found in PATH." >&2
      exit 1
    fi
  fi
  CONF_PATH="/tmp/omamobile-nested-phoc.ini"
  if [[ "$DRY_RUN" -eq 0 ]]; then
    TMP_CONF="$(mktemp /tmp/omamobile-nested-phoc.XXXXXX.ini)"
    CONF_PATH="$TMP_CONF"
    {
      echo "[output:WL-1]"
      echo "mode = ${WIDTH}x${HEIGHT}"
      echo "scale = ${SCALE}"
      if [[ -n "$USER_CONFIG" && -f "$USER_CONFIG" ]]; then
        cat "$USER_CONFIG"
      fi
    } > "$CONF_PATH"
  fi
  ENV_CMD=(
    env
    "WLR_BACKENDS=wayland"
    "G_MESSAGES_DEBUG=phosh"
    "OMAMOBILE_NESTED=1"
  )
  RUN_CMD=(phoc -C "$CONF_PATH" -E phosh)
fi

if [[ "$DRY_RUN" -eq 1 ]]; then
  for arg in "${ENV_CMD[@]}" "${RUN_CMD[@]}"; do
    if [[ "$arg" =~ ^[A-Za-z0-9_./:=,@+-]+$ ]]; then
      printf '%s ' "$arg"
    else
      printf '%q ' "$arg"
    fi
  done
  printf '\n'
  exit 0
fi

exec "${ENV_CMD[@]}" "${RUN_CMD[@]}"

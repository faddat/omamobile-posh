#!/usr/bin/env bash
# First-boot PIN provisioning and mandatory change prompt for Omamobile / Phosh Mobile.
#
# All fresh builds default the initial lockscreen PIN to 12345678 so users can
# unlock the device immediately, then prompt the user to set a personal 8-12
# digit PIN on first boot and clear the pending marker.

set -euo pipefail

DEFAULT_INITIAL_PIN="12345678"
DEFAULT_USER="${OMESH_USER:-handset}"
MARKER_DIR="${OMESH_STATE_DIR:-/var/lib/omesh}"
MARKER_FILE="${MARKER_DIR}/first-boot-pin-pending"

usage() {
    cat <<'EOF'
Usage:
  first-boot-pin.sh --provision [--user <name>] [--dry-run]
      Set the initial first-boot PIN (12345678) and arm the first-boot change prompt.

  first-boot-pin.sh --prompt [--user <name>] [--dry-run]
      If first-boot PIN change is still pending, prompt the user to pick a new
      8-12 digit PIN (rejecting 12345678), update the user password, and clear the marker.
EOF
}

MODE=""
TARGET_USER="${DEFAULT_USER}"
DRY_RUN=0

while [[ $# -gt 0 ]]; do
    case "$1" in
        --provision) MODE="provision"; shift ;;
        --prompt)    MODE="prompt"; shift ;;
        --user)      TARGET_USER="${2:?missing user}"; shift 2 ;;
        --dry-run)   DRY_RUN=1; shift ;;
        -h|--help)   usage; exit 0 ;;
        *)           printf 'ERROR: unknown argument: %s\n' "$1" >&2; exit 1 ;;
    esac
done

[[ -n "${MODE}" ]] || { usage >&2; exit 1; }

valid_new_pin() {
    local pin="$1"
    [[ "${pin}" =~ ^[0-9]{8,12}$ ]] || return 1
    [[ "${pin}" != "${DEFAULT_INITIAL_PIN}" ]] || return 1
    return 0
}

if [[ "${MODE}" == "provision" ]]; then
    if [[ "${DRY_RUN}" -eq 1 ]]; then
        printf '[dry-run] would set initial PIN %s for user %s and create %s\n' \
            "${DEFAULT_INITIAL_PIN}" "${TARGET_USER}" "${MARKER_FILE}"
        exit 0
    fi
    printf '%s:%s\n' "${TARGET_USER}" "${DEFAULT_INITIAL_PIN}" | /usr/bin/chpasswd
    install -d -m 0700 "${MARKER_DIR}"
    printf 'pending\n' > "${MARKER_FILE}"
    chmod 0600 "${MARKER_FILE}"
    exit 0
fi

# --prompt mode
if [[ ! -f "${MARKER_FILE}" ]]; then
    exit 0
fi

if [[ "${DRY_RUN}" -eq 1 ]]; then
    printf '[dry-run] first-boot PIN change pending at %s for user %s\n' "${MARKER_FILE}" "${TARGET_USER}"
    exit 0
fi

read_pin_gui() {
    zenity --password --title="Set Your Device PIN" \
        --text="Welcome to Omamobile. Replace the default PIN (12345678) with a new 8–12 digit PIN:" \
        2>/dev/null || return 1
}

read_pin_tty() {
    local label="$1"
    local val=""
    read -r -s -p "${label}" val
    printf '\n' >&2
    printf '%s' "${val}"
}

while true; do
    if [[ -n "${WAYLAND_DISPLAY:-}${DISPLAY:-}" ]] && command -v zenity >/dev/null 2>&1; then
        pin1="$(read_pin_gui)" || exit 0
        pin2="$(zenity --password --title="Confirm Your Device PIN" --text="Re-enter your new 8–12 digit PIN:" 2>/dev/null)" || exit 0
    elif [[ -t 0 ]]; then
        pin1="$(read_pin_tty "Enter new 8-12 digit PIN (not 12345678): ")"
        pin2="$(read_pin_tty "Confirm new PIN: ")"
    else
        printf 'First-boot PIN change pending for %s; run first-boot-pin.sh --prompt interactively.\n' "${TARGET_USER}" >&2
        exit 0
    fi

    if [[ "${pin1}" != "${pin2}" ]]; then
        printf 'PINs did not match. Try again.\n' >&2
        continue
    fi
    if ! valid_new_pin "${pin1}"; then
        printf 'PIN must be 8-12 digits and cannot remain 12345678.\n' >&2
        continue
    fi

    printf '%s:%s\n' "${TARGET_USER}" "${pin1}" | /usr/bin/chpasswd
    rm -f "${MARKER_FILE}"
    printf 'Device PIN updated for %s.\n' "${TARGET_USER}"
    break
done

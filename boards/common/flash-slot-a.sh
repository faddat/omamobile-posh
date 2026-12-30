#!/usr/bin/env bash
# Safe Fastboot Slot-A Flasher for Omamobile Pixels (akita / komodo).
#
# Architecture: Slot A = Omamobile (Hyprland + Quickshell + omesh),
#               Slot B = Protected stock Android.
#
# Invariants:
# - Verifies connected device `product` matches BOARD_CODENAME from device.conf.
# - Verifies Slot B is healthy (`slot-successful:b == yes` and `slot-unbootable:b == no`)
#   and bootloader is unlocked before flashing ANY `*_a` partition.
# - NEVER writes to Slot B (`*_b`), vbmeta*, modem*, radio*, efs*, persist*, devinfo,
#   abl*, bl*, or super.
# - NEVER writes to `userdata` unless BOTH --flash-userdata and --confirm-userdata-wipe
#   are explicitly passed.
# - Supports --dry-run (safe offline check) and --return-android (verifies Slot B and
#   switches back with `--set-active=b`).

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd)"

BOARD=""
IMAGES_DIR=""
SERIAL=""
FLASH_USERDATA=0
CONFIRM_USERDATA_WIPE=0
RETURN_ANDROID=0
DRY_RUN=0
FASTBOOT_BIN="${FASTBOOT_BIN:-fastboot}"

usage() {
    cat <<'EOF'
Usage: flash-slot-a.sh --board <akita|komodo> [options]

Options:
  --board <akita|komodo>   Target Pixel board codename (loads boards/<board>/device.conf)
  --images-dir <dir>       Directory containing Slot-A v4 images (boot.img, init_boot.img,
                           vendor_boot.img, vendor_kernel_boot.img, dtbo.img[, rootfs.img])
  --serial <id>            Target specific fastboot device serial (-s)
  --flash-userdata         Opt-in to flash rootfs.img to userdata (requires --confirm-userdata-wipe)
  --confirm-userdata-wipe  Explicitly confirm wiping Android userdata partition
  --return-android         Verify Slot B health and switch active slot back via --set-active=b
  --dry-run                Validate board config and print exact fastboot commands without flashing
  -h, --help               Show this help message
EOF
}

die() {
    printf 'ERROR: %s\n' "$*" >&2
    exit 1
}

while [[ $# -gt 0 ]]; do
    case "$1" in
        --board)
            [[ $# -ge 2 ]] || die "--board requires an argument"
            BOARD="$2"
            shift 2
            ;;
        --images-dir)
            [[ $# -ge 2 ]] || die "--images-dir requires an argument"
            IMAGES_DIR="$2"
            shift 2
            ;;
        --serial)
            [[ $# -ge 2 ]] || die "--serial requires an argument"
            SERIAL="$2"
            shift 2
            ;;
        --flash-userdata)
            FLASH_USERDATA=1
            shift
            ;;
        --confirm-userdata-wipe)
            CONFIRM_USERDATA_WIPE=1
            shift
            ;;
        --return-android)
            RETURN_ANDROID=1
            shift
            ;;
        --dry-run)
            DRY_RUN=1
            shift
            ;;
        -h|--help)
            usage
            exit 0
            ;;
        *)
            die "Unknown argument: $1"
            ;;
    esac
done

[[ -n "${BOARD}" ]] || die "--board is required (akita or komodo)"

DEVICE_CONF="${REPO_ROOT}/boards/${BOARD}/device.conf"
[[ -f "${DEVICE_CONF}" ]] || die "Board configuration not found: ${DEVICE_CONF}"

# shellcheck source=/dev/null
source "${DEVICE_CONF}"

[[ "${BOARD_CODENAME:-}" == "${BOARD}" ]] || die "device.conf BOARD_CODENAME '${BOARD_CODENAME:-}' does not match --board '${BOARD}'"
[[ "${BOOT_SLOT:-}" == "a" ]] || die "Refusing board with BOOT_SLOT='${BOOT_SLOT:-}' (only Slot A flashing is permitted by flash-slot-a.sh)"

FB_ARGS=()
if [[ -n "${SERIAL}" ]]; then
    FB_ARGS=(-s "${SERIAL}")
fi

fb_getvar() {
    local var="$1"
    local raw
    raw="$("${FASTBOOT_BIN}" "${FB_ARGS[@]}" getvar "${var}" 2>&1 || true)"
    printf '%s\n' "${raw}" | awk -F': ' -v k="${var}" '$1 == k { print $2; exit }' | tr -d '\r'
}

run_fb() {
    if [[ "${DRY_RUN}" -eq 1 ]]; then
        printf '[dry-run]'
        printf ' %q' "${FASTBOOT_BIN}" "${FB_ARGS[@]}" "$@"
        printf '\n'
    else
        "${FASTBOOT_BIN}" "${FB_ARGS[@]}" "$@"
    fi
}

# Verify partition name is strictly Slot-A boot image or explicitly opted-in userdata.
assert_safe_target_partition() {
    local part="$1"
    local lower
    lower="$(printf '%s' "${part}" | tr '[:upper:]' '[:lower:]')"
    if [[ "${lower}" == *_b ]]; then
        die "SAFETY VIOLATION: refusing to flash protected Slot-B partition '${part}'"
    fi
    case "${lower}" in
        boot_a|init_boot_a|vendor_boot_a|vendor_kernel_boot_a|dtbo_a)
            return 0
            ;;
        userdata)
            if [[ "${FLASH_USERDATA}" -eq 1 && "${CONFIRM_USERDATA_WIPE}" -eq 1 ]]; then
                return 0
            fi
            die "SAFETY VIOLATION: refusing to flash userdata without --flash-userdata AND --confirm-userdata-wipe"
            ;;
        *)
            die "SAFETY VIOLATION: partition '${part}' is not an allowed Slot-A flash target"
            ;;
    esac
}

preflight_device() {
    if [[ "${DRY_RUN}" -eq 1 ]]; then
        printf '[dry-run] Preflight checks (would execute against fastboot):\n'
        printf '[dry-run]   verify getvar product == %s\n' "${BOARD_CODENAME}"
        printf '[dry-run]   verify getvar slot-successful:b == yes\n'
        printf '[dry-run]   verify getvar slot-unbootable:b == no\n'
        printf '[dry-run]   verify getvar unlocked == yes\n'
        return 0
    fi

    command -v "${FASTBOOT_BIN}" >/dev/null 2>&1 || die "fastboot binary not found: ${FASTBOOT_BIN}"

    local product slot_b_ok slot_b_unbootable unlocked
    product="$(fb_getvar product)"
    [[ "${product}" == "${BOARD_CODENAME}" ]] || die "Device product mismatch: expected '${BOARD_CODENAME}', got '${product:-<empty>}'"

    slot_b_ok="$(fb_getvar slot-successful:b)"
    slot_b_unbootable="$(fb_getvar slot-unbootable:b)"
    [[ "${slot_b_ok}" == "yes" ]] || die "Refusing to proceed: protected Slot B is not marked successful (slot-successful:b='${slot_b_ok:-<empty>}')"
    [[ "${slot_b_unbootable}" == "no" ]] || die "Refusing to proceed: protected Slot B is marked unbootable (slot-unbootable:b='${slot_b_unbootable:-<empty>}')"

    unlocked="$(fb_getvar unlocked)"
    [[ "${unlocked}" == "yes" ]] || die "Refusing to proceed: bootloader is not unlocked (unlocked='${unlocked:-<empty>}')"

    printf 'Preflight PASSED: product=%s, protected Slot B healthy (successful=yes, unbootable=no), unlocked=yes.\n' "${product}"
}

# Handle --return-android mode (revert safely to protected Slot B stock Android).
if [[ "${RETURN_ANDROID}" -eq 1 ]]; then
    preflight_device
    printf 'Switching active slot back to Slot B (protected stock Android)...\n'
    run_fb --set-active=b
    run_fb reboot
    exit 0
fi

# Flashing mode requires --images-dir.
[[ -n "${IMAGES_DIR}" ]] || die "--images-dir is required unless --return-android is set"

if [[ "${FLASH_USERDATA}" -eq 1 && "${CONFIRM_USERDATA_WIPE}" -ne 1 ]]; then
    die "--flash-userdata requires --confirm-userdata-wipe to acknowledge wiping Android userdata"
fi

# Map Slot-A partition names to image filenames.
# shellcheck disable=SC2206
BOOT_PART_LIST=(${BOOT_IMAGES})
[[ "${#BOOT_PART_LIST[@]}" -gt 0 ]] || die "BOOT_IMAGES is empty in ${DEVICE_CONF}"

for part in "${BOOT_PART_LIST[@]}"; do
    assert_safe_target_partition "${part}"
    img_file="${IMAGES_DIR}/${part%_a}.img"
    if [[ "${DRY_RUN}" -eq 0 && ! -f "${img_file}" ]]; then
        die "Missing required Slot-A boot image: ${img_file}"
    fi
done

if [[ "${FLASH_USERDATA}" -eq 1 ]]; then
    assert_safe_target_partition "userdata"
    USERDATA_IMG="${IMAGES_DIR}/rootfs.img"
    if [[ "${DRY_RUN}" -eq 0 && ! -f "${USERDATA_IMG}" ]]; then
        die "Missing required rootfs image for --flash-userdata: ${USERDATA_IMG}"
    fi
fi

preflight_device

for part in "${BOOT_PART_LIST[@]}"; do
    img_file="${IMAGES_DIR}/${part%_a}.img"
    run_fb flash "${part}" "${img_file}"
done

if [[ "${FLASH_USERDATA}" -eq 1 ]]; then
    run_fb flash userdata "${IMAGES_DIR}/rootfs.img"
fi

run_fb --set-active=a
printf 'Slot-A flash %s for %s (%s). Protected Slot B remains untouched.\n' \
    "$([[ "${DRY_RUN}" -eq 1 ]] && printf 'dry-run complete' || printf 'complete')" \
    "${BOARD_NAME}" "${BOARD_CODENAME}"

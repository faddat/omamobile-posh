#!/usr/bin/env bash
# Safe Fastboot Slot-B Flasher for Omamobile Pixels (akita / komodo).
#
# Invariants:
# - Verifies connected device `product` matches BOARD_CODENAME from device.conf.
# - Verifies Slot A is healthy (`slot-successful:a == yes` and `slot-unbootable:a == no`).
# - NEVER writes to Slot A (`*_a`), modem/radio, EFS, persist, bootloader, or super.
# - NEVER writes to `userdata` unless BOTH --flash-userdata and --confirm-userdata-wipe
#   are explicitly passed.
# - Supports --dry-run (safe offline check) and --return-android (switches back to Slot A).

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
Usage: flash-slot-b.sh --board <akita|komodo> [options]

Options:
  --board <akita|komodo>   Target Pixel board codename (loads boards/<board>/device.conf)
  --images-dir <dir>       Directory containing Slot-B v4 images (boot.img, init_boot.img,
                           vendor_boot.img, vendor_kernel_boot.img, dtbo.img[, rootfs.img])
  --serial <id>            Target specific fastboot device serial (-s)
  --flash-userdata         Opt-in to flash rootfs.img to userdata (requires --confirm-userdata-wipe)
  --confirm-userdata-wipe  Explicitly confirm wiping Android userdata partition
  --return-android         Verify Slot A health and switch active slot back to Slot A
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
[[ "${BOOT_SLOT:-}" == "b" ]] || die "Refusing board with BOOT_SLOT='${BOOT_SLOT:-}' (only Slot B flashing is permitted)"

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

# Verify partition name is strictly Slot-B boot image or explicitly opted-in userdata.
assert_safe_target_partition() {
    local part="$1"
    if [[ "${part}" == *_a ]]; then
        die "SAFETY VIOLATION: refusing to flash Slot-A partition '${part}'"
    fi
    case "${part}" in
        boot_b|init_boot_b|vendor_boot_b|vendor_kernel_boot_b|dtbo_b)
            return 0
            ;;
        userdata)
            if [[ "${FLASH_USERDATA}" -eq 1 && "${CONFIRM_USERDATA_WIPE}" -eq 1 ]]; then
                return 0
            fi
            die "SAFETY VIOLATION: refusing to flash userdata without --flash-userdata AND --confirm-userdata-wipe"
            ;;
        *)
            die "SAFETY VIOLATION: partition '${part}' is not an allowed Slot-B flash target"
            ;;
    esac
}

preflight_device() {
    if [[ "${DRY_RUN}" -eq 1 ]]; then
        printf '[dry-run] Preflight checks (would execute against fastboot):\n'
        printf '[dry-run]   verify getvar product == %s\n' "${BOARD_CODENAME}"
        printf '[dry-run]   verify getvar slot-successful:a == yes\n'
        printf '[dry-run]   verify getvar slot-unbootable:a == no\n'
        printf '[dry-run]   verify getvar unlocked == yes\n'
        return 0
    fi

    command -v "${FASTBOOT_BIN}" >/dev/null 2>&1 || die "fastboot binary not found: ${FASTBOOT_BIN}"

    local product slot_a_ok slot_a_unbootable unlocked
    product="$(fb_getvar product)"
    [[ "${product}" == "${BOARD_CODENAME}" ]] || die "Device product mismatch: expected '${BOARD_CODENAME}', got '${product:-<empty>}'"

    slot_a_ok="$(fb_getvar slot-successful:a)"
    slot_a_unbootable="$(fb_getvar slot-unbootable:a)"
    [[ "${slot_a_ok}" == "yes" ]] || die "Refusing to proceed: Slot A is not marked successful (slot-successful:a='${slot_a_ok:-<empty>}')"
    [[ "${slot_a_unbootable}" == "no" ]] || die "Refusing to proceed: Slot A is marked unbootable (slot-unbootable:a='${slot_a_unbootable:-<empty>}')"

    unlocked="$(fb_getvar unlocked)"
    [[ "${unlocked}" == "yes" ]] || die "Refusing to proceed: bootloader is not unlocked (unlocked='${unlocked:-<empty>}')"

    printf 'Preflight PASSED: product=%s, Slot A healthy (successful=yes, unbootable=no), unlocked=yes.\n' "${product}"
}

# Handle --return-android mode (revert safely to untouched Slot A).
if [[ "${RETURN_ANDROID}" -eq 1 ]]; then
    preflight_device
    printf 'Switching active slot back to Slot A (stock Android)...\n'
    run_fb set_active a
    run_fb reboot
    exit 0
fi

# Flashing mode requires --images-dir.
[[ -n "${IMAGES_DIR}" ]] || die "--images-dir is required unless --return-android is set"

if [[ "${FLASH_USERDATA}" -eq 1 && "${CONFIRM_USERDATA_WIPE}" -ne 1 ]]; then
    die "--flash-userdata requires --confirm-userdata-wipe to acknowledge wiping Android userdata"
fi

# Map Slot-B partition names to image filenames.
# shellcheck disable=SC2206
BOOT_PART_LIST=(${BOOT_IMAGES})
[[ "${#BOOT_PART_LIST[@]}" -gt 0 ]] || die "BOOT_IMAGES is empty in ${DEVICE_CONF}"

for part in "${BOOT_PART_LIST[@]}"; do
    assert_safe_target_partition "${part}"
    img_file="${IMAGES_DIR}/${part%_b}.img"
    if [[ "${DRY_RUN}" -eq 0 && ! -f "${img_file}" ]]; then
        die "Missing required Slot-B boot image: ${img_file}"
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
    img_file="${IMAGES_DIR}/${part%_b}.img"
    run_fb flash "${part}" "${img_file}"
done

if [[ "${FLASH_USERDATA}" -eq 1 ]]; then
    run_fb flash userdata "${IMAGES_DIR}/rootfs.img"
fi

run_fb set_active b
printf 'Slot-B flash %s for %s (%s). Slot A remains untouched.\n' \
    "$([[ "${DRY_RUN}" -eq 1 ]] && printf 'dry-run complete' || printf 'complete')" \
    "${BOARD_NAME}" "${BOARD_CODENAME}"

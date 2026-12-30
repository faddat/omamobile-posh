#!/usr/bin/env bash
# Safe LUKS2 full-disk encryption + optional fscrypt provisioning helper
# for Omamobile root/data volumes.
#
# Safety guarantees:
# - Refuses to wipe without explicit --confirm-wipe (unless --dry-run is set).
# - Refuses system/mounted/swap/bootloader/Slot-A/radio/EFS/persist partitions.
# - Tuned Argon2id parameters suitable for ARM64 phones and VMs.

set -euo pipefail

DEVICE=""
MAPPER_NAME="omamobile_root"
FS_TYPE="ext4"
LABEL="OMAMOBILE_ROOT"
ENABLE_FSCRYPT=0
CONFIRM_WIPE=0
FORCE_NONINTERACTIVE=0
DRY_RUN=0

# Mobile-friendly Argon2id parameters (256 MiB RAM, 4 threads, 2s target)
LUKS_CIPHER="aes-xts-plain64"
LUKS_KEY_SIZE="512"
LUKS_HASH="sha512"
LUKS_PBKDF="argon2id"
LUKS_PBKDF_MEM="262144"
LUKS_PBKDF_PARALLEL="4"
LUKS_ITER_TIME="2000"

usage() {
    cat <<'EOF'
Usage: luks2-provision.sh --device <block-dev> [options]

Options:
  --device <path>       Target partition or loop device (required)
  --mapper <name>       dm-crypt mapper name (default: omamobile_root)
  --fs <ext4|btrfs>     Filesystem to create inside LUKS2 (default: ext4)
  --label <name>        Filesystem label (default: OMAMOBILE_ROOT)
  --fscrypt             Enable ext4 encrypt feature and initialize fscrypt
  --confirm-wipe        Acknowledge that --device will be irreversibly wiped
  --yes-wipe            Skip interactive confirmation prompt (requires --confirm-wipe)
  --dry-run             Validate arguments and print exact commands without modifying disk
  -h, --help            Show this help message
EOF
}

die() {
    printf 'ERROR: %s\n' "$*" >&2
    exit 1
}

while [[ $# -gt 0 ]]; do
    case "$1" in
        --device)
            [[ $# -ge 2 ]] || die "--device requires an argument"
            DEVICE="$2"
            shift 2
            ;;
        --mapper)
            [[ $# -ge 2 ]] || die "--mapper requires an argument"
            MAPPER_NAME="$2"
            shift 2
            ;;
        --fs)
            [[ $# -ge 2 ]] || die "--fs requires an argument"
            FS_TYPE="$2"
            shift 2
            ;;
        --label)
            [[ $# -ge 2 ]] || die "--label requires an argument"
            LABEL="$2"
            shift 2
            ;;
        --fscrypt)
            ENABLE_FSCRYPT=1
            shift
            ;;
        --confirm-wipe)
            CONFIRM_WIPE=1
            shift
            ;;
        --yes-wipe)
            FORCE_NONINTERACTIVE=1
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

[[ -n "${DEVICE}" ]] || die "--device is required"

case "${FS_TYPE}" in
    ext4|btrfs)
        ;;
    *)
        die "Unsupported filesystem '${FS_TYPE}' (expected ext4 or btrfs)"
        ;;
esac

if [[ "${ENABLE_FSCRYPT}" -eq 1 && "${FS_TYPE}" != "ext4" ]]; then
    die "--fscrypt requires --fs ext4"
fi

if [[ ! "${MAPPER_NAME}" =~ ^[a-zA-Z0-9_-]+$ ]]; then
    die "Invalid mapper name '${MAPPER_NAME}'"
fi

# Reject obviously dangerous system or Android protected partition names.
check_protected_path() {
    local target="$1"
    local base
    base="$(basename "${target}")"

    case "${target}" in
        /|/dev|/dev/disk0|/dev/disk0s*|/dev/sda|/dev/nvme0n1|/dev/mmcblk0|/dev/vda)
            die "Refusing whole system disk target: ${target}"
            ;;
    esac

    if [[ "${base}" =~ (_a$|_b$|^boot|^init_boot|^vendor_boot|^vendor_kernel_boot|^dtbo|^vbmeta|^modem|^radio|^efs|^persist|^devinfo|^abl|^bl|^pbl|^xbl|^gsa|^tzsw|^ldfw|^pvmfw|^super$|^metadata$|^misc$) ]]; then
        die "Refusing protected Android/slot/firmware/radio partition: ${target}"
    fi
}

check_protected_path "${DEVICE}"

# Verify target is not currently mounted or backing the running root filesystem.
check_not_mounted() {
    local target="$1"
    local resolved="${target}"
    if command -v readlink >/dev/null 2>&1; then
        resolved="$(readlink -f "${target}" 2>/dev/null || printf '%s' "${target}")"
    fi

    if [[ -r /proc/mounts ]]; then
        if awk -v d1="${target}" -v d2="${resolved}" '$1 == d1 || $1 == d2 { found=1 } END { exit !found }' /proc/mounts; then
            die "Refusing mounted device: ${target}"
        fi
    fi

    if command -v findmnt >/dev/null 2>&1; then
        if findmnt --source "${resolved}" >/dev/null 2>&1; then
            die "Refusing mounted device (findmnt): ${target}"
        fi
        local root_src
        root_src="$(findmnt -n -o SOURCE / 2>/dev/null || true)"
        if [[ -n "${root_src}" && ( "${root_src}" == "${target}" || "${root_src}" == "${resolved}" ) ]]; then
            die "Refusing active root filesystem device: ${target}"
        fi
    fi

    if [[ -r /proc/swaps ]]; then
        if awk -v d1="${target}" -v d2="${resolved}" 'NR>1 && ($1 == d1 || $1 == d2) { found=1 } END { exit !found }' /proc/swaps; then
            die "Refusing active swap device: ${target}"
        fi
    fi
}

run_cmd() {
    if [[ "${DRY_RUN}" -eq 1 ]]; then
        printf '[dry-run]'
        printf ' %q' "$@"
        printf '\n'
    else
        "$@"
    fi
}

if [[ "${DRY_RUN}" -eq 0 ]]; then
    [[ "$(id -u)" -eq 0 ]] || die "Must run as root (or pass --dry-run)"
    [[ -b "${DEVICE}" ]] || die "Target '${DEVICE}' is not a block device"
    check_not_mounted "${DEVICE}"
    [[ "${CONFIRM_WIPE}" -eq 1 ]] || die "Refusing to wipe ${DEVICE} without --confirm-wipe"

    command -v cryptsetup >/dev/null 2>&1 || die "cryptsetup is required"
    if [[ "${FS_TYPE}" == "ext4" ]]; then
        command -v mkfs.ext4 >/dev/null 2>&1 || die "mkfs.ext4 is required"
    else
        command -v mkfs.btrfs >/dev/null 2>&1 || die "mkfs.btrfs is required"
    fi
    if [[ "${ENABLE_FSCRYPT}" -eq 1 ]]; then
        command -v fscrypt >/dev/null 2>&1 || die "fscrypt is required when --fscrypt is set"
    fi

    if [[ "${FORCE_NONINTERACTIVE}" -eq 0 ]]; then
        local_base="$(basename "${DEVICE}")"
        printf 'WARNING: This will permanently erase %s and format it with LUKS2 (%s).\n' "${DEVICE}" "${FS_TYPE}"
        printf 'Type the exact device name (%s) to continue: ' "${local_base}"
        read -r reply
        [[ "${reply}" == "${local_base}" ]] || die "Confirmation did not match '${local_base}'; aborted"
    fi
else
    printf '[dry-run] Validated LUKS2 provisioning plan for %s\n' "${DEVICE}"
    printf '[dry-run] Mapper: /dev/mapper/%s | FS: %s | Label: %s | fscrypt: %s\n' \
        "${MAPPER_NAME}" "${FS_TYPE}" "${LABEL}" "${ENABLE_FSCRYPT}"
fi

# 1. Format LUKS2 container
run_cmd cryptsetup luksFormat \
    --type luks2 \
    --cipher "${LUKS_CIPHER}" \
    --key-size "${LUKS_KEY_SIZE}" \
    --hash "${LUKS_HASH}" \
    --pbkdf "${LUKS_PBKDF}" \
    --pbkdf-memory "${LUKS_PBKDF_MEM}" \
    --pbkdf-parallel "${LUKS_PBKDF_PARALLEL}" \
    --iter-time "${LUKS_ITER_TIME}" \
    --label "${LABEL}_LUKS" \
    "${DEVICE}"

# 2. Open mapped volume
run_cmd cryptsetup open --type luks2 "${DEVICE}" "${MAPPER_NAME}"

# 3. Create filesystem inside LUKS2
MAPPER_PATH="/dev/mapper/${MAPPER_NAME}"
if [[ "${FS_TYPE}" == "ext4" ]]; then
    if [[ "${ENABLE_FSCRYPT}" -eq 1 ]]; then
        run_cmd mkfs.ext4 -L "${LABEL}" -O encrypt,metadata_csum "${MAPPER_PATH}"
    else
        run_cmd mkfs.ext4 -L "${LABEL}" -O metadata_csum "${MAPPER_PATH}"
    fi
else
    run_cmd mkfs.btrfs -L "${LABEL}" "${MAPPER_PATH}"
fi

# 4. Optional fscrypt metadata setup for per-user home/omesh vault directories
if [[ "${ENABLE_FSCRYPT}" -eq 1 ]]; then
    MNT_TMP="/mnt/omamobile-luks-init"
    run_cmd mkdir -p "${MNT_TMP}"
    run_cmd mount "${MAPPER_PATH}" "${MNT_TMP}"
    run_cmd fscrypt setup "${MNT_TMP}" --quiet
    run_cmd umount "${MNT_TMP}"
    run_cmd rmdir "${MNT_TMP}"
fi

printf 'LUKS2 provisioning %s for %s -> %s.\n' \
    "$([[ "${DRY_RUN}" -eq 1 ]] && printf 'dry-run complete' || printf 'complete')" \
    "${DEVICE}" "${MAPPER_PATH}"

#!/usr/bin/env bash
# Declarative Omamobile-first OS Image Builder (Omarchy Mobile primary,
# Phosh Mobile secondary) for ARM64 Pixels (Slot A = Omamobile, Slot B =
# Protected Android) and ARM64/x86_64 VirtIO VMs.
#
# Usage:
#   ./os/build-image.sh \
#     [--flavor <omarchy-mobile|phosh-mobile>] \
#     --arch <aarch64|x86_64> \
#     --target <vm|akita|komodo> \
#     [--base <arch|manjaro>] \
#     [--encrypt] \
#     [--out <dir>] \
#     [--format <json|text>] \
#     [--dry-run]
#
# In --dry-run mode, validates all arguments, board configs, UFS_RW active-slot
# safety invariants, package lists, and overlay files, then prints the resolved
# build manifest without requiring Linux root privileges or loop devices.

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"

FLAVOR="omarchy-mobile"
ARCH=""
TARGET=""
BASE=""
ENCRYPT=0
OUT_DIR="${REPO_ROOT}/out"
FORMAT="json"
DRY_RUN=0

usage() {
    cat <<'EOF'
Usage: build-image.sh [--flavor <omarchy-mobile|phosh-mobile>] --arch <aarch64|x86_64> --target <vm|akita|komodo> [options]

Required:
  --arch <aarch64|x86_64>                 Target CPU architecture
  --target <vm|akita|komodo>              Hardware board or VirtIO VM target

Optional:
  --flavor <omarchy-mobile|phosh-mobile>  Mobile desktop/shell flavor
                                          (default: omarchy-mobile — Hyprland + Quickshell + omesh)
  --base <arch|manjaro>                   Base distribution repositories
                                          (default: arch for omarchy-mobile & x86_64,
                                           manjaro for phosh-mobile on aarch64)
  --encrypt                               Provision LUKS2 encrypted rootfs (luks2-provision.sh)
  --out <dir>                             Output artifact directory (default: ./out)
  --format <json|text>                    Manifest output format in --dry-run (default: json)
  --dry-run                               Validate and print resolved build manifest only
  -h, --help                              Show this help message
EOF
}

die() {
    printf 'ERROR: %s\n' "$*" >&2
    exit 1
}

while [[ $# -gt 0 ]]; do
    case "$1" in
        --flavor)
            [[ $# -ge 2 ]] || die "--flavor requires an argument"
            FLAVOR="$2"
            shift 2
            ;;
        --arch)
            [[ $# -ge 2 ]] || die "--arch requires an argument"
            ARCH="$2"
            shift 2
            ;;
        --target)
            [[ $# -ge 2 ]] || die "--target requires an argument"
            TARGET="$2"
            shift 2
            ;;
        --base)
            [[ $# -ge 2 ]] || die "--base requires an argument"
            BASE="$2"
            shift 2
            ;;
        --encrypt)
            ENCRYPT=1
            shift
            ;;
        --out)
            [[ $# -ge 2 ]] || die "--out requires an argument"
            OUT_DIR="$2"
            shift 2
            ;;
        --format)
            [[ $# -ge 2 ]] || die "--format requires an argument"
            FORMAT="$2"
            shift 2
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

# ---------------------------------------------------------------------------
# 1. Validate flavor, arch, target, and base combinations
# ---------------------------------------------------------------------------
[[ -n "${FLAVOR}" ]] || die "--flavor is required (omarchy-mobile or phosh-mobile)"
[[ -n "${ARCH}" ]] || die "--arch is required (aarch64 or x86_64)"
[[ -n "${TARGET}" ]] || die "--target is required (vm, akita, or komodo)"

case "${FLAVOR}" in
    omarchy-mobile|phosh-mobile)
        ;;
    *)
        die "Invalid --flavor '${FLAVOR}' (expected omarchy-mobile or phosh-mobile)"
        ;;
esac

case "${ARCH}" in
    aarch64|x86_64)
        ;;
    *)
        die "Invalid --arch '${ARCH}' (expected aarch64 or x86_64)"
        ;;
esac

case "${TARGET}" in
    vm|akita|komodo)
        ;;
    *)
        die "Invalid --target '${TARGET}' (expected vm, akita, or komodo)"
        ;;
esac

case "${FORMAT}" in
    json|text)
        ;;
    *)
        die "Invalid --format '${FORMAT}' (expected json or text)"
        ;;
esac

# Physical Pixel boards are strictly ARM64.
if [[ "${TARGET}" == "akita" || "${TARGET}" == "komodo" ]]; then
    if [[ "${ARCH}" != "aarch64" ]]; then
        die "Physical Pixel target '${TARGET}' requires --arch aarch64 (got '${ARCH}')"
    fi
fi

# Resolve default base distro if omitted.
if [[ -z "${BASE}" ]]; then
    if [[ "${FLAVOR}" == "phosh-mobile" && "${ARCH}" == "aarch64" ]]; then
        BASE="manjaro"
    else
        BASE="arch"
    fi
fi

case "${BASE}" in
    arch|manjaro)
        ;;
    *)
        die "Invalid --base '${BASE}' (expected arch or manjaro)"
        ;;
esac

if [[ "${FLAVOR}" == "omarchy-mobile" && "${BASE}" != "arch" ]]; then
    die "Flavor 'omarchy-mobile' requires --base arch (got '${BASE}')"
fi

# ---------------------------------------------------------------------------
# 2. Verify required OS base, profile, and board files exist
# ---------------------------------------------------------------------------
PROFILE_DIR="${REPO_ROOT}/os/profiles/${FLAVOR}"
PKG_FILE="${PROFILE_DIR}/packages-${ARCH}.txt"
[[ -f "${PKG_FILE}" ]] || die "Package list not found: ${PKG_FILE}"

BASE_OVERLAYS=(
    "os/base/systemd/omeshd.service:/etc/systemd/system/omeshd.service"
    "os/base/systemd/omesh-swarm.service:/etc/systemd/system/omesh-swarm.service"
    "os/base/systemd/omesh-first-boot-pin.service:/etc/systemd/user/omesh-first-boot-pin.service"
    "os/base/first-boot-pin.sh:/usr/local/bin/omesh-first-boot-pin"
    "os/base/sysctl.d/90-omesh-quic.conf:/etc/sysctl.d/90-omesh-quic.conf"
    "os/base/NetworkManager/dispatcher.d/90-omesh-handoff:/etc/NetworkManager/dispatcher.d/90-omesh-handoff"
    "os/base/udev/rules.d/90-omesh-radios.rules:/etc/udev/rules.d/90-omesh-radios.rules"
)

PROFILE_OVERLAYS=()
PACMAN_OVERLAY=""
SYSTEMD_ENABLE=("NetworkManager.service" "omeshd.service")

if [[ "${FLAVOR}" == "omarchy-mobile" ]]; then
    PACMAN_OVERLAY="os/profiles/omarchy-mobile/pacman-overlay.conf"
    PROFILE_OVERLAYS=(
        "os/profiles/omarchy-mobile/pacman-overlay.conf:/etc/pacman.d/omarchy-omamobile.conf"
        "os/profiles/omarchy-mobile/hypr/hyprland-mobile.conf:/etc/omarchy-mobile/hypr/hyprland-mobile.conf"
        "os/profiles/omarchy-mobile/quickshell/shell.qml:/etc/omarchy-mobile/quickshell/shell.qml"
        "os/profiles/omarchy-mobile/quickshell/plugins/omamobile.omesh/plugin.json:/usr/share/omamobile/shell/plugins/omamobile.omesh/plugin.json"
        "os/profiles/omarchy-mobile/quickshell/plugins/omamobile.omesh/OmeshService.qml:/usr/share/omamobile/shell/plugins/omamobile.omesh/OmeshService.qml"
        "os/profiles/omarchy-mobile/quickshell/plugins/omamobile.omesh/BarPill.qml:/usr/share/omamobile/shell/plugins/omamobile.omesh/BarPill.qml"
        "os/profiles/omarchy-mobile/quickshell/plugins/omamobile.omesh/QuickSettingsTile.qml:/usr/share/omamobile/shell/plugins/omamobile.omesh/QuickSettingsTile.qml"
        "os/profiles/omarchy-mobile/quickshell/plugins/omamobile.omesh/HomeWidget.qml:/usr/share/omamobile/shell/plugins/omamobile.omesh/HomeWidget.qml"
        "os/profiles/omarchy-mobile/bin/omamobile-omesh-ui:/usr/local/bin/omamobile-omesh-ui"
    )
else
    PROFILE_OVERLAYS=(
        "os/profiles/phosh-mobile/phoc.ini:/etc/phosh/phoc.ini"
        "os/profiles/phosh-mobile/systemd/omesh-session.service:/etc/systemd/user/omesh-session.service"
    )
    SYSTEMD_ENABLE+=("phosh.service")
fi

for mapping in "${BASE_OVERLAYS[@]}" "${PROFILE_OVERLAYS[@]}"; do
    src_rel="${mapping%%:*}"
    [[ -f "${REPO_ROOT}/${src_rel}" ]] || die "Missing overlay file: ${src_rel}"
done

# Parse package list from profile.
PACKAGES=()
while IFS= read -r raw_line || [[ -n "${raw_line}" ]]; do
    line="${raw_line%%#*}"
    line="$(printf '%s' "${line}" | sed -e 's/^[[:space:]]*//' -e 's/[[:space:]]*$//')"
    [[ -n "${line}" ]] || continue
    PACKAGES+=("${line}")
done < "${PKG_FILE}"

has_pkg() {
    local needle="$1"
    local p
    for p in "${PACKAGES[@]}"; do
        if [[ "${p}" == "${needle}" ]]; then
            return 0
        fi
    done
    return 1
}

add_pkg_once() {
    local pkg="$1"
    if ! has_pkg "${pkg}"; then
        PACKAGES+=("${pkg}")
    fi
}

# Validate a UFS_RW partition list against active/protected slot invariants.
# Active slot 'a' forbids all *_b; active slot 'b' forbids all *_a.
# Critical NV/firmware/bootloader/vbmeta/super partitions are ALWAYS forbidden.
validate_ufs_rw_list() {
    local active_slot="$1"
    local protected_slot="$2"
    local list_name="$3"
    local list_val="$4"
    local conf_rel="$5"

    local part lower_part
    for part in ${list_val}; do
        lower_part="$(printf '%s' "${part}" | tr '[:upper:]' '[:lower:]')"

        if [[ "${lower_part}" == *"_${protected_slot}" ]]; then
            die "SAFETY VIOLATION: protected slot-${protected_slot} partition '${part}' in ${list_name} of ${conf_rel}"
        fi

        case "${lower_part}" in
            vbmeta|vbmeta_*|modem|modem_*|radio|radio_*|\
            efs|efs_*|sec_efs|sec_efs_*|persist|persist_*|\
            devinfo|devinfo_*|\
            abl|abl_*|bl|bl*|pbl|pbl_*|xbl|xbl_*|\
            gsa|gsa_*|tzsw|tzsw_*|ldfw|ldfw_*|pvmfw|pvmfw_*|\
            trusty_*|super|super_*|metadata|misc|frp|fsg|fsc|modemst1|modemst2|\
            system|system_*|product|product_*|odm|odm_*|vendor|vendor_dlkm*|system_dlkm*|system_ext*)
                die "SAFETY VIOLATION: forbidden critical partition '${part}' in ${list_name} of ${conf_rel}"
                ;;
            "boot_${active_slot}"|"init_boot_${active_slot}"|"vendor_boot_${active_slot}"|\
            "vendor_kernel_boot_${active_slot}"|"dtbo_${active_slot}"|userdata)
                ;;
            boot|boot_*|init_boot|init_boot_*|vendor_boot|vendor_boot_*|\
            vendor_kernel_boot|vendor_kernel_boot_*|dtbo|dtbo_*|vendor_*)
                die "SAFETY VIOLATION: invalid/unslotted boot partition '${part}' in ${list_name} of ${conf_rel}"
                ;;
        esac
    done
}

# ---------------------------------------------------------------------------
# 3. Resolve target-specific boot, kernel, fstab, and board configuration
# ---------------------------------------------------------------------------
BOOT_MODE=""
BOOT_SLOT_STR=""
PROTECTED_SLOT_STR=""
KERNEL_PKG=""
BOARD_CONF_REL=""
BOARD_NAME=""
SOC_NAME=""
BOOT_IMAGES_STR=""
UFS_RW_STR=""
UFS_RW_NON_DESTRUCTIVE_STR=""
KERNEL_DTB_STR=""
KERNEL_CMDLINE_STR=""
AVF_CONFIG_STR=""
FSTAB_ENTRIES=()
BOARD_OVERLAYS=()

if [[ "${TARGET}" == "vm" ]]; then
    BOOT_MODE="uefi-virtio"
    BOARD_NAME="VirtIO Mobile VM (${ARCH})"
    SOC_NAME="virt-${ARCH}"
    KERNEL_CMDLINE_STR="root=LABEL=OMAMOBILE_ROOT rw console=tty0 console=hvc0"

    if [[ "${ARCH}" == "aarch64" ]]; then
        KERNEL_PKG="linux-aarch64"
    else
        KERNEL_PKG="linux"
    fi

    # Enforce UEFI + VirtIO kernel, bootloader, and Mesa acceleration packages.
    add_pkg_once "${KERNEL_PKG}"
    add_pkg_once "efibootmgr"
    add_pkg_once "grub"
    add_pkg_once "mesa"
    add_pkg_once "vulkan-virtio"

    FSTAB_ENTRIES=(
        "LABEL=OMAMOBILE_ESP /boot/efi vfat umask=0077 0 2"
        "LABEL=OMAMOBILE_ROOT / ext4 defaults,noatime 0 1"
    )
else
    BOARD_CONF_REL="boards/${TARGET}/device.conf"
    BOARD_CONF_ABS="${REPO_ROOT}/${BOARD_CONF_REL}"
    [[ -f "${BOARD_CONF_ABS}" ]] || die "Board config not found: ${BOARD_CONF_ABS}"

    # shellcheck source=/dev/null
    source "${BOARD_CONF_ABS}"

    [[ "${BOARD_CODENAME:-}" == "${TARGET}" ]] || die "Board codename mismatch in ${BOARD_CONF_REL}"
    [[ "${BOARD_ARCH:-}" == "${ARCH}" ]] || die "Board arch '${BOARD_ARCH:-}' does not match --arch '${ARCH}'"
    [[ -n "${UFS_RW:-}" ]] || die "UFS_RW allowlist is empty in ${BOARD_CONF_REL}"

    ACTIVE_SLOT="$(printf '%s' "${BOOT_SLOT:-a}" | tr '[:upper:]' '[:lower:]')"
    case "${ACTIVE_SLOT}" in
        a)
            PROTECTED_SLOT="b"
            ;;
        b)
            PROTECTED_SLOT="a"
            ;;
        *)
            die "Invalid BOOT_SLOT '${BOOT_SLOT:-}' in ${BOARD_CONF_REL} (expected 'a' or 'b')"
            ;;
    esac

    # Enforce fail-closed UFS_RW active-slot safety check at image build time too.
    validate_ufs_rw_list "${ACTIVE_SLOT}" "${PROTECTED_SLOT}" "UFS_RW" "${UFS_RW}" "${BOARD_CONF_REL}"
    if [[ -n "${UFS_RW_NON_DESTRUCTIVE:-}" ]]; then
        validate_ufs_rw_list "${ACTIVE_SLOT}" "${PROTECTED_SLOT}" "UFS_RW_NON_DESTRUCTIVE" "${UFS_RW_NON_DESTRUCTIVE}" "${BOARD_CONF_REL}"
    fi

    BOOT_SLOT_STR="${ACTIVE_SLOT}"
    PROTECTED_SLOT_STR="${PROTECTED_SLOT}"
    BOOT_MODE="${BOOT_METHOD:-android-v4}-slot-${ACTIVE_SLOT}"
    KERNEL_PKG="linux-omamobile"
    add_pkg_once "${KERNEL_PKG}"

    BOOT_IMAGES_STR="${BOOT_IMAGES:-}"
    UFS_RW_STR="${UFS_RW:-}"
    UFS_RW_NON_DESTRUCTIVE_STR="${UFS_RW_NON_DESTRUCTIVE:-}"
    KERNEL_DTB_STR="${KERNEL_DTB:-}"
    KERNEL_CMDLINE_STR="${KERNEL_CMDLINE:-}"
    AVF_CONFIG_STR="${AVF_CONFIG:-}"

    BOARD_OVERLAYS=(
        "boards/common/initramfs-ufs-guard.sh:/etc/initcpio/hooks/omamobile-ufs-guard"
    )
    if [[ -f "${REPO_ROOT}/boards/${TARGET}/modprobe-clk-acpm.conf" ]]; then
        BOARD_OVERLAYS+=(
            "boards/${TARGET}/modprobe-clk-acpm.conf:/usr/lib/modprobe.d/omamobile-${TARGET}-clk-acpm.conf"
        )
    fi

    FSTAB_ENTRIES=(
        "LABEL=OMAMOBILE_ROOT / ext4 defaults,noatime,errors=remount-ro 0 1"
    )
fi

if [[ "${ENCRYPT}" -eq 1 ]]; then
    add_pkg_once "cryptsetup"
    add_pkg_once "fscrypt"
    FSTAB_ENTRIES=(
        "/dev/mapper/omamobile_root / ext4 defaults,noatime 0 1"
    )
    if [[ "${TARGET}" == "vm" ]]; then
        FSTAB_ENTRIES=(
            "LABEL=OMAMOBILE_ESP /boot/efi vfat umask=0077 0 2"
            "/dev/mapper/omamobile_root / ext4 defaults,noatime 0 1"
        )
    fi
fi

IMAGE_BASENAME="omamobile-${FLAVOR}-${BASE}-${TARGET}-${ARCH}"
if [[ "${ENCRYPT}" -eq 1 ]]; then
    IMAGE_BASENAME="${IMAGE_BASENAME}-luks2"
fi
IMAGE_FILE="${OUT_DIR}/${IMAGE_BASENAME}.raw"

# ---------------------------------------------------------------------------
# 4. Manifest emission helpers (portable pure bash JSON + text)
# ---------------------------------------------------------------------------
json_escape() {
    local s="$1"
    s="${s//\\/\\\\}"
    s="${s//\"/\\\"}"
    printf '%s' "${s}"
}

print_json_array() {
    local first=1
    local item
    printf '['
    for item in "$@"; do
        if [[ "${first}" -eq 0 ]]; then
            printf ', '
        fi
        first=0
        printf '"%s"' "$(json_escape "${item}")"
    done
    printf ']'
}

print_manifest_json() {
    local encrypt_bool="false"
    [[ "${ENCRYPT}" -eq 1 ]] && encrypt_bool="true"
    local dry_bool="false"
    [[ "${DRY_RUN}" -eq 1 ]] && dry_bool="true"

    local all_overlays=("${BASE_OVERLAYS[@]}" "${PROFILE_OVERLAYS[@]}")
    if [[ "${#BOARD_OVERLAYS[@]}" -gt 0 ]]; then
        all_overlays+=("${BOARD_OVERLAYS[@]}")
    fi

    printf '{\n'
    printf '  "dry_run": %s,\n' "${dry_bool}"
    printf '  "flavor": "%s",\n' "$(json_escape "${FLAVOR}")"
    printf '  "base": "%s",\n' "$(json_escape "${BASE}")"
    printf '  "arch": "%s",\n' "$(json_escape "${ARCH}")"
    printf '  "target": "%s",\n' "$(json_escape "${TARGET}")"
    printf '  "board_name": "%s",\n' "$(json_escape "${BOARD_NAME}")"
    printf '  "soc": "%s",\n' "$(json_escape "${SOC_NAME}")"
    printf '  "boot_mode": "%s",\n' "$(json_escape "${BOOT_MODE}")"
    printf '  "boot_slot": "%s",\n' "$(json_escape "${BOOT_SLOT_STR}")"
    printf '  "protected_slot": "%s",\n' "$(json_escape "${PROTECTED_SLOT_STR}")"
    printf '  "kernel_package": "%s",\n' "$(json_escape "${KERNEL_PKG}")"
    printf '  "kernel_dtb": "%s",\n' "$(json_escape "${KERNEL_DTB_STR}")"
    printf '  "kernel_cmdline": "%s",\n' "$(json_escape "${KERNEL_CMDLINE_STR}")"
    printf '  "board_config": "%s",\n' "$(json_escape "${BOARD_CONF_REL}")"
    printf '  "boot_images": "%s",\n' "$(json_escape "${BOOT_IMAGES_STR}")"
    printf '  "ufs_rw_allowlist": "%s",\n' "$(json_escape "${UFS_RW_STR}")"
    printf '  "ufs_rw_non_destructive": "%s",\n' "$(json_escape "${UFS_RW_NON_DESTRUCTIVE_STR}")"
    printf '  "avf_config": "%s",\n' "$(json_escape "${AVF_CONFIG_STR}")"
    printf '  "pacman_overlay": "%s",\n' "$(json_escape "${PACMAN_OVERLAY}")"
    printf '  "encrypt_luks2": %s,\n' "${encrypt_bool}"
    printf '  "output_image": "%s",\n' "$(json_escape "${IMAGE_FILE}")"
    printf '  "systemd_enable": '
    print_json_array "${SYSTEMD_ENABLE[@]}"
    printf ',\n'
    printf '  "default_pin": "12345678",\n'
    printf '  "require_pin_change_on_first_boot": true,\n'
    printf '  "fstab": '
    print_json_array "${FSTAB_ENTRIES[@]}"
    printf ',\n'
    printf '  "overlays": '
    print_json_array "${all_overlays[@]}"
    printf ',\n'
    printf '  "packages": '
    print_json_array "${PACKAGES[@]}"
    printf '\n}\n'
}

print_manifest_text() {
    printf '=== Omamobile Build Manifest ===\n'
    printf 'Flavor:         %s\n' "${FLAVOR}"
    printf 'Base:           %s\n' "${BASE}"
    printf 'Arch:           %s\n' "${ARCH}"
    printf 'Target:         %s (%s)\n' "${TARGET}" "${BOARD_NAME}"
    printf 'Boot Mode:      %s\n' "${BOOT_MODE}"
    if [[ -n "${BOOT_SLOT_STR}" ]]; then
        printf 'Active Slot:    %s (protected stock Android slot: %s)\n' "${BOOT_SLOT_STR}" "${PROTECTED_SLOT_STR}"
    fi
    printf 'Kernel:         %s\n' "${KERNEL_PKG}"
    printf 'Encrypt LUKS2:  %s\n' "$([[ "${ENCRYPT}" -eq 1 ]] && printf 'yes' || printf 'no')"
    printf 'Default PIN:    12345678 (change prompted on first boot)\n'
    printf 'Output Image:   %s\n' "${IMAGE_FILE}"
    if [[ -n "${BOARD_CONF_REL}" ]]; then
        printf 'Board Config:   %s\n' "${BOARD_CONF_REL}"
        printf 'Boot Images:    %s\n' "${BOOT_IMAGES_STR}"
        printf 'UFS RW Guard:   %s\n' "${UFS_RW_STR}"
        if [[ -n "${UFS_RW_NON_DESTRUCTIVE_STR}" ]]; then
            printf 'UFS RW RAM-Only:%s\n' " ${UFS_RW_NON_DESTRUCTIVE_STR}"
        fi
        printf 'Kernel DTB:     %s\n' "${KERNEL_DTB_STR}"
    fi
    printf 'Packages (%d):  %s\n' "${#PACKAGES[@]}" "${PACKAGES[*]}"
}

if [[ "${DRY_RUN}" -eq 1 ]]; then
    if [[ "${FORMAT}" == "json" ]]; then
        print_manifest_json
    else
        print_manifest_text
    fi
    exit 0
fi

# ---------------------------------------------------------------------------
# 5. Live Linux rootfs & disk image build (requires Linux + root + losetup)
# ---------------------------------------------------------------------------
[[ "$(uname -s)" == "Linux" ]] || die "Live image builds require Linux (use --dry-run on $(uname -s))"
[[ "$(id -u)" -eq 0 ]] || die "Live image builds require root privileges (or pass --dry-run)"

for tool in losetup sfdisk mkfs.ext4 pacstrap; do
    command -v "${tool}" >/dev/null 2>&1 || die "Required Linux build tool missing: ${tool}"
done

mkdir -p "${OUT_DIR}"
IMAGE_SIZE_MIB="${OMAMOBILE_IMAGE_SIZE_MIB:-8192}"
WORK_MNT="$(mktemp -d /tmp/omamobile-build.XXXXXX)"
LOOP_DEV=""

cleanup() {
    set +e
    if mountpoint -q "${WORK_MNT}/boot/efi" 2>/dev/null; then
        umount "${WORK_MNT}/boot/efi"
    fi
    if mountpoint -q "${WORK_MNT}" 2>/dev/null; then
        umount -R "${WORK_MNT}"
    fi
    if [[ "${ENCRYPT}" -eq 1 && -e /dev/mapper/omamobile_root ]]; then
        cryptsetup close omamobile_root
    fi
    if [[ -n "${LOOP_DEV}" ]]; then
        losetup -d "${LOOP_DEV}"
    fi
    rmdir "${WORK_MNT}" 2>/dev/null || true
}
trap cleanup EXIT

truncate -s "${IMAGE_SIZE_MIB}M" "${IMAGE_FILE}"
LOOP_DEV="$(losetup --find --show --partscan "${IMAGE_FILE}")"

if [[ "${TARGET}" == "vm" ]]; then
    sfdisk "${LOOP_DEV}" <<'EOF'
label: gpt
size=512M, type=C12A7328-F81F-11D2-BA4B-00A0C93EC93B, name="OMAMOBILE_ESP"
type=0FC63DAF-8483-4772-8E79-3D69D8477DE4, name="OMAMOBILE_ROOT"
EOF
    partprobe "${LOOP_DEV}" || true
    mkfs.vfat -F32 -n OMAMOBILE_ESP "${LOOP_DEV}p1"
    ROOT_PART="${LOOP_DEV}p2"
else
    sfdisk "${LOOP_DEV}" <<'EOF'
label: gpt
type=0FC63DAF-8483-4772-8E79-3D69D8477DE4, name="OMAMOBILE_ROOT"
EOF
    partprobe "${LOOP_DEV}" || true
    ROOT_PART="${LOOP_DEV}p1"
fi

if [[ "${ENCRYPT}" -eq 1 ]]; then
    "${REPO_ROOT}/os/base/luks2-provision.sh" \
        --device "${ROOT_PART}" \
        --mapper omamobile_root \
        --fs ext4 \
        --label OMAMOBILE_ROOT \
        --confirm-wipe --yes-wipe
    MOUNT_DEV="/dev/mapper/omamobile_root"
else
    mkfs.ext4 -L OMAMOBILE_ROOT "${ROOT_PART}"
    MOUNT_DEV="${ROOT_PART}"
fi

mount "${MOUNT_DEV}" "${WORK_MNT}"
if [[ "${TARGET}" == "vm" ]]; then
    mkdir -p "${WORK_MNT}/boot/efi"
    mount "${LOOP_DEV}p1" "${WORK_MNT}/boot/efi"
fi

pacstrap -K "${WORK_MNT}" "${PACKAGES[@]}"

# Apply overlays
all_overlays=("${BASE_OVERLAYS[@]}" "${PROFILE_OVERLAYS[@]}")
if [[ "${#BOARD_OVERLAYS[@]}" -gt 0 ]]; then
    all_overlays+=("${BOARD_OVERLAYS[@]}")
fi
for mapping in "${all_overlays[@]}"; do
    src_rel="${mapping%%:*}"
    dst_abs="${WORK_MNT}${mapping#*:}"
    mkdir -p "$(dirname "${dst_abs}")"
    install -m "$([[ -x "${REPO_ROOT}/${src_rel}" ]] && printf '0755' || printf '0644')" \
        "${REPO_ROOT}/${src_rel}" "${dst_abs}"
done

# Write fail-closed UFS allowlist and protected slot marker for physical Pixel boards
if [[ -n "${UFS_RW_STR}" ]]; then
    mkdir -p "${WORK_MNT}/etc"
    printf '%s\n' ${UFS_RW_STR} > "${WORK_MNT}/etc/omamobile-ufs-rw"
    chmod 0644 "${WORK_MNT}/etc/omamobile-ufs-rw"
fi
if [[ -n "${PROTECTED_SLOT_STR}" ]]; then
    mkdir -p "${WORK_MNT}/etc"
    printf '%s\n' "${PROTECTED_SLOT_STR}" > "${WORK_MNT}/etc/omamobile-protected-slot"
    chmod 0644 "${WORK_MNT}/etc/omamobile-protected-slot"
fi

# Write fstab
{
    printf '# Generated by os/build-image.sh (%s / %s / %s)\n' "${FLAVOR}" "${TARGET}" "${ARCH}"
    for entry in "${FSTAB_ENTRIES[@]}"; do
        printf '%s\n' "${entry}"
    done
} > "${WORK_MNT}/etc/fstab"

# Enable core systemd services
for unit in "${SYSTEMD_ENABLE[@]}"; do
    ln -sf "/etc/systemd/system/${unit}" "${WORK_MNT}/etc/systemd/system/multi-user.target.wants/${unit}" 2>/dev/null || true
done

print_manifest_json > "${OUT_DIR}/${IMAGE_BASENAME}.manifest.json"
printf 'Built image: %s\n' "${IMAGE_FILE}"

#!/usr/bin/env bash
# Omamobile-style FAIL-CLOSED UFS partition write guard for initramfs.
#
# Supports dynamic active-slot enforcement:
#   Default: Slot A = Omamobile (RW allowlist may include *_a boot images + userdata),
#            Slot B = strictly protected stock Android (OMAMOBILE_PROTECTED_SLOT=b).
#   Switchable via OMAMOBILE_PROTECTED_SLOT=a (or /etc/omamobile-protected-slot)
#   if running Omamobile on Slot B with Slot A protected.
#
# Reads partition labels allowed for read-write access from /etc/omamobile-ufs-rw
# (one GPT partition name per line; '#' comments and blank lines ignored).
#
# Safety invariant (FAIL-CLOSED):
# - Every UFS partition NOT explicitly in the allowlist is marked read-only via
#   `blockdev --setro`.
# - If the allowlist file is missing, unreadable, empty, malformed, OR
#   OMAMOBILE_PROTECTED_SLOT is invalid, OR the allowlist contains ANY protected-slot
#   partition (*_b by default, or *_a when OMAMOBILE_PROTECTED_SLOT=a) OR ANY critical
#   NV/firmware/bootloader partition (vbmeta*, modem*, radio*, efs*, persist*, devinfo,
#   abl*, bl*, pbl*, xbl*, gsa*, tzsw*, ldfw*, pvmfw*, trusty_*, super, metadata, misc,
#   frp, fsg, fsc, modemst1, modemst2), the guard FAILS CLOSED, marks ALL UFS partitions
#   read-only, and exits 2.
#
# Environment overrides (for offline verification / unit tests):
#   OMAMOBILE_UFS_RW_FILE        Allowlist file path (default: /etc/omamobile-ufs-rw)
#   OMAMOBILE_PROTECTED_SLOT     Protected Android slot: 'b' (default) or 'a'
#   OMAMOBILE_PROTECTED_SLOT_FILE Optional file storing 'a' or 'b'
#                                (default: /etc/omamobile-protected-slot)
#   OMAMOBILE_PARTLABEL_DIR      Directory of partition-label symlinks or files
#                                (default: /dev/disk/by-partlabel)
#   OMAMOBILE_BLOCKDEV_BIN       Path to blockdev binary (default: blockdev)

set -euo pipefail

ALLOWLIST_FILE="${OMAMOBILE_UFS_RW_FILE:-/etc/omamobile-ufs-rw}"
PROTECTED_SLOT_FILE="${OMAMOBILE_PROTECTED_SLOT_FILE:-/etc/omamobile-protected-slot}"
PARTLABEL_DIR="${OMAMOBILE_PARTLABEL_DIR:-/dev/disk/by-partlabel}"
BLOCKDEV_BIN="${OMAMOBILE_BLOCKDEV_BIN:-blockdev}"

log() {
    printf '[ufs-guard] %s\n' "$*" >&2
}

# Lock every discovered UFS partition read-only.
lock_all_ro() {
    local reason="$1"
    log "FAIL-CLOSED: ${reason} — locking ALL UFS partitions read-only!"

    if [[ -d "${PARTLABEL_DIR}" ]]; then
        local entry
        for entry in "${PARTLABEL_DIR}"/*; do
            [[ -e "${entry}" || -L "${entry}" ]] || continue
            "${BLOCKDEV_BIN}" --setro "${entry}" || {
                log "CRITICAL: failed to setro ${entry}"
            }
        done
    else
        log "WARNING: partition label directory ${PARTLABEL_DIR} does not exist"
    fi
}

# Resolve protected slot (defaults to 'b': Slot A = Omamobile, Slot B = Protected Android).
if [[ -n "${OMAMOBILE_PROTECTED_SLOT:-}" ]]; then
    RAW_PROTECTED_SLOT="${OMAMOBILE_PROTECTED_SLOT}"
elif [[ -f "${PROTECTED_SLOT_FILE}" && -r "${PROTECTED_SLOT_FILE}" ]]; then
    RAW_PROTECTED_SLOT="$(tr -d '[:space:]' < "${PROTECTED_SLOT_FILE}")"
else
    RAW_PROTECTED_SLOT="b"
fi

PROTECTED_SLOT="$(printf '%s' "${RAW_PROTECTED_SLOT}" | tr '[:upper:]' '[:lower:]')"
case "${PROTECTED_SLOT}" in
    b)
        ACTIVE_SLOT="a"
        ;;
    a)
        ACTIVE_SLOT="b"
        ;;
    *)
        lock_all_ro "invalid OMAMOBILE_PROTECTED_SLOT='${RAW_PROTECTED_SLOT}' (must be 'a' or 'b')"
        exit 2
        ;;
esac

# Returns 0 (true) if a partition label is strictly forbidden from ever being RW.
is_forbidden_partlabel() {
    local label="$1"
    local lower
    lower="$(printf '%s' "${label}" | tr '[:upper:]' '[:lower:]')"

    # Reject any protected-slot partition unconditionally.
    if [[ "${lower}" == *"_${PROTECTED_SLOT}" ]]; then
        return 0
    fi

    # Reject critical NV, firmware, bootloader, verified-boot, and Android dynamic partitions
    # unconditionally (regardless of slot suffix).
    case "${lower}" in
        vbmeta|vbmeta_*|modem|modem_*|radio|radio_*|\
        efs|efs_*|sec_efs|sec_efs_*|persist|persist_*|\
        devinfo|devinfo_*|\
        abl|abl_*|bl|bl*|pbl|pbl_*|xbl|xbl_*|\
        gsa|gsa_*|tzsw|tzsw_*|ldfw|ldfw_*|pvmfw|pvmfw_*|\
        trusty_*|super|super_*|metadata|misc|frp|fsg|fsc|modemst1|modemst2|\
        system|system_*|product|product_*|odm|odm_*|vendor|vendor_dlkm*|system_dlkm*|system_ext*)
            return 0
            ;;
    esac

    # Boot partitions are ONLY allowed when suffixed with the active Omamobile slot.
    case "${lower}" in
        "boot_${ACTIVE_SLOT}"|"init_boot_${ACTIVE_SLOT}"|"vendor_boot_${ACTIVE_SLOT}"|\
        "vendor_kernel_boot_${ACTIVE_SLOT}"|"dtbo_${ACTIVE_SLOT}")
            return 1
            ;;
        boot|boot_*|init_boot|init_boot_*|vendor_boot|vendor_boot_*|\
        vendor_kernel_boot|vendor_kernel_boot_*|dtbo|dtbo_*|vendor_*)
            return 0
            ;;
    esac

    return 1
}

# 1. Validate allowlist presence and readability.
if [[ ! -f "${ALLOWLIST_FILE}" || ! -r "${ALLOWLIST_FILE}" ]]; then
    lock_all_ro "allowlist file '${ALLOWLIST_FILE}' is missing or unreadable"
    exit 2
fi

# 2. Parse allowlist and validate every entry before unlocking anything.
ALLOWED_LABELS=()
while IFS= read -r raw_line || [[ -n "${raw_line}" ]]; do
    # Strip comments and leading/trailing whitespace.
    line="${raw_line%%#*}"
    line="$(printf '%s' "${line}" | sed -e 's/^[[:space:]]*//' -e 's/[[:space:]]*$//')"
    [[ -n "${line}" ]] || continue

    # Allow only safe GPT label characters (no spaces, globs, or path separators).
    if [[ ! "${line}" =~ ^[A-Za-z0-9._-]+$ ]]; then
        lock_all_ro "invalid partition label syntax '${line}' in ${ALLOWLIST_FILE}"
        exit 2
    fi

    if is_forbidden_partlabel "${line}"; then
        lock_all_ro "forbidden partition '${line}' found in ${ALLOWLIST_FILE} (protected_slot=${PROTECTED_SLOT})"
        exit 2
    fi

    ALLOWED_LABELS+=("${line}")
done < "${ALLOWLIST_FILE}"

# 3. Fail closed if allowlist had zero active entries.
if [[ "${#ALLOWED_LABELS[@]}" -eq 0 ]]; then
    lock_all_ro "allowlist file '${ALLOWLIST_FILE}' contains no allowed partitions"
    exit 2
fi

# 4. Enforce read-only on every partition NOT in ALLOWED_LABELS.
if [[ ! -d "${PARTLABEL_DIR}" ]]; then
    log "WARNING: partition label directory ${PARTLABEL_DIR} not found; nothing to guard"
    exit 0
fi

LOCKED_COUNT=0
ALLOWED_COUNT=0

for entry in "${PARTLABEL_DIR}"/*; do
    [[ -e "${entry}" || -L "${entry}" ]] || continue
    partname="$(basename "${entry}")"

    is_allowed=0
    for allowed in "${ALLOWED_LABELS[@]}"; do
        if [[ "${partname}" == "${allowed}" ]]; then
            is_allowed=1
            break
        fi
    done

    if [[ "${is_allowed}" -eq 1 ]]; then
        ALLOWED_COUNT=$((ALLOWED_COUNT + 1))
        log "ALLOW RW (slot ${ACTIVE_SLOT}): ${partname} (${entry})"
    else
        "${BLOCKDEV_BIN}" --setro "${entry}"
        LOCKED_COUNT=$((LOCKED_COUNT + 1))
    fi
done

log "UFS guard active (active_slot=${ACTIVE_SLOT}, protected_slot=${PROTECTED_SLOT}): ${LOCKED_COUNT} partition(s) locked RO, ${ALLOWED_COUNT} allowlisted RW."
exit 0

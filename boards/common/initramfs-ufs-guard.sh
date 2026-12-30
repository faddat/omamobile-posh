#!/usr/bin/env bash
# Omamobile-style FAIL-CLOSED UFS partition write guard for initramfs.
#
# Reads partition labels allowed for read-write access from /etc/omamobile-ufs-rw
# (one GPT partition name per line; '#' comments and blank lines ignored).
#
# Safety invariant (FAIL-CLOSED):
# - Every UFS partition NOT explicitly in the allowlist is marked read-only via
#   `blockdev --setro`.
# - If the allowlist file is missing, unreadable, empty, malformed, OR contains
#   ANY forbidden Android/Slot-A/radio/modem/EFS/persist/bootloader/vbmeta/super
#   partition, the guard FAILS CLOSED and marks ALL UFS partitions read-only.
#
# Environment overrides (for offline verification / unit tests):
#   OMAMOBILE_UFS_RW_FILE   Allowlist file path (default: /etc/omamobile-ufs-rw)
#   OMAMOBILE_PARTLABEL_DIR Directory of partition-label symlinks or files
#                           (default: /dev/disk/by-partlabel)
#   OMAMOBILE_BLOCKDEV_BIN  Path to blockdev binary (default: blockdev)

set -euo pipefail

ALLOWLIST_FILE="${OMAMOBILE_UFS_RW_FILE:-/etc/omamobile-ufs-rw}"
PARTLABEL_DIR="${OMAMOBILE_PARTLABEL_DIR:-/dev/disk/by-partlabel}"
BLOCKDEV_BIN="${OMAMOBILE_BLOCKDEV_BIN:-blockdev}"

log() {
    printf '[ufs-guard] %s\n' "$*" >&2
}

# Returns 0 (true) if a partition label is strictly forbidden from ever being RW.
is_forbidden_partlabel() {
    local label="$1"
    local lower
    lower="$(printf '%s' "${label}" | tr '[:upper:]' '[:lower:]')"

    # Reject any Slot-A partition unconditionally.
    if [[ "${lower}" == *_a ]]; then
        return 0
    fi

    case "${lower}" in
        boot|boot_*|init_boot|init_boot_*|vendor_boot|vendor_boot_*|\
        vendor_kernel_boot|vendor_kernel_boot_*|dtbo|dtbo_*|\
        vbmeta|vbmeta_*|modem|modem_*|radio|radio_*|\
        efs|efs_*|sec_efs|sec_efs_*|persist|persist_*|\
        abl|abl_*|bl1|bl1_*|bl2|bl2_*|pbl|pbl_*|xbl|xbl_*|\
        gsa|gsa_*|tzsw|tzsw_*|ldfw|ldfw_*|pvmfw|pvmfw_*|\
        super|metadata|misc|frp|devinfo|fsg|fsc|modemst1|modemst2)
            return 0
            ;;
    esac

    return 1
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
        lock_all_ro "forbidden partition '${line}' found in ${ALLOWLIST_FILE}"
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
        log "ALLOW RW: ${partname} (${entry})"
    else
        "${BLOCKDEV_BIN}" --setro "${entry}"
        LOCKED_COUNT=$((LOCKED_COUNT + 1))
    fi
done

log "UFS guard active: ${LOCKED_COUNT} partition(s) locked RO, ${ALLOWED_COUNT} allowlisted RW."
exit 0

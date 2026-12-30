#!/usr/bin/env bash
# Launch Omamobile / Phosh Mobile UEFI+VirtIO images on macOS using QEMU + HVF.
# Auto-detects Apple Silicon (aarch64) vs Intel Mac (x86_64), Homebrew EDK2 UEFI
# firmware, and virtio-gpu-gl-pci / gl=es support with graceful fallback to
# virtio-gpu-pci + cocoa,zoom-to-fit=on for stock Homebrew QEMU 11.1.4.

set -euo pipefail

usage() {
  cat <<'EOF'
Usage: run-macos.sh [options]

Options:
  --disk <path>            Path to .qcow2 or .raw disk image (default: ./omarchy-mobile.qcow2)
  --arch <aarch64|x86_64>  Guest architecture (default: auto-detect host)
  --portrait <WxH>         Portrait resolution (540x1200 or 1080x2400; default: 540x1200)
  --resolution <WxH>       Alias for --portrait
  --ram <MiB>              RAM in MiB (default: 4096)
  --cpus <N>               vCPU count (default: 4)
  --ssh-port <port>        Host port forwarded to guest SSH :22 (default: 2222)
  --omesh-port <port>      Host port forwarded to guest omesh UI :7474 (default: 7474)
  --firmware <path>        Explicit path to EDK2 UEFI code firmware (.fd)
  --no-gl                  Force 2D virtio-gpu-pci even if GL/ANGLE is compiled in
  --headless               Run without GUI display (serial console on stdio)
  --dry-run                Print the resolved QEMU command and exit 0
  -h, --help               Show this help
EOF
}

HOST_RAW_ARCH="$(uname -m)"
if [[ "$HOST_RAW_ARCH" == "arm64" || "$HOST_RAW_ARCH" == "aarch64" ]]; then
  HOST_ARCH="aarch64"
else
  HOST_ARCH="x86_64"
fi

DISK="./omarchy-mobile.qcow2"
ARCH="$HOST_ARCH"
PORTRAIT="540x1200"
RAM=4096
CPUS=4
SSH_PORT=2222
OMESH_PORT=7474
FIRMWARE=""
NO_GL=0
HEADLESS=0
DRY_RUN=0

while [[ $# -gt 0 ]]; do
  case "$1" in
    --disk) DISK="$2"; shift 2 ;;
    --arch) ARCH="$2"; shift 2 ;;
    --portrait|--resolution) PORTRAIT="$2"; shift 2 ;;
    --ram) RAM="$2"; shift 2 ;;
    --cpus) CPUS="$2"; shift 2 ;;
    --ssh-port) SSH_PORT="$2"; shift 2 ;;
    --omesh-port) OMESH_PORT="$2"; shift 2 ;;
    --firmware) FIRMWARE="$2"; shift 2 ;;
    --no-gl) NO_GL=1; shift ;;
    --headless) HEADLESS=1; shift ;;
    --dry-run) DRY_RUN=1; shift ;;
    -h|--help) usage; exit 0 ;;
    *) echo "Unknown option: $1" >&2; usage >&2; exit 2 ;;
  esac
done

if [[ "$ARCH" != "aarch64" && "$ARCH" != "x86_64" ]]; then
  echo "error: unsupported --arch '$ARCH' (expected aarch64 or x86_64)" >&2
  exit 2
fi

if [[ ! "$PORTRAIT" =~ ^[0-9]+x[0-9]+$ ]]; then
  echo "error: invalid --portrait '$PORTRAIT' (expected WxH like 540x1200)" >&2
  exit 2
fi
WIDTH="${PORTRAIT%x*}"
HEIGHT="${PORTRAIT#*x}"

QEMU_BIN="qemu-system-${ARCH}"
if ! command -v "$QEMU_BIN" >/dev/null 2>&1; then
  if [[ "$DRY_RUN" -eq 0 ]]; then
    echo "error: $QEMU_BIN not found. Install via: brew install qemu" >&2
    exit 1
  fi
fi

find_firmware() {
  local arch="$1"
  local candidates=()
  if [[ "$arch" == "aarch64" ]]; then
    candidates=(
      "/opt/homebrew/share/qemu/edk2-aarch64-code.fd"
      "/usr/local/share/qemu/edk2-aarch64-code.fd"
      "/usr/share/qemu/edk2-aarch64-code.fd"
      "/usr/share/AAVMF/AAVMF_CODE.fd"
    )
  else
    candidates=(
      "/opt/homebrew/share/qemu/edk2-x86_64-code.fd"
      "/usr/local/share/qemu/edk2-x86_64-code.fd"
      "/usr/share/qemu/edk2-x86_64-code.fd"
      "/usr/share/OVMF/OVMF_CODE.fd"
    )
  fi
  local c
  for c in "${candidates[@]}"; do
    if [[ -f "$c" ]]; then
      echo "$c"
      return 0
    fi
  done
  # Fallback default path for dry-run reporting
  echo "${candidates[0]}"
  return 1
}

if [[ -z "$FIRMWARE" ]]; then
  FIRMWARE="$(find_firmware "$ARCH" || true)"
fi

if [[ "$DRY_RUN" -eq 0 && ! -f "$FIRMWARE" ]]; then
  echo "error: EDK2 UEFI firmware not found at '$FIRMWARE'. Pass --firmware or run 'brew install qemu'." >&2
  exit 1
fi

if [[ "$DRY_RUN" -eq 0 && ! -f "$DISK" ]]; then
  echo "error: disk image not found: $DISK" >&2
  exit 1
fi

DISK_FMT="qcow2"
case "$DISK" in
  *.raw|*.img) DISK_FMT="raw" ;;
esac

CMD=("$QEMU_BIN")

if [[ "$ARCH" == "aarch64" ]]; then
  CMD+=(-M "virt,highmem=on")
  if [[ "$ARCH" == "$HOST_ARCH" ]]; then
    CMD+=(-accel "hvf,ipa-granule-size=0x1000" -cpu host)
  else
    CMD+=(-accel tcg -cpu max)
  fi
else
  CMD+=(-M q35)
  if [[ "$ARCH" == "$HOST_ARCH" ]]; then
    CMD+=(-accel hvf -cpu host)
  else
    CMD+=(-accel tcg -cpu max)
  fi
fi

CMD+=(
  -smp "$CPUS"
  -m "$RAM"
  -drive "if=pflash,format=raw,readonly=on,file=${FIRMWARE}"
  -drive "if=none,id=hd0,file=${DISK},format=${DISK_FMT},cache=writeback,discard=unmap"
  -device "virtio-blk-pci,drive=hd0"
  -device "virtio-rng-pci"
  -netdev "user,id=net0,hostfwd=tcp:127.0.0.1:${SSH_PORT}-:22,hostfwd=tcp:127.0.0.1:${OMESH_PORT}-:7474"
  -device "virtio-net-pci,netdev=net0"
  -device "virtio-keyboard-pci"
  -device "virtio-tablet-pci"
)

# Detect virtio-gpu-gl-pci + gl=es support (present in custom ANGLE/VirGL builds,
# absent in stock Homebrew QEMU 11.1.4).
USE_GL=0
if [[ "$HEADLESS" -eq 0 && "$NO_GL" -eq 0 ]] && command -v "$QEMU_BIN" >/dev/null 2>&1; then
  if "$QEMU_BIN" -device help 2>/dev/null | grep -q 'virtio-gpu-gl-pci'; then
    if "$QEMU_BIN" -display help 2>/dev/null | grep -Eq '(cocoa|sdl|gtk)' && \
       "$QEMU_BIN" -help 2>/dev/null | grep -q 'gl='; then
      USE_GL=1
    fi
  fi
fi

if [[ "$HEADLESS" -eq 1 ]]; then
  CMD+=(-display none -serial mon:stdio)
else
  if [[ "$USE_GL" -eq 1 ]]; then
    CMD+=(
      -device "virtio-gpu-gl-pci,xres=${WIDTH},yres=${HEIGHT}"
      -display "cocoa,gl=es,zoom-to-fit=on"
    )
  else
    CMD+=(
      -device "virtio-gpu-pci,xres=${WIDTH},yres=${HEIGHT}"
      -display "cocoa,zoom-to-fit=on"
    )
  fi
  CMD+=(
    -audiodev "coreaudio,id=snd0"
    -device "intel-hda"
    -device "hda-duplex,audiodev=snd0"
  )
fi

if [[ "$DRY_RUN" -eq 1 ]]; then
  for arg in "${CMD[@]}"; do
    if [[ "$arg" =~ ^[A-Za-z0-9_./:=,@+-]+$ ]]; then
      printf '%s ' "$arg"
    else
      printf '%q ' "$arg"
    fi
  done
  printf '\n'
  exit 0
fi

exec "${CMD[@]}"

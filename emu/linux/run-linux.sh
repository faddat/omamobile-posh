#!/usr/bin/env bash
# Launch Omamobile / Phosh Mobile UEFI+VirtIO images on Linux with QEMU + KVM.
# Supports both x86_64 and aarch64, VirtIO-GPU Venus (Vulkan) on QEMU >= 9.2
# with automatic fallback to VirGL or 2D virtio-gpu-pci, and attaches BOTH
# virtio-tablet-pci and virtio-multitouch-pci for realistic touch testing.

set -euo pipefail

usage() {
  cat <<'EOF'
Usage: run-linux.sh [options]

Options:
  --disk <path>                Path to .qcow2 or .raw disk image (default: ./omarchy-mobile.qcow2)
  --arch <x86_64|aarch64>      Guest architecture (default: auto-detect host)
  --portrait <WxH>             Portrait resolution (540x1200 or 1080x2400; default: 540x1200)
  --resolution <WxH>           Alias for --portrait
  --ram <MiB>                  RAM in MiB (default: 4096)
  --cpus <N>                   vCPU count (default: 4)
  --ssh-port <port>            Host port forwarded to guest SSH :22 (default: 2222)
  --omesh-port <port>          Host port forwarded to guest omesh UI :7474 (default: 7474)
  --gpu <auto|venus|virgl|2d>  VirtIO GPU mode (default: auto)
  --firmware <path>            Explicit UEFI firmware path (OVMF_CODE.4m.fd / AAVMF_CODE.fd)
  --headless                   Run without GUI display (serial console on stdio)
  --dry-run                    Print the resolved QEMU command and exit 0
  -h, --help                   Show this help
EOF
}

HOST_RAW_ARCH="$(uname -m)"
if [[ "$HOST_RAW_ARCH" == "aarch64" || "$HOST_RAW_ARCH" == "arm64" ]]; then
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
GPU_MODE="auto"
FIRMWARE=""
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
    --gpu) GPU_MODE="$2"; shift 2 ;;
    --firmware) FIRMWARE="$2"; shift 2 ;;
    --headless) HEADLESS=1; shift ;;
    --dry-run) DRY_RUN=1; shift ;;
    -h|--help) usage; exit 0 ;;
    *) echo "Unknown option: $1" >&2; usage >&2; exit 2 ;;
  esac
done

if [[ "$ARCH" != "aarch64" && "$ARCH" != "x86_64" ]]; then
  echo "error: unsupported --arch '$ARCH'" >&2
  exit 2
fi
if [[ "$GPU_MODE" != "auto" && "$GPU_MODE" != "venus" && "$GPU_MODE" != "virgl" && "$GPU_MODE" != "2d" ]]; then
  echo "error: unsupported --gpu '$GPU_MODE' (expected auto|venus|virgl|2d)" >&2
  exit 2
fi
if [[ ! "$PORTRAIT" =~ ^[0-9]+x[0-9]+$ ]]; then
  echo "error: invalid --portrait '$PORTRAIT' (expected WxH like 540x1200)" >&2
  exit 2
fi
WIDTH="${PORTRAIT%x*}"
HEIGHT="${PORTRAIT#*x}"

QEMU_BIN="qemu-system-${ARCH}"
if [[ "$DRY_RUN" -eq 0 ]] && ! command -v "$QEMU_BIN" >/dev/null 2>&1; then
  echo "error: $QEMU_BIN not found. Install qemu-full (Arch) or qemu-system (Debian/Fedora)." >&2
  exit 1
fi

find_firmware() {
  local arch="$1"
  local candidates=()
  if [[ "$arch" == "aarch64" ]]; then
    candidates=(
      "/usr/share/AAVMF/AAVMF_CODE.fd"
      "/usr/share/edk2/aarch64/QEMU_CODE.fd"
      "/usr/share/edk2/aarch64/OVMF_CODE.fd"
      "/usr/share/qemu/edk2-aarch64-code.fd"
    )
  else
    candidates=(
      "/usr/share/edk2/x64/OVMF_CODE.4m.fd"
      "/usr/share/OVMF/OVMF_CODE_4M.fd"
      "/usr/share/OVMF/OVMF_CODE.fd"
      "/usr/share/edk2/ovmf/OVMF_CODE.fd"
      "/usr/share/qemu/edk2-x86_64-code.fd"
    )
  fi
  local c
  for c in "${candidates[@]}"; do
    if [[ -f "$c" ]]; then
      echo "$c"
      return 0
    fi
  done
  echo "${candidates[0]}"
  return 1
}

if [[ -z "$FIRMWARE" ]]; then
  FIRMWARE="$(find_firmware "$ARCH" || true)"
fi

if [[ "$DRY_RUN" -eq 0 && ! -f "$FIRMWARE" ]]; then
  echo "error: UEFI firmware not found at '$FIRMWARE'. Install edk2-ovmf / qemu-efi-aarch64 or pass --firmware." >&2
  exit 1
fi
if [[ "$DRY_RUN" -eq 0 && ! -f "$DISK" ]]; then
  echo "error: disk image not found: $DISK" >&2
  exit 1
fi

qemu_ge_9_2() {
  local ver major minor
  ver="$("$QEMU_BIN" --version 2>/dev/null | head -n1 | grep -Eo '[0-9]+\.[0-9]+' | head -n1 || true)"
  [[ -n "$ver" ]] || return 1
  major="${ver%.*}"
  minor="${ver#*.}"
  if (( major > 9 )) || (( major == 9 && minor >= 2 )); then
    return 0
  fi
  return 1
}

detect_gpu_mode() {
  if [[ "$GPU_MODE" != "auto" ]]; then
    echo "$GPU_MODE"
    return 0
  fi
  if command -v "$QEMU_BIN" >/dev/null 2>&1; then
    if "$QEMU_BIN" -device help 2>/dev/null | grep -q 'virtio-gpu-gl-pci'; then
      if qemu_ge_9_2 && "$QEMU_BIN" -device virtio-gpu-gl-pci,help 2>/dev/null | grep -q 'venus'; then
        echo "venus"
        return 0
      fi
      echo "virgl"
      return 0
    fi
  fi
  echo "2d"
}

RESOLVED_GPU="$(detect_gpu_mode)"

DISK_FMT="qcow2"
case "$DISK" in
  *.raw|*.img) DISK_FMT="raw" ;;
esac

CMD=("$QEMU_BIN")

if [[ "$ARCH" == "aarch64" ]]; then
  MACHINE_OPTS="virt,highmem=on"
else
  MACHINE_OPTS="q35"
fi

if [[ "$HEADLESS" -eq 0 && "$RESOLVED_GPU" == "venus" ]]; then
  MACHINE_OPTS="${MACHINE_OPTS},memory-backend=mem"
fi
CMD+=(-M "$MACHINE_OPTS")

# Enable KVM when native arch (and /dev/kvm accessible, or always shown in dry-run on native arch)
if [[ "$ARCH" == "$HOST_ARCH" ]] && [[ "$DRY_RUN" -eq 1 || -r /dev/kvm ]]; then
  CMD+=(-accel kvm -cpu host)
else
  CMD+=(-accel tcg -cpu max)
fi

CMD+=(-smp "$CPUS" -m "$RAM")

if [[ "$HEADLESS" -eq 0 && "$RESOLVED_GPU" == "venus" ]]; then
  CMD+=(-object "memory-backend-memfd,id=mem,size=${RAM}M,share=on")
fi

CMD+=(
  -drive "if=pflash,format=raw,readonly=on,file=${FIRMWARE}"
  -drive "if=none,id=hd0,file=${DISK},format=${DISK_FMT},cache=writeback,discard=unmap"
  -device "virtio-blk-pci,drive=hd0"
  -device "virtio-rng-pci"
  -netdev "user,id=net0,hostfwd=tcp:127.0.0.1:${SSH_PORT}-:22,hostfwd=tcp:127.0.0.1:${OMESH_PORT}-:7474"
  -device "virtio-net-pci,netdev=net0"
  -device "virtio-keyboard-pci"
  -device "virtio-tablet-pci"
  -device "virtio-multitouch-pci"
)

if [[ "$HEADLESS" -eq 1 ]]; then
  CMD+=(-display none -serial mon:stdio)
else
  case "$RESOLVED_GPU" in
    venus)
      CMD+=(
        -device "virtio-gpu-gl-pci,hostmem=2G,blob=true,venus=true,xres=${WIDTH},yres=${HEIGHT}"
        -display "gtk,gl=on,zoom-to-fit=on"
      )
      ;;
    virgl)
      CMD+=(
        -device "virtio-gpu-gl-pci,xres=${WIDTH},yres=${HEIGHT}"
        -display "gtk,gl=on,zoom-to-fit=on"
      )
      ;;
    2d)
      CMD+=(
        -device "virtio-gpu-pci,xres=${WIDTH},yres=${HEIGHT}"
        -display "gtk,zoom-to-fit=on"
      )
      ;;
  esac
  CMD+=(
    -audiodev "pa,id=snd0"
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

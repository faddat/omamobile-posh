# `omamobile-posh`

**An Iroh-native, resilient mobile Linux OS — unifying Omarchy Mobile and Phosh Mobile — paired with a Session-grade encrypted P2P messenger, resumable BLAKE3 file drop, and zero-knowledge blind swarm you can run today on macOS and Linux.**

---

## What It Is

`omamobile-posh` combines two halves into one cohesive stack:

1. **`omesh` (Run Today on macOS & Linux):** A zero-central-server, post-quantum (`iroh` 1.7 + `tls-ring-ml-kem`) messenger and file transfer suite with a Session-inspired obsidian Web UI, offline QR code pairing, 60-digit Safety Numbers, resumable BLAKE3 chunked file transfers, pluggable radio/transport cascade (`LAN Direct → Wi-Fi Mesh → Bluetooth → LoRa → Iroh Relay → Blind Swarm`), and zero-knowledge blind store-and-forward mailboxes.
2. **Dual-Flavor Resilient Mobile OS:** A single kernel, board-profile, and P2P mesh foundation powering two first-class mobile Linux shells across `aarch64` and `x86_64`:
   - **`omarchy-mobile`** — Hyprland + Quickshell + Omamobile native apps (`omaphone`, `omamessages`, `omacam`, `omatel`) on Arch.
   - **`phosh-mobile`** — `phoc` + `phosh` + GTK4/libadwaita (`X-Purism-FormFactor=Workstation;Mobile;`) on Manjaro ARM / Arch.

---

## Quickstart (macOS & Linux Today)

### 1. Build & Launch `omesh`

Requires Rust `1.91+` (edition 2024):

```bash
cargo build --release --bin omesh
./target/release/omesh up
```

`omesh up` starts the local encrypted Iroh daemon and opens the self-contained **Session-inspired dark Web UI** on `http://127.0.0.1:7474` (authenticated with a per-session token). From the UI you can:
- Share your `omesh://peer/...` link or scannable offline QR code.
- Click any **Nearby on LAN** peer chip to start an encrypted chat immediately.
- Drag and drop files directly onto a conversation for QUIC + BLAKE3 verified transfer (with inline image previews).
- Toggle **Cascade All** vs **Relay Only (Hide IP)** privacy routing and inspect all 6 transport layers live.

### 2. Native Desktop Apps & Services

- **macOS (`Omamobile Chat.app` + background LaunchAgent):**
  ```bash
  ./packaging/macos/make-app.sh --install-launchagent
  open "./dist/Omamobile Chat.app"
  ```
- **Linux (`~/.local/bin`, desktop launcher, file-manager send action, `systemd --user`):**
  ```bash
  ./packaging/linux/install-linux.sh
  ```
- **Arch Linux / Omarchy (`PKGBUILD`):**
  ```bash
  cd packaging/arch && makepkg -si
  ```

### 3. CLI File Drops & Blind Swarm Mailbox Nodes

```bash
# Mint a BLAKE3-verified, resumable Iroh file drop ticket (omesh://file/...)
omesh drop ./capture.mp4

# Pull any file drop ticket from another Mac, Linux desktop, VM, or Pixel
omesh grab "omesh://file/..."

# Run a zero-knowledge blind store-and-forward swarm mailbox node (VPS, home server, or SBC)
omesh swarm-node
```

---

## Rust Workspace (`crates/`)

| Crate | Purpose |
| :--- | :--- |
| `crates/iroh-vault` | Encrypted local identity, Ed25519 keys, 60-digit Safety Numbers, contact/message/transfer store |
| `crates/iroh-swarm` | Zero-knowledge blind store-and-forward mailbox protocol (TTL-bounded encrypted envelopes) |
| `crates/iroh-transport` | Multi-transport cascade (`LanDirect`, `WifiMesh`, `Bluetooth`, `LoRa`, `IrohRelay`, `BlindSwarm`) & handoff |
| `crates/iroh-meshd` | Core Iroh QUIC mesh daemon, BLAKE3 chunked file transfer engine, and outbox/swarm sync loop |
| `crates/omesh-cli` | `omesh` binary, CLI subcommands (`up`, `drop`, `grab`, `swarm-node`), authenticated HTTP + SSE API, and embedded zero-CDN Web UI |

---

## Dual-Flavor OS Builds (`os/build-image.sh`)

`os/build-image.sh` declaratively validates and builds dual-flavor, dual-architecture images with optional LUKS2 encryption (`--encrypt`). Use `--dry-run` on macOS or Linux to inspect and validate the full resolved build manifest without root privileges:

| Flavor | Arch | Target | Default Base | Example Command |
| :--- | :--- | :--- | :--- | :--- |
| `omarchy-mobile` | `aarch64` | `vm` / `akita` / `komodo` | `arch` | `./os/build-image.sh --flavor omarchy-mobile --arch aarch64 --target akita --dry-run` |
| `omarchy-mobile` | `x86_64` | `vm` | `arch` | `./os/build-image.sh --flavor omarchy-mobile --arch x86_64 --target vm --dry-run` |
| `phosh-mobile` | `aarch64` | `vm` / `akita` / `komodo` | `manjaro` | `./os/build-image.sh --flavor phosh-mobile --arch aarch64 --target vm --dry-run` |
| `phosh-mobile` | `x86_64` | `vm` | `arch` | `./os/build-image.sh --flavor phosh-mobile --arch x86_64 --target vm --dry-run` |

Add `--encrypt` to provision a LUKS2 encrypted rootfs (`os/base/luks2-provision.sh`), or `--base <arch|manjaro>` to override the base repository profile.

---

## Physical Devices (`boards/`)

Built on the close-to-mainline `linux-omamobile` (`7.3-rc6`) kernel lineage with shared `panthor` Mali-G715 graphics and strict storage safety:

| Device | Codename | SoC | Display | Board Profile |
| :--- | :--- | :--- | :--- | :--- |
| **Google Pixel 8a** | `akita` | Tensor G3 (`zuma`) | 1080×2400 OLED (2× scale) | [`boards/akita`](boards/akita/README.md) |
| **Google Pixel 9 Pro XL** | `komodo` | Tensor G4 (`zumapro`) | 1344×2992 LTPO OLED (2.5× scale) | [`boards/komodo`](boards/komodo/README.md) |

### Two Safe Deployment Modes

1. **Non-Destructive Android 15/16 AVF (`pKVM` + `crosvm` + `gfxstream`):**
   Boot the standard `aarch64` UEFI + VirtIO VM image directly inside Android's hardware-virtualized Linux environment using `boards/akita/avf-vm_config.json` or `boards/komodo/avf-vm_config.json` — **no bootloader unlock or partition flashing required**.
2. **Native Slot-B Dual-Boot + Fail-Closed `UFS_RW` Guard:**
   Android/GrapheneOS remains untouched on Slot-A while Linux boots from Slot-B. The initramfs hook [`boards/common/initramfs-ufs-guard.sh`](boards/common/initramfs-ufs-guard.sh) enforces `/etc/omamobile-ufs-rw` (generated from `UFS_RW` in `device.conf`) and locks every other UFS partition read-only via `blockdev --setro`, **failing closed** (all UFS partitions read-only) if the allowlist is missing, empty, or references Slot-A, bootloader, modem, EFS, persist, vbmeta, or super.

   ```bash
   # Preflight-checked Slot-B flash (verifies product, slot-successful:a, slot-unbootable:a)
   ./boards/common/flash-slot-b.sh --board akita --images-dir /path/to/akita-v4-images --dry-run

   # Return to untouched Slot-A Android at any time
   ./boards/common/flash-slot-b.sh --board akita --return-android
   ```

---

## Cross-Platform Emulators (`emu/`)

Test both `omarchy-mobile` and `phosh-mobile` in portrait phone geometry (`540×1200` @ 1× or `1080×2400` @ 2×) at native hardware-virtualized speeds on macOS, Windows, or Linux — with consistent localhost forwards (`127.0.0.1:2222` SSH, `127.0.0.1:7474` `omesh` UI):

| Host | Tool / Stack | Launcher |
| :--- | :--- | :--- |
| **macOS (Apple Silicon)** | **UTM 4.6+ (QEMU backend)** + HVF + **ANGLE Metal** (`virtio-gpu-gl-pci`) | `python3 emu/macos/make-utm.py ...` |
| **macOS (Apple Silicon / Intel)** | **Homebrew QEMU** + HVF (auto-detects GL, clean 2D fallback) | `./emu/macos/run-macos.sh ...` |
| **Windows 10/11 (`x86_64`)** | **VMware Workstation Pro** + **SVGA3D** (`mks.enable3d`, 2 GiB VRAM) | `python emu/windows/make-vmware.py ...` |
| **Windows 10/11 (`x86_64` / ARM64)** | **QEMU + WHPX** (optional `-EnableGL`) | `.\emu\windows\run-windows.ps1 ...` |
| **Linux (`x86_64` / `aarch64`)** | **QEMU + KVM** + **VirtIO-GPU Venus (Vulkan)** + dual tablet & multitouch | `./emu/linux/run-linux.sh ...` |
| **Linux (`quickemu`)** | 1-command `quickemu` `.conf` generator | `python3 emu/linux/make-quickemu.py ...` |
| **Linux Wayland Desktop** | **Zero-VM Nested Wayland** (`Hyprland` / `phoc`) for sub-second UI iteration | `./emu/linux/run-nested-wayland.sh ...` |

Validate all emulator generators and board manifests locally:

```bash
python3 emu/test_emu.py
python3 boards/common/validate_boards.py
```

---

## Documentation

- [Omarchy Mobile, Omamobile & Unified Mobile Linux Architecture Research](docs/OMARCHY-MOBILE-RESEARCH.md)
- [Cross-Platform Emulator & Virtualization Architecture](docs/EMULATOR-ARCHITECTURE.md)
- [Upstreaming Strategy (`n0-computer/iroh`, `omamobile/omamobile`, Phosh / Manjaro Mobile)](docs/UPSTREAMING.md)

---

## License

Dual-licensed under `MIT OR Apache-2.0`.

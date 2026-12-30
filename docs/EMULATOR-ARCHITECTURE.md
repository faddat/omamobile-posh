# Cross-Platform Emulator & Virtualization Architecture

`omamobile-posh` ships a unified emulator suite (`emu/`) so contributors on **macOS, Windows, Linux, and Pixel AVF** can boot identical UEFI + VirtIO mobile images (`omarchy-mobile` and `phosh-mobile`) at native hardware-virtualized speeds in portrait phone geometry (`540x1200` @ 1x or `1080x2400` @ 2x).

---

## 1. Platform Virtualization Matrix

| Host Platform | Guest Arch | Recommended Hypervisor / Tool | 3D Acceleration Stack | Input & Touch | Launcher in `emu/` |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **macOS (Apple Silicon)** | `aarch64` | **UTM 4.6+ (QEMU backend)** + HVF | `virtio-gpu-gl-pci` + **ANGLE Metal** | `virtio-tablet-pci` + `virtio-keyboard-pci` | `emu/macos/make-utm.py` |
| **macOS (Apple Silicon / Intel)** | `aarch64` / `x86_64` | **Homebrew QEMU 11.1+ CLI** + HVF | Auto-detect `virtio-gpu-gl-pci` (`gl=es`), graceful fallback to `virtio-gpu-pci` + `cocoa,zoom-to-fit=on` | `virtio-tablet-pci` + `virtio-keyboard-pci` | `emu/macos/run-macos.sh` |
| **Windows 10/11 (`x86_64`)** | `x86_64` | **VMware Workstation Pro** (free for personal & commercial use) | **SVGA3D** (`mks.enable3d = TRUE`, `mks.gl.allowBlacklistedDrivers = TRUE`, 2 GiB VRAM) | Absolute pointer + USB xHCI | `emu/windows/make-vmware.py` |
| **Windows 10/11 (`x86_64` & ARM64)** | `x86_64` / `aarch64` | **QEMU + WHPX** | Safe default `virtio-gpu-pci`; optional `-EnableGL` (`sdl,gl=es`) for MSYS2 ANGLE/VirGL builds | `virtio-tablet-pci` + `virtio-keyboard-pci` | `emu/windows/run-windows.ps1` |
| **Linux (`x86_64` & `aarch64`)** | `x86_64` / `aarch64` | **QEMU + KVM** (and `quickemu`) | **VirtIO-GPU Venus (Vulkan)** on QEMU ≥ 9.2 (`hostmem=2G,blob=true,venus=true`), fallback to VirGL / 2D | `virtio-tablet-pci` **+** `virtio-multitouch-pci` | `emu/linux/run-linux.sh`, `emu/linux/make-quickemu.py` |
| **Linux Wayland Desktop** | Host native | **Zero-VM Nested Wayland** (`Hyprland` / `phoc`) | Direct host GPU (Vulkan/GLES) | Native pointer/touch passthrough | `emu/linux/run-nested-wayland.sh` |
| **Pixel 8a / 9 Pro XL (Android 15/16)** | `aarch64` | **AVF / pKVM (`crosvm`)** | **`gfxstream`** on Mali/Immortalis-G715 | VirtIO-input / Wayland touch | Shared `aarch64` UEFI+VirtIO image |

---

## 2. Why Dual-Arch (`aarch64` + `x86_64`) Images?

Cross-architecture TCG emulation (`aarch64` guest on `x86_64` host or vice versa) drops frame rates by 8–15×, making Wayland animations, Quickshell transitions, and Hyprland blur unusable.

Instead, every OS image pipeline produces **two architecturally native, configuration-identical UEFI + VirtIO disk images**:
1. **`aarch64` image** — Boots at native HVF/WHPX/KVM/pKVM speed on **Apple Silicon Macs**, **Windows 11 ARM64 laptops**, **Linux ARM64 workstations/SBCs**, and **Pixel Android 15/16 AVF (`crosvm`)**, while matching the ISA of bare-metal Pixel Tensor phones.
2. **`x86_64` image** — Boots at native KVM/VMware/WHPX/HVF speed on **Linux x86_64**, **Windows x86_64**, and **Intel Macs**.

Both images share identical GPT + ESP (UEFI) partition layouts, systemd-boot/GRUB entries, `virtio-blk` / `virtio-net` / `virtio-gpu` initramfs modules, and userspace packages.

---

## 3. Platform-Specific Engineering Decisions

### 3.1 macOS: UTM 4.6+ QEMU Backend vs. Apple Virtualization Framework (AVF)
- **Why NOT Apple Virtualization Framework?** On macOS, Apple's `Virtualization.framework` (`VZVirtioGraphicsDeviceConfiguration`) exposes only **2D framebuffer graphics for Linux guests**—no VirGL, no Vulkan, and no 3D acceleration. Modern Wayland compositors (`Hyprland`, Quickshell Qt6 SceneGraph, GTK4/libadwaita) either fail or fall back to slow `llvmpipe` software rendering.
- **Why UTM 4.6+ QEMU Backend?** UTM bundles a custom-patched QEMU with **`virtio-gpu-gl-pci` + ANGLE over Metal**, giving Linux guests hardware-accelerated OpenGL ES backed directly by Apple Silicon Metal while still using **HVF (`Hypervisor = True`)** for near-native CPU execution.
- **Why `run-macos.sh` auto-detects GL:** Stock Homebrew QEMU (`11.1.4` as of 2026) ships without `virtio-gpu-gl-pci` / `gl=es` compiled in. `emu/macos/run-macos.sh` explicitly probes `qemu-system-<arch> -device help`, uses `-accel hvf,ipa-granule-size=0x1000` on Apple Silicon (`-M virt,highmem=on`) and `-accel hvf` on Intel (`-M q35`), and falls back cleanly to `-device virtio-gpu-pci,xres=540,yres=1200 -display cocoa,zoom-to-fit=on` so CLI testing works out of the box with `brew install qemu`.

### 3.2 Windows: VMware Workstation Pro + QEMU WHPX
- **VMware Workstation Pro (`emu/windows/make-vmware.py`):** Broadcom made VMware Workstation Pro free for both personal and commercial use. Its **SVGA3D** virtual GPU (`vmwgfx` kernel DRM + Mesa `svga` Gallium driver) provides rock-solid Wayland/Hyprland/Phosh acceleration on Windows `x86_64`. Key `.vmx` flags:
  - `mks.enable3d = "TRUE"` and `mks.gl.allowBlacklistedDrivers = "TRUE"` (prevents Workstation from silently disabling 3D on modern DX12/WDDM host GPUs).
  - `svga.vramSize = "2147483648"` (2 GiB VRAM) and `svga.autodetect = "FALSE"` with explicit `svga.maxWidth` / `svga.maxHeight` to enforce portrait phone geometry.
  - `firmware = "efi"` for clean UEFI boot; convert `.qcow2` via `qemu-img convert -f qcow2 -O vmdk`.
- **QEMU + WHPX (`emu/windows/run-windows.ps1`):** Essential for **Windows 11 ARM64** (`qemu-system-aarch64.exe -M virt -accel whpx`) and scriptable CI on Windows `x86_64` (`-M q35 -accel whpx,kernel-irqchip=off`). Defaults safely to `virtio-gpu-pci` and exposes `-EnableGL` for MSYS2 ANGLE/VirGL builds.

### 3.3 Linux: KVM + VirtIO-GPU Venus (Vulkan), Dual Touch Input & Nested Wayland
- **VirtIO-GPU Venus (`emu/linux/run-linux.sh`):** On QEMU ≥ 9.2 with `virglrenderer` Venus support, `run-linux.sh` automatically configures `memory-backend-memfd,share=on` plus:
  ```text
  -device virtio-gpu-gl-pci,hostmem=2G,blob=true,venus=true,xres=540,yres=1200
  ```
  delivering hardware Vulkan (`mesa-vulkan-virtio`) and Zink/GLES inside the guest, with automatic fallback to VirGL (`virtio-gpu-gl-pci`) or 2D (`virtio-gpu-pci`) on older distros.
- **Dual Input (`virtio-tablet-pci` + `virtio-multitouch-pci`):** Attaching both devices lets developers test mouse/pointer workflows AND genuine touch-gesture swipes (Phosh top/bottom drawers, Hyprland workspace swipes, on-screen keyboard triggers).
- **1-Command `quickemu` (`emu/linux/make-quickemu.py`):** Generates a standard `.conf` for Linux users who already manage VMs with `quickemu`.
- **Zero-VM Nested Wayland (`emu/linux/run-nested-wayland.sh`):** Launches nested `Hyprland` (`omarchy-mobile`) or `phoc -E phosh` (`phosh-mobile`) directly inside a `540x1200` window on an existing Linux Wayland desktop—sub-second startup for rapid Quickshell/GTK UI iteration.

---

## 4. Standard Networking & Port Forwards

All VM launchers expose consistent localhost port forwards over VirtIO networking (`virtio-net-pci`):

| Host Port | Guest Port | Purpose |
| :--- | :--- | :--- |
| `127.0.0.1:2222` | `22` | SSH access into the mobile guest (`ssh -p 2222 user@127.0.0.1`) |
| `127.0.0.1:7474` | `7474` | Local `omesh` HTTP/WebSocket UI & daemon inspection from host browser |

Because `omesh` uses **Iroh** (QUIC hole-punching + relay fallback), a VM running behind QEMU user-mode NAT (`slirp`) or VMware NAT can still establish end-to-end encrypted P2P sessions directly with `Omamobile Chat.app` running on the macOS/Linux host—making end-to-end desktop↔phone testing seamless on a single laptop.

# Omarchy Mobile, Omamobile & Unified Mobile Linux Architecture Research

This document synthesizes our architectural research across **Omarchy v4.6**, **Omamobile (`omamobile/omamobile`)**, **Pixel Tensor hardware bring-up**, **Android 15/16 AVF/pKVM (`crosvm` + `gfxstream`)**, and **Phosh / Manjaro Mobile**, explaining why `omamobile-posh` unifies **Omarchy Mobile** and **Phosh Mobile** on a single kernel, board-profile, and Iroh P2P mesh foundation.

---

## 1. Omarchy v4.6 Desktop Foundation

Omarchy v4.6 (`pkgs.omarchy.org`) represents a cohesive, opinionated Arch Linux desktop distribution centered on modern Wayland tooling:

- **Compositor & Shell:** **Hyprland** paired with **Quickshell** (QML/Qt6 declarative bar, drawers, notifications, and system overlays), replacing ad-hoc Waybar + shell-script stacks with GPU-accelerated, reactive UI components.
- **Agents Panel:** First-class desktop integration for local and remote AI coding/ops agents, structured around clean terminal + IPC workflows rather than heavy Electron shells.
- **Packaging & Repository Hygiene:** Distributed through signed Arch repositories (`pkgs.omarchy.org`) with themeable, versioned configs—making it straightforward to layer a portrait/touch-tuned `omarchy-mobile` profile alongside the desktop stack without forking core Arch packages.

---

## 2. Omamobile (`omamobile/omamobile`) Engineering Model

Omamobile adapts the Omarchy philosophy to Google Pixel Tensor phones while preserving daily-driver safety:

### 2.1 Kernel Lineage (`linux-omamobile` 7.3-rc6)
- Tracks close-to-mainline Linux (`linux-omamobile` 7.3-rc6) with out-of-tree Pixel Tensor patches minimized to SoC clocks, interconnect, DSI panel bring-up, Mali/Panthor/Panfrost GPU enablement, USB-C/PD, and modem IPC (`cpif` / QMI / ModemManager glue).
- Keeping delta small against mainline means both `omarchy-mobile` and `phosh-mobile` inherit security fixes, VirtIO improvements, and upstream arm64 power-management work simultaneously.

### 2.2 Dual-Boot Slot-B + Fail-Closed `UFS_RW` Guard
Bricking or corrupting the stock Android / GrapheneOS installation is the #1 barrier to bare-metal mobile Linux adoption on Pixel hardware. Omamobile solves this at the storage-driver and initramfs boundary:
- **Slot-B Isolation:** Android/GrapheneOS remains intact on Slot-A (`*_a` partitions + primary `userdata`), while Linux boots from Slot-B (`boot_b` / `init_boot_b` / `vendor_boot_b`) onto a dedicated Linux rootfs partition or loop image.
- **Fail-Closed `UFS_RW` Guard:** Critical UFS logical units (LUNs containing bootloader, ABL, modem firmware, persist, and Slot-A Android partitions) remain read-only by default unless an explicit, auditable `UFS_RW` unlock guard is satisfied. Any bug in userspace partitioning or flashing scripts fails closed rather than bricking the handset.

### 2.3 Native Mobile App Suite
Omamobile ships purpose-built, lightweight native apps tailored to Hyprland/Quickshell touch ergonomics:
- **`omaphone`** — Telephony dialer and call control interface backed by `omatel` / ModemManager.
- **`omamessages`** — SMS/MMS and unified messaging client (natural integration point for `omesh` post-quantum Iroh P2P messaging).
- **`omacam`** — Camera capture frontend targeting `libcamera` / PipeWire camera pipelines.
- **`omatel`** — Telephony/modem daemon bridging Exynos/Tensor modem control channels to desktop/mobile notifications and audio routing.

---

## 3. Pixel Tensor Hardware Matrix

| Device | Codename | SoC | GPU | Modem | Display | Linux / Omamobile Status |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| **Pixel 7 Pro** | `cheetah` | Tensor G2 (GS201) | Mali-G710 MP7 | Exynos 5300 | 1440×3120 LTPO OLED | Mature reference target; mainline DT + DSI + Slot-B baseline |
| **Pixel 8a** | `akita` | Tensor G3 (Zuma) | Immortalis-G715s | Exynos 5300 | 1080×2400 OLED (120 Hz) | Primary `omamobile-posh` bring-up target; compact, affordable, AVF + Slot-B capable |
| **Pixel 9a** | `tegu` | Tensor G4 (Zuma Pro) | Mali-G715 | Exynos 5300 | 1080×2424 pOLED (120 Hz) | Shares Zuma/G4 lineage with reduced modem delta (Exynos 5300 vs 5400) |
| **Pixel 9 Pro XL** | `komodo` | Tensor G4 (Zuma Pro) | Mali-G715 | Exynos 5400 | 1344×2992 LTPO OLED | Flagship bring-up target; Exynos 5400 satellite/5G modem + Android 15/16 AVF showcase |

Key hardware convergence insight: `akita` (G3), `tegu` (G4), and `komodo` (G4) share the **Mali/Immortalis-G715** GPU family, **UFS** storage layout, and **Android 15/16 AVF/pKVM** capabilities—allowing one shared `aarch64` userspace + kernel branch with clean per-board device trees and firmware manifests in `boards/`.

---

## 4. Omdroid vs. Android 15/16 AVF / pKVM (`crosvm` + `gfxstream`)

There are two complementary paths to running Linux on modern Pixels:

| Dimension | Bare-Metal Slot-B (Omamobile) | Omdroid / Android 15–16 AVF (pKVM) |
| :--- | :--- | :--- |
| **Hypervisor / Boot** | Direct `linux-omamobile` on Slot-B | Protected KVM (`pKVM`) + **`crosvm`** |
| **3D Graphics** | Native Mali/Panthor DRM/KMS | **`gfxstream`** (VirtIO-GPU Vulkan/GLES pass-through to Mali-G715) |
| **Bootloader State** | Requires unlocked bootloader | Works with **locked bootloader** + verified Android/GrapheneOS host |
| **Modem, Camera & Battery** | Depends on mainline `omatel` / `libcamera` / suspend maturity | Host Android handles cellular/VoLTE/5G, camera ISP, and deep sleep |
| **Hardware Access** | Full bare-metal control (UFS guard protected) | Isolated VirtIO devices (net, blk, gpu, vsock, wayland) |
| **Primary Use Case** | True sovereign bare-metal mobile Linux daily driver | Zero-risk instant Linux phone/dev environment + daily-driver fallback |

**Strategic takeaway:** Because AVF/`crosvm` boots standard **`aarch64` UEFI + VirtIO** Linux disk images, the **exact same `aarch64` VM image** we boot on Apple Silicon macOS (UTM/QEMU) and Linux ARM64 (KVM) also boots inside Android 15/16 AVF on Pixel 8a (`akita`) and Pixel 9 Pro XL (`komodo`).

---

## 5. Why Unify Omarchy Mobile and Phosh Mobile on One Shared Base

Historically, mobile Linux efforts fragment early: one project forks a kernel for Phosh, another builds bespoke scripts for Hyprland, and messaging/sync tools are rewritten per shell. `omamobile-posh` intentionally separates **platform plumbing** from **UI shell**:

1. **One Kernel & Board Layer (`boards/`, `linux-omamobile`):** Device trees, firmware extractors, `UFS_RW` guards, audio UCM profiles, and modem rules are authored once and shared across both flavors.
2. **One Encrypted P2P Mesh & Identity Layer (`crates/` -> `omesh`):** Post-quantum Iroh (`tls-ring-ml-kem`), blind swarm store-and-forward mailboxes (`iroh-swarm`), encrypted vault (`iroh-vault`), and pluggable non-IP transports (`iroh-transport`) run identically as a user/system daemon (`omesh up`) regardless of whether the user logs into Hyprland, Phosh, macOS, or desktop Linux.
3. **Two First-Class Mobile Sessions (`os/`):**
   - **`omarchy-mobile`** — Hyprland + Quickshell + Omamobile native apps (`omaphone`, `omamessages`, `omacam`, `omatel`) for power users who want Omarchy's keyboard/gesture-first tiling and Agents Panel on a phone.
   - **`phosh-mobile`** — `phoc` + `phosh` + GTK4/libadwaita (`X-Purism-FormFactor=Workstation;Mobile;`) for users who want battle-tested GNOME/Purism mobile ergonomics, accessibility, and upstream Manjaro/Debian Mobile app compatibility.
4. **One Cross-Platform Emulator & Packaging Matrix (`emu/`, `packaging/`):** Developers on macOS, Windows, and Linux can test both flavors in portrait mode (`540x1200` / `1080x2400`) without owning a Pixel first, and seamlessly communicate with their emulated or bare-metal handset via `Omamobile Chat.app` (macOS) or `omamobile-omesh` (Arch/Linux).

# Upstreaming Strategy

`omamobile-posh` is built as an integration and innovation vehicle—not a permanent fork. Every reusable component is cleanly scoped along crate, board, and packaging boundaries so it can be contributed upstream to the right ecosystem maintainers.

---

## Track A: Upstream to `n0-computer/iroh`

Our Rust workspace (`crates/`) isolates all Iroh-adjacent primitives from OS/UI code specifically to make upstreaming and independent crates.io publication straightforward:

### 1. `iroh-swarm` — Blind Store-and-Forward Mailbox Protocol
- **What it is:** A Session-inspired, metadata-minimized blind mailbox replication protocol implemented as a standalone `iroh` protocol handler (using `iroh::protocol::ProtocolHandler` and a dedicated ALPN).
- **Why upstream / ecosystem-publish:** Mobile devices sleep, lose cellular signal, and rotate IPs constantly. While `iroh` solves real-time NAT traversal and direct QUIC peering, offline-first mobile messaging requires encrypted, TTL-bounded, blind store-and-forward mailboxes where storage peers cannot read sender/recipient graphs or plaintext.
- **Upstreaming path:**
  1. Keep `crates/iroh-swarm` zero-dependency on Omamobile UI or Linux-specific crates.
  2. Propose as an official community/contrib protocol crate in the `iroh` ecosystem (similar to `iroh-blobs` and `iroh-gossip`), paired with a concise protocol specification covering envelope padding, swarm ring selection, and proof-of-storage/rate-limiting.

### 2. Pluggable Non-IP Transport Bridge Feedback (`iroh-transport`)
- **What it is:** Our abstraction layer bridging non-IP local radios (Bluetooth LE GATT/L2CAP, Wi-Fi Direct/NAN, USB-serial LoRa/Meshtastic) into peer discovery and framed datagram relays when neither Wi-Fi nor cellular IP connectivity exists.
- **Upstreaming path:**
  1. Document concrete friction points and API gaps encountered while integrating non-UDP transports alongside `iroh`'s QUIC `Endpoint` and `Discovery` traits.
  2. Contribute RFC feedback and trait-level proposals (e.g., pluggable local discovery/transport hooks and MTU-aware datagram framing) upstream to `n0-computer/iroh` rather than maintaining a patched `iroh` fork.

### 3. Mobile `netwatch` & Suspend/Resume Lifecycle Hooks
- **Problem on Linux Mobile & Android:** Mobile handsets transition rapidly between Wi-Fi, 5G/LTE, VPNs, and deep `s2idle`/suspend. Passive socket timeouts stall QUIC path migration and relay re-registration for tens of seconds.
- **What we build & upstream:**
  - Explicit `SIGHUP` / D-Bus / NetworkManager dispatcher (`packaging/arch/90-omesh-netwatch`) and `systemd-sleep` resume triggers that call into `iroh`'s network-change notification path immediately.
  - Contribute Linux mobile `netwatch` improvements (Netlink route-change edge cases on cellular `rmnet`/`wwan` interfaces and sleep/wake probe resets) directly to `iroh`'s `netwatch` module.

---

## Track B: Upstream to `omamobile/omamobile`

Everything hardware- and Arch-mobile-specific lives in `boards/`, `os/`, and `packaging/arch/` so PRs against `omamobile/omamobile` are clean and modular:

### 1. `akita` (Pixel 8a) & `komodo` (Pixel 9 Pro XL) Board Profiles
- **Deliverables:**
  - Per-device hardware manifests, device-tree bindings/overlays, kernel config fragments targeting `linux-omamobile` (7.3-rc6+), and vendor firmware extraction lists.
  - Verified Slot-B boot definitions and **fail-closed `UFS_RW` guard** unit/integration tests ensuring Slot-A Android partitions cannot be mounted read-write accidentally.
  - Audio UCM profiles, display brightness/refresh curves (`1080x2400` 120 Hz on `akita`, `1344x2992` LTPO on `komodo`), and modem IPC notes (Exynos 5300 vs. Exynos 5400).

### 2. `systemd` Mesh Daemon & OS Integration
- **Deliverables:**
  - Arch/Omamobile `PKGBUILD` (`packaging/arch/PKGBUILD`) building `omesh` cleanly from source for `aarch64` and `x86_64`.
  - Hardened `systemd --user` (`omesh.service`) and system template (`omesh@.service`) units.
  - `90-omamobile-iroh.conf` (`sysctl.d` QUIC UDP buffer tuning), `90-omamobile-mesh.rules` (`udev` `uaccess` permissions for USB LoRa/serial bridges), and `90-omesh-netwatch` (NetworkManager dispatcher hook).
  - Clean integration points for `omamessages` to display and send Iroh P2P threads alongside SMS/MMS.

---

## Track C: Upstream to Phosh / Manjaro Mobile

Our `phosh-mobile` flavor avoids downstream hacks so improvements benefit the wider GNOME Mobile / Phosh / Manjaro ARM community:

### 1. Portrait VirtIO-Multitouch & VM Guest Ergonomics
- Upstream tested `phoc.ini` portrait/HiDPI profiles (`540x1200` @ 1x, `1080x2400` @ 2x) and documentation for `virtio-multitouch-pci` + `virtio-gpu-gl-pci` (UTM ANGLE Metal, QEMU KVM Venus, VMware SVGA3D) to Phosh developer docs so contributors on macOS/Windows/Linux can test Phosh changes without dedicated phone hardware.

### 2. Mobile Desktop & Push-Free Notification Conventions
- Adopt and reinforce `X-Purism-FormFactor=Workstation;Mobile;` across desktop entries (`packaging/linux/org.omamobile.Chat.desktop`), file-manager send actions (`omesh-send-action.desktop`), and custom URI handlers (`x-scheme-handler/omesh`).
- Share patterns for wake-efficient, push-server-free P2P message notifications on Phosh lockscreen using `systemd` user services + `org.freedesktop.Notifications` + `netwatch`, eliminating dependence on Google FCM or centralized UnifiedPush relays.

### 3. Manjaro ARM / Arch Mobile Packaging
- Upstream the dual-arch (`aarch64` + `x86_64`) `PKGBUILD` and unified board-profile conventions to Manjaro ARM / AUR so Phosh users on PinePhone Pro, OnePlus, and Pixel devices can install `omamobile-omesh` with a single `pacman` / `yay` command.

---

## Upstreaming Discipline Checklist

Before opening an upstream PR in any track:
1. **No cross-layer leakage:** `iroh-*` crates never import UI or OS specifics; `boards/` never hardcodes a single desktop shell; `emu/` works identically for both `omarchy-mobile` and `phosh-mobile`.
2. **Self-contained tests:** Every script, protocol crate, and packaging artifact carries automated verification (`cargo test`, `emu/test_emu.py`, `bash -n`).
3. **Dual-arch verification:** Validate both `aarch64` and `x86_64` artifacts before tagging releases or submitting PKGBUILDs.

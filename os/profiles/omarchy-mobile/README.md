# `omarchy-mobile` OS Profile

Arch Linux (ARM64 / x86_64) mobile profile combining `pkgs.omarchy.org` and `pkgs.omamobile.org` with Hyprland, Quickshell, Squeekboard/wvkbd, Omarchy emerald/obsidian styling, and the `omesh` encrypted transport daemon.

## Contents

- `pacman-overlay.conf` — Pacman repository definitions for `[omarchy]` (`https://pkgs.omarchy.org/$arch`) and `[omamobile]` (`https://pkgs.omamobile.org/$arch`).
- `packages-aarch64.txt` — ARM64 package manifest for Pixel 8a (`akita`), Pixel 9 Pro XL (`komodo`), and ARM64 VirtIO/AVF VMs.
- `packages-x86_64.txt` — x86_64 package manifest for QEMU/KVM VirtIO VM development and testing.
- `hypr/hyprland-mobile.conf` — Portrait mobile Hyprland compositor config with VirtIO VM environment flags (`AQ_NO_KMS_REQUIREMENT=1`, `WLR_NO_HARDWARE_CURSORS=1`), 3-finger touch swipe workspace navigation, `squeekboard` `above_lock` layer rules, and Omarchy emerald/obsidian borders.
- `quickshell/shell.qml` — Mobile top status bar (clock, live `omesh` transport cascade pill `LAN`/`Relay`/`Swarm`, battery) and bottom touch launcher dock (Chat, Terminal, Files, Browser, Settings).

## Building

Dry-run on macOS or Linux:

```sh
./os/build-image.sh --flavor omarchy-mobile --arch aarch64 --target akita --dry-run
./os/build-image.sh --flavor omarchy-mobile --arch x86_64  --target vm    --dry-run
```

## Runtime Integration

This profile inherits the shared OS resilience layer from `os/base/`:

- `omeshd.service` + optional `omesh-swarm.service`
- `90-omesh-quic.conf` (BBR + fq + 16 MiB QUIC socket buffers)
- `90-omesh-handoff` NetworkManager dispatcher hook
- `90-omesh-radios.rules` udev rules for LoRa/Meshtastic USB serial radios and USB-C CDC-NCM links

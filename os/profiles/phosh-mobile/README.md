# `phosh-mobile` OS Profile

Phosh + `phoc` + Squeekboard + GNOME Mobile profile supporting both **Manjaro ARM** (`--base manjaro`) and **Arch Linux ARM / x86_64** (`--base arch`), integrated with the `omesh` encrypted mesh daemon and desktop notifications.

## Contents

- `packages-aarch64.txt` — ARM64 package manifest (Phosh, `phoc`, `squeekboard`, `phosh-mobile-settings`, `gnome-calls`, `chatty`, `nautilus`, `kgx`, `mesa`, `vulkan-virtio`, `omesh`) with `manjaro-arm` vs `arch-arm` base selector notes.
- `packages-x86_64.txt` — x86_64 package manifest for QEMU/KVM VirtIO VM development.
- `phoc.ini` — Portrait phone output scaling for Pixel 8a (`DSI-1` 1080x2400@2x), Pixel 9 Pro XL (`Unknown-1` 1344x2992@2.5x), and VirtIO VMs (`Virtual-1` 540x1200@1x / `VirtIO-1` 1080x2400@2x).
- `systemd/omesh-session.service` — User systemd unit that attaches `omesh` to the Phosh `graphical-session.target` and bridges incoming mesh messages to `org.freedesktop.Notifications`.

## Choosing `--base manjaro` vs `--base arch`

- **`--base manjaro` (recommended for `phosh-mobile` on `aarch64`)**: Uses Manjaro ARM's curated Phosh/phoc/feedbackd package set and prebuilt mobile GNOME apps.
- **`--base arch`**: Uses standard Arch Linux (`x86_64`) or Arch Linux ARM (`aarch64`) with Omamobile/DanctNIX mobile packages.

## Building

Dry-run on macOS or Linux:

```sh
./os/build-image.sh --flavor phosh-mobile --arch aarch64 --target akita  --base manjaro --dry-run
./os/build-image.sh --flavor phosh-mobile --arch aarch64 --target komodo --base manjaro --dry-run
./os/build-image.sh --flavor phosh-mobile --arch x86_64  --target vm     --base arch    --dry-run
```

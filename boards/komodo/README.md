# Google Pixel 9 Pro XL (`komodo`) Board Support

Hardware description, Slot-B safety rules, and Android 15/16 AVF (`pKVM` + `crosvm`) configuration for running Omamobile (`omarchy-mobile` or `phosh-mobile`) on the Google Pixel 9 Pro XL (`komodo`, Tensor G4 `zumapro`).

`komodo` shares the **Tensor G4 (`zumapro`)** SoC family with Omamobile's advanced **Pixel 9a (`tegu`)** port and builds on the offline kernel, stage-1 display/touch, and radio bring-up work in `/Users/faddat/akita-linux-calls/komodo/`.

## Hardware Summary

| Subsystem | Component | Driver / Notes |
| --- | --- | --- |
| SoC | Google Tensor G4 (`zumapro`, `0x9875`) | `google,zumapro-komodo`, shares family with Omamobile `tegu`, MP board ID `0x60806` / rev `0x10000` |
| Boot Layout | Android v4 5-partition split | `boot_b`, `init_boot_b`, `vendor_boot_b`, `vendor_kernel_boot_b`, `dtbo_b` |
| Display | 1344x2992 @ 60Hz LTPO OLED (2.5x scale) | `gs-decon` stage 1 (`gs_decon.stage=1`, FB `0xfac00000`, KM4 panel) |
| GPU | ARM Mali-G715 | `panthor` (Mesa `vulkan-panfrost`) |
| Touch | Synaptics TCM (SPI20 @ 10 MHz) | `syna_tcm` |
| Wi-Fi / BT | Broadcom BCM4390 (PCIe1 `14e4:4438`) | `brcmfmac` + APM UART BT |
| USB Gadget | DWC3 `/soc/usb@11210000` | High-speed USB 2 CDC-NCM |
| Kernel Lineage | `linux-omamobile` `7.3-rc6` (`zumapro`/`tegu`) | `zumapro-komodo.dtb` + `komodo-m1-overlay.dts` (see `/Users/faddat/akita-linux-calls/komodo/`) |

> **Important display note:** Keep the vendor boot command line strictly at `gs_decon.stage=1` for current stage-1 framebuffer scanout builds; overriding with stage-2 arguments can freeze the bootloader splash logo.

## Two Deployment Modes

### 1. Non-Destructive AVF Linux VM (Android 15/16 `pKVM` + `crosvm`)

Run the `aarch64` VirtIO image directly inside Android's hardware-virtualized Linux environment without unlocking the bootloader or flashing Slot B using [avf-vm_config.json](avf-vm_config.json):

```sh
./os/build-image.sh --flavor phosh-mobile --arch aarch64 --target vm --base manjaro --dry-run
```

### 2. Native Slot-B Linux (Slot A Untouched Android)

1. Build the `komodo` image plan:
   ```sh
   ./os/build-image.sh --flavor omarchy-mobile --arch aarch64 --target komodo --dry-run
   ```
2. Flash **only** Slot B with strict preflight verification (checks `product == komodo`, `slot-successful:a == yes`, `slot-unbootable:a == no`):
   ```sh
   ./boards/common/flash-slot-b.sh --board komodo --images-dir /path/to/komodo-v4-images --dry-run
   ```
3. Return to untouched Slot A Android at any time:
   ```sh
   ./boards/common/flash-slot-b.sh --board komodo --return-android
   ```

## Fail-Closed Storage Guard

The initramfs hook [initramfs-ufs-guard.sh](../common/initramfs-ufs-guard.sh) enforces `/etc/omamobile-ufs-rw` (generated from `UFS_RW` in [device.conf](device.conf)), marking every other UFS partition read-only via `blockdev --setro` and failing closed (all UFS partitions read-only) on any missing, empty, or forbidden partition entry.

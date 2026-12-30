# Google Pixel 8a (`akita`) Board Support

Hardware description, Slot-B safety rules, and Android 15/16 AVF (`pKVM` + `crosvm`) configuration for running Omamobile (`omarchy-mobile` or `phosh-mobile`) on the Google Pixel 8a (`akita`, Tensor G3 `zuma`).

## Hardware Summary

| Subsystem | Component | Driver / Notes |
| --- | --- | --- |
| SoC | Google Tensor G3 (`zuma`, `0x9865`) | `google,zuma-akita`, MP board ID `0x40406` / rev `0x10000` |
| Boot Layout | Android v4 5-partition split | `boot_b`, `init_boot_b`, `vendor_boot_b`, `vendor_kernel_boot_b`, `dtbo_b` |
| Display | 1080x2400 @ 60Hz OLED (2x scale) | `gs-decon` / `simpledrm` |
| GPU | ARM Mali-G715 | `panthor` (Mesa `vulkan-panfrost`) |
| Touch | Goodix GT9895 | SPI / I2C HID touch |
| Wi-Fi / BT | Broadcom BCM4383 | `brcmfmac` + `hci_bcm` |
| Kernel Lineage | `linux-omamobile` `7.3-rc6` | `zuma-akita.dtb` + `akita-m1-overlay.dts` (see `/Users/faddat/akita-linux-calls/boot/`) |

## Two Deployment Modes

### 1. Non-Destructive AVF Linux VM (Android 15/16 `pKVM` + `crosvm`)

No bootloader unlock or partition flashing required. Build an `aarch64` VirtIO VM image and run it inside Android's Linux Terminal / AVF using [avf-vm_config.json](avf-vm_config.json):

```sh
./os/build-image.sh --flavor omarchy-mobile --arch aarch64 --target vm --dry-run
```

### 2. Native Slot-B Linux (Slot A Untouched Android)

1. Build the `akita` image plan:
   ```sh
   ./os/build-image.sh --flavor omarchy-mobile --arch aarch64 --target akita --dry-run
   ```
2. Flash **only** Slot B with strict preflight verification (checks `product == akita`, `slot-successful:a == yes`, `slot-unbootable:a == no`):
   ```sh
   ./boards/common/flash-slot-b.sh --board akita --images-dir /path/to/akita-v4-images --dry-run
   ```
3. Return to untouched Slot A Android at any time:
   ```sh
   ./boards/common/flash-slot-b.sh --board akita --return-android
   ```

## Fail-Closed Storage Guard

The initramfs hook [initramfs-ufs-guard.sh](../common/initramfs-ufs-guard.sh) reads `/etc/omamobile-ufs-rw` (populated from `UFS_RW` in [device.conf](device.conf)) and marks every other UFS partition read-only via `blockdev --setro`. If the allowlist is missing, empty, or contains any Slot-A, modem/radio, EFS, persist, bootloader, vbmeta, or super partition, it **fails closed** and locks all UFS partitions read-only.

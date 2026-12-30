#!/usr/bin/env python3
"""Generate a VMware Workstation Pro (.vmx) configuration for Omamobile / Phosh Mobile.

VMware Workstation Pro (free for personal and commercial use) provides the
highest-quality 3D Wayland / Hyprland experience on Windows x86_64 hosts via
SVGA3D with mks.gl.allowBlacklistedDrivers = "TRUE".
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path


def parse_resolution(res: str) -> tuple[int, int]:
    try:
        w_str, h_str = res.lower().split("x", 1)
        w, h = int(w_str), int(h_str)
    except ValueError as exc:
        raise argparse.ArgumentTypeError(
            f"Invalid resolution '{res}'. Expected WxH (e.g. 540x1200 or 1080x2400)."
        ) from exc
    if w < 240 or h < 240 or w > 7680 or h > 7680:
        raise argparse.ArgumentTypeError(f"Resolution {w}x{h} out of range.")
    return w, h


def render_vmx(
    *,
    name: str,
    disk_vmdk: str,
    width: int,
    height: int,
    ram_mb: int,
    cpus: int,
    flavor: str,
) -> str:
    lines = [
        '.encoding = "UTF-8"',
        'config.version = "8"',
        'virtualHW.version = "21"',
        f'displayName = "{name}"',
        'guestOS = "other6xlinux-64"',
        'firmware = "efi"',
        'uefi.secureBoot.enabled = "FALSE"',
        f'memsize = "{ram_mb}"',
        f'numvcpus = "{cpus}"',
        f'cpuid.coresPerSocket = "{cpus}"',
        'vhv.enable = "FALSE"',
        'mks.enable3d = "TRUE"',
        'mks.gl.allowBlacklistedDrivers = "TRUE"',
        'svga.vramSize = "2147483648"',
        'svga.autodetect = "FALSE"',
        f'svga.maxWidth = "{width}"',
        f'svga.maxHeight = "{height}"',
        'gui.fitGuestUsingNativeDisplayResolution = "FALSE"',
        'scsi0.present = "TRUE"',
        'scsi0.virtualDev = "pvscsi"',
        'scsi0:0.present = "TRUE"',
        f'scsi0:0.fileName = "{disk_vmdk}"',
        'ethernet0.present = "TRUE"',
        'ethernet0.connectionType = "nat"',
        'ethernet0.virtualDev = "vmxnet3"',
        'ethernet0.addressType = "generated"',
        'sound.present = "TRUE"',
        'sound.virtualDev = "hdaudio"',
        'sound.autoDetect = "TRUE"',
        'usb.present = "TRUE"',
        'usb_xhci.present = "TRUE"',
        'ehci.present = "FALSE"',
        'pciBridge0.present = "TRUE"',
        'pciBridge4.present = "TRUE"',
        'pciBridge4.virtualDev = "pcieRootPort"',
        'pciBridge4.functions = "8"',
        'vmci0.present = "TRUE"',
        f'annotation = "Omamobile ({flavor}) x86_64 portrait {width}x{height} - UEFI + SVGA3D"',
    ]
    return "\n".join(lines) + "\n"


def create_vmware_vm(args: argparse.Namespace) -> Path:
    width, height = parse_resolution(args.resolution)
    flavor_title = (
        "Omarchy-Mobile" if args.flavor == "omarchy-mobile" else "Phosh-Mobile"
    )
    name = args.name or f"{flavor_title}-x86_64"
    out_dir = Path(args.out).expanduser().resolve() / name
    out_dir.mkdir(parents=True, exist_ok=True)

    src_disk = args.disk or f"{args.flavor}-x86_64.qcow2"
    src_path = Path(src_disk)
    if src_path.suffix.lower() == ".vmdk":
        vmdk_name = src_path.name
        convert_hint = f"Copy '{src_disk}' into '{out_dir / vmdk_name}'."
    else:
        vmdk_name = f"{src_path.stem}.vmdk"
        convert_hint = (
            f"Convert your qcow2 image to VMDK first:\n"
            f"  qemu-img convert -f qcow2 -O vmdk \"{src_disk}\" \"{out_dir / vmdk_name}\""
        )

    vmx_path = out_dir / f"{name}.vmx"
    vmx_content = render_vmx(
        name=name,
        disk_vmdk=vmdk_name,
        width=width,
        height=height,
        ram_mb=args.ram,
        cpus=args.cpus,
        flavor=args.flavor,
    )
    vmx_path.write_text(vmx_content, encoding="utf-8")

    readme_path = out_dir / "README-VMWARE.txt"
    readme_path.write_text(
        f"VMware Workstation Pro VM for {name}\n"
        f"=====================================\n\n"
        f"1. Prepare the virtual disk (VMDK):\n"
        f"   {convert_hint}\n\n"
        f"2. Open '{vmx_path.name}' in VMware Workstation Pro.\n\n"
        f"3. Notes for Wayland / Hyprland / Phosh on SVGA3D:\n"
        f"   - 3D acceleration is enabled (mks.enable3d = TRUE, 2 GiB VRAM).\n"
        f"   - mks.gl.allowBlacklistedDrivers = TRUE ensures OpenGL/Vulkan works\n"
        f"     across modern Windows DX11/DX12 host drivers.\n"
        f"   - Portrait geometry is clamped to {width}x{height} (svga.autodetect = FALSE).\n"
        f"   - Network uses NAT (vmxnet3). Forward guest :22 and :7474 via VMware\n"
        f"     Virtual Network Editor (VMnet8 NAT Settings) if host access is needed.\n",
        encoding="utf-8",
    )

    print(f"Created VMware Workstation config: {vmx_path}")
    print(f"  Resolution: {width}x{height} portrait (SVGA3D 2 GiB VRAM)")
    print(f"  Firmware:   UEFI (firmware = \"efi\")")
    print(f"  Next step:  {convert_hint}")
    return vmx_path


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        description="Generate a VMware Workstation Pro .vmx config for Omamobile / Phosh Mobile (x86_64)."
    )
    p.add_argument(
        "--flavor",
        choices=["omarchy-mobile", "phosh-mobile"],
        default="omarchy-mobile",
        help="Mobile desktop flavor (default: omarchy-mobile).",
    )
    p.add_argument(
        "--disk",
        default=None,
        help="Path to .qcow2 (prints qemu-img convert command) or .vmdk disk image.",
    )
    p.add_argument(
        "--resolution",
        default="540x1200",
        help="Portrait display resolution WxH (540x1200 or 1080x2400; default: 540x1200).",
    )
    p.add_argument("--ram", type=int, default=4096, help="Guest RAM in MiB (default: 4096).")
    p.add_argument("--cpus", type=int, default=4, help="Guest vCPU count (default: 4).")
    p.add_argument("--name", default=None, help="VM display name and output folder name.")
    p.add_argument("--out", default=".", help="Parent output directory (default: current dir).")
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        create_vmware_vm(args)
    except Exception as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

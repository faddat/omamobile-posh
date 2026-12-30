#!/usr/bin/env python3
"""Generate a UTM 4.6+ (.utm) VM bundle preconfigured for Omamobile / Phosh Mobile.

Always targets UTM's QEMU backend (NOT Apple Virtualization Framework, which is
2D-only for Linux guests) so virtio-gpu-gl-pci + ANGLE Metal 3D acceleration
works for Wayland compositors (Hyprland / phoc) on macOS.
"""

from __future__ import annotations

import argparse
import hashlib
import os
import platform
import plistlib
import shutil
import sys
import uuid
from pathlib import Path


def default_arch() -> str:
    machine = platform.machine().lower()
    if machine in ("arm64", "aarch64"):
        return "aarch64"
    return "x86_64"


def parse_resolution(res: str) -> tuple[int, int]:
    try:
        w_str, h_str = res.lower().split("x", 1)
        w, h = int(w_str), int(h_str)
    except ValueError as exc:
        raise argparse.ArgumentTypeError(
            f"Invalid resolution '{res}'. Expected WxH (e.g. 540x1200 or 1080x2400)."
        ) from exc
    if w < 240 or h < 240 or w > 7680 or h > 7680:
        raise argparse.ArgumentTypeError(
            f"Resolution {w}x{h} out of supported range (240..7680)."
        )
    return w, h


def deterministic_mac(seed: str) -> str:
    digest = hashlib.sha256(seed.encode("utf-8")).digest()
    # Locally administered unicast MAC in QEMU's 52:54:00 prefix
    return f"52:54:00:{digest[0]:02x}:{digest[1]:02x}:{digest[2]:02x}"


def build_utm_config(
    *,
    name: str,
    arch: str,
    flavor: str,
    disk_image_name: str,
    width: int,
    height: int,
    ram_mb: int,
    cpus: int,
    ssh_port: int,
    omesh_port: int,
) -> dict:
    if arch not in ("aarch64", "x86_64"):
        raise ValueError(f"Unsupported arch: {arch}")

    vm_uuid = str(uuid.uuid5(uuid.NAMESPACE_DNS, f"omamobile.utm.{name}.{arch}"))
    drive_uuid = str(uuid.uuid5(uuid.NAMESPACE_DNS, f"omamobile.drive.{name}.{arch}"))
    mac_addr = deterministic_mac(f"{name}:{arch}:{flavor}")

    target = "virt" if arch == "aarch64" else "q35"
    notes = (
        f"{name} ({flavor}, {arch})\n"
        f"Display: {width}x{height} portrait via virtio-gpu-gl-pci (ANGLE Metal 3D)\n"
        f"Backend: QEMU + HVF + UEFI (AVF intentionally NOT used: Linux AVF is 2D-only)\n"
        f"Port forwards: SSH 127.0.0.1:{ssh_port} -> 22, omesh UI 127.0.0.1:{omesh_port} -> 7474\n"
    )

    # Explicit virtio input devices + portrait hint args for QEMU backend
    additional_args = [
        {"Argument": "-device"},
        {"Argument": "virtio-tablet-pci"},
        {"Argument": "-device"},
        {"Argument": "virtio-keyboard-pci"},
        {"Argument": "-device"},
        {"Argument": f"virtio-gpu-gl-pci,xres={width},yres={height}"},
    ]

    return {
        "Backend": "QEMU",
        "ConfigurationVersion": 4,
        "Information": {
            "Icon": "linux",
            "IconCustom": False,
            "Name": name,
            "Notes": notes,
            "UUID": vm_uuid,
        },
        "System": {
            "Architecture": arch,
            "CPU": "default",
            "CPUCount": int(cpus),
            "CPUFlagsAdd": [],
            "CPUFlagsRemove": [],
            "ForceMulticore": False,
            "JITCacheSize": 0,
            "MemorySize": int(ram_mb),
            "Target": target,
        },
        "QEMU": {
            "AdditionalArguments": additional_args,
            "BalloonDevice": False,
            "DebugLog": False,
            "Hypervisor": True,
            "PS2Controller": False,
            "RNGDevice": True,
            "RTCLocalTime": False,
            "TPMDevice": False,
            "TSO": False,
            "UEFIBoot": True,
        },
        "Displays": [
            {
                "DisplayHardware": "virtio-gpu-gl-pci",
                "DownscalingFilter": "Linear",
                "DynamicResolution": True,
                "Height": int(height),
                "NativeResolution": False,
                "UpscalingFilter": "Linear",
                "Width": int(width),
            }
        ],
        "Drive": [
            {
                "Identifier": drive_uuid,
                "ImageName": disk_image_name,
                "ImageType": "Disk",
                "Interface": "VirtIO",
                "InterfaceVersion": 1,
                "ReadOnly": False,
            }
        ],
        "Input": {
            "MaximumUsbShare": 3,
            "UsbBusSupport": "3.0",
            "UsbSharing": False,
        },
        "Network": [
            {
                "Hardware": "virtio-net-pci",
                "IsolateFromHost": False,
                "MacAddress": mac_addr,
                "Mode": "Emulated",
                "PortForward": [
                    {
                        "GuestAddress": "",
                        "GuestPort": 22,
                        "HostAddress": "127.0.0.1",
                        "HostPort": int(ssh_port),
                        "Protocol": "TCP",
                    },
                    {
                        "GuestAddress": "",
                        "GuestPort": 7474,
                        "HostAddress": "127.0.0.1",
                        "HostPort": int(omesh_port),
                        "Protocol": "TCP",
                    },
                ],
            }
        ],
        "Serial": [],
        "Sharing": {
            "ClipboardSharing": True,
            "DirectoryShareMode": "VirtFS",
            "DirectoryShareReadOnly": False,
        },
        "Sound": [
            {
                "Hardware": "intel-hda",
            }
        ],
    }


def create_utm_bundle(args: argparse.Namespace) -> Path:
    width, height = parse_resolution(args.resolution)
    flavor_title = (
        "Omarchy-Mobile" if args.flavor == "omarchy-mobile" else "Phosh-Mobile"
    )
    name = args.name or f"{flavor_title}-{args.arch}"
    out_dir = Path(args.out).expanduser().resolve()
    bundle_dir = out_dir / f"{name}.utm"
    data_dir = bundle_dir / "Data"

    if bundle_dir.exists() and not args.force:
        raise FileExistsError(
            f"Bundle already exists: {bundle_dir} (pass --force to overwrite)"
        )
    if bundle_dir.exists():
        shutil.rmtree(bundle_dir)

    data_dir.mkdir(parents=True, exist_ok=True)

    disk_name = f"{args.flavor}-{args.arch}.qcow2"
    disk_status = "placeholder"

    if args.disk:
        src_disk = Path(args.disk).expanduser().resolve()
        disk_name = src_disk.name
        dst_disk = data_dir / disk_name
        if src_disk.exists():
            if args.symlink_disk:
                os.symlink(src_disk, dst_disk)
                disk_status = f"symlinked -> {src_disk}"
            else:
                shutil.copy2(src_disk, dst_disk)
                disk_status = f"copied from {src_disk}"
        else:
            disk_status = f"missing source ({src_disk}) — placeholder instructions written"
            (data_dir / "README-DISK.txt").write_text(
                f"Expected disk image: {disk_name}\n"
                f"Source path did not exist at generation time: {src_disk}\n\n"
                f"Copy or symlink your built qcow2 image into this Data/ directory:\n"
                f"  cp /path/to/{disk_name} '{dst_disk}'\n",
                encoding="utf-8",
            )
    else:
        (data_dir / "README-DISK.txt").write_text(
            f"Place your built {args.flavor} ({args.arch}) UEFI+VirtIO disk image here as:\n"
            f"  {data_dir / disk_name}\n\n"
            f"Then double-click '{bundle_dir.name}' to open it in UTM 4.6+.\n",
            encoding="utf-8",
        )

    config = build_utm_config(
        name=name,
        arch=args.arch,
        flavor=args.flavor,
        disk_image_name=disk_name,
        width=width,
        height=height,
        ram_mb=args.ram,
        cpus=args.cpus,
        ssh_port=args.ssh_port,
        omesh_port=args.omesh_port,
    )

    plist_fmt = (
        plistlib.FMT_BINARY if args.plist_format == "binary" else plistlib.FMT_XML
    )
    plist_path = bundle_dir / "config.plist"
    with plist_path.open("wb") as fp:
        plistlib.dump(config, fp, fmt=plist_fmt, sort_keys=True)

    print(f"Created UTM bundle: {bundle_dir}")
    print(f"  Backend:    QEMU (HVF=True, UEFI=True, ANGLE Metal via virtio-gpu-gl-pci)")
    print(f"  Guest:      {args.flavor} ({args.arch}), {width}x{height}, {args.ram} MiB RAM, {args.cpus} vCPUs")
    print(f"  Disk:       Data/{disk_name} ({disk_status})")
    print(f"  Ports:      SSH 127.0.0.1:{args.ssh_port}->22, omesh UI 127.0.0.1:{args.omesh_port}->7474")
    print(f"  Launch:     open '{bundle_dir}'")
    return bundle_dir


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        description="Generate a UTM 4.6+ QEMU+ANGLE Metal .utm bundle for Omamobile / Phosh Mobile."
    )
    p.add_argument(
        "--arch",
        choices=["aarch64", "x86_64"],
        default=default_arch(),
        help="Guest CPU architecture (default: host architecture).",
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
        help="Path to a .qcow2 disk image (copied into Data/ unless --symlink-disk is set).",
    )
    p.add_argument(
        "--symlink-disk",
        action="store_true",
        help="Symlink --disk into Data/ instead of copying it.",
    )
    p.add_argument(
        "--resolution",
        default="540x1200",
        help="Portrait display resolution WxH (e.g. 540x1200 or 1080x2400; default: 540x1200).",
    )
    p.add_argument("--ram", type=int, default=4096, help="Guest RAM in MiB (default: 4096).")
    p.add_argument("--cpus", type=int, default=4, help="Guest vCPU count (default: 4).")
    p.add_argument("--ssh-port", type=int, default=2222, help="Host TCP port forwarded to guest :22.")
    p.add_argument("--omesh-port", type=int, default=7474, help="Host TCP port forwarded to guest :7474.")
    p.add_argument("--name", default=None, help="Custom UTM bundle display name.")
    p.add_argument("--out", default=".", help="Output directory for <Name>.utm bundle.")
    p.add_argument(
        "--plist-format",
        choices=["xml", "binary"],
        default="xml",
        help="Apple plist encoding (default: xml).",
    )
    p.add_argument("--force", action="store_true", help="Overwrite existing .utm bundle.")
    return p


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        create_utm_bundle(args)
    except Exception as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

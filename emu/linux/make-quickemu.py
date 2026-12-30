#!/usr/bin/env python3
"""Generate a quickemu (.conf) configuration for 1-command Linux VM launches."""

from __future__ import annotations

import argparse
import platform
import sys
from pathlib import Path


def default_arch() -> str:
    machine = platform.machine().lower()
    return "aarch64" if machine in ("arm64", "aarch64") else "x86_64"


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


def render_quickemu_conf(
    *,
    flavor: str,
    arch: str,
    disk: str,
    width: int,
    height: int,
    ram_mb: int,
    cpus: int,
    ssh_port: int,
    omesh_port: int,
    display: str,
) -> str:
    lines = [
        f"# Quickemu configuration for {flavor} ({arch})",
        f"# Launch with: quickemu --vm <this-file>.conf",
        'guest_os="linux"',
        f'disk_img="{disk}"',
        'boot="efi"',
        'secureboot="off"',
        f'ram="{ram_mb}M"',
        f'cpu_cores="{cpus}"',
        f'display="{display}"',
        'gl="on"',
        f'width="{width}"',
        f'height="{height}"',
        f'port_forwards=("{ssh_port}:22" "{omesh_port}:7474")',
        'extra_args=(',
        '  "-device" "virtio-tablet-pci"',
        '  "-device" "virtio-multitouch-pci"',
        '  "-device" "virtio-keyboard-pci"',
        ')',
    ]
    if arch == "aarch64":
        lines.insert(2, "# Note: quickemu primarily targets x86_64; for aarch64 hosts prefer emu/linux/run-linux.sh")
    return "\n".join(lines) + "\n"


def create_quickemu_conf(args: argparse.Namespace) -> Path:
    width, height = parse_resolution(args.resolution)
    name = args.name or f"{args.flavor}-{args.arch}"
    out_dir = Path(args.out).expanduser().resolve()
    out_dir.mkdir(parents=True, exist_ok=True)

    disk = args.disk or f"{name}.qcow2"
    conf_path = out_dir / f"{name}.conf"
    content = render_quickemu_conf(
        flavor=args.flavor,
        arch=args.arch,
        disk=disk,
        width=width,
        height=height,
        ram_mb=args.ram,
        cpus=args.cpus,
        ssh_port=args.ssh_port,
        omesh_port=args.omesh_port,
        display=args.display,
    )
    conf_path.write_text(content, encoding="utf-8")
    print(f"Created quickemu config: {conf_path}")
    print(f"  Launch: quickemu --vm '{conf_path}'")
    return conf_path


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        description="Generate a quickemu .conf file for Omamobile / Phosh Mobile on Linux."
    )
    p.add_argument("--arch", choices=["x86_64", "aarch64"], default=default_arch())
    p.add_argument(
        "--flavor",
        choices=["omarchy-mobile", "phosh-mobile"],
        default="omarchy-mobile",
    )
    p.add_argument("--disk", default=None, help="Path to .qcow2 disk image.")
    p.add_argument("--resolution", default="540x1200", help="Portrait resolution WxH.")
    p.add_argument("--ram", type=int, default=4096, help="Guest RAM in MiB.")
    p.add_argument("--cpus", type=int, default=4, help="Guest vCPU count.")
    p.add_argument("--ssh-port", type=int, default=2222, help="Host SSH forward port.")
    p.add_argument("--omesh-port", type=int, default=7474, help="Host omesh UI forward port.")
    p.add_argument("--display", choices=["sdl", "gtk", "spice"], default="sdl")
    p.add_argument("--name", default=None, help="Output config basename.")
    p.add_argument("--out", default=".", help="Output directory.")
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        create_quickemu_conf(args)
    except Exception as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

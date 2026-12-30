#!/usr/bin/env python3
"""Unit test suite for the Omamobile cross-platform emulator suite and scripts."""

from __future__ import annotations

import plistlib
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
EMU_DIR = REPO_ROOT / "emu"
PKG_DIR = REPO_ROOT / "packaging"


class TestMakeUtm(unittest.TestCase):
    def test_aarch64_omarchy_bundle_xml_plist(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            dummy_disk = tmp_path / "omarchy-mobile-aarch64.qcow2"
            dummy_disk.write_bytes(b"QFI\xfbDUMMY")

            res = subprocess.run(
                [
                    sys.executable,
                    str(EMU_DIR / "macos" / "make-utm.py"),
                    "--arch",
                    "aarch64",
                    "--flavor",
                    "omarchy-mobile",
                    "--disk",
                    str(dummy_disk),
                    "--resolution",
                    "540x1200",
                    "--ram",
                    "4096",
                    "--cpus",
                    "4",
                    "--out",
                    str(tmp_path),
                ],
                check=True,
                capture_output=True,
                text=True,
            )
            self.assertIn("Created UTM bundle:", res.stdout)

            bundle = tmp_path / "Omarchy-Mobile-aarch64.utm"
            self.assertTrue((bundle / "config.plist").is_file())
            self.assertTrue((bundle / "Data" / dummy_disk.name).is_file())

            with (bundle / "config.plist").open("rb") as fp:
                cfg = plistlib.load(fp)

            self.assertEqual(cfg["Backend"], "QEMU")
            self.assertEqual(cfg["ConfigurationVersion"], 4)
            self.assertEqual(cfg["System"]["Architecture"], "aarch64")
            self.assertEqual(cfg["System"]["Target"], "virt")
            self.assertEqual(cfg["System"]["MemorySize"], 4096)
            self.assertEqual(cfg["System"]["CPUCount"], 4)

            self.assertTrue(cfg["QEMU"]["Hypervisor"])
            self.assertTrue(cfg["QEMU"]["UEFIBoot"])

            args = [entry["Argument"] for entry in cfg["QEMU"]["AdditionalArguments"]]
            self.assertIn("virtio-tablet-pci", args)
            self.assertIn("virtio-keyboard-pci", args)

            disp = cfg["Displays"][0]
            self.assertEqual(disp["DisplayHardware"], "virtio-gpu-gl-pci")
            self.assertEqual(disp["Width"], 540)
            self.assertEqual(disp["Height"], 1200)

            net = cfg["Network"][0]
            self.assertEqual(net["Hardware"], "virtio-net-pci")
            forwards = {(p["HostPort"], p["GuestPort"]) for p in net["PortForward"]}
            self.assertIn((2222, 22), forwards)
            self.assertIn((7474, 7474), forwards)

            self.assertEqual(cfg["Drive"][0]["Interface"], "VirtIO")
            self.assertEqual(cfg["Drive"][0]["ImageName"], dummy_disk.name)
            self.assertTrue(len(cfg["Sound"]) >= 1)

    def test_x86_64_phosh_binary_plist_placeholder(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            subprocess.run(
                [
                    sys.executable,
                    str(EMU_DIR / "macos" / "make-utm.py"),
                    "--arch",
                    "x86_64",
                    "--flavor",
                    "phosh-mobile",
                    "--resolution",
                    "1080x2400",
                    "--plist-format",
                    "binary",
                    "--out",
                    str(tmp_path),
                ],
                check=True,
                capture_output=True,
                text=True,
            )

            bundle = tmp_path / "Phosh-Mobile-x86_64.utm"
            plist_file = bundle / "config.plist"
            self.assertTrue(plist_file.read_bytes().startswith(b"bplist"))
            self.assertTrue((bundle / "Data" / "README-DISK.txt").is_file())

            with plist_file.open("rb") as fp:
                cfg = plistlib.load(fp)
            self.assertEqual(cfg["System"]["Architecture"], "x86_64")
            self.assertEqual(cfg["System"]["Target"], "q35")
            self.assertEqual(cfg["Displays"][0]["Width"], 1080)
            self.assertEqual(cfg["Displays"][0]["Height"], 2400)


class TestMakeVmware(unittest.TestCase):
    def test_vmware_vmx_generation(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            res = subprocess.run(
                [
                    sys.executable,
                    str(EMU_DIR / "windows" / "make-vmware.py"),
                    "--flavor",
                    "omarchy-mobile",
                    "--disk",
                    "omarchy-mobile-x86_64.qcow2",
                    "--resolution",
                    "1080x2400",
                    "--ram",
                    "4096",
                    "--cpus",
                    "4",
                    "--out",
                    tmp,
                ],
                check=True,
                capture_output=True,
                text=True,
            )
            self.assertIn("qemu-img convert -f qcow2 -O vmdk", res.stdout)

            vmx_path = Path(tmp) / "Omarchy-Mobile-x86_64" / "Omarchy-Mobile-x86_64.vmx"
            self.assertTrue(vmx_path.is_file())
            vmx = vmx_path.read_text(encoding="utf-8")

            self.assertIn('mks.gl.allowBlacklistedDrivers = "TRUE"', vmx)
            self.assertIn('mks.enable3d = "TRUE"', vmx)
            self.assertIn('svga.vramSize = "2147483648"', vmx)
            self.assertIn('svga.autodetect = "FALSE"', vmx)
            self.assertIn('svga.maxWidth = "1080"', vmx)
            self.assertIn('svga.maxHeight = "2400"', vmx)
            self.assertIn('firmware = "efi"', vmx)
            self.assertIn('ethernet0.connectionType = "nat"', vmx)
            self.assertIn('scsi0:0.fileName = "omarchy-mobile-x86_64.vmdk"', vmx)


class TestMakeQuickemu(unittest.TestCase):
    def test_quickemu_conf_generation(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            subprocess.run(
                [
                    sys.executable,
                    str(EMU_DIR / "linux" / "make-quickemu.py"),
                    "--arch",
                    "x86_64",
                    "--flavor",
                    "phosh-mobile",
                    "--disk",
                    "/var/lib/images/phosh-mobile-x86_64.qcow2",
                    "--resolution",
                    "540x1200",
                    "--out",
                    tmp,
                ],
                check=True,
                capture_output=True,
                text=True,
            )
            conf_path = Path(tmp) / "phosh-mobile-x86_64.conf"
            self.assertTrue(conf_path.is_file())
            text = conf_path.read_text(encoding="utf-8")
            self.assertIn('guest_os="linux"', text)
            self.assertIn('boot="efi"', text)
            self.assertIn('gl="on"', text)
            self.assertIn('width="540"', text)
            self.assertIn('height="1200"', text)
            self.assertIn('"2222:22" "7474:7474"', text)
            self.assertIn("virtio-multitouch-pci", text)


class TestShellScriptsAndDryRun(unittest.TestCase):
    def test_bash_syntax_all_scripts(self) -> None:
        scripts = [
            EMU_DIR / "macos" / "run-macos.sh",
            EMU_DIR / "linux" / "run-linux.sh",
            EMU_DIR / "linux" / "run-nested-wayland.sh",
            PKG_DIR / "macos" / "make-app.sh",
            PKG_DIR / "linux" / "install-linux.sh",
            PKG_DIR / "arch" / "90-omesh-netwatch",
        ]
        for script in scripts:
            with self.subTest(script=str(script)):
                self.assertTrue(script.is_file(), f"Missing script: {script}")
                subprocess.run(["bash", "-n", str(script)], check=True)

    def test_run_macos_dry_run_aarch64_and_x86_64(self) -> None:
        script = str(EMU_DIR / "macos" / "run-macos.sh")

        out_arm = subprocess.run(
            [
                "bash",
                script,
                "--arch",
                "aarch64",
                "--disk",
                "/tmp/test.qcow2",
                "--portrait",
                "540x1200",
                "--dry-run",
            ],
            check=True,
            capture_output=True,
            text=True,
        ).stdout
        self.assertIn("qemu-system-aarch64", out_arm)
        self.assertIn("virt,highmem=on", out_arm)
        self.assertIn("xres=540,yres=1200", out_arm)
        self.assertIn("virtio-tablet-pci", out_arm)
        self.assertIn("127.0.0.1:2222-:22", out_arm)
        self.assertIn("127.0.0.1:7474-:7474", out_arm)

        out_x64 = subprocess.run(
            [
                "bash",
                script,
                "--arch",
                "x86_64",
                "--disk",
                "/tmp/test.qcow2",
                "--portrait",
                "1080x2400",
                "--headless",
                "--dry-run",
            ],
            check=True,
            capture_output=True,
            text=True,
        ).stdout
        self.assertIn("qemu-system-x86_64", out_x64)
        self.assertIn("-M q35", out_x64)
        self.assertIn("-display none", out_x64)

    def test_run_linux_dry_run_venus_and_2d(self) -> None:
        script = str(EMU_DIR / "linux" / "run-linux.sh")

        out_venus = subprocess.run(
            [
                "bash",
                script,
                "--arch",
                "x86_64",
                "--gpu",
                "venus",
                "--disk",
                "/tmp/test.qcow2",
                "--portrait",
                "540x1200",
                "--dry-run",
            ],
            check=True,
            capture_output=True,
            text=True,
        ).stdout
        self.assertIn("qemu-system-x86_64", out_venus)
        self.assertIn("virtio-gpu-gl-pci,hostmem=2G,blob=true,venus=true,xres=540,yres=1200", out_venus)
        self.assertIn("memory-backend-memfd", out_venus)
        self.assertIn("virtio-tablet-pci", out_venus)
        self.assertIn("virtio-multitouch-pci", out_venus)

        out_arm_2d = subprocess.run(
            [
                "bash",
                script,
                "--arch",
                "aarch64",
                "--gpu",
                "2d",
                "--disk",
                "/tmp/test.qcow2",
                "--dry-run",
            ],
            check=True,
            capture_output=True,
            text=True,
        ).stdout
        self.assertIn("qemu-system-aarch64", out_arm_2d)
        self.assertIn("virtio-gpu-pci,xres=540,yres=1200", out_arm_2d)
        self.assertIn("virtio-multitouch-pci", out_arm_2d)

    def test_run_nested_wayland_dry_run(self) -> None:
        script = str(EMU_DIR / "linux" / "run-nested-wayland.sh")

        out_oma = subprocess.run(
            [
                "bash",
                script,
                "--flavor",
                "omarchy-mobile",
                "--resolution",
                "540x1200",
                "--dry-run",
            ],
            check=True,
            capture_output=True,
            text=True,
        ).stdout
        self.assertIn("Hyprland", out_oma)
        self.assertIn("AQ_BACKENDS=wayland", out_oma)

        out_phosh = subprocess.run(
            [
                "bash",
                script,
                "--flavor",
                "phosh-mobile",
                "--resolution",
                "540x1200",
                "--dry-run",
            ],
            check=True,
            capture_output=True,
            text=True,
        ).stdout
        self.assertIn("phoc", out_phosh)
        self.assertIn("phosh", out_phosh)

    def test_macos_app_packager_placeholder(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            subprocess.run(
                [
                    "bash",
                    str(PKG_DIR / "macos" / "make-app.sh"),
                    "--out",
                    tmp,
                    "--allow-placeholder",
                    "--no-sign",
                ],
                check=True,
                capture_output=True,
                text=True,
            )
            app = Path(tmp) / "Omamobile Chat.app"
            plist_path = app / "Contents" / "Info.plist"
            self.assertTrue(plist_path.is_file())
            with plist_path.open("rb") as fp:
                info = plistlib.load(fp)
            self.assertEqual(info["CFBundleIdentifier"], "org.omamobile.chat")
            self.assertEqual(info["CFBundleExecutable"], "omamobile-chat-launcher")
            self.assertTrue((app / "Contents" / "Resources" / "AppIcon.icns").read_bytes().startswith(b"icns"))
            self.assertTrue((app / "Contents" / "MacOS" / "omamobile-chat-launcher").is_file())


if __name__ == "__main__":
    unittest.main()

#!/usr/bin/env python3
"""Validation test suite for Omamobile board configs, AVF schemas, shell scripts,
os/build-image.sh --dry-run matrix, and initramfs-ufs-guard.sh fail-closed logic.
"""

from __future__ import annotations

import json
import os
import re
import stat
import subprocess
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
BOARDS_DIR = REPO_ROOT / "boards"
OS_DIR = REPO_ROOT / "os"
BUILD_IMAGE_SH = OS_DIR / "build-image.sh"
UFS_GUARD_SH = BOARDS_DIR / "common" / "initramfs-ufs-guard.sh"
FLASH_SLOT_B_SH = BOARDS_DIR / "common" / "flash-slot-b.sh"
LUKS2_SH = OS_DIR / "base" / "luks2-provision.sh"

FORBIDDEN_UFS_EXACT = {
    "super",
    "metadata",
    "misc",
    "frp",
    "devinfo",
    "fsg",
    "fsc",
    "modemst1",
    "modemst2",
}
FORBIDDEN_UFS_PREFIXES = (
    "boot",
    "init_boot",
    "vendor_boot",
    "vendor_kernel_boot",
    "dtbo",
    "vbmeta",
    "modem",
    "radio",
    "efs",
    "sec_efs",
    "persist",
    "abl",
    "bl1",
    "bl2",
    "pbl",
    "xbl",
    "gsa",
    "tzsw",
    "ldfw",
    "pvmfw",
)


def parse_device_conf(path: Path) -> dict[str, str]:
    """Parse KEY="VALUE" assignments from a shell device.conf file."""
    data: dict[str, str] = {}
    for raw in path.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        match = re.match(r'^([A-Z0-9_]+)=(?:"([^"]*)"|([^\s#]+))$', line)
        if not match:
            raise AssertionError(f"Unparseable line in {path}: {raw!r}")
        key = match.group(1)
        val = match.group(2) if match.group(2) is not None else match.group(3)
        data[key] = val
    return data


def is_forbidden_partition(name: str) -> bool:
    lower = name.lower()
    if lower.endswith("_a"):
        return True
    if lower in FORBIDDEN_UFS_EXACT:
        return True
    for prefix in FORBIDDEN_UFS_PREFIXES:
        if lower == prefix or lower.startswith(prefix + "_"):
            return True
    return False


class TestBoardConfigs(unittest.TestCase):
    """Verify akita and komodo device.conf invariants and safety rules."""

    EXPECTED_BOARDS = {
        "akita": {
            "SOC_FAMILY": "zuma",
            "BOARD_ARCH": "aarch64",
            "DISPLAY_WIDTH": "1080",
            "DISPLAY_HEIGHT": "2400",
            "GPU_DRIVER": "panthor",
            "WIFI_CHIP": "BCM4383",
            "TOUCH_CONTROLLER": "Goodix GT9895",
        },
        "komodo": {
            "SOC_FAMILY": "zumapro",
            "BOARD_ARCH": "aarch64",
            "DISPLAY_WIDTH": "1344",
            "DISPLAY_HEIGHT": "2992",
            "GPU_DRIVER": "panthor",
            "SOC_SIBLING_PORT": "tegu",
            "KERNEL_CMDLINE": "gs_decon.stage=1",
        },
    }

    def test_board_device_confs_exist_and_match_invariants(self) -> None:
        required_boot_images = {
            "boot_b",
            "init_boot_b",
            "vendor_boot_b",
            "vendor_kernel_boot_b",
            "dtbo_b",
        }
        for board, expected in self.EXPECTED_BOARDS.items():
            conf_path = BOARDS_DIR / board / "device.conf"
            self.assertTrue(conf_path.is_file(), f"Missing {conf_path}")
            cfg = parse_device_conf(conf_path)

            self.assertEqual(cfg.get("BOARD_CODENAME"), board)
            self.assertEqual(cfg.get("BOOT_METHOD"), "android-v4")
            self.assertEqual(cfg.get("BOOT_SLOT"), "b")
            self.assertEqual(set(cfg.get("BOOT_IMAGES", "").split()), required_boot_images)

            for key, val in expected.items():
                self.assertEqual(cfg.get(key), val, f"{board}: mismatch on {key}")

            # Ensure UFS_RW is non-empty and contains zero forbidden partitions.
            ufs_rw = cfg.get("UFS_RW", "").split()
            self.assertTrue(ufs_rw, f"{board}: UFS_RW must be non-empty")
            for part in ufs_rw:
                self.assertFalse(
                    is_forbidden_partition(part),
                    f"{board}: forbidden partition {part!r} present in UFS_RW",
                )

            # Ensure NO Slot-A partition appears in BOOT_IMAGES.
            for boot_part in cfg.get("BOOT_IMAGES", "").split():
                self.assertFalse(
                    boot_part.endswith("_a"),
                    f"{board}: Slot-A partition {boot_part!r} in BOOT_IMAGES",
                )

            # Verify referenced AVF config exists.
            avf_rel = cfg.get("AVF_CONFIG", "")
            self.assertTrue((REPO_ROOT / avf_rel).is_file(), f"Missing {avf_rel}")


class TestAVFSchemas(unittest.TestCase):
    """Validate Android 15/16 AVF pKVM+crosvm vm_config.json files."""

    def test_avf_configs_valid(self) -> None:
        expected_dims = {
            "akita": (1080, 2400),
            "komodo": (1344, 2992),
        }
        for board, (exp_w, exp_h) in expected_dims.items():
            cfg_path = BOARDS_DIR / board / "avf-vm_config.json"
            self.assertTrue(cfg_path.is_file(), f"Missing {cfg_path}")
            data = json.loads(cfg_path.read_text(encoding="utf-8"))

            self.assertEqual(data["name"], f"omamobile-{board}")
            self.assertIsInstance(data["disks"], list)
            self.assertGreaterEqual(len(data["disks"]), 1)
            self.assertTrue(data["disks"][0]["image"].endswith(".raw"))
            self.assertIsInstance(data["disks"][0]["writable"], bool)
            self.assertIsInstance(data["memory_mib"], int)
            self.assertGreaterEqual(data["memory_mib"], 2048)
            self.assertEqual(data["cpu_topology"], "match_host")
            self.assertTrue(data["network"])
            self.assertIn("gpu", data)
            self.assertIn("venus", data["gpu"]["context_types"])
            self.assertEqual(data["display"]["width"], exp_w)
            self.assertEqual(data["display"]["height"], exp_h)
            self.assertGreater(data["display"]["dpi"], 300)


class TestShellScriptsSyntaxAndPermissions(unittest.TestCase):
    """Verify bash -n syntax check and executable permissions on all shell scripts."""

    SCRIPTS = [
        OS_DIR / "base" / "NetworkManager" / "dispatcher.d" / "90-omesh-handoff",
        OS_DIR / "base" / "luks2-provision.sh",
        OS_DIR / "build-image.sh",
        BOARDS_DIR / "common" / "initramfs-ufs-guard.sh",
        BOARDS_DIR / "common" / "flash-slot-b.sh",
    ]

    def test_bash_syntax_and_executable_bit(self) -> None:
        for script in self.SCRIPTS:
            self.assertTrue(script.is_file(), f"Missing script: {script}")
            mode = script.stat().st_mode
            self.assertTrue(
                bool(mode & stat.S_IXUSR),
                f"Script is not executable (chmod +x): {script}",
            )
            res = subprocess.run(
                ["bash", "-n", str(script)],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(
                res.returncode,
                0,
                f"bash -n failed for {script}:\n{res.stderr}",
            )

    def test_luks2_provision_dry_run_and_guards(self) -> None:
        # Valid dry-run on non-system test device
        ok = subprocess.run(
            [
                str(LUKS2_SH),
                "--device",
                "/dev/disk/by-partlabel/userdata",
                "--fscrypt",
                "--dry-run",
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(ok.returncode, 0, ok.stderr)
        self.assertIn("cryptsetup luksFormat", ok.stdout)
        self.assertIn("fscrypt setup", ok.stdout)

        # Must reject protected partitions even in dry-run
        for bad_dev in (
            "/dev/disk0",
            "/dev/sda",
            "/dev/disk/by-partlabel/boot_a",
            "/dev/disk/by-partlabel/modem_a",
            "/dev/disk/by-partlabel/efs",
            "/dev/disk/by-partlabel/persist",
        ):
            bad = subprocess.run(
                [str(LUKS2_SH), "--device", bad_dev, "--dry-run"],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertNotEqual(
                bad.returncode,
                0,
                f"luks2-provision.sh should reject protected target {bad_dev}",
            )

    def test_flash_slot_b_dry_run_and_guards(self) -> None:
        for board in ("akita", "komodo"):
            ok = subprocess.run(
                [
                    str(FLASH_SLOT_B_SH),
                    "--board",
                    board,
                    "--images-dir",
                    "/tmp/nonexistent-dry-run-imgs",
                    "--dry-run",
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(ok.returncode, 0, ok.stderr)
            self.assertIn("flash boot_b", ok.stdout)
            self.assertIn("flash vendor_kernel_boot_b", ok.stdout)
            self.assertIn("set_active b", ok.stdout)
            self.assertNotIn("flash userdata", ok.stdout)
            self.assertNotIn("_a ", ok.stdout)

        # --flash-userdata without --confirm-userdata-wipe must fail
        refused = subprocess.run(
            [
                str(FLASH_SLOT_B_SH),
                "--board",
                "akita",
                "--images-dir",
                "/tmp/nonexistent-dry-run-imgs",
                "--flash-userdata",
                "--dry-run",
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertNotEqual(refused.returncode, 0)

        # --return-android dry-run must switch back to Slot A
        ret = subprocess.run(
            [
                str(FLASH_SLOT_B_SH),
                "--board",
                "komodo",
                "--return-android",
                "--dry-run",
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(ret.returncode, 0, ret.stderr)
        self.assertIn("set_active a", ret.stdout)


class TestBuildImageDryRun(unittest.TestCase):
    """Test os/build-image.sh --dry-run across all valid and invalid flag matrices."""

    def run_builder(self, *args: str) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            [str(BUILD_IMAGE_SH), *args],
            capture_output=True,
            text=True,
            check=False,
        )

    def test_valid_combinations(self) -> None:
        cases = [
            ("omarchy-mobile", "aarch64", "vm", "arch", False),
            ("omarchy-mobile", "x86_64", "vm", "arch", True),
            ("omarchy-mobile", "aarch64", "akita", "arch", False),
            ("omarchy-mobile", "aarch64", "komodo", "arch", True),
            ("phosh-mobile", "aarch64", "vm", "manjaro", False),
            ("phosh-mobile", "aarch64", "vm", "arch", False),
            ("phosh-mobile", "x86_64", "vm", "arch", False),
            ("phosh-mobile", "aarch64", "akita", "manjaro", False),
            ("phosh-mobile", "aarch64", "komodo", "manjaro", True),
        ]
        for flavor, arch, target, base, encrypt in cases:
            cmd = [
                "--flavor",
                flavor,
                "--arch",
                arch,
                "--target",
                target,
                "--base",
                base,
                "--dry-run",
            ]
            if encrypt:
                cmd.append("--encrypt")
            res = self.run_builder(*cmd)
            self.assertEqual(res.returncode, 0, f"Failed for {cmd}:\n{res.stderr}")
            manifest = json.loads(res.stdout)

            self.assertTrue(manifest["dry_run"])
            self.assertEqual(manifest["flavor"], flavor)
            self.assertEqual(manifest["arch"], arch)
            self.assertEqual(manifest["target"], target)
            self.assertEqual(manifest["base"], base)
            self.assertEqual(manifest["encrypt_luks2"], encrypt)

            # Shared base resilience overlays must always be present.
            overlays_joined = "\n".join(manifest["overlays"])
            self.assertIn("os/base/systemd/omeshd.service", overlays_joined)
            self.assertIn("os/base/sysctl.d/90-omesh-quic.conf", overlays_joined)
            self.assertIn("os/base/udev/rules.d/90-omesh-radios.rules", overlays_joined)
            self.assertIn("90-omesh-handoff", overlays_joined)

            if target == "vm":
                self.assertEqual(manifest["boot_mode"], "uefi-virtio")
                self.assertIn("mesa", manifest["packages"])
                self.assertIn("vulkan-virtio", manifest["packages"])
                self.assertIn("grub", manifest["packages"])
            else:
                self.assertEqual(manifest["boot_mode"], "android-v4-slot-b")
                self.assertIn("initramfs-ufs-guard.sh", overlays_joined)
                self.assertEqual(manifest["ufs_rw_allowlist"], "userdata")

            if encrypt:
                self.assertIn("cryptsetup", manifest["packages"])
                self.assertIn("/dev/mapper/omamobile_root", "\n".join(manifest["fstab"]))

    def test_text_format_dry_run(self) -> None:
        res = self.run_builder(
            "--flavor",
            "omarchy-mobile",
            "--arch",
            "aarch64",
            "--target",
            "akita",
            "--format",
            "text",
            "--dry-run",
        )
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertIn("=== Omamobile Build Manifest ===", res.stdout)
        self.assertIn("akita", res.stdout)

    def test_invalid_combinations_rejected(self) -> None:
        invalid_cases = [
            # x86_64 rejected on physical Pixel boards
            ["--flavor", "omarchy-mobile", "--arch", "x86_64", "--target", "akita", "--dry-run"],
            ["--flavor", "phosh-mobile", "--arch", "x86_64", "--target", "komodo", "--dry-run"],
            # omarchy-mobile requires arch base
            ["--flavor", "omarchy-mobile", "--arch", "aarch64", "--target", "vm", "--base", "manjaro", "--dry-run"],
            # unknown flavor / arch / target / base
            ["--flavor", "plasma-mobile", "--arch", "aarch64", "--target", "vm", "--dry-run"],
            ["--flavor", "phosh-mobile", "--arch", "riscv64", "--target", "vm", "--dry-run"],
            ["--flavor", "phosh-mobile", "--arch", "aarch64", "--target", "tegu", "--dry-run"],
            ["--flavor", "phosh-mobile", "--arch", "aarch64", "--target", "vm", "--base", "debian", "--dry-run"],
            # missing required flags
            ["--flavor", "omarchy-mobile", "--arch", "aarch64", "--dry-run"],
        ]
        for args in invalid_cases:
            res = self.run_builder(*args)
            self.assertNotEqual(
                res.returncode,
                0,
                f"Expected failure for invalid args {args}, but succeeded:\n{res.stdout}",
            )


class TestInitramfsUfsGuardFailClosed(unittest.TestCase):
    """Execute initramfs-ufs-guard.sh against simulated UFS partitions + mock blockdev."""

    SIMULATED_PARTITIONS = [
        "boot_a",
        "boot_b",
        "init_boot_a",
        "vendor_boot_a",
        "modem_a",
        "efs",
        "persist",
        "super",
        "vbmeta_a",
        "userdata",
    ]

    def run_guard(self, allowlist_content: str | None) -> tuple[int, set[str], str]:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            part_dir = tmp_path / "by-partlabel"
            part_dir.mkdir()
            for part in self.SIMULATED_PARTITIONS:
                (part_dir / part).write_text("", encoding="utf-8")

            log_file = tmp_path / "blockdev.log"
            mock_blockdev = tmp_path / "mock-blockdev"
            mock_blockdev.write_text(
                f"#!/usr/bin/env bash\n"
                f"if [[ \"$1\" == \"--setro\" ]]; then\n"
                f"  basename \"$2\" >> \"{log_file}\"\n"
                f"fi\n",
                encoding="utf-8",
            )
            mock_blockdev.chmod(0o755)

            allowlist_file = tmp_path / "omamobile-ufs-rw"
            if allowlist_content is not None:
                allowlist_file.write_text(allowlist_content, encoding="utf-8")

            env = os.environ.copy()
            env["OMAMOBILE_UFS_RW_FILE"] = str(allowlist_file)
            env["OMAMOBILE_PARTLABEL_DIR"] = str(part_dir)
            env["OMAMOBILE_BLOCKDEV_BIN"] = str(mock_blockdev)

            res = subprocess.run(
                [str(UFS_GUARD_SH)],
                env=env,
                capture_output=True,
                text=True,
                check=False,
            )
            locked = set()
            if log_file.is_file():
                locked = {
                    line.strip()
                    for line in log_file.read_text(encoding="utf-8").splitlines()
                    if line.strip()
                }
            return res.returncode, locked, res.stderr

    def test_valid_allowlist_locks_everything_except_userdata(self) -> None:
        rc, locked, stderr = self.run_guard("# Safe allowlist\nuserdata\n")
        self.assertEqual(rc, 0, stderr)
        expected_locked = set(self.SIMULATED_PARTITIONS) - {"userdata"}
        self.assertEqual(locked, expected_locked)
        self.assertNotIn("userdata", locked)

    def test_missing_allowlist_fails_closed_locks_all(self) -> None:
        rc, locked, stderr = self.run_guard(None)
        self.assertNotEqual(rc, 0)
        self.assertIn("FAIL-CLOSED", stderr)
        self.assertEqual(locked, set(self.SIMULATED_PARTITIONS))

    def test_empty_allowlist_fails_closed_locks_all(self) -> None:
        rc, locked, stderr = self.run_guard("# comments only\n   \n")
        self.assertNotEqual(rc, 0)
        self.assertIn("FAIL-CLOSED", stderr)
        self.assertEqual(locked, set(self.SIMULATED_PARTITIONS))

    def test_forbidden_entries_fail_closed_locks_all(self) -> None:
        for bad_entry in (
            "boot_a",
            "system_a",
            "modem_a",
            "modem",
            "radio",
            "efs",
            "persist",
            "vbmeta_b",
            "super",
            "../userdata",
        ):
            rc, locked, stderr = self.run_guard(f"userdata\n{bad_entry}\n")
            self.assertNotEqual(rc, 0, f"Should fail closed on {bad_entry!r}")
            self.assertIn("FAIL-CLOSED", stderr)
            self.assertEqual(
                locked,
                set(self.SIMULATED_PARTITIONS),
                f"Fail-closed must lock ALL partitions when {bad_entry!r} is present",
            )


if __name__ == "__main__":
    unittest.main()

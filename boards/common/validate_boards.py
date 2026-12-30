#!/usr/bin/env python3
"""Validation test suite for Omamobile-first Slot-A board configs, AVF schemas,
Quickshell `omamobile.omesh` plugin, shell scripts, `flash-slot-a.sh --dry-run`,
`os/build-image.sh --dry-run` matrix, and `initramfs-ufs-guard.sh` fail-closed logic.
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
OMARCHY_PROFILE_DIR = OS_DIR / "profiles" / "omarchy-mobile"
OMESH_PLUGIN_DIR = OMARCHY_PROFILE_DIR / "quickshell" / "plugins" / "omamobile.omesh"
OMESH_UI_BIN = OMARCHY_PROFILE_DIR / "bin" / "omamobile-omesh-ui"
BUILD_IMAGE_SH = OS_DIR / "build-image.sh"
UFS_GUARD_SH = BOARDS_DIR / "common" / "initramfs-ufs-guard.sh"
FLASH_SLOT_A_SH = BOARDS_DIR / "common" / "flash-slot-a.sh"
FLASH_SLOT_B_SH = BOARDS_DIR / "common" / "flash-slot-b.sh"
LUKS2_SH = OS_DIR / "base" / "luks2-provision.sh"

CRITICAL_FORBIDDEN_EXACT = {
    "super",
    "metadata",
    "misc",
    "frp",
    "devinfo",
    "fsg",
    "fsc",
    "modemst1",
    "modemst2",
    "system",
    "product",
    "odm",
    "vendor",
}
CRITICAL_FORBIDDEN_PREFIXES = (
    "vbmeta",
    "modem",
    "radio",
    "efs",
    "sec_efs",
    "persist",
    "devinfo",
    "abl",
    "bl",
    "pbl",
    "xbl",
    "gsa",
    "tzsw",
    "ldfw",
    "pvmfw",
    "trusty",
    "super",
    "system",
    "product",
    "odm",
    "vendor_dlkm",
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


def is_forbidden_partition(name: str, protected_slot: str = "b") -> bool:
    lower = name.lower()
    active_slot = "a" if protected_slot == "b" else "b"
    if lower.endswith(f"_{protected_slot}"):
        return True
    if lower in CRITICAL_FORBIDDEN_EXACT:
        return True
    for prefix in CRITICAL_FORBIDDEN_PREFIXES:
        if lower == prefix or lower.startswith(prefix + "_") or (prefix == "bl" and lower.startswith("bl")):
            return True
    allowed_boot = {
        f"boot_{active_slot}",
        f"init_boot_{active_slot}",
        f"vendor_boot_{active_slot}",
        f"vendor_kernel_boot_{active_slot}",
        f"dtbo_{active_slot}",
    }
    if lower in allowed_boot or lower == "userdata":
        return False
    for boot_prefix in ("boot", "init_boot", "vendor_boot", "vendor_kernel_boot", "dtbo", "vendor_"):
        if lower == boot_prefix or lower.startswith(boot_prefix + "_") or lower.startswith("vendor_"):
            return True
    return False


class TestBoardConfigs(unittest.TestCase):
    """Verify akita and komodo Slot-A = Omamobile / Slot-B = Protected Android invariants."""

    EXPECTED_BOARDS = {
        "akita": {
            "SOC_FAMILY": "zuma",
            "BOARD_ARCH": "aarch64",
            "SOC_COMPATIBLE": "b0-ipop:0x9865:1:0:1 b1-ipop:0x9865:1:1:1",
            "SIMPLEFB_TRIG_CON": "0x19470030 0x3061",
            "DTBO_BOARD_ID": "0x40406",
            "DTBO_BOARD_REV": "0x10000",
            "GPU_MODPROBE_OPTION": "options clk_acpm zuma_gpu_max_khz=723000",
            "DISPLAY_WIDTH": "1080",
            "DISPLAY_HEIGHT": "2400",
            "GPU_DRIVER": "panthor",
            "WIFI_CHIP": "BCM4383",
            "TOUCH_CONTROLLER": "Goodix GT9895",
        },
        "komodo": {
            "SOC_FAMILY": "zumapro",
            "BOARD_ARCH": "aarch64",
            "DTBO_BOARD_ID": "0x60806",
            "DTBO_BOARD_REV": "0x10000",
            "DISPLAY_WIDTH": "1344",
            "DISPLAY_HEIGHT": "2992",
            "GPU_DRIVER": "panthor",
            "SOC_SIBLING_PORT": "tegu",
            "KERNEL_CMDLINE": "gs_decon.stage=1",
        },
    }

    def test_board_device_confs_exist_and_match_slot_a_invariants(self) -> None:
        required_slot_a_images = {
            "boot_a",
            "init_boot_a",
            "vendor_boot_a",
            "vendor_kernel_boot_a",
            "dtbo_a",
        }
        expected_ufs_rw = required_slot_a_images | {"userdata"}

        for board, expected in self.EXPECTED_BOARDS.items():
            conf_path = BOARDS_DIR / board / "device.conf"
            self.assertTrue(conf_path.is_file(), f"Missing {conf_path}")
            cfg = parse_device_conf(conf_path)

            self.assertEqual(cfg.get("BOARD_CODENAME"), board)
            self.assertEqual(cfg.get("BOOT_METHOD"), "android-v4")
            self.assertEqual(cfg.get("BOOT_SLOT"), "a")
            self.assertEqual(set(cfg.get("BOOT_IMAGES", "").split()), required_slot_a_images)

            for key, val in expected.items():
                self.assertEqual(cfg.get(key), val, f"{board}: mismatch on {key}")

            # UFS_RW must allow Slot-A boot partitions + userdata and zero Slot-B/forbidden partitions.
            ufs_rw = cfg.get("UFS_RW", "").split()
            self.assertEqual(set(ufs_rw), expected_ufs_rw, f"{board}: unexpected UFS_RW")
            for part in ufs_rw:
                self.assertFalse(
                    is_forbidden_partition(part, protected_slot="b"),
                    f"{board}: forbidden partition {part!r} present in UFS_RW",
                )

            # UFS_RW_NON_DESTRUCTIVE must protect userdata and all Slot-B partitions.
            ufs_rw_nd = cfg.get("UFS_RW_NON_DESTRUCTIVE", "").split()
            self.assertEqual(set(ufs_rw_nd), required_slot_a_images)
            self.assertNotIn("userdata", ufs_rw_nd)
            for part in ufs_rw_nd:
                self.assertFalse(part.endswith("_b"))

            # Ensure NO Slot-B partition appears in BOOT_IMAGES.
            for boot_part in cfg.get("BOOT_IMAGES", "").split():
                self.assertFalse(
                    boot_part.endswith("_b"),
                    f"{board}: protected Slot-B partition {boot_part!r} in BOOT_IMAGES",
                )

            # Verify referenced AVF config exists.
            avf_rel = cfg.get("AVF_CONFIG", "")
            self.assertTrue((REPO_ROOT / avf_rel).is_file(), f"Missing {avf_rel}")

        # Verify akita modprobe GPU ceiling overlay exists with exact option.
        akita_modprobe = BOARDS_DIR / "akita" / "modprobe-clk-acpm.conf"
        self.assertTrue(akita_modprobe.is_file())
        self.assertIn(
            "options clk_acpm zuma_gpu_max_khz=723000",
            akita_modprobe.read_text(encoding="utf-8"),
        )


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


class TestOmamobileOmeshQuickshellPlugin(unittest.TestCase):
    """Validate the first-class `omamobile.omesh` Quickshell plugin and Wayland launcher."""

    def test_plugin_manifest_and_qml_surfaces(self) -> None:
        manifest_path = OMESH_PLUGIN_DIR / "plugin.json"
        self.assertTrue(manifest_path.is_file(), f"Missing {manifest_path}")
        meta = json.loads(manifest_path.read_text(encoding="utf-8"))

        self.assertEqual(meta["schemaVersion"], 1)
        self.assertEqual(meta["id"], "omamobile.omesh")
        self.assertTrue(meta["version"])
        self.assertEqual(
            meta["surfaces"],
            {
                "service": "OmeshService.qml",
                "bar": "BarPill.qml",
                "quicksettings": "QuickSettingsTile.qml",
                "home": "HomeWidget.qml",
            },
        )

        for surface_file in meta["surfaces"].values():
            qml_path = OMESH_PLUGIN_DIR / surface_file
            self.assertTrue(qml_path.is_file(), f"Missing plugin QML file: {qml_path}")
            content = qml_path.read_text(encoding="utf-8")
            self.assertIn("import QtQuick", content)

        service_qml = (OMESH_PLUGIN_DIR / "OmeshService.qml").read_text(encoding="utf-8")
        for token in (
            "/usr/local/bin/omesh",
            "/run/omesh/meshd.sock",
            "3000",
            "endpointId",
            "displayName",
            "activeTransport",
            "privacyPolicy",
            "outboxPending",
            "swarmEnabled",
            "lanPeerCount",
            "togglePrivacy",
            "syncSwarm",
            "openChat",
        ):
            self.assertIn(token, service_qml)

        bar_qml = (OMESH_PLUGIN_DIR / "BarPill.qml").read_text(encoding="utf-8")
        self.assertIn("SequentialAnimation", bar_qml)
        self.assertIn("openChat", bar_qml)

        qs_qml = (OMESH_PLUGIN_DIR / "QuickSettingsTile.qml").read_text(encoding="utf-8")
        self.assertIn("Relay Only", qs_qml)
        self.assertIn("Sync Swarm", qs_qml)
        self.assertIn("togglePrivacy", qs_qml)
        self.assertIn("syncSwarm", qs_qml)

        home_qml = (OMESH_PLUGIN_DIR / "HomeWidget.qml").read_text(encoding="utf-8")
        self.assertIn("Open Omamobile Chat", home_qml)
        self.assertIn("Drop File", home_qml)
        self.assertIn("LAN Peers", home_qml)

    def test_omamobile_omesh_ui_dry_run(self) -> None:
        res = subprocess.run(
            [str(OMESH_UI_BIN), "--dry-run"],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertIn("http://127.0.0.1:7474", res.stdout)

        drop_res = subprocess.run(
            [str(OMESH_UI_BIN), "--drop", "--dry-run"],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(drop_res.returncode, 0, drop_res.stderr)
        self.assertIn("http://127.0.0.1:7474/#drop", drop_res.stdout)


class TestShellScriptsSyntaxAndPermissions(unittest.TestCase):
    """Verify bash -n syntax check and executable permissions on all shell scripts."""

    SCRIPTS = [
        OS_DIR / "base" / "NetworkManager" / "dispatcher.d" / "90-omesh-handoff",
        OS_DIR / "base" / "luks2-provision.sh",
        OS_DIR / "build-image.sh",
        OMESH_UI_BIN,
        BOARDS_DIR / "common" / "initramfs-ufs-guard.sh",
        BOARDS_DIR / "common" / "flash-slot-a.sh",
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

        # Must reject protected Slot-A, Slot-B, NV, and whole-disk targets even in dry-run
        for bad_dev in (
            "/dev/disk0",
            "/dev/sda",
            "/dev/disk/by-partlabel/boot_a",
            "/dev/disk/by-partlabel/boot_b",
            "/dev/disk/by-partlabel/modem_a",
            "/dev/disk/by-partlabel/modem_b",
            "/dev/disk/by-partlabel/efs",
            "/dev/disk/by-partlabel/persist",
            "/dev/disk/by-partlabel/devinfo",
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

    def test_flash_slot_a_dry_run_and_guards(self) -> None:
        for board in ("akita", "komodo"):
            ok = subprocess.run(
                [
                    str(FLASH_SLOT_A_SH),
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
            self.assertIn("verify getvar slot-successful:b == yes", ok.stdout)
            self.assertIn("verify getvar slot-unbootable:b == no", ok.stdout)
            self.assertIn("flash boot_a", ok.stdout)
            self.assertIn("flash init_boot_a", ok.stdout)
            self.assertIn("flash vendor_boot_a", ok.stdout)
            self.assertIn("flash vendor_kernel_boot_a", ok.stdout)
            self.assertIn("flash dtbo_a", ok.stdout)
            self.assertIn("--set-active=a", ok.stdout)
            self.assertNotIn("flash userdata", ok.stdout)
            self.assertNotIn("flash boot_b", ok.stdout)
            self.assertNotIn("_b ", ok.stdout)

        # --flash-userdata without --confirm-userdata-wipe must fail
        refused = subprocess.run(
            [
                str(FLASH_SLOT_A_SH),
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

        # --flash-userdata WITH --confirm-userdata-wipe in dry-run succeeds
        allowed_ud = subprocess.run(
            [
                str(FLASH_SLOT_A_SH),
                "--board",
                "akita",
                "--images-dir",
                "/tmp/nonexistent-dry-run-imgs",
                "--flash-userdata",
                "--confirm-userdata-wipe",
                "--dry-run",
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(allowed_ud.returncode, 0, allowed_ud.stderr)
        self.assertIn("flash userdata", allowed_ud.stdout)

        # --return-android dry-run must verify Slot B and switch back with --set-active=b
        ret = subprocess.run(
            [
                str(FLASH_SLOT_A_SH),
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
        self.assertIn("verify getvar slot-successful:b == yes", ret.stdout)
        self.assertIn("--set-active=b", ret.stdout)
        self.assertIn("reboot", ret.stdout)


class TestBuildImageDryRun(unittest.TestCase):
    """Test os/build-image.sh --dry-run across all valid and invalid flag matrices."""

    def run_builder(self, *args: str) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            [str(BUILD_IMAGE_SH), *args],
            capture_output=True,
            text=True,
            check=False,
        )

    def test_default_flavor_is_omarchy_mobile(self) -> None:
        res = self.run_builder("--arch", "aarch64", "--target", "akita", "--dry-run")
        self.assertEqual(res.returncode, 0, res.stderr)
        manifest = json.loads(res.stdout)
        self.assertEqual(manifest["flavor"], "omarchy-mobile")
        self.assertEqual(manifest["boot_mode"], "android-v4-slot-a")
        self.assertEqual(manifest["boot_slot"], "a")
        self.assertEqual(manifest["protected_slot"], "b")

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
        expected_slot_a_ufs_rw = "boot_a init_boot_a vendor_boot_a vendor_kernel_boot_a dtbo_a userdata"
        expected_slot_a_nd = "boot_a init_boot_a vendor_boot_a vendor_kernel_boot_a dtbo_a"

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

            if flavor == "omarchy-mobile":
                self.assertIn("omamobile.omesh/plugin.json", overlays_joined)
                self.assertIn("omamobile.omesh/OmeshService.qml", overlays_joined)
                self.assertIn("omamobile.omesh/BarPill.qml", overlays_joined)
                self.assertIn("omamobile.omesh/QuickSettingsTile.qml", overlays_joined)
                self.assertIn("omamobile.omesh/HomeWidget.qml", overlays_joined)
                self.assertIn("omamobile-omesh-ui:/usr/local/bin/omamobile-omesh-ui", overlays_joined)

            if target == "vm":
                self.assertEqual(manifest["boot_mode"], "uefi-virtio")
                self.assertIn("mesa", manifest["packages"])
                self.assertIn("vulkan-virtio", manifest["packages"])
                self.assertIn("grub", manifest["packages"])
            else:
                self.assertEqual(manifest["boot_mode"], "android-v4-slot-a")
                self.assertEqual(manifest["boot_slot"], "a")
                self.assertEqual(manifest["protected_slot"], "b")
                self.assertIn("initramfs-ufs-guard.sh", overlays_joined)
                self.assertEqual(manifest["ufs_rw_allowlist"], expected_slot_a_ufs_rw)
                self.assertEqual(manifest["ufs_rw_non_destructive"], expected_slot_a_nd)
                if target == "akita":
                    self.assertIn("modprobe-clk-acpm.conf", overlays_joined)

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
        self.assertIn("Active Slot:    a (protected stock Android slot: b)", res.stdout)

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
            # missing required target flag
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
        "init_boot_a",
        "vendor_boot_a",
        "vendor_kernel_boot_a",
        "dtbo_a",
        "boot_b",
        "init_boot_b",
        "vendor_boot_b",
        "vendor_kernel_boot_b",
        "dtbo_b",
        "modem_a",
        "modem_b",
        "radio_a",
        "efs",
        "persist",
        "devinfo",
        "abl_a",
        "abl_b",
        "bl1_a",
        "bl2_a",
        "super",
        "vbmeta_a",
        "vbmeta_b",
        "userdata",
    ]

    def run_guard(
        self,
        allowlist_content: str | None,
        protected_slot: str | None = None,
    ) -> tuple[int, set[str], str]:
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
            env["OMAMOBILE_PROTECTED_SLOT_FILE"] = str(tmp_path / "nonexistent-protected-slot")
            if protected_slot is not None:
                env["OMAMOBILE_PROTECTED_SLOT"] = protected_slot
            else:
                env.pop("OMAMOBILE_PROTECTED_SLOT", None)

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

    def test_default_slot_a_allowlist_protects_all_slot_b_and_nv(self) -> None:
        allowed = {
            "boot_a",
            "init_boot_a",
            "vendor_boot_a",
            "vendor_kernel_boot_a",
            "dtbo_a",
            "userdata",
        }
        content = "# Slot A = Omamobile, Slot B = Protected Android\n" + "\n".join(sorted(allowed)) + "\n"
        rc, locked, stderr = self.run_guard(content)
        self.assertEqual(rc, 0, stderr)
        expected_locked = set(self.SIMULATED_PARTITIONS) - allowed
        self.assertEqual(locked, expected_locked)
        for p in ("boot_b", "init_boot_b", "vendor_boot_b", "modem_a", "modem_b", "efs", "persist", "devinfo", "abl_a", "bl1_a", "super", "vbmeta_a", "vbmeta_b"):
            self.assertIn(p, locked)

    def test_non_destructive_ram_only_allowlist_locks_userdata_too(self) -> None:
        allowed = {
            "boot_a",
            "init_boot_a",
            "vendor_boot_a",
            "vendor_kernel_boot_a",
            "dtbo_a",
        }
        rc, locked, stderr = self.run_guard("\n".join(sorted(allowed)) + "\n")
        self.assertEqual(rc, 0, stderr)
        self.assertIn("userdata", locked)
        self.assertIn("boot_b", locked)
        for p in allowed:
            self.assertNotIn(p, locked)

    def test_dynamic_switch_protected_slot_a_allows_slot_b_and_forbids_slot_a(self) -> None:
        allowed_b = {
            "boot_b",
            "init_boot_b",
            "vendor_boot_b",
            "vendor_kernel_boot_b",
            "dtbo_b",
            "userdata",
        }
        rc, locked, stderr = self.run_guard("\n".join(sorted(allowed_b)) + "\n", protected_slot="a")
        self.assertEqual(rc, 0, stderr)
        self.assertEqual(locked, set(self.SIMULATED_PARTITIONS) - allowed_b)
        self.assertIn("boot_a", locked)

        # Switching to protected_slot=a must fail closed if any *_a partition is in allowlist
        rc_bad, locked_bad, stderr_bad = self.run_guard("userdata\nboot_a\n", protected_slot="a")
        self.assertEqual(rc_bad, 2)
        self.assertIn("FAIL-CLOSED", stderr_bad)
        self.assertEqual(locked_bad, set(self.SIMULATED_PARTITIONS))

    def test_invalid_protected_slot_fails_closed(self) -> None:
        rc, locked, stderr = self.run_guard("userdata\n", protected_slot="c")
        self.assertEqual(rc, 2)
        self.assertIn("FAIL-CLOSED", stderr)
        self.assertEqual(locked, set(self.SIMULATED_PARTITIONS))

    def test_missing_allowlist_fails_closed_locks_all(self) -> None:
        rc, locked, stderr = self.run_guard(None)
        self.assertEqual(rc, 2)
        self.assertIn("FAIL-CLOSED", stderr)
        self.assertEqual(locked, set(self.SIMULATED_PARTITIONS))

    def test_empty_allowlist_fails_closed_locks_all(self) -> None:
        rc, locked, stderr = self.run_guard("# comments only\n   \n")
        self.assertEqual(rc, 2)
        self.assertIn("FAIL-CLOSED", stderr)
        self.assertEqual(locked, set(self.SIMULATED_PARTITIONS))

    def test_forbidden_entries_fail_closed_locks_all_on_default_slot_a(self) -> None:
        for bad_entry in (
            "boot_b",
            "init_boot_b",
            "vendor_boot_b",
            "vendor_kernel_boot_b",
            "dtbo_b",
            "system_b",
            "system_a",
            "boot",
            "vbmeta_a",
            "vbmeta_b",
            "modem_a",
            "modem_b",
            "modem",
            "radio_a",
            "radio",
            "efs",
            "efs_backup",
            "persist",
            "devinfo",
            "abl_a",
            "abl_b",
            "bl1_a",
            "bl2_a",
            "bl31_a",
            "super",
            "../userdata",
        ):
            rc, locked, stderr = self.run_guard(f"userdata\n{bad_entry}\n")
            self.assertEqual(rc, 2, f"Should fail closed (exit 2) on {bad_entry!r}")
            self.assertIn("FAIL-CLOSED", stderr)
            self.assertEqual(
                locked,
                set(self.SIMULATED_PARTITIONS),
                f"Fail-closed must lock ALL partitions when {bad_entry!r} is present",
            )


if __name__ == "__main__":
    unittest.main()

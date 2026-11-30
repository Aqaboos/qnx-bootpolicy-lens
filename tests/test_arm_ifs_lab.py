import subprocess
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from evaluation import arm_ifs_lab as lab


SERIAL = (
    "Starting next program\n"
    "\x11BOOTPOLICY_QNX_BOOTED\n"
    "QNX localhost 8.0.0 2026/10/30-09:09:47EDT  aarch64le\n"
    "BOOTPOLICY_POLICY_BEFORE\n"
    "policy id:0\n"
    "BOOTPOLICY_POLICY_AFTER\n"
    "policy id:cb360af3 (immutable)\n"
    "BOOTPOLICY_PROBE attach /dev/bootpolicy-lab failed: Permission denied (13)\n"
    "BOOTPOLICY_PROBE attached /dev/bootpolicy-old\n"
    "BOOTPOLICY_PROBE_COMPLETE\n"
)


class Aarch64LabTest(unittest.TestCase):
    def test_validate_guest_with_serial_flow_control(self):
        result = lab.guest_result(SERIAL, Path("serial.log"), "stale")
        self.assertEqual(result["after_policy"], "cb360af3")
        self.assertEqual(result["allowed_path"], "/dev/bootpolicy-old")
        self.assertEqual(result["denied_path"], "/dev/bootpolicy-lab")
        self.assertEqual(result["denied_errno"], 13)
        self.assertTrue(result["after_policy_immutable"])

    def test_reject_incomplete_or_wrong_guest_evidence(self):
        for old, new in (
            ("aarch64le", "x86_64"),
            ("8.0.0", "7.1.0"),
            ("cb360af3", "00000000"),
            ("cb360af3 (immutable)", "cb360af3"),
            ("policy id:0\n", "policy id:11\n"),
            ("Permission denied (13)", "Permission denied (1)"),
            ("BOOTPOLICY_PROBE_COMPLETE\n", ""),
            ("BOOTPOLICY_PROBE_COMPLETE\n", "BOOTPOLICY_PROBE_COMPLETE\nBOOTPOLICY_PROBE_COMPLETE\n"),
        ):
            with self.subTest(old=old, new=new):
                with self.assertRaises(lab.LabError):
                    lab.guest_result(SERIAL.replace(old, new), Path("serial.log"), "stale")
        with self.assertRaises(lab.LabError):
            lab.guest_result(SERIAL, Path("serial.log"), "expected")

    def test_reject_elf_for_a_different_machine(self):
        with tempfile.TemporaryDirectory() as directory:
            elf = Path(directory) / "startup-qemu-virt"
            header = bytearray(64)
            header[:7] = b"\x7fELF\x02\x01\x01"
            header[18] = 183
            elf.write_bytes(header)
            lab.require_aarch64_elf(elf)
            header[18] = 62
            elf.write_bytes(header)
            with self.assertRaises(lab.LabError):
                lab.require_aarch64_elf(elf)

    def test_kernel_digest_checks_exact_file_and_bytes(self):
        with patch.object(lab, "run_wsl") as run:
            run.return_value = subprocess.CompletedProcess(
                [], 0, f"{'a' * 64}  target.ifs\n", ""
            )
            lab.verify_kernel(["wsl.exe", "--exec"], Path("."), Path("kernel.log"), "a" * 64)
            self.assertEqual(run.call_args.args[0][-3:], ["sha256sum", "--", "target.ifs"])
            with self.assertRaises(lab.LabError):
                lab.verify_kernel([], Path("."), Path("kernel.log"), "b" * 64)
            run.return_value.stdout = f"{'a' * 64}  wrong.ifs\n"
            with self.assertRaises(lab.LabError):
                lab.verify_kernel([], Path("."), Path("kernel.log"), "a" * 64)

    def test_windows_raw_boot_checks_the_exact_ifs_and_serial(self):
        approved_serial = SERIAL.replace("cb360af3", "c6e87d98").replace(
            "BOOTPOLICY_PROBE attach /dev/bootpolicy-lab failed: Permission denied (13)\n"
            "BOOTPOLICY_PROBE attached /dev/bootpolicy-old\n",
            "BOOTPOLICY_PROBE attached /dev/bootpolicy-lab\n"
            "BOOTPOLICY_PROBE attach /dev/bootpolicy-old failed: Permission denied (13)\n",
        )
        with tempfile.TemporaryDirectory(prefix="ARM Windows raw test ") as directory:
            root = Path(directory).resolve()
            qemu = root / "qemu-system-aarch64.exe"
            (root / "share").mkdir()
            summary = {"qemu": {}, "guest": {}, "host": {}}
            for case in ("stale", "expected"):
                case_dir = root / case
                case_dir.mkdir()
                image = case_dir / "target.ifs"
                image.write_bytes(case.encode("utf-8"))
                summary["host"][case] = {"image_sha256": lab.sha256(image)}

            def run(command, cwd, log, boot_timeout):
                self.assertEqual(command[0], str(qemu))
                self.assertEqual(command[command.index("-machine") + 1], lab.WINDOWS_MACHINE)
                self.assertEqual(command[command.index("-nic") + 1], "none")
                self.assertEqual(command[command.index("-serial") + 1], "file:serial.log")
                self.assertEqual(command[-2:], ["-kernel", str(cwd / "target.ifs")])
                self.assertNotIn("-bios", command)
                self.assertNotIn("-drive", command)
                self.assertEqual(log, cwd / "qemu-output.log")
                self.assertEqual(boot_timeout, 8)
                serial = SERIAL if cwd.name == "stale" else approved_serial
                (cwd / "serial.log").write_text(serial, encoding="utf-8")
                return None, True

            with patch.object(
                lab, "identify_windows_qemu", return_value=(qemu, "QEMU emulator version 11.1.0", "qemu-version.log")
            ) as identify, patch.object(lab, "run_windows_qemu", side_effect=run):
                lab.boot_guests(root, SimpleNamespace(qemu_windows_exe=qemu, boot_timeout=8), summary)
            identify.assert_called_once_with(qemu, root, expected_name="qemu-system-aarch64.exe")
            for case, guest in summary["guest"].items():
                self.assertEqual(guest["kernel_sha256_before"], summary["host"][case]["image_sha256"])
                self.assertEqual(guest["kernel_sha256_after"], summary["host"][case]["image_sha256"])
                self.assertTrue(guest["qemu_timed_out"])

    def test_windows_kernel_mismatch_is_recorded(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            image = root / "target.ifs"
            log = root / "kernel-after.log"
            image.write_bytes(b"different IFS")
            with self.assertRaises(lab.WindowsQemuError) as result:
                lab.verify_windows_kernel(image, log, "0" * 64)
            self.assertEqual(result.exception.code, "qemu_image_changed")
            self.assertEqual(result.exception.log, log)
            self.assertIn(lab.sha256(image), log.read_text(encoding="utf-8"))


if __name__ == "__main__":
    unittest.main()

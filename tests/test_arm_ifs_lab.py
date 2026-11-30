import subprocess
import tempfile
import unittest
from pathlib import Path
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


if __name__ == "__main__":
    unittest.main()

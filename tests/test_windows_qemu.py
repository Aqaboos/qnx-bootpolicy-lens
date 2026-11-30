import argparse
import hashlib
import io
import subprocess
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest.mock import patch

from evaluation import ifs_lab, windows_qemu


EXPECTED_CONSOLE = """UEFI boot
BOOTPOLICY_QNX_BOOTED
QNX localhost 8.0.0 2026/10/30-09:10:05EDT x86pc x86_64
BOOTPOLICY_POLICY_BEFORE
policy id:0
BOOTPOLICY_POLICY_AFTER
policy id:c6e87d98 (immutable)
BOOTPOLICY_PROBE attached /dev/bootpolicy-lab
BOOTPOLICY_PROBE attach /dev/bootpolicy-old failed: Permission denied (13)
BOOTPOLICY_PROBE_COMPLETE
"""


class WindowsQemuTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory(prefix="native Windows QEMU test ")
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name).resolve()
        package = self.root / "QEMU tools, bundled"
        self.share = package / "share"
        self.share.mkdir(parents=True)
        self.exe = package / "qemu-system-x86_64.exe"
        self.exe.write_bytes(b"sample emulator")
        self.code = self.share / "edk2-x86_64-code.fd"
        self.code.write_bytes(b"firmware")
        self.variables = self.share / "edk2-i386-vars.fd"
        self.variables.write_bytes(b"initial variables")
        self.result = self.root / "expected"
        self.result.mkdir()
        self.disk = self.result / "boot.img"
        self.disk.write_bytes(b"model boot disk")
        self.efi = b"model EFI"
        (self.result / "target.efi").write_bytes(self.efi)
        self.serial = self.result / "serial.log"
        self.qemu = windows_qemu.WindowsQemu(
            self.exe, self.share, self.code, self.variables, "QEMU emulator version 11.1.0", "qemu-version.log",
        )

    def launch(self, command, **options):
        self.assertEqual(options["cwd"], self.result)
        self.assertEqual(options["stdin"], subprocess.DEVNULL)
        self.assertEqual(options["stderr"], subprocess.STDOUT)
        self.assertEqual(command[command.index("-serial") + 1], "file:serial.log")
        self.assertEqual(command[command.index("-nic") + 1], "none")
        self.assertTrue(any("readonly=on" in part and "QEMU tools,, bundled" in part for part in command))
        self.assertIn("file=boot.img,format=raw,if=ide,snapshot=on", command)
        self.serial.write_text(EXPECTED_CONSOLE, encoding="utf-8")
        (self.result / "edk2-vars.fd").write_bytes(b"guest updated the local copy")
        options["stdout"].write(b"emulator information\n")

    def boot(self, process):
        with (
            patch.object(windows_qemu, "read_lab_boot_efi", return_value=self.efi),
            patch.object(windows_qemu.subprocess, "run", side_effect=process),
        ):
            return windows_qemu.windows_qemu_checks(self.result, self.qemu, 25, validate=ifs_lab.guest_result)

    def test_native_timeout_can_pass_complete_serial_and_unchanged_boot_disk(self):
        def timeout(command, **options):
            self.launch(command, **options)
            raise subprocess.TimeoutExpired(command, options["timeout"])

        status = self.boot(timeout)
        self.assertEqual(status["backend"], "windows_qemu")
        self.assertTrue(status["qemu_timed_out"])
        self.assertIsNone(status["qemu_exit_code"])
        disk_sha = hashlib.sha256(self.disk.read_bytes()).hexdigest()
        self.assertEqual(status["boot_disk_sha256_before"], disk_sha)
        self.assertEqual(status["boot_disk_sha256_after"], disk_sha)
        self.assertEqual(status["boot_disk_sha256"], disk_sha)
        self.assertEqual(status["efi_from_disk_sha256"], hashlib.sha256(self.efi).hexdigest())
        self.assertEqual((self.result / "efi-from-disk.efi").read_bytes(), self.efi)
        self.assertEqual(self.variables.read_bytes(), b"initial variables")
        text = (self.result / status["qemu_output_log"]).read_text(encoding="utf-8")
        self.assertIn("[command]", text)
        self.assertIn("emulator information", text)
        self.assertIn("timed out after 25s", text)

    def test_nonzero_process_exit_fails_even_with_complete_guest_serial(self):
        def fail(command, **options):
            self.launch(command, **options)
            return subprocess.CompletedProcess(command, 9)

        with self.assertRaises(windows_qemu.WindowsQemuError) as raised:
            self.boot(fail)
        self.assertEqual((raised.exception.code, raised.exception.returncode), ("qemu_process_failed", 9))
        self.assertIn("[process exit 9]", raised.exception.log.read_text(encoding="utf-8"))

    def test_disk_mutation_fails_even_with_complete_guest_serial(self):
        def mutate(command, **options):
            self.launch(command, **options)
            self.disk.write_bytes(b"different disk")
            return subprocess.CompletedProcess(command, 0)

        with self.assertRaisesRegex(windows_qemu.WindowsQemuError, "qemu_disk_changed"):
            self.boot(mutate)

    def test_timeout_without_serial_and_truncated_serial_fail(self):
        def timeout(command, **options):
            raise subprocess.TimeoutExpired(command, options["timeout"])

        with self.assertRaisesRegex(windows_qemu.WindowsQemuError, "qemu_serial_missing"):
            self.boot(timeout)

        for name in ("efi-from-disk.efi", "edk2-vars.fd", "qemu-output.log"):
            (self.result / name).unlink()
        self.serial.write_text(EXPECTED_CONSOLE.rsplit("BOOTPOLICY_PROBE_COMPLETE", 1)[0], encoding="utf-8")
        with self.assertRaisesRegex(ifs_lab.LabError, "expected QNX version, policy transition, and attachments"):
            self.boot(timeout)

    def test_wrong_fat_bytes_fail_before_starting_qemu(self):
        with (
            patch.object(windows_qemu, "read_lab_boot_efi", return_value=b"different EFI"),
            patch.object(windows_qemu.subprocess, "run") as process,
            self.assertRaisesRegex(ValueError, "does not match the checked EFI"),
        ):
            windows_qemu.windows_qemu_checks(self.result, self.qemu, 25, validate=ifs_lab.guest_result)
        process.assert_not_called()

    def test_windows_configuration_requires_a_banner_and_packaged_firmware(self):
        with patch.object(windows_qemu.subprocess, "run", return_value=subprocess.CompletedProcess(
            [self.exe, "--version"], 0, stdout=b"unrecognized output\r\n",
        )):
            with self.assertRaisesRegex(windows_qemu.WindowsQemuError, "qemu_version_failed"):
                windows_qemu.configure_windows_qemu(self.exe, self.root)
        (self.root / "qemu-version.log").unlink()
        with patch.object(windows_qemu.subprocess, "run", return_value=subprocess.CompletedProcess(
            [self.exe, "--version"], 0, stdout=b"QEMU emulator version 11.1.0\r\n",
        )):
            setup = windows_qemu.configure_windows_qemu(self.exe, self.root)
            self.assertEqual((setup.code, setup.variables, setup.version), (self.code, self.variables, self.qemu.version))
            (self.root / setup.version_log).unlink()
            self.variables.unlink()
            with self.assertRaisesRegex(ValueError, "Windows QEMU firmware is missing"):
                windows_qemu.configure_windows_qemu(self.exe, self.root)

    def test_native_dispatch_never_looks_for_wsl(self):
        args = argparse.Namespace(qemu_windows_exe=self.exe, wsl_distro=None, qemu_root=None, boot_timeout=25)
        with (
            patch.object(ifs_lab, "configure_windows_qemu", return_value=self.qemu) as setup,
            patch.object(ifs_lab, "windows_qemu_checks", return_value={"backend": "windows_qemu"}) as replay,
            patch.object(ifs_lab.shutil, "which") as which,
            redirect_stdout(io.StringIO()),
        ):
            self.assertEqual(ifs_lab.guest_replayer(args, self.root)(self.result), {"backend": "windows_qemu"})
        which.assert_not_called()
        setup.assert_called_once_with(self.exe, self.root)
        replay.assert_called_once_with(self.result, qemu=self.qemu, boot_timeout=25, validate=ifs_lab.guest_result)

    def test_wsl_still_defaults_to_ubuntu_and_options_are_exclusive(self):
        parser = argparse.ArgumentParser()
        ifs_lab.add_qemu_arguments(parser)
        args = parser.parse_args([])
        ifs_lab.validate_qemu_arguments(parser, args)
        with patch.object(ifs_lab.shutil, "which", return_value="wsl.exe"), patch.object(ifs_lab, "qemu_checks") as boot:
            ifs_lab.guest_replayer(args, self.root)(self.result)
        boot.assert_called_once_with(
            self.result, wsl=["wsl.exe", "--distribution", "Ubuntu"], qemu_root=None,
            boot_timeout=25, validate=ifs_lab.guest_result,
        )
        with redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
            parser.parse_args(["--qemu-windows-exe", str(self.exe), "--qemu-root", "/usr"])
        args = parser.parse_args(["--qemu-windows-exe", str(self.exe), "--wsl-distro", "Ubuntu"])
        with redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
            ifs_lab.validate_qemu_arguments(parser, args)

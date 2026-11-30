from __future__ import annotations

import codecs
import contextlib
import io
import json
import subprocess
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from evaluation import ifs_lab


DENIED = "Access is denied.\r\nError code: Wsl/E_ACCESSDENIED\r\n"
WINDOWS_FAILURE = 4294967295


def command_result(exit_code: int, stdout: bytes = b"", stderr: bytes = b"") -> subprocess.CompletedProcess[bytes]:
    return subprocess.CompletedProcess([], exit_code, stdout, stderr)


class WslDiagnosticsTests(unittest.TestCase):
    def test_decodes_windows_and_linux_output(self) -> None:
        message = "Access is denied.\nError code: Wsl/E_ACCESSDENIED\n"
        for data in (
            DENIED.encode("utf-8"),
            DENIED.encode("utf-16"),
            DENIED.encode("utf-16-le"),
            codecs.BOM_UTF16_BE + DENIED.encode("utf-16-be"),
        ):
            with self.subTest(data=data):
                self.assertEqual(ifs_lab.decode_wsl_output(data), message)
        self.assertEqual(ifs_lab.decode_wsl_output("/mnt/c/ملف\n".encode()), "/mnt/c/ملف\n")

    def test_runner_preserves_access_denied_in_log_and_summary(self) -> None:
        def host_checks(_directory, _sdk, results):
            results.update({"stale": {"exit_code": 1}, "fixed": {"exit_code": 0}, "missing": {"exit_code": 1}})
            return {"stale": "stale-hash", "expected": "approved-hash"}

        def replay_uefi_guests(output, _args, results):
            case = output / "stale"
            case.mkdir(parents=True)
            results["stale"] = {"image": {"status": "mismatch"}}
            ifs_lab.qemu_checks(case, ["wsl.exe", "--distribution", "Ubuntu"], None, 25)

        with tempfile.TemporaryDirectory() as temp:
            output = Path(temp) / "lab results"
            stdout, stderr = io.StringIO(), io.StringIO()
            with (
                patch.object(ifs_lab, "os", SimpleNamespace(name="nt")),
                patch.object(ifs_lab.sys, "argv", ["ifs_lab.py", "--output", str(output)]),
                patch.object(ifs_lab.shutil, "which", return_value="tool.exe"),
                patch.object(ifs_lab, "host_checks", side_effect=host_checks),
                patch.object(ifs_lab, "uefi_checks"),
                patch.object(ifs_lab, "startup_controls"),
                patch.object(ifs_lab, "replay_uefi_guests", side_effect=replay_uefi_guests),
                patch.object(ifs_lab.subprocess, "run", return_value=command_result(WINDOWS_FAILURE, DENIED.encode("utf-16-le"))),
                contextlib.redirect_stdout(stdout),
                contextlib.redirect_stderr(stderr),
            ):
                self.assertEqual(ifs_lab.main(), 1)

            summary = json.loads((output / "summary.json").read_text(encoding="utf-8"))
            self.assertEqual(summary["status"], "failed")
            self.assertEqual(list(summary["host"]), ["stale", "fixed", "missing"])
            self.assertNotIn("guest", summary["uefi"]["stale"])
            self.assertNotIn("PASS:", stdout.getvalue())
            self.assertIn("Wsl/E_ACCESSDENIED", stderr.getvalue())
            self.assertIn("Wsl/E_ACCESSDENIED", summary["error"])
            self.assertEqual(summary["diagnostic"], {
                "stage": "wsl-path", "code": "Wsl/E_ACCESSDENIED", "returncode": WINDOWS_FAILURE,
                "log": "uefi/stale/wsl-path.log",
            })
            log = (output / summary["diagnostic"]["log"]).read_text(encoding="utf-8")
            self.assertEqual(log, "[stdout]\nAccess is denied.\nError code: Wsl/E_ACCESSDENIED\n[stderr]\n(empty)\n")

    def test_reports_access_denied_after_path_translation(self) -> None:
        responses = [
            command_result(0, b"/mnt/c/lab results\n"),
            command_result(WINDOWS_FAILURE, b"mcopy did not start\n", DENIED.encode("utf-16")),
        ]
        with tempfile.TemporaryDirectory() as temp:
            directory = Path(temp)
            with patch.object(ifs_lab.subprocess, "run", side_effect=responses) as runner:
                with self.assertRaisesRegex(ifs_lab.WslError, r"Wsl/E_ACCESSDENIED") as caught:
                    ifs_lab.qemu_checks(directory, ["wsl.exe"], None, 25)
            self.assertEqual(runner.call_count, 2)
            self.assertEqual(caught.exception.log.name, "fat-extract.log")
            self.assertIn("/mnt/c/lab results\n", (directory / "wsl-path.log").read_text(encoding="utf-8"))
            self.assertEqual(
                (directory / "fat-extract.log").read_text(encoding="utf-8"),
                "[stdout]\nmcopy did not start\n[stderr]\nAccess is denied.\nError code: Wsl/E_ACCESSDENIED\n",
            )
            self.assertFalse((directory / "serial.log").exists())

    def test_rejects_invalid_translated_path_even_on_exit_zero(self) -> None:
        for invalid in (b"", b"C:\\lab results\n", b"/mnt/c/tmp\nsecond line\n", b"/mnt/c/tmp\x00\n"):
            with self.subTest(invalid=invalid), tempfile.TemporaryDirectory() as temp:
                directory = Path(temp)
                with patch.object(ifs_lab.subprocess, "run", return_value=command_result(0, invalid)) as runner:
                    with self.assertRaisesRegex(ifs_lab.WslError, "invalid_wsl_path"):
                        ifs_lab.qemu_checks(directory, ["wsl.exe"], None, 25)
                runner.assert_called_once()
                self.assertIn("[stdout]", (directory / "wsl-path.log").read_text(encoding="utf-8"))

    def test_accepts_a_mount_path_that_contains_the_name_of_a_wsl_error(self) -> None:
        mounted = "/mnt/c/Wsl/E_ACCESSDENIED/lab results\n"
        with tempfile.TemporaryDirectory() as temp:
            directory = Path(temp)
            response = command_result(0, mounted.encode("utf-8"))
            with patch.object(ifs_lab.subprocess, "run", return_value=response):
                output = ifs_lab.run_wsl(["wsl.exe"], directory, directory / "wsl-path.log")
            self.assertEqual(output.stdout, mounted)

    def test_wsl_diagnostic_overrides_an_allowed_guest_exit(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            directory = Path(temp)
            log = directory / "serial.log"
            response = command_result(124, DENIED.encode("utf-16-le"))
            with patch.object(ifs_lab.subprocess, "run", return_value=response):
                with self.assertRaisesRegex(ifs_lab.WslError, r"Wsl/E_ACCESSDENIED"):
                    ifs_lab.run_wsl(["wsl.exe"], directory, log, allowed=(0, 124))
            self.assertIn("Wsl/E_ACCESSDENIED", log.read_text(encoding="utf-8"))

    def test_timeout_preserves_partial_wsl_streams(self) -> None:
        failure = subprocess.TimeoutExpired(["wsl.exe"], 2, b"Partial output\n", b"Pending diagnostic\n")
        with tempfile.TemporaryDirectory() as temp:
            directory = Path(temp)
            log = directory / "serial.log"
            with patch.object(ifs_lab.subprocess, "run", side_effect=failure):
                with self.assertRaisesRegex(ifs_lab.WslError, "wsl_timeout") as caught:
                    ifs_lab.run_wsl(["wsl.exe"], directory, log, timeout=2)
            self.assertIsNone(caught.exception.returncode)
            self.assertEqual(log.read_text(encoding="utf-8"), "[stdout]\nPartial output\n[stderr]\nPending diagnostic\n")


if __name__ == "__main__":
    unittest.main()

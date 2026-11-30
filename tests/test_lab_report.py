import contextlib
import io
import json
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from evaluation import ifs_lab
from evaluation.lab_report import render_lab_report


class LabReportTests(unittest.TestCase):
    def test_host_only_finishes_without_a_wsl_lookup(self):
        def find_tool(name):
            if name == "wsl.exe":
                raise AssertionError("host-only scope does not use WSL")
            return name

        with tempfile.TemporaryDirectory() as temporary:
            output = Path(temporary, "lab result")
            stdout = io.StringIO()
            with (
                patch.object(ifs_lab, "os", SimpleNamespace(name="nt")),
                patch.object(ifs_lab.sys, "argv", ["ifs_lab", "--host-only", "--output", str(output)]),
                patch.object(ifs_lab.shutil, "which", side_effect=find_tool),
                patch.object(ifs_lab, "host_checks", return_value={"stale": "a", "expected": "b"}),
                patch.object(ifs_lab, "uefi_checks") as uefi,
                patch.object(ifs_lab, "startup_controls") as startup,
                patch.object(ifs_lab, "replay_uefi_guests") as guests,
                contextlib.redirect_stdout(stdout),
            ):
                self.assertEqual(ifs_lab.main(), 0)
            uefi.assert_called_once()
            startup.assert_called_once()
            guests.assert_not_called()
            summary = json.loads((output / "summary.json").read_text(encoding="utf-8"))
            self.assertEqual((summary["status"], summary["scope"]), ("passed", "host_only"))
            report = (output / "summary.html").read_text(encoding="utf-8")
            self.assertIn("Host checks passed", report)
            self.assertIn("Guest replay skipped in host-only mode.", report)
            self.assertNotIn("Host and guest checks passed", report)
            self.assertIn("Guest replay was skipped.", stdout.getvalue())

    def test_diagnostic_page_links_only_local_artifacts_and_escapes_error_text(self):
        summary = {
            "status": "failed", "scope": "host_and_guest", "error": "WSL <access> & denied",
            "diagnostic": {"code": "Wsl/E_ACCESSDENIED", "log": "uefi/stale/a log.txt"},
        }
        report = render_lab_report(summary)
        self.assertIn("Lab checks incomplete", report)
        self.assertIn("WSL &lt;access&gt; &amp; denied", report)
        self.assertIn('href="uefi/stale/a%20log.txt"', report)
        self.assertNotIn("Host and guest checks passed", report)
        summary["diagnostic"]["log"] = "../private.txt"
        self.assertNotIn("../private.txt", render_lab_report(summary))

import contextlib
import io
import json
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from qnx_guard.cli import main
from qnx_guard.model import Finding, ScanResult
from qnx_guard.reports import render_sarif, render_text


class OutputSafetyTests(unittest.TestCase):
    def test_cli_root_attachment_severity_uses_broadest_scope_in_each_order(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            source = Path(temp_dir) / "review.policy"
            for other_path, severity, expected_status in (
                ("/...", "high", 1),
                ('mount+:"/..."', "high", 1),
                ("*/...", "high", 1),
                ("socket:/...", "medium", 0),
            ):
                for paths in (("mount:/...", other_path), (other_path, "mount:/...")):
                    with self.subTest(paths=paths):
                        source.write_text(
                            "allow_attach random_t { " + " ".join(paths) + " };\n",
                            encoding="utf-8",
                        )
                        with contextlib.redirect_stdout(io.StringIO()) as stdout:
                            status = main(["--policy", str(source), "--format", "json"])
                        self.assertEqual(expected_status, status)
                        findings = json.loads(stdout.getvalue())["findings"]
                        root, = [finding for finding in findings
                                 if finding["rule_id"] == "QNX-POL-ATTACH-ROOT-RECURSIVE"]
                        self.assertEqual(severity, root["severity"])

    def test_cli_withholds_permission_findings_for_malformed_or_quoted_substrings(self):
        policy = (
            "type random_t;\n"
            "allow_attach random_t /... };\n"
            "allow_link random_t /usr/lib/ldqnx-64.so.2 invalid_suffix;\n"
            'allow_attach random_t "/dev/I use /... for tests";\n'
            'allow_link random_t "/dev/I use /usr/lib/ldqnx-64.so.2 in logs";\n'
        )
        with tempfile.TemporaryDirectory() as temp_dir:
            source = Path(temp_dir) / "review.policy"
            source.write_text(policy, encoding="utf-8")
            with contextlib.redirect_stdout(io.StringIO()) as stdout:
                status = main(["--policy", str(source), "--format", "sarif"])

        self.assertEqual(0, status)
        self.assertEqual([], json.loads(stdout.getvalue())["runs"][0]["results"])

    def test_report_output_cannot_overwrite_a_scan_input(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            source = Path(temp_dir) / "risk.txt"
            original = b"# Original input\n"
            source.write_bytes(original)
            for flag in ("--buildfile", "--policy", "--mkqnximage-command-file"):
                with self.subTest(flag=flag), contextlib.redirect_stderr(io.StringIO()) as stderr:
                    self.assertEqual(main([flag, str(source), "--out", str(source)]), 2)
                    self.assertIn("would overwrite an input file", stderr.getvalue())
                    self.assertEqual(source.read_bytes(), original)

    def test_output_hard_link_to_input_is_also_rejected(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            source = Path(temp_dir) / "source.policy"
            alias = Path(temp_dir) / "report.txt"
            original = b"type example_t;\n"
            source.write_bytes(original)
            try:
                os.link(source, alias)
            except OSError as error:
                self.skipTest(f"Hard links are unavailable: {error}")
            with contextlib.redirect_stderr(io.StringIO()):
                self.assertEqual(main(["--policy", str(source), "--out", str(alias)]), 2)
            self.assertEqual(source.read_bytes(), original)

    def test_report_cannot_overwrite_compiler_discovered_on_path(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            policy = Path(temp_dir) / "accepted.py"
            policy.write_text("pass\n", encoding="utf-8")
            compiler = Path(sys.executable)
            before = (compiler.stat().st_size, compiler.read_bytes()[:64])
            with patch("qnx_guard.sdk.shutil.which", return_value=str(compiler)):
                with contextlib.redirect_stderr(io.StringIO()) as stderr:
                    status = main(["--policy", str(policy), "--verify-policy",
                                   "--out", str(compiler), "--fail-on", "none"])
            self.assertEqual(status, 2)
            self.assertIn("would overwrite an input file", stderr.getvalue())
            self.assertEqual((compiler.stat().st_size, compiler.read_bytes()[:64]), before)

    def test_json_includes_source_only_on_request(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            policy_path = Path(temp_dir) / "image.policy"
            source = "# private build notes\nallow_attach service_t /...;\n"
            policy_path.write_text(source, encoding="utf-8")
            args = ["--format", "json", "--policy", str(policy_path), "--fail-on", "none"]
            for include_source in (False, True):
                with self.subTest(include_source=include_source):
                    stdout = io.StringIO()
                    with contextlib.redirect_stdout(stdout):
                        extra = ["--include-source"] if include_source else []
                        self.assertEqual(main(args + extra), 0)
                    report = json.loads(stdout.getvalue())
                    self.assertEqual(report["inputs"][0].get("text"), source if include_source else None)
                    self.assertIn("allow_attach", report["findings"][0]["evidence"])

    def test_json_is_valid_with_ascii_output_and_astral_characters(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            policy_path = Path(temp_dir) / "image.policy"
            source = "# QNX \U0001f680\n"
            policy_path.write_text(source, encoding="utf-8")
            with io.TextIOWrapper(io.BytesIO(), encoding="ascii") as stdout:
                with contextlib.redirect_stdout(stdout):
                    self.assertEqual(main([
                        "--format", "json", "--include-source", "--policy", str(policy_path),
                    ]), 0)
                stdout.flush()
                output = stdout.buffer.getvalue().decode("ascii")
            self.assertEqual(json.loads(output)["inputs"][0]["text"], source)

    def test_text_report_escapes_terminal_control_and_direction_characters(self):
        finding = _finding("startup\x1b[31m.ifs", "on -T serv\u202eice")
        result = ScanResult(findings=[finding], scope_notes=["line\rforged"])
        report = render_text(result)
        self.assertIn(r"startup\x1b[31m.ifs", report)
        self.assertIn(r"serv\u202eice", report)
        self.assertIn(r"line\rforged", report)
        self.assertNotIn("\x1b", report)
        self.assertNotIn("\u202e", report)
        self.assertNotIn("\r", report)

    def test_sarif_produces_absolute_and_relative_artifact_uris(self):
        paths = [r"C:\QNX build\review #1.ifs", "/tmp/qnx build/ifs.build", r"fixtures\review.build", "<command>"]
        result = ScanResult(findings=[_finding(path) for path in paths])
        sarif = json.loads(render_sarif(result))
        findings = sarif["runs"][0]["results"]
        uris = [item["locations"][0]["physicalLocation"]["artifactLocation"]["uri"] for item in findings]
        self.assertEqual(uris, [
            "file:///C:/QNX%20build/review%20%231.ifs",
            "file:///tmp/qnx%20build/ifs.build",
            "fixtures/review.build",
            "%3Ccommand%3E",
        ])


def _finding(file, evidence="source evidence"):
    return Finding("TEST-RULE", "high", file, 1, evidence, "Finding", "Action", "https://qnx.com/")

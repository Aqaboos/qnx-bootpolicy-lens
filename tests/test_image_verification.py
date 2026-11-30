import contextlib
import hashlib
import io
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from qnx_guard.cli import main
from qnx_guard.sdk import verify_image


class ImageVerificationTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory(prefix="QNX image review ")
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name).resolve()
        self.image = self.root / "release image.ifs"
        self.image.write_bytes(b"test image fixture")
        self.policies = [self.root / "first policy.txt", self.root / "-o second policy.txt"]
        self.policies[0].write_text("type logger_t;\n", encoding="utf-8")
        self.policies[1].write_text("allow_attach logger_t /dev/log;\n", encoding="utf-8")
        suffix = ".exe" if sys.platform == "win32" else ""
        self.compiler = self.root / f"secpolcompile{suffix}"
        self.dumpifs = self.root / f"dumpifs{suffix}"
        self.compiler.write_bytes(b"test compiler")
        self.dumpifs.write_bytes(b"test extractor")
        self.expected = b"compiled test policy"
        self.embedded = self.expected
        self.extraction_path = Path("proc/boot/secpol.bin")
        self.extract_directory = False
        self.compiler_code = 0
        self.dumpifs_code = 0
        self.private_paths = []

    def run_sdk_tool(self, arguments, **kwargs):
        executable, *options = [str(argument) for argument in arguments]
        self.assertFalse(kwargs.get("shell", False))
        if Path(executable) == self.compiler:
            flag, output_path, *policies = options
            self.assertEqual(flag, "-o")
            self.assertEqual(policies, [str(source) for source in self.policies])
            output_path = Path(output_path)
            self.assertTrue(output_path.is_absolute())
            self.private_paths.append(output_path)
            if self.compiler_code == 0 and self.expected is not None:
                output_path.write_bytes(self.expected)
            return subprocess.CompletedProcess(arguments, self.compiler_code)

        self.assertEqual(Path(executable), self.dumpifs)
        directory_flag, directory, *remaining = options
        self.assertEqual(directory_flag, "-d")
        self.assertEqual(remaining, ["-f", "/proc/boot/secpol.bin", str(self.image)])
        directory = Path(directory)
        self.assertTrue(directory.is_absolute())
        self.private_paths.append(directory)
        if self.dumpifs_code == 0 and self.embedded is not None:
            output_path = directory / self.extraction_path
            if self.extract_directory:
                output_path.mkdir(parents=True)
            else:
                output_path.parent.mkdir(parents=True)
                output_path.write_bytes(self.embedded)
        return subprocess.CompletedProcess(arguments, self.dumpifs_code)

    def verify(self):
        with patch("qnx_guard.sdk.subprocess.run", side_effect=self.run_sdk_tool) as commands:
            result = verify_image(self.image, self.policies, compiler=self.compiler, dumpifs=self.dumpifs)
        self.assertTrue(all(not path.exists() for path in self.private_paths))
        return result, commands.call_count

    def run_cli(self, *args):
        stdout = io.StringIO()
        stderr = io.StringIO()
        with (
            patch("qnx_guard.sdk.subprocess.run", side_effect=self.run_sdk_tool),
            contextlib.redirect_stdout(stdout),
            contextlib.redirect_stderr(stderr),
        ):
            code = main([
                "--image", str(self.image),
                "--policy", str(self.policies[0]), "--policy", str(self.policies[1]),
                "--secpolcompile-exe", str(self.compiler), "--dumpifs-exe", str(self.dumpifs),
                *args,
            ])
        return code, stdout.getvalue(), stderr.getvalue()

    def run_binary_cli(self, binary, *args):
        stdout = io.StringIO()
        stderr = io.StringIO()
        with (
            patch("qnx_guard.cli.discover_compiler", side_effect=AssertionError("unexpected compiler lookup")),
            patch("qnx_guard.sdk.subprocess.run", side_effect=self.run_sdk_tool) as commands,
            contextlib.redirect_stdout(stdout),
            contextlib.redirect_stderr(stderr),
        ):
            code = main([
                "--image", str(self.image), "--expected-policy-bin", str(binary),
                "--dumpifs-exe", str(self.dumpifs), *args,
            ])
        return code, stdout.getvalue(), stderr.getvalue(), commands.call_count

    def test_compares_exact_policy_content_in_an_isolated_directory(self):
        result, commands = self.verify()
        expected_digest = hashlib.sha256(self.expected).hexdigest()
        self.assertEqual(commands, 2)
        self.assertEqual(result.status, "matched")
        self.assertEqual(result.expected_origin, "compiled_source")
        self.assertEqual(result.expected_sha256, expected_digest)
        self.assertEqual(result.embedded_sha256, expected_digest)

        self.embedded = b"previous test policy"
        result, commands = self.verify()
        self.assertEqual(commands, 2)
        self.assertEqual(result.status, "mismatch")
        self.assertEqual(result.expected_sha256, expected_digest)
        self.assertEqual(result.embedded_sha256, hashlib.sha256(self.embedded).hexdigest())

    def test_missing_policy_ignores_the_same_basename_in_another_image_directory(self):
        self.extraction_path = Path("etc/secpol.bin")
        result, commands = self.verify()
        self.assertEqual(commands, 2)
        self.assertEqual(result.status, "missing")
        self.assertEqual(result.expected_sha256, hashlib.sha256(self.expected).hexdigest())
        self.assertIsNone(result.embedded_sha256)

    def test_failed_compilation_short_circuits_image_inspection(self):
        for code, status in ((1, "policy_rejected"), (129, "license_error")):
            with self.subTest(code=code):
                self.compiler_code = code
                result, commands = self.verify()
                self.assertEqual(commands, 1)
                self.assertEqual((result.status, result.tool, result.returncode), (status, "secpolcompile", code))
                self.assertIsNone(result.expected_sha256)
                self.assertIsNone(result.embedded_sha256)

    def test_directory_at_the_policy_path_is_not_a_verified_file(self):
        self.extract_directory = True
        result, commands = self.verify()
        self.assertEqual(commands, 2)
        self.assertEqual(result.status, "execution_error")
        self.assertIsNone(result.embedded_sha256)

    def test_dumpifs_failure_is_distinct_from_a_missing_entry(self):
        for code in (1, 132):
            with self.subTest(code=code):
                self.dumpifs_code = code
                result, commands = self.verify()
                self.assertEqual(commands, 2)
                self.assertEqual((result.status, result.tool, result.returncode), ("execution_error", "dumpifs", code))
                self.assertIsNone(result.embedded_sha256)

    def test_does_not_treat_compiler_success_without_output_as_a_match(self):
        self.expected = None
        result, commands = self.verify()
        self.assertEqual(commands, 1)
        self.assertEqual(result.status, "execution_error")
        self.assertIsNone(result.expected_sha256)

    def test_unavailable_tool_and_timeout(self):
        with patch("qnx_guard.sdk.shutil.which", return_value=None):
            result = verify_image(self.image, self.policies)
        self.assertEqual(result.status, "unavailable")

        def timed_out(arguments, **kwargs):
            if Path(arguments[0]) == self.dumpifs:
                raise subprocess.TimeoutExpired(arguments, kwargs["timeout"])
            return self.run_sdk_tool(arguments, **kwargs)

        with patch("qnx_guard.sdk.subprocess.run", side_effect=timed_out):
            result = verify_image(
                self.image, self.policies, compiler=self.compiler, dumpifs=self.dumpifs, timeout_seconds=0.1,
            )
        self.assertEqual((result.status, result.tool), ("timeout", "dumpifs"))
        self.assertTrue(all(not path.exists() for path in self.private_paths))

    def test_cli_reports_the_verification_in_all_supported_formats(self):
        expected_digest = hashlib.sha256(self.expected).hexdigest()
        for output_format in ("text", "html", "json", "sarif"):
            with self.subTest(output_format=output_format):
                code, output, errors = self.run_cli("--format", output_format)
                self.assertEqual((code, errors), (0, ""))
                if output_format == "json":
                    evidence = json.loads(output)["image_verification"]
                elif output_format == "sarif":
                    evidence = json.loads(output)["runs"][0]["properties"]["imageVerification"]
                else:
                    self.assertIn("QNX IFS policy verification", output)
                    self.assertIn("matched", output)
                    self.assertIn(expected_digest, output)
                    continue
                self.assertEqual(evidence["status"], "matched")
                self.assertEqual(evidence["expected_sha256"], expected_digest)
                self.assertEqual(evidence["embedded_sha256"], expected_digest)

    def test_cli_distinguishes_validation_failure_from_sdk_failure(self):
        for embedded, compiler_code, dumpifs_code, exit_code, status in (
            (b"different", 0, 0, 1, "mismatch"),
            (None, 0, 0, 1, "missing"),
            (None, 1, 0, 1, "policy_rejected"),
            (None, 129, 0, 2, "license_error"),
            (None, 0, 1, 2, "execution_error"),
        ):
            with self.subTest(status=status):
                self.embedded = embedded
                self.compiler_code = compiler_code
                self.dumpifs_code = dumpifs_code
                code, output, _ = self.run_cli("--format", "json", "--fail-on", "none")
                self.assertEqual(code, exit_code)
                self.assertEqual(json.loads(output)["image_verification"]["status"], status)

    def test_matched_binary_does_not_clear_the_static_finding_gate(self):
        self.policies[1].write_text("allow_attach logger_t /...;\n", encoding="utf-8")
        code, output, _ = self.run_cli("--format", "json")
        report = json.loads(output)
        self.assertEqual(code, 1)
        self.assertEqual(report["image_verification"]["status"], "matched")
        self.assertEqual(report["findings"][0]["rule_id"], "QNX-POL-ATTACH-ROOT-RECURSIVE")

    def test_approved_binary_checks_exact_bytes_without_source_or_compiler(self):
        approved = self.root / "approved policy.bin"
        approved.write_bytes(self.expected)
        for embedded, expected_code, expected_status in (
            (self.expected, 0, "matched"), (b"stale policy", 1, "mismatch"), (None, 1, "missing"),
        ):
            with self.subTest(status=expected_status):
                self.embedded = embedded
                code, output, errors, commands = self.run_binary_cli(approved, "--format", "json")
                self.assertEqual((code, errors, commands), (expected_code, "", 1))
                document = json.loads(output)
                proof = document["image_verification"]
                self.assertEqual(document["inputs"], [])
                self.assertEqual(proof["status"], expected_status)
                self.assertEqual(proof["expected_origin"], "approved_binary")
                self.assertEqual(proof["expected_artifact"], str(approved))
                self.assertEqual(proof["expected_sha256"], hashlib.sha256(self.expected).hexdigest())

    def test_approved_binary_and_static_policy_inputs_are_checked_independently(self):
        approved = self.root / "approved.bin"
        approved.write_bytes(self.expected)
        self.policies[0].write_text("allow_attach logger_t /...;\n", encoding="utf-8")
        code, output, errors, commands = self.run_binary_cli(
            approved, "--policy", str(self.policies[0]), "--format", "json",
        )
        self.assertEqual((code, errors, commands), (1, "", 1))
        document = json.loads(output)
        self.assertEqual(document["image_verification"]["status"], "matched")
        self.assertEqual(document["findings"][0]["rule_id"], "QNX-POL-ATTACH-ROOT-RECURSIVE")

    def test_empty_approved_binary_rejected_and_protected_from_output_clobbering(self):
        approved = self.root / "approved.bin"
        approved.write_bytes(b"")
        code, output, _, commands = self.run_binary_cli(approved, "--format", "json")
        self.assertEqual((code, commands), (2, 0))
        self.assertEqual(json.loads(output)["image_verification"]["status"], "execution_error")
        code, _, errors, commands = self.run_binary_cli(approved, "--out", str(approved))
        self.assertEqual((code, commands), (2, 0))
        self.assertIn("would overwrite an input file", errors)
        self.assertEqual(approved.read_bytes(), b"")

    def test_report_cannot_overwrite_the_image_or_the_extractor(self):
        for path in (self.image, self.dumpifs):
            with self.subTest(path=path):
                original = path.read_bytes()
                code, _, errors = self.run_cli("--out", str(path))
                self.assertEqual(code, 2)
                self.assertIn("would overwrite an input file", errors)
                self.assertEqual(path.read_bytes(), original)

    def test_required_arguments_are_checked(self):
        for arguments in (
            ["--image", str(self.image)],
            ["--policy", str(self.policies[0]), "--dumpifs-exe", str(self.dumpifs)],
            ["--expected-policy-bin", str(self.policies[0])],
            ["--image", str(self.image), "--expected-policy-bin", str(self.policies[0]),
             "--secpolcompile-exe", str(self.compiler)],
        ):
            with self.subTest(arguments=arguments), contextlib.redirect_stderr(io.StringIO()):
                with self.assertRaises(SystemExit) as failure:
                    main(arguments)
                self.assertEqual(failure.exception.code, 2)

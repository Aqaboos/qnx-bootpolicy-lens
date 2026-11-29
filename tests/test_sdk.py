import contextlib
import io
import json
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from qnx_guard.cli import main
from qnx_guard.sdk import verify_policy


class PolicyVerificationTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        self.compiler = Path(sys.executable)
        self.script = self.root / "fake compiler.py"

    def test_invokes_compiler_with_absolute_policy_paths_in_order_and_no_output_option(self):
        first = self.root / "-o first.policy"
        second = self.root / "second fragment.policy"
        first.write_text("first", encoding="utf-8")
        second.write_text("second", encoding="utf-8")
        self.script.write_text(
            "import sys\n"
            "from pathlib import Path\n"
            f"expected = {[str(first), str(second)]!r}\n"
            "assert sys.argv[1:] == expected\n"
            "assert [Path(arg).read_text() for arg in sys.argv[1:]] == ['first', 'second']\n"
            "print('private compiler output')\n",
            encoding="utf-8",
        )

        result = verify_policy([self.script, first, second], executable=self.compiler)

        self.assertEqual((result.status, result.returncode), ("accepted", 0))
        self.assertIsNone(result.diagnostics)

    def test_rejection_and_license_failures_are_distinct(self):
        self.script.write_text(
            "import sys\nfrom pathlib import Path\nsys.exit(int(Path(sys.argv[1]).name))\n",
            encoding="utf-8",
        )
        for code, expected in [(1, "rejected"), *[(code, "license_error") for code in range(129, 134)]]:
            with self.subTest(code=code):
                result = verify_policy([self.script, self.root / str(code)], executable=self.compiler)
                self.assertEqual((result.status, result.returncode), (expected, code))

    def test_unavailable_and_timeout(self):
        with patch("qnx_guard.sdk.shutil.which", return_value=None):
            self.assertEqual(verify_policy([self.script]).status, "unavailable")
        self.assertEqual(verify_policy([self.script], executable=self.root / "missing.exe").status, "unavailable")
        self.script.write_text("import time\ntime.sleep(10)\n", encoding="utf-8")
        self.assertEqual(
            verify_policy([self.script], executable=self.compiler, timeout_seconds=0.1).status, "timeout"
        )

    def test_cli_reports_verification_in_each_format_without_compiler_output(self):
        self.script.write_text("print('<script>private compiler output</script>')\n", encoding="utf-8")
        for output_format in ("text", "html", "json", "sarif"):
            with self.subTest(output_format=output_format):
                status, output = self.run_cli("--format", output_format, "--verify-policy",
                                              "--secpolcompile-exe", str(self.compiler))
                self.assertEqual(status, 0)
                if output_format == "json":
                    self.assertEqual(json.loads(output)["policy_verification"]["status"], "accepted")
                elif output_format == "sarif":
                    verification = json.loads(output)["runs"][0]["properties"]["policyVerification"]
                    self.assertEqual(verification["status"], "accepted")
                else:
                    self.assertIn("QNX policy verification", output)
                    self.assertIn("accepted", output)
                self.assertNotIn("private compiler output", output)

    def test_cli_exit_codes_for_rejected_and_unavailable_verification(self):
        self.script.write_text("raise SystemExit(1)\n", encoding="utf-8")
        for compiler, code, expected in [(self.compiler, 1, "rejected"),
                                         (self.root / "missing.exe", 2, "unavailable")]:
            with self.subTest(expected=expected):
                status, output = self.run_cli("--verify-policy", "--secpolcompile-exe", str(compiler))
                self.assertEqual(status, code)
                self.assertIn(expected, output)

    def test_cli_verification_is_opt_in_and_requires_policy_input(self):
        self.script.write_text("raise SystemExit(1)\n", encoding="utf-8")
        status, output = self.run_cli("--format", "json")
        self.assertEqual(status, 0)
        self.assertNotIn("policy_verification", json.loads(output))
        with contextlib.redirect_stderr(io.StringIO()) as stderr:
            with self.assertRaises(SystemExit) as failure:
                main(["--verify-policy"])
        self.assertEqual(failure.exception.code, 2)
        self.assertIn("--verify-policy requires at least one --policy", stderr.getvalue())

    def run_cli(self, *args):
        stdout = io.StringIO()
        with contextlib.redirect_stdout(stdout):
            status = main(["--policy", str(self.script), "--fail-on", "none", *args])
        return status, stdout.getvalue()

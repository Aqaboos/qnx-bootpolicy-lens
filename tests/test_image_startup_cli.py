import contextlib
import io
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from qnx_guard.cli import main
from qnx_guard.image_startup import ImageStartupInspection, StartupEvidence
from qnx_guard.sdk import ImageVerification


class StartupCliTests(unittest.TestCase):
    def test_startup_only_uses_dumpifs_and_reports_observed_order_in_usable_formats(self):
        row = StartupEvidence(7, "typed_launch", "on -T dev_t '<unsafe&>'", "Explicit type")
        inspection = ImageStartupInspection(
            "verified", "release.ifs", "Gate satisfied.", script_path="/proc/boot/.script",
            script_inode=19, command_count=8, evidence=(row,), evidence_count=1,
        )
        for report_format in ("json", "html", "sarif", "text"):
            with self.subTest(format=report_format):
                output = io.StringIO()
                with (
                    patch("qnx_guard.cli.discover_compiler", side_effect=AssertionError("compiler is not needed")),
                    patch("qnx_guard.cli.verify_image", side_effect=AssertionError("no policy comparison requested")),
                    patch("qnx_guard.cli.inspect_image_startup", return_value=inspection) as inspect,
                    contextlib.redirect_stdout(output),
                ):
                    code = main(["--image", "release.ifs", "--check-image-startup",
                                 "--dumpifs-exe", "dumpifs", "--format", report_format])
                inspect.assert_called_once_with(Path("release.ifs"), dumpifs=Path("dumpifs"))
                self.assertEqual(code, 0)
                document = output.getvalue()
                if report_format == "json":
                    result = json.loads(document)
                    self.assertEqual(result["image_startup"]["evidence"][0]["ordinal"], 7)
                    self.assertEqual(result["image_startup"]["script_inode"], 19)
                    self.assertNotIn("image_verification", result)
                elif report_format == "sarif":
                    properties = json.loads(document)["runs"][0]["properties"]
                    self.assertEqual(properties["imageStartup"]["status"], "verified")
                elif report_format == "html":
                    self.assertIn("&lt;unsafe&amp;&gt;", document)
                    self.assertNotIn("<unsafe&>", document)
                else:
                    self.assertIn("QNX IFS startup order [verified]", document)

    def test_combined_gate_requires_both_requested_checks(self):
        for image_status, order_status, wanted in (
            ("matched", "verified", 0),
            ("matched", "violation", 1),
            ("mismatch", "verified", 1),
            ("mismatch", "ambiguous", 2),
            ("execution_error", "violation", 2),
        ):
            with self.subTest(image_status=image_status, order_status=order_status):
                output = io.StringIO()
                image_result = ImageVerification(image_status, "release.ifs", "Policy result.")
                startup_result = ImageStartupInspection(order_status, "release.ifs", "Order result.")
                with (
                    patch("qnx_guard.cli.verify_image", return_value=image_result),
                    patch("qnx_guard.cli.inspect_image_startup", return_value=startup_result),
                    contextlib.redirect_stdout(output),
                ):
                    code = main(["--image", "release.ifs", "--expected-policy-bin", "approved.bin",
                                 "--check-image-startup", "--fail-on", "none", "--format", "json"])
                self.assertEqual(code, wanted)
                document = json.loads(output.getvalue())
                self.assertEqual(document["image_verification"]["status"], image_status)
                self.assertEqual(document["image_startup"]["status"], order_status)

    def test_startup_only_protects_image_from_report_overwrite(self):
        with tempfile.TemporaryDirectory() as temporary:
            image = Path(temporary) / "release.ifs"
            image.write_bytes(b"image")
            with (
                patch("qnx_guard.cli.inspect_image_startup", side_effect=AssertionError("alias must fail first")),
                contextlib.redirect_stderr(io.StringIO()),
            ):
                self.assertEqual(main(["--image", str(image), "--check-image-startup", "--out", str(image)]), 2)
            self.assertEqual(image.read_bytes(), b"image")

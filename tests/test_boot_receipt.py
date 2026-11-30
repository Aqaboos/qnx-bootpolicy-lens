import contextlib
import io
import json
from pathlib import Path
import tempfile
import unittest

from qnx_guard.cli import main
from qnx_guard.sdk import IMAGE_POLICY_PATH


APPROVED_SHA = "a" * 64
STALE_SHA = "b" * 64
IMAGE_SHA = "c" * 64
POLICY_ID = "800006a5"


class BootReceiptTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory(prefix="bootpolicy receipt ")
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        self.report = self.root / "release report.json"
        self.serial = self.root / "serial log.txt"
        target = {
            "name": "Board A", "status": "passed", "exit_code": 0,
            "image_sha256": IMAGE_SHA,
            "approved_reference": {
                "status": "matched", "expected_sha256": APPROVED_SHA, "observed_sha256": APPROVED_SHA,
            },
            "image_verification": {
                "status": "matched", "policy_path": IMAGE_POLICY_PATH, "expected_origin": "approved_binary",
                "expected_sha256": APPROVED_SHA, "embedded_sha256": APPROVED_SHA,
            },
        }
        self.data = {"version": 1, "status": "passed", "exit_code": 0, "targets": [target]}
        self.save_report()

    def save_report(self):
        self.report.write_text(json.dumps(self.data), encoding="utf-8")

    def record(self, digest=APPROVED_SHA, policy_id=POLICY_ID):
        self.serial.write_bytes(
            ("QNX test boot\r\n\x11"
             f"BOOT_POLICY_V1 sha256={digest} policy_id={policy_id}\r\n"
             "QNX test boot complete\r\n").encode("ascii")
        )

    def run_gate(self, *extra, policy_id=POLICY_ID):
        output, errors = io.StringIO(), io.StringIO()
        pin = ["--policy-id", policy_id.upper()] if policy_id is not None else []
        with contextlib.redirect_stdout(output), contextlib.redirect_stderr(errors):
            code = main([
                "verify-boot", str(self.report), "--target", "board a", "--serial", str(self.serial),
                *pin, "--format", "json", *extra,
            ])
        return code, output.getvalue(), errors.getvalue()

    def test_agreement_ties_receipt_to_approved_policy_and_checked_image(self):
        self.record()
        code, output, errors = self.run_gate()
        self.assertEqual((code, errors), (0, ""))
        result = json.loads(output)
        self.assertEqual(result["release_image_sha256"], IMAGE_SHA)
        self.assertEqual(result["checks"], {"policy_file": "matched", "active_policy_id": "matched"})
        self.assertTrue(result["observed_immutable"])

    def test_same_immutable_id_cannot_approve_stale_policy_bytes(self):
        self.record(digest=STALE_SHA)
        code, output, errors = self.run_gate()
        self.assertEqual((code, errors), (1, ""))
        self.assertEqual(json.loads(output)["checks"], {"policy_file": "mismatch", "active_policy_id": "matched"})

    def test_matching_file_is_insufficient_when_another_or_mutable_id_is_active(self):
        for candidate in ("800006a6", "000006a5", "00000000"):
            with self.subTest(candidate=candidate):
                self.record(policy_id=candidate)
                code, output, _ = self.run_gate()
                self.assertEqual(code, 1)
                result = json.loads(output)
                self.assertEqual(result["checks"], {"policy_file": "matched", "active_policy_id": "mismatch"})
                self.assertEqual(result["observed_immutable"], candidate.startswith("8"))

    def test_missing_ambiguous_or_malformed_records_do_not_produce_a_decision(self):
        self.record()
        canonical = self.serial.read_bytes()
        for data in (b"no receipt\n", canonical + canonical, canonical.replace(b"policy_id", b"policy")):
            with self.subTest(data=data[:40]):
                self.serial.write_bytes(data)
                code, output, errors = self.run_gate()
                self.assertEqual((code, output), (2, ""))
                self.assertIn("exactly one complete", errors)

    def test_incomplete_release_cannot_supply_approval(self):
        self.record()
        self.data["status"] = "incomplete"
        self.data["exit_code"] = 2
        self.save_report()
        code, output, errors = self.run_gate()
        self.assertEqual((code, output), (2, ""))
        self.assertIn("passing release gate report", errors)

    def test_approved_id_can_be_inherited_and_cannot_be_overridden(self):
        self.record()
        code, _, errors = self.run_gate(policy_id=None)
        self.assertEqual(code, 2)
        self.assertIn("Pin an expected_policy_id", errors)
        self.data["targets"][0]["expected_policy_id"] = POLICY_ID
        self.save_report()
        code, output, errors = self.run_gate(policy_id=None)
        self.assertEqual((code, errors), (0, ""))
        self.assertEqual(json.loads(output)["expected_active_policy_id"], POLICY_ID)
        code, _, errors = self.run_gate(policy_id="800006a6")
        self.assertEqual(code, 2)
        self.assertIn("differs from the approved ID", errors)

    def test_protects_release_report_and_serial_evidence(self):
        self.record()
        for path in (self.report, self.serial):
            original = path.read_bytes()
            code, output, errors = self.run_gate("--out", str(path))
            self.assertEqual((code, output), (2, ""))
            self.assertIn("overwrite an input file", errors)
            self.assertEqual(path.read_bytes(), original)

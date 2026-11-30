"""Release manifest schema, per-artifact checks and CI exit codes."""

import contextlib
import hashlib
import io
import json
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from qnx_guard.image_startup import ImageStartupInspection
from qnx_guard.release_gate import release_main
from qnx_guard.sdk import ImageVerification


class ReleaseGateTests(unittest.TestCase):
    def setUp(self):
        location = tempfile.TemporaryDirectory(prefix="BootPolicy release tests ")
        self.addCleanup(location.cleanup)
        self.root = Path(location.name).resolve()
        self.manifest = self.root / "release manifest.json"
        self.reference = self.root / "QA team's approved.bin"
        self.reference.write_bytes(b"compiled QNX policy bytes")
        self.reference_sha = hashlib.sha256(self.reference.read_bytes()).hexdigest()
        self.image = self.root / "-board alpha.ifs"
        self.image.write_bytes(b"boot image")
        self.image_sha = hashlib.sha256(self.image.read_bytes()).hexdigest()
        suffix = ".exe" if sys.platform == "win32" else ""
        self.dumpifs = self.root / f"SDK tools dumpifs{suffix}"
        self.dumpifs.write_bytes(b"SDK executable")

    def target(self, **fields):
        return {
            "name": "x86-64", "image": self.image.name, "approved_policy": self.reference.name,
            "approved_sha256": self.reference_sha, **fields,
        }

    def create_manifest(self, *targets, version=1):
        self.manifest.write_text(json.dumps({"version": version, "targets": list(targets)}), encoding="utf-8")

    def policy(self, image, ordered, *, expected_policy_bin, dumpifs):
        self.assertEqual((ordered, expected_policy_bin, dumpifs), ([], self.reference, self.dumpifs))
        return ImageVerification(
            "matched", str(image), "Approved bytes match.", tool="dumpifs", returncode=0,
            expected_sha256=self.reference_sha, embedded_sha256=self.reference_sha,
            expected_origin="approved_binary", expected_artifact=str(self.reference),
        )

    def startup(self, image, *, dumpifs):
        self.assertEqual(dumpifs, self.dumpifs)
        return ImageStartupInspection("verified", str(image), "Ordering is verified.", returncode=0)

    def run_release(self, *arguments, policy=None, startup=None):
        output, error = io.StringIO(), io.StringIO()
        with (
            patch("qnx_guard.release_gate.verify_image", side_effect=policy or self.policy) as policy_checks,
            patch("qnx_guard.release_gate.inspect_image_startup",
                  side_effect=startup or self.startup) as startup_checks,
            contextlib.redirect_stdout(output),
            contextlib.redirect_stderr(error),
        ):
            exit_code = release_main([str(self.manifest), "--dumpifs-exe", str(self.dumpifs),
                                      "--format", "json", *arguments])
        return exit_code, output.getvalue(), error.getvalue(), policy_checks.call_count, startup_checks.call_count

    def test_release_uses_relative_paths_and_default_startup_check(self):
        self.create_manifest(self.target(approved_sha256=self.reference_sha.upper()))
        exit_code, output, error, policy_calls, startup_calls = self.run_release()
        self.assertEqual((exit_code, error, policy_calls, startup_calls), (0, "", 1, 1))
        document = json.loads(output)
        self.assertEqual((document["status"], document["exit_code"]), ("passed", 0))
        (target,) = document["targets"]
        self.assertEqual(target["image"], str(self.image))
        self.assertEqual(target["image_sha256"], self.image_sha)
        self.assertEqual(target["image_startup"]["status"], "verified")
        self.assertEqual(target["approved_reference"]["observed_sha256"], self.reference_sha)

    def test_known_issues_do_not_prevent_other_targets_from_being_checked(self):
        second = self.root / "board beta.ifs"
        second.write_bytes(b"another image")
        self.create_manifest(
            self.target(approved_sha256="0" * 64),
            self.target(name="AArch64", image=str(second), check_startup=False),
        )
        exit_code, output, error, policy_calls, startup_calls = self.run_release()
        self.assertEqual((exit_code, error, policy_calls, startup_calls), (1, "", 1, 1))
        rejected, passed = json.loads(output)["targets"]
        self.assertEqual(rejected["approved_reference"]["status"], "mismatch")
        self.assertEqual(rejected["image_verification"]["status"], "not_run")
        self.assertEqual(rejected["image_startup"]["status"], "verified")
        self.assertEqual(rejected["image_sha256"], self.image_sha)
        self.assertEqual(passed["status"], "passed")
        self.assertIsNone(passed["image_startup"])

    def test_startup_violation_fails_a_release_even_when_the_policy_matches(self):
        self.create_manifest(self.target())

        def early_launch(image, *, dumpifs):
            return ImageStartupInspection("violation", str(image), "Launch precedes the push.", returncode=0)

        exit_code, output, error, policy_calls, startup_calls = self.run_release(startup=early_launch)
        self.assertEqual((exit_code, error, policy_calls, startup_calls), (1, "", 1, 1))
        (result,) = json.loads(output)["targets"]
        self.assertEqual(result["image_verification"]["status"], "matched")
        self.assertEqual(result["image_startup"]["status"], "violation")

    def test_incomplete_has_priority_over_observed_policy_failure(self):
        self.create_manifest(
            self.target(check_startup=False),
            self.target(name="Unavailable", image="not built.ifs"),
            self.target(name="Available", check_startup=False),
        )

        def mismatched_image(image, ordered, *, dumpifs, expected_policy_bin):
            return ImageVerification(
                "mismatch", str(image), "Different packaged bytes.", tool="dumpifs", returncode=0,
                expected_sha256=self.reference_sha, embedded_sha256="1" * 64,
            )

        exit_code, output, error, policy_calls, startup_calls = self.run_release(policy=mismatched_image)
        self.assertEqual((exit_code, error, policy_calls, startup_calls), (2, "", 2, 0))
        failed, incomplete, later = json.loads(output)["targets"]
        self.assertEqual([target["status"] for target in (failed, incomplete, later)],
                         ["failed", "incomplete", "failed"])
        self.assertNotIn("image_sha256", incomplete)

    def test_changing_artifact_withholds_comparisons_and_hash(self):
        self.create_manifest(self.target())

        def changed_image(image, *, dumpifs):
            image.write_bytes(b"replacement release image, longer than the original")
            return self.startup(image, dumpifs=dumpifs)

        exit_code, output, error, _, _ = self.run_release(startup=changed_image)
        self.assertEqual((exit_code, error), (2, ""))
        (target,) = json.loads(output)["targets"]
        self.assertNotIn("image_sha256", target)
        self.assertEqual(target["image_startup"]["status"], "unbound")
        self.assertEqual(target["image_verification"]["status"], "unbound")

    def test_changing_approved_reference_cannot_verify(self):
        self.create_manifest(self.target(check_startup=False))

        def changed_reference(image, ordered, *, dumpifs, expected_policy_bin):
            expected_policy_bin.write_bytes(b"replacement approved binary, longer than the original")
            return self.policy(image, ordered, dumpifs=dumpifs, expected_policy_bin=expected_policy_bin)

        exit_code, output, error, _, _ = self.run_release(policy=changed_reference)
        self.assertEqual((exit_code, error), (2, ""))
        (target,) = json.loads(output)["targets"]
        self.assertEqual(target["approved_reference"]["status"], "unavailable")
        self.assertEqual(target["image_verification"]["status"], "unbound")

    def test_invalid_manifest_is_rejected_before_any_inspection(self):
        cases = (
            '{"version": 1, "version": 1, "targets":[]}',
            json.dumps({"version": True, "targets": [self.target()]}),
            json.dumps({"version": 1, "targets": [self.target(name="Board"), self.target(name="BOARD")]}),
            json.dumps({"version": 1, "targets": [self.target(check_startup="true")]}),
            json.dumps({"version": 1, "targets": [self.target(expected_policy_id="000006a5")]}),
            json.dumps({"version": 1, "targets": [self.target(undeclared=False)]}),
            json.dumps({"version": 1, "targets": [self.target(approved_sha256="abc")]}),
            json.dumps({"version": 1, "targets": [self.target(image="file\0name")]}),
            json.dumps({"version": 1, "targets": [self.target(name=f"Board {n}") for n in range(33)]}),
            '{"version":1,"targets":"' + (" " * (256 * 1024)) + '"}',
        )
        for raw in cases:
            with self.subTest(prefix=raw[:50]):
                self.manifest.write_text(raw, encoding="utf-8")
                exit_code, output, error, policy_calls, startup_calls = self.run_release()
                self.assertEqual((exit_code, output, policy_calls, startup_calls), (2, "", 0, 0))
                self.assertTrue(error.startswith("bootpolicy-lens release"))

    def test_output_refuses_to_overwrite_any_protected_input(self):
        self.create_manifest(self.target())
        for path in (self.manifest, self.reference, self.image, self.dumpifs):
            with self.subTest(path=path):
                before = path.read_bytes()
                exit_code, output, error, policy_calls, startup_calls = self.run_release("--out", str(path))
                self.assertEqual((exit_code, output, policy_calls, startup_calls), (2, "", 0, 0))
                self.assertIn("overwrite an input file", error)
                self.assertEqual(path.read_bytes(), before)

    def test_optional_immutable_id_is_carried_into_release_report(self):
        self.create_manifest(self.target(expected_policy_id="800006A5"))
        exit_code, output, errors, _, _ = self.run_release()
        self.assertEqual((exit_code, errors), (0, ""))
        self.assertEqual(json.loads(output)["targets"][0]["expected_policy_id"], "800006a5")

    def test_output_refuses_hard_link_alias_of_image(self):
        self.create_manifest(self.target())
        alias = self.root / "image alias.json"
        try:
            os.link(self.image, alias)
        except OSError as exc:
            self.skipTest(f"Hard links unavailable for this test directory: {exc}")
        exit_code, output, error, policy_calls, startup_calls = self.run_release("--out", str(alias))
        self.assertEqual((exit_code, output, policy_calls, startup_calls), (2, "", 0, 0))
        self.assertIn("overwrite an input file", error)
        self.assertTrue(alias.samefile(self.image))

    def test_atomic_report_replaces_existing_file(self):
        self.create_manifest(self.target())
        output_path = self.root / "reports" / "current release.json"
        output_path.parent.mkdir()
        output_path.write_text("old release result", encoding="utf-8")
        exit_code, output, error, _, _ = self.run_release("--out", str(output_path))
        self.assertEqual((exit_code, output, error), (0, "", ""))
        self.assertEqual(json.loads(output_path.read_text(encoding="utf-8"))["status"], "passed")
        self.assertEqual(list(output_path.parent.iterdir()), [output_path])


if __name__ == "__main__":
    unittest.main()


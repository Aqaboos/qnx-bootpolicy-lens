import hashlib
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from evaluation.ifs_lab import CURRENT_PATH, RETIRED_PATH, LabError, guest_result
from evaluation.startup_guest_lab import check_reference, require_startup_violation, startup_guest_result


UNAME = "QNX localhost 8.0.0 2026/10/30-09:10:05EDT x86pc x86_64"
VARIANT_SERIAL = (
    "UEFI boot", "BOOTPOLICY_QNX_BOOTED", UNAME, "BOOTPOLICY_POLICY_BEFORE", "policy id:0",
    "BOOTORDER_EARLY_LAUNCH_BEGIN", "on: Not supported (/proc/boot/bootpolicy-probe)",
    "BOOTORDER_EARLY_LAUNCH_END", "BOOTPOLICY_POLICY_AFTER", "policy id:c6e87d98 (immutable)",
    "BOOTORDER_POST_PUSH_LAUNCH_BEGIN", "BOOTPOLICY_PROBE attached /dev/bootpolicy-lab",
    "BOOTORDER_POST_PUSH_LAUNCH_END", "BOOTPOLICY_PROBE_COMPLETE",
)


class StartupGuestLabTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory(prefix="startup guest lab test ")
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name).resolve()
        self.log = self.root / "serial.log"

    def write(self, relative, content):
        file = self.root / relative
        file.parent.mkdir(parents=True, exist_ok=True)
        file.write_bytes(content)
        return file

    def verify_serial(self, lines):
        self.log.write_text("\n".join(lines) + "\n", encoding="utf-8")
        return startup_guest_result(self.log, "early")

    def test_reads_complete_ordered_guest_with_exact_launcher_and_probe_lines(self):
        observed = self.verify_serial(VARIANT_SERIAL)
        self.assertEqual(observed["after_policy"], "c6e87d98 (immutable)")
        self.assertEqual(observed["early_launch_line"], "on: Not supported (/proc/boot/bootpolicy-probe)")
        self.assertEqual(observed["post_push_launch_line"], "BOOTPOLICY_PROBE attached /dev/bootpolicy-lab")

    def test_rejects_early_attach_missing_or_wrong_launcher_message(self):
        for early in ((), ("on: Permission denied",), (VARIANT_SERIAL[6], VARIANT_SERIAL[11])):
            with self.subTest(early=early), self.assertRaisesRegex(LabError, "expected ordered QNX launch results"):
                self.verify_serial((*VARIANT_SERIAL[:6], *early, *VARIANT_SERIAL[7:]))

    def test_rejects_zero_id_wrong_architecture_and_missing_completion(self):
        for before, after in (
            ("policy id:c6e87d98", "policy id:00000000"), ("x86_64", "aarch64le"),
            ("BOOTPOLICY_PROBE_COMPLETE", ""), (CURRENT_PATH, RETIRED_PATH),
        ):
            with self.subTest(before=before), self.assertRaisesRegex(LabError, "expected ordered QNX launch results"):
                self.verify_serial([line.replace(before, after) for line in VARIANT_SERIAL])

    def test_compiled_startup_report_requires_policy_identity_and_early_push_order(self):
        typed = {"kind": "typed_launch", "text": "on -T lab_probe_t /proc/boot/bootpolicy-probe"}
        push = {"kind": "default_push", "text": "secpolpush"}
        report = {
            "image_verification": {
                "status": "matched", "policy_path": "/proc/boot/secpol.bin", "returncode": 0,
                "expected_origin": "approved_binary", "expected_sha256": "expected", "embedded_sha256": "expected",
            },
            "image_startup": {
                "status": "violation", "exit_code": 1, "returncode": 0,
                "script_path": "/proc/boot/.script", "evidence_count": 3,
                "evidence": [{"ordinal": 4, **typed}, {"ordinal": 5, **push}, {"ordinal": 8, **typed}],
            },
        }
        def save():
            return self.write("image-check.json", json.dumps(report).encode())

        self.assertEqual(require_startup_violation(save(), "expected")["exit_code"], 1)
        report["image_verification"]["embedded_sha256"] = "changed"
        with self.assertRaisesRegex(LabError, "Expected matching approved policy"):
            require_startup_violation(save(), "expected")
        report["image_verification"]["embedded_sha256"] = "expected"
        report["image_startup"]["evidence"][:2] = [{"ordinal": 4, **push}, {"ordinal": 5, **typed}]
        with self.assertRaisesRegex(LabError, "ordering violation"):
            require_startup_violation(save(), "expected")

    def prepare_reference(self):
        approved, probe, efi, disk = b"policy", b"probe", b"efi", b"fat disk"
        for file, content in (
            ("host/expected.bin", approved), ("uefi/expected/secpol.bin", approved),
            ("uefi/expected/target.efi", efi), ("uefi/expected/boot.img", disk),
            ("uefi/expected/bootpolicy-probe", probe),
        ):
            self.write(file, content)
        approved_hash, probe_hash, efi_hash, disk_hash = (hashlib.sha256(data).hexdigest() for data in (approved, probe, efi, disk))
        outcomes = {}
        allowed = f"BOOTPOLICY_PROBE attached {CURRENT_PATH}"
        denied = f"BOOTPOLICY_PROBE attach {RETIRED_PATH} failed: Permission denied (13)"
        for case in ("stale", "expected"):
            lines = [allowed, denied]
            policy = "c6e87d98"
            if case == "stale":
                lines = [denied.replace(RETIRED_PATH, CURRENT_PATH), allowed.replace(CURRENT_PATH, RETIRED_PATH)]
                policy = "cb360af3"
            serial = self.write(f"uefi/{case}/serial.log", ("\n".join([
                "BOOTPOLICY_QNX_BOOTED", UNAME, "BOOTPOLICY_POLICY_BEFORE", "policy id:0",
                "BOOTPOLICY_POLICY_AFTER", f"policy id:{policy} (immutable)", *lines, "BOOTPOLICY_PROBE_COMPLETE",
            ]) + "\n").encode())
            outcomes[case] = {"guest": guest_result(serial, case)}
        outcomes["expected"]["guest"].update({"efi_from_disk_sha256": efi_hash, "boot_disk_sha256": disk_hash})
        outcomes["expected"].update({
            "image": {
                "status": "matched", "exit_code": 0, "startup": {"status": "verified"},
                "expected_policy_sha256": approved_hash, "embedded_policy_sha256": approved_hash, "image_sha256": efi_hash,
            },
            "probe_sha256": probe_hash, "packaged_probe_sha256": probe_hash,
            "efi_from_disk_sha256": efi_hash, "boot_disk_sha256": disk_hash,
        })
        return {"status": "passed", "scope": "host_and_guest", "compiled_policy_sha256": {"expected": approved_hash}, "uefi": outcomes}

    def test_reference_requires_full_pass_and_raw_serial_agreement(self):
        self.write("summary.json", b'{"status":"passed","scope":"host_only"}')
        with self.assertRaisesRegex(LabError, "passed full x86 codelab"):
            check_reference(self.root)
        result = self.prepare_reference()
        result["uefi"]["expected"]["guest"]["after_policy"] = "11111111 (immutable)"
        self.write("summary.json", json.dumps(result).encode())
        with self.assertRaisesRegex(LabError, "differs from its raw serial log"):
            check_reference(self.root)

    def test_reference_resolves_pinned_artifacts_and_rejects_changed_probe(self):
        self.write("summary.json", json.dumps(self.prepare_reference()).encode())
        with patch("evaluation.startup_guest_lab.read_lab_boot_efi", return_value=b"efi"):
            approved, probe, image, evidence = check_reference(self.root)
            self.assertEqual((approved.name, probe.name, image.name), ("expected.bin", "bootpolicy-probe", "target.efi"))
            self.assertEqual(evidence["normal_guest"]["after_policy"], "c6e87d98 (immutable)")
            self.write("uefi/expected/bootpolicy-probe", b"changed probe")
            with self.assertRaisesRegex(LabError, "artifacts do not match"):
                check_reference(self.root)

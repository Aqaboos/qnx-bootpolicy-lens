import tempfile
import unittest
from pathlib import Path

from evaluation.ifs_lab import LabError
from evaluation.pipe_application import validate_pipe
from evaluation.ticks_application import validate_ticks


UNAME = "QNX localhost 8.0.0 2026/10/30-09:10:05EDT x86pc x86_64"
PIPE_PRE_MANAGER = "STOCK_PIPE stage=pre-manager action=pipe errno=89 detail=Function not implemented"
PIPE_MONITOR = "STOCK_PIPE stage=stock-manager written=14 read=14 equal=yes"
PIPE_DENIED = "STOCK_PIPE stage=client-under-test action=pipe errno=1 detail=Operation not permitted"
PIPE_ROUND_TRIP = "STOCK_PIPE stage=client-under-test written=14 read=14 equal=yes"
TICKS_ATTACH_DENIED = "resmgr_attach: Permission denied"
TICKS_OPEN_ERROR = "TICKS_CLIENT_OPEN_ERROR path=/dev/ticks errno=2"
TICKS_READ = "TICKS_CLIENT_READ path=/dev/ticks first=0 second=4"


def pipe_capture(policy_id, client):
    return [
        "STOCK_PIPE_QNX_BOOTED", UNAME, "STOCK_PIPE_POLICY_BEFORE", "policy id:0",
        "STOCK_PIPE_POLICY_AFTER", f"policy id:{policy_id} (immutable)", PIPE_PRE_MANAGER,
        PIPE_MONITOR, client, "STOCK_PIPE_COMPLETE",
    ]


def ticks_capture(policy_id, *outcome):
    return [
        "BOOTPOLICY_QNX_BOOTED", UNAME, "BOOTPOLICY_POLICY_BEFORE", "policy id:0",
        "BOOTPOLICY_POLICY_AFTER", f"policy id:{policy_id} (immutable)", *outcome, "TICKS_PILOT_COMPLETE",
    ]


class ApplicationValidatorTests(unittest.TestCase):
    def setUp(self):
        scratch = tempfile.TemporaryDirectory(prefix="application serial validator test ")
        self.addCleanup(scratch.cleanup)
        self.serial = Path(scratch.name) / "serial.log"

    def observe(self, validator, case, capture):
        # The device transcript may include firmware output and Windows line endings.
        self.serial.write_bytes("\r\n".join(["[stdout]", "UEFI boot", *capture, "[stderr]", ""]).encode())
        return validator(self.serial, case)

    def test_pipe_requires_and_reports_both_observed_manager_controls(self):
        denied = self.observe(validate_pipe, "stale", pipe_capture("e556d2bf", PIPE_DENIED))
        passed = self.observe(validate_pipe, "expected", pipe_capture("B28654C9", PIPE_ROUND_TRIP))
        round_trip = {"written_bytes": 14, "read_bytes": 14, "payload_match": True}
        self.assertEqual(denied["client"], {"status": "denied", "errno": 1})
        self.assertEqual(passed["client"], {"status": "round_trip", **round_trip})
        for result, policy in ((denied, "e556d2bf"), (passed, "b28654c9")):
            self.assertEqual(result["stock_manager"], {"status": "ready", **round_trip})
            self.assertEqual(result["pre_manager"], {"status": "unavailable", "errno": 89})
            self.assertEqual((result["qnx_uname"], result["before_policy"]), (UNAME, "0"))
            self.assertEqual((result["after_policy"], result["serial_log"]), (f"{policy} (immutable)", "serial.log"))

    def test_pipe_rejects_missing_reordered_or_failed_manager_controls(self):
        lines = pipe_capture("b28654c9", PIPE_ROUND_TRIP)
        for name, capture in (
            ("missing pre-manager", [*lines[:6], *lines[7:]]),
            ("manager order reversed", [*lines[:6], PIPE_MONITOR, PIPE_PRE_MANAGER, *lines[8:]]),
            ("manager error plus claimed success", [*lines[:7], "pipe: startup failed", *lines[7:]]),
            ("manager short read", [*lines[:7], PIPE_MONITOR.replace("read=14", "read=13"), *lines[8:]]),
        ):
            with self.subTest(name=name), self.assertRaises(LabError):
                self.observe(validate_pipe, "expected", capture)

    def test_pipe_rejects_substituted_or_duplicate_client_lines(self):
        for case, verdict in (
            ("stale", PIPE_ROUND_TRIP), ("stale", PIPE_DENIED.replace("errno=1", "errno=13")),
            ("expected", PIPE_DENIED), ("expected", PIPE_ROUND_TRIP.replace("equal=yes", "equal=no")),
        ):
            with self.subTest(case=case, verdict=verdict), self.assertRaises(LabError):
                self.observe(validate_pipe, case, pipe_capture("b28654c9", verdict))
        lines = pipe_capture("b28654c9", PIPE_ROUND_TRIP)
        with self.assertRaises(LabError):
            self.observe(validate_pipe, "expected", [*lines[:-1], PIPE_ROUND_TRIP, lines[-1]])

    def test_ticks_reports_the_documented_open_errors_or_increasing_reads(self):
        for errno in (2, 13):
            with self.subTest(errno=errno):
                open_error = f"\x13TICKS_CLIENT_OPEN_ERROR path=/dev/ticks errno={errno}"
                stale = self.observe(validate_ticks, "stale", ticks_capture("e992c30c", TICKS_ATTACH_DENIED, open_error))
                observed = stale["client_path"], stale["client_open_errno"], stale["client_readings"]
                self.assertEqual(observed, ("/dev/ticks", errno, []))
        approved = self.observe(validate_ticks, "expected", ticks_capture("D6E81B77", f"\x11{TICKS_READ}"))
        self.assertEqual((approved["client_open_errno"], approved["client_readings"]), (None, [0, 4]))
        self.assertEqual((approved["qnx_uname"], approved["before_policy"]), (UNAME, "0"))
        self.assertEqual((approved["after_policy"], approved["serial_log"]), ("d6e81b77", "serial.log"))
        self.assertTrue(approved["after_policy_immutable"])

    def test_ticks_rejects_forged_or_out_of_order_stale_failure(self):
        for outcome in (
            (TICKS_OPEN_ERROR,),
            (TICKS_OPEN_ERROR, TICKS_ATTACH_DENIED),
            ("resmgr_attach: No such file or directory", TICKS_OPEN_ERROR),
            (TICKS_ATTACH_DENIED, TICKS_OPEN_ERROR.replace("/dev/ticks", "/dev/ticks-old")),
            (TICKS_ATTACH_DENIED, TICKS_OPEN_ERROR.replace("errno=2", "errno=1")),
            (TICKS_ATTACH_DENIED, TICKS_OPEN_ERROR, TICKS_READ),
            (TICKS_READ,),
        ):
            with self.subTest(outcome=outcome), self.assertRaises(LabError):
                self.observe(validate_ticks, "stale", ticks_capture("e992c30c", *outcome))

    def test_ticks_requires_increasing_unsigned_64_bit_counts(self):
        maximum = (1 << 64) - 1
        boundary = f"TICKS_CLIENT_READ path=/dev/ticks first={maximum - 1} second={maximum}"
        self.assertEqual(
            self.observe(validate_ticks, "expected", ticks_capture("d6e81b77", boundary))["client_readings"],
            [maximum - 1, maximum],
        )
        for first, second in ((0, 0), (4, 2), (-1, 4), (maximum, maximum + 1), (maximum + 1, maximum + 2)):
            with self.subTest(first=first, second=second), self.assertRaises(LabError):
                readings = f"TICKS_CLIENT_READ path=/dev/ticks first={first} second={second}"
                self.observe(validate_ticks, "expected", ticks_capture("d6e81b77", readings))
        with self.assertRaises(LabError):
            self.observe(validate_ticks, "expected", ticks_capture("d6e81b77", TICKS_READ, TICKS_READ))

    def test_both_require_a_complete_qnx_x86_boot_and_immutable_policy_id(self):
        for validator, lines in (
            (validate_pipe, pipe_capture("b28654c9", PIPE_ROUND_TRIP)),
            (validate_ticks, ticks_capture("d6e81b77", TICKS_READ)),
        ):
            for index, replacement in (
                (1, UNAME.replace("x86_64", "aarch64le")), (1, UNAME.replace("8.0.0", "7.1.0")),
                (3, "policy id:1"), (5, "policy id:00000001 (immutable)"),
                (5, "policy id:7fffffff (immutable)"), (5, "policy id:b28654c9"),
                (-1, ""),
            ):
                capture = lines.copy()
                capture[index] = replacement
                with self.subTest(validator=validator.__name__, replacement=replacement), self.assertRaises(LabError):
                    self.observe(validator, "expected", capture)

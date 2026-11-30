"""Compare trusted QNX boot measurements with an approved release."""

from __future__ import annotations

import argparse
from dataclasses import dataclass
import json
from pathlib import Path
import re
import sys

from .release_gate import _check_output, _print, _write_report
from .reports import terminal_safe
from .sdk import IMAGE_POLICY_PATH, normalize_immutable_policy_id


_MAX_INPUT_BYTES = 2 * 1024 * 1024
_SHA256 = re.compile(r"[0-9a-f]{64}")
_RECEIPT_PREFIX = b"BOOT_POLICY_V1"
_RECEIPT = re.compile(rb"BOOT_POLICY_V1 sha256=([0-9a-f]{64}) policy_id=([0-9a-f]{8})")


@dataclass(frozen=True)
class BootReceipt:
    policy_sha256: str
    active_policy_id: str


def _read_input(path: Path) -> bytes:
    if not path.is_file():
        raise ValueError(f"Provide a readable input file. See {path}")
    with path.open("rb") as stream:
        data = stream.read(_MAX_INPUT_BYTES + 1)
    if len(data) > _MAX_INPUT_BYTES:
        raise ValueError(f"Input exceeds the 2 MiB limit. See {path}")
    return data


def read_boot_receipt(serial: Path) -> BootReceipt:
    lines = (line.lstrip(b"\x11\x13") for line in _read_input(serial).splitlines())
    records = [line for line in lines if line.startswith(_RECEIPT_PREFIX)]
    if len(records) != 1 or (match := _RECEIPT.fullmatch(records[0])) is None:
        raise ValueError("Expected exactly one complete BOOT_POLICY_V1 record from a single guest boot.")
    digest, active_id = (value.decode("ascii") for value in match.groups())
    return BootReceipt(digest, active_id)


def _approved_target(report: Path, name: str) -> tuple[dict, str]:
    try:
        data = json.loads(_read_input(report))
        if type(data["version"]) is not int or data["version"] != 1 or not isinstance(data["targets"], list):
            raise ValueError("Provide a version 1 release gate report.")
        if (data["status"], data["exit_code"]) != ("passed", 0):
            raise ValueError("Provide a passing release gate report.")
        targets = [target for target in data["targets"] if target["name"].casefold() == name.casefold()]
        if len(targets) != 1:
            raise ValueError("The release gate report must contain exactly one target with the requested name.")
        target = targets[0]
        reference = target["approved_reference"]
        comparison = target["image_verification"]
        approved = reference["expected_sha256"]
        if (
            (target["status"], target["exit_code"], reference["status"], comparison["status"])
            != ("passed", 0, "matched", "matched")
            or comparison["policy_path"] != IMAGE_POLICY_PATH
            or comparison["expected_origin"] != "approved_binary"
            or not _SHA256.fullmatch(approved)
            or not _SHA256.fullmatch(target["image_sha256"])
            or any(digest != approved for digest in (
                reference["observed_sha256"], comparison["expected_sha256"], comparison["embedded_sha256"],
            ))
        ):
            raise ValueError("The selected target must have passed the release gate against a pinned policy.")
    except (AttributeError, KeyError, TypeError) as exc:
        raise ValueError("The release report is missing the selected target's approval data.") from exc
    return target, approved


def verify_boot_receipt(report: Path, name: str, serial: Path, expected_policy_id: str | None = None) -> dict:
    target, approved = _approved_target(report, name)
    if "expected_policy_id" in target:
        normalized_id = normalize_immutable_policy_id(target["expected_policy_id"])
        if expected_policy_id is not None and normalize_immutable_policy_id(expected_policy_id) != normalized_id:
            raise ValueError("The supplied policy ID differs from the approved ID in the release report.")
    else:
        if expected_policy_id is None:
            raise ValueError("Pin an expected_policy_id in the release manifest or pass the approved ID with --policy-id.")
        normalized_id = normalize_immutable_policy_id(expected_policy_id)
    receipt = read_boot_receipt(serial)
    checks = {
        "policy_file": "matched" if receipt.policy_sha256 == approved else "mismatch",
        "active_policy_id": "matched" if receipt.active_policy_id == normalized_id else "mismatch",
    }
    matched = all(check == "matched" for check in checks.values())
    return {
        "version": 1,
        "status": "matched" if matched else "mismatch",
        "exit_code": 0 if matched else 1,
        "target": target["name"],
        "release_image_sha256": target["image_sha256"],
        "guest_policy_path": IMAGE_POLICY_PATH,
        "approved_policy_sha256": approved,
        "observed_policy_sha256": receipt.policy_sha256,
        "expected_active_policy_id": normalized_id,
        "observed_active_policy_id": receipt.active_policy_id,
        "observed_immutable": bool(int(receipt.active_policy_id, 16) & 0x80000000),
        "checks": checks,
    }


def boot_receipt_main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="bootpolicy-lens verify-boot", description=__doc__)
    parser.add_argument("release_report", type=Path, help="JSON report produced by bootpolicy-lens release")
    parser.add_argument("--target", required=True, help="selected target from the release report")
    parser.add_argument("--serial", required=True, type=Path, help="trusted QNX boot transcript containing one measurement")
    parser.add_argument("--policy-id", help="approved immutable eight-digit hex policy ID if the release has no ID pin")
    parser.add_argument("--format", choices=("text", "json"), default="text")
    parser.add_argument("--out", type=Path, help="write the result to a file")
    args = parser.parse_args(argv)
    try:
        if args.out is not None:
            _check_output(args.out, [args.release_report, args.serial])
        result = verify_boot_receipt(args.release_report, args.target, args.serial, args.policy_id)
        if args.format == "json":
            text = json.dumps(result, indent=2)
        else:
            target = terminal_safe(result["target"])
            text = (
                f"BootPolicy Lens QNX boot evidence [{result['status']}]\n"
                f"  Target {target}\n"
                f"  Policy file [{result['checks']['policy_file']}] {result['observed_policy_sha256']}\n"
                f"  Active policy ID [{result['checks']['active_policy_id']}] {result['observed_active_policy_id']}"
            )
        if args.out is None:
            _print(text, sys.stdout)
        else:
            _write_report(args.out, text)
        return result["exit_code"]
    except (OSError, RuntimeError, ValueError) as exc:
        _print(terminal_safe(f"bootpolicy-lens verify-boot: {exc}"), sys.stderr)
        return 2

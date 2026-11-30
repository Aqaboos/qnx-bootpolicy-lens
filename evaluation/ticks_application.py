"""Validate the independent /dev/ticks client's QNX guest observations."""

from __future__ import annotations

import re
from pathlib import Path

from .ifs_lab import LabError


_UNAME = re.compile(r"QNX \S+ 8\.0\.[0-9]+ .+ x86_64")
_IMMUTABLE_POLICY = re.compile(r"policy id:([0-9a-fA-F]{8}) \(immutable\)")
_OPEN_ERROR = re.compile(r"TICKS_CLIENT_OPEN_ERROR path=/dev/ticks errno=(2|13)")
_READINGS = re.compile(r"TICKS_CLIENT_READ path=/dev/ticks first=([0-9]{1,20}) second=([0-9]{1,20})")
_UINT64_MAX = (1 << 64) - 1


def validate_ticks(serial_log: Path, case: str) -> dict:
    """Require a complete policy transition and the expected client result."""
    if case not in {"stale", "expected"}:
        raise ValueError(f"Unknown ticks application case {case!r}.")

    transcript = serial_log.read_text(encoding="utf-8", errors="replace")
    lines = (line.lstrip("\x11\x13") for line in transcript.splitlines())
    evidence = [
        line for line in lines
        if line.startswith(("BOOTPOLICY_", "QNX ", "policy id:", "resmgr_attach:", "TICKS_"))
    ]
    after = _IMMUTABLE_POLICY.fullmatch(evidence[5]) if len(evidence) >= 6 else None
    if (
        after is None
        or int(after[1], 16) < 0x80000000
        or evidence[0] != "BOOTPOLICY_QNX_BOOTED"
        or not _UNAME.fullmatch(evidence[1])
        or evidence[2:5] != ["BOOTPOLICY_POLICY_BEFORE", "policy id:0", "BOOTPOLICY_POLICY_AFTER"]
        or evidence[-1] != "TICKS_PILOT_COMPLETE"
    ):
        raise LabError(f"{case} lacks a complete QNX 8.0 x86-64 boot and immutable policy transition. See {serial_log}")

    outcome = evidence[6:-1]
    open_errno = None
    readings = []
    if case == "stale":
        denied = _OPEN_ERROR.fullmatch(outcome[1]) if len(outcome) == 2 else None
        if denied is None or outcome[0] != "resmgr_attach: Permission denied":
            raise LabError(f"Stale policy did not show denied attachment and unavailable /dev/ticks. See {serial_log}")
        open_errno = int(denied[1])
    else:
        samples = _READINGS.fullmatch(outcome[0]) if len(outcome) == 1 else None
        if samples is None or not int(samples[1]) < int(samples[2]) <= _UINT64_MAX:
            raise LabError(f"Approved policy did not produce two increasing /dev/ticks readings. See {serial_log}")
        readings = [int(samples[1]), int(samples[2])]
    return {
        "qnx_uname": evidence[1],
        "before_policy": "0",
        "after_policy": after[1].lower(),
        "after_policy_immutable": True,
        "client_path": "/dev/ticks",
        "client_open_errno": open_errno,
        "client_readings": readings,
        "serial_log": serial_log.name,
    }

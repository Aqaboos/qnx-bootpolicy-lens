"""Validate the stock QNX pipe manager and typed client observations."""

import re
from pathlib import Path

from .ifs_lab import LabError


_PRE_MANAGER = "STOCK_PIPE stage=pre-manager action=pipe errno=89 detail=Function not implemented"
_MONITOR_ROUND_TRIP = "STOCK_PIPE stage=stock-manager written=14 read=14 equal=yes"
_CLIENT_DENIED = "STOCK_PIPE stage=client-under-test action=pipe errno=1 detail=Operation not permitted"
_CLIENT_ROUND_TRIP = "STOCK_PIPE stage=client-under-test written=14 read=14 equal=yes"


def validate_pipe(serial_log: Path, case: str) -> dict:
    """Require both manager controls and the verdict for the chosen compiled policy."""
    if case not in ("stale", "expected"):
        raise LabError(f"Unknown stock pipe case {case!r}.")
    evidence = [
        line for line in serial_log.read_text(encoding="utf-8", errors="replace").splitlines()
        if line.startswith(("QNX ", "STOCK_PIPE", "policy id:", "pipe:"))
    ]
    verdict = _CLIENT_DENIED if case == "stale" else _CLIENT_ROUND_TRIP
    if (
        len(evidence) != 10
        or evidence[0] != "STOCK_PIPE_QNX_BOOTED"
        or not re.fullmatch(r"QNX \S+ 8\.0\.[0-9]+ .+ x86_64", evidence[1])
        or evidence[2:5] != ["STOCK_PIPE_POLICY_BEFORE", "policy id:0", "STOCK_PIPE_POLICY_AFTER"]
        or not re.fullmatch(r"policy id:[89a-fA-F][0-9a-fA-F]{7} \(immutable\)", evidence[5])
        or evidence[6:] != [_PRE_MANAGER, _MONITOR_ROUND_TRIP, verdict, "STOCK_PIPE_COMPLETE"]
    ):
        raise LabError(f"{case} guest did not show the required stock pipe controls and typed client result. See {serial_log}")

    round_trip = {"written_bytes": 14, "read_bytes": 14, "payload_match": True}
    client = {"status": "denied", "errno": 1} if case == "stale" else {"status": "round_trip", **round_trip}
    return {
        "qnx_uname": evidence[1],
        "before_policy": "0",
        "after_policy": evidence[5].removeprefix("policy id:").lower(),
        "serial_log": serial_log.name,
        "pre_manager": {"status": "unavailable", "errno": 89},
        "stock_manager": {"status": "ready", **round_trip},
        "client": client,
    }

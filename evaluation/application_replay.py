"""Check the retained stock pipe and independent timer records without QNX tools."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import re
import sys

from qnx_guard.reports import terminal_safe

from .application_lab import TARGETS, TICKS_REVISION, TICKS_SHA256, VALIDATORS
from .ifs_lab import LabError
from .replay import EVIDENCE, _checked_file


APPLICATION_EVIDENCE = EVIDENCE / "applications"
_SHA256 = re.compile(r"[0-9a-f]{64}")


def replay_applications(evidence: Path) -> tuple[str, dict]:
    record = json.loads((evidence / "runs.json").read_text(encoding="utf-8"))
    revision = record["source_revision"]
    if record["version"] != 1 or not re.fullmatch(r"[0-9a-f]{40}", revision):
        raise ValueError("Provide a version 1 evidence manifest with a full source revision.")
    results = {}
    for scenario, validate in VALIDATORS.items():
        run = record["runs"][scenario]
        if run["target"] != TARGETS[scenario]:
            raise ValueError(f"Wrong target in the {scenario} record.")
        if scenario == "ticks" and run["upstream"] != {"revision": TICKS_REVISION, "source_sha256": TICKS_SHA256}:
            raise ValueError("The recorded timer source differs from the documented pin.")
        results[scenario] = {}
        staged = run["staged_inputs_sha256"]
        if any(not _SHA256.fullmatch(staged[field]) for field in ("application", "client")):
            raise ValueError(f"Malformed {scenario} staged executable digests.")
        compiled_policies = run["compiled_policy_sha256"]
        if compiled_policies["expected"] == compiled_policies["stale"]:
            raise ValueError(f"The recorded {scenario} policies have the same digest.")
        for case, status, exit_code in (("stale", "mismatch", 1), ("expected", "matched", 0)):
            captured = run["cases"][case]
            log_name = f"{scenario}-{case}.txt"
            logfile = _checked_file(evidence, log_name, captured["serial_sha256"])
            guest = validate(logfile, case)
            if guest != captured["guest"]:
                raise ValueError(f"{log_name} differs from the recorded application outcome.")
            host = captured["host"]
            checks = ("packaged_policy", "image", "boot_disk", "packaged_application", "packaged_client")
            if (
                any(not _SHA256.fullmatch(host[f"{field}_sha256"]) for field in checks)
                or host["release_exit_code"] != exit_code
                or host["policy_status"] != status
                or host["startup_status"] != "verified"
                or host["packaged_policy_sha256"] != compiled_policies[case]
                or host["image_sha256"] != captured["efi_from_disk_sha256"]
                or host["boot_disk_sha256"] != captured["boot_disk_sha256_before"]
                or host["boot_disk_sha256"] != captured["boot_disk_sha256_after"]
            ):
                raise ValueError(f"{scenario} {case} disagrees with the retained release and disk records.")
            results[scenario][case] = guest
        stale, expected = (run["cases"][case]["host"] for case in ("stale", "expected"))
        if (
            any(stale[f"{field}_sha256"] != expected[f"{field}_sha256"] for field in (
                "packaged_application", "packaged_client",
            ))
            or results[scenario]["stale"]["after_policy"] == results[scenario]["expected"]["after_policy"]
        ):
            raise ValueError(f"{scenario} does not hold the application and client constant across different policies.")
    return revision, results


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--evidence-dir", type=Path, default=APPLICATION_EVIDENCE)
    args = parser.parse_args(argv)
    try:
        revision, observed = replay_applications(args.evidence_dir)
    except (LabError, OSError, KeyError, TypeError, ValueError) as exc:
        print(terminal_safe(f"Recorded application check failed: {exc}"), file=sys.stderr)
        return 1
    stale_pipe = observed["pipe"]["stale"]["client"]
    fixed_pipe = observed["pipe"]["expected"]["client"]
    stale_ticks = observed["ticks"]["stale"]
    fixed_ticks = observed["ticks"]["expected"]
    print(f"Recorded QNX application logs from source {revision}")
    print(f"Stock pipe: stale client errno {stale_pipe['errno']}, approved {fixed_pipe['read_bytes']}-byte round trip")
    print(f"Upstream timer: stale client errno {stale_ticks['client_open_errno']}, "
          f"approved readings {' then '.join(map(str, fixed_ticks['client_readings']))}")
    print("PASS: four recorded QNX application transcripts agree with the retained release records.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

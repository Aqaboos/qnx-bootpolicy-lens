"""Review the checked-in QNX guest records without a local SDK or emulator."""

from __future__ import annotations

import argparse
import hashlib
from html import escape
import json
import re
import sys
from pathlib import Path

from evaluation.arm_ifs_lab import guest_result as arm_guest_result
from evaluation.ifs_lab import LabError, guest_result as x86_guest_result
from qnx_guard.reports import terminal_safe


EVIDENCE = Path(__file__).resolve().parents[1] / "docs" / "evidence"
_CASES = ("stale", "expected")
_ARCHITECTURES = ("x86_64", "aarch64le")
_OBSERVATIONS = ("qnx_uname", "before_policy", "after_policy", "allowed_path", "denied_path", "denied_errno")


def _read_observed(architecture: str, case: str, log: Path) -> dict:
    if architecture == "x86_64":
        return x86_guest_result(log, case)
    return arm_guest_result(log.read_text(encoding="utf-8"), log, case)


def replay(evidence: Path) -> tuple[str, list[tuple[str, str, dict]]]:
    manifest = json.loads((evidence / "runs.json").read_text(encoding="utf-8"))
    if manifest["version"] != 1 or not re.fullmatch(r"[0-9a-f]{40}", manifest["source_revision"]):
        raise ValueError("Provide a version 1 evidence manifest with a full source revision.")
    results = []
    for architecture in _ARCHITECTURES:
        policy_ids = set()
        for case in _CASES:
            record = manifest["runs"][architecture]["cases"][case]
            logfile = evidence / f"{architecture}-{case}.txt"
            digest = hashlib.sha256(logfile.read_bytes()).hexdigest()
            if digest != record["serial_sha256"]:
                raise ValueError(f"{logfile.name} does not match the recorded SHA-256.")
            observed = _read_observed(architecture, case, logfile)
            if any(observed[field] != record[field] for field in _OBSERVATIONS):
                raise ValueError(f"{logfile.name} does not agree with its recorded guest decisions.")
            policy_ids.add(observed["after_policy"])
            results.append((architecture, case, observed))
        if len(policy_ids) != 2:
            raise ValueError(f"{architecture} has no observed change between the two immutable policy IDs.")
    return manifest["source_revision"], results


def render_recorded_page(revision: str, results: list[tuple[str, str, dict]], evidence: Path) -> str:
    cards = []
    titles = {"x86_64": "x86-64 · UEFI", "aarch64le": "AArch64 · QEMU Virt"}
    for architecture, case, observed in results:
        guest_log = evidence / f"{architecture}-{case}.txt"
        release = "Stale policy" if case == "stale" else "Approved policy"
        allowed = escape(observed["allowed_path"])
        denied = escape(observed["denied_path"])
        policy_id = escape(observed["after_policy"])
        raw = escape(guest_log.read_text(encoding="utf-8"))
        cards.append(
            f'<article><h3>{titles[architecture]} / {release}</h3>'
            f'<dl><dt class="allowed">Allowed</dt><dd><code>{allowed}</code></dd>'
            f'<dt class="denied">Denied · errno 13</dt><dd><code>{denied}</code></dd>'
            f'<dt>Policy ID after push</dt><dd><code>{policy_id}</code></dd></dl>'
            f'<details><summary>Read serial transcript</summary><pre>{raw}</pre></details></article>'
        )
    return f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>BootPolicy Lens · QNX guest evidence</title><style>
:root{{color-scheme:dark;background:#09151e;color:#edf4f9;font:16px/1.55 system-ui,sans-serif}}
*{{box-sizing:border-box}}body{{margin:0}}main{{max-width:69rem;margin:auto;padding:clamp(1.1rem,5vw,4rem)}}
header{{margin-bottom:2rem}}.product{{color:#8de3ce;font-weight:650;margin:0}}
h1{{font-size:clamp(2rem,6vw,3.3rem);line-height:1.1;margin:.35rem 0 1rem}}
h2{{font-size:1.35rem}}h3{{line-height:1.35;margin:0 0 .75rem}}
.source,dt{{color:#b4c8d5}}.source code{{overflow-wrap:anywhere}}
.grid{{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:1rem}}
article{{border:1px solid #2d4353;border-radius:.8rem;background:#10232f;padding:1.1rem}}
dl{{display:grid;gap:.25rem;margin:0}}dd{{margin:0 0 .65rem}}
.allowed{{color:#a0ead2}}.denied{{color:#f5b7aa}}
details{{padding-top:.75rem;border-top:1px solid #2d4353}}summary{{cursor:pointer;color:#9bdbff}}
summary:focus-visible{{outline:2px solid #9bdbff;outline-offset:3px}}
pre{{overflow:auto;max-height:24rem;white-space:pre-wrap;overflow-wrap:anywhere;font-size:.82rem}}
@media(max-width:43rem){{.grid{{grid-template-columns:1fr}}}}
</style></head><body><main><header><p class="product">BootPolicy Lens</p><h1>Recorded QNX 8.0 guest results</h1>
<p>Both policy revisions compile. The stale release denies the current device path and allows the retired path.
The approved release reverses those decisions on both emulated architectures.</p>
<p class="source">Tested source revision <code>{escape(revision)}</code></p></header>
<section><h2>Resource-manager attachment decisions</h2><div class="grid">{"".join(cards)}</div></section>
</main></body></html>"""


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--evidence-dir", type=Path, default=EVIDENCE, help="recorded evidence directory")
    parser.add_argument("--html", type=Path, help="write a standalone evidence page at a new path")
    args = parser.parse_args(argv)
    try:
        revision, results = replay(args.evidence_dir)
        if args.html is not None:
            page = render_recorded_page(revision, results, args.evidence_dir)
            args.html.parent.mkdir(parents=True, exist_ok=True)
            with args.html.open("x", encoding="utf-8") as report:
                report.write(page + "\n")
    except (LabError, OSError, KeyError, TypeError, ValueError) as exc:
        print(terminal_safe(f"Recorded evidence check failed: {exc}"), file=sys.stderr)
        return 1
    print(f"Recorded QNX guest logs from source {revision}")
    for architecture, case, observed in results:
        print(terminal_safe(
            f"{architecture} {case}: {observed['allowed_path']} allowed; "
            f"{observed['denied_path']} denied (errno {observed['denied_errno']})"
        ))
    print("PASS: four recorded serial logs match their digests and recorded observations.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

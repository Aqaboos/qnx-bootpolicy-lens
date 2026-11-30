"""Verify that QNX policy packaging changes an application's observed behavior."""

from __future__ import annotations

import argparse
from concurrent.futures import ThreadPoolExecutor
import json
import os
from pathlib import Path
import shutil
import sys
import tempfile
from time import monotonic

from .ifs_lab import (
    FIXTURES, ROOT, SDK_TOOLS, LabError, WslError, add_qemu_arguments, guest_backend,
    guest_replayer, run, sha256, validate_qemu_arguments,
)
from .lab_fat import read_lab_boot_efi
from .pipe_application import validate_pipe
from .ticks_application import validate_ticks
from .windows_qemu import WindowsQemuError


TICKS_REVISION = "d13f0fbda9b689feb86777bce689052d914d5eaf"
TICKS_SHA256 = "f8b22e50d8baef1ffb5fc8bd28a8ec3ee143417b1c2c95eacd75363b86ece8c2"
TARGETS = {"pipe": "QNX stock pipe manager", "ticks": "DesignMaster QNX ticks"}
VALIDATORS = {"pipe": validate_pipe, "ticks": validate_ticks}


def _build_inputs(output: Path, fixtures: Path, sdk: dict[str, str], ticks_source: Path | None) -> dict[str, str]:
    shutil.copyfile(fixtures / "app-client.c", output / "app-client.c")
    applications = ["app-client"]
    if ticks_source is not None:
        if sha256(ticks_source) != TICKS_SHA256:
            raise LabError(f"The upstream ticks.c SHA-256 differs from the documented revision {TICKS_REVISION}.")
        shutil.copyfile(ticks_source, output / "ticks.c")
        if sha256(output / "ticks.c") != TICKS_SHA256:
            raise LabError("The staged ticks.c differs from the pinned source.")
        applications.append("ticks")
    for application in applications:
        run([
            sdk["qcc"], "-Vgcc_ntox86_64", "-Wall", "-Wextra", "-Werror",
            "-o", application, f"{application}.c",
        ], output, output / f"{application}.qcc.log")

    if ticks_source is None:
        qnx_target = os.environ.get("QNX_TARGET")
        if not qnx_target:
            raise LabError("QNX_TARGET is unavailable. Activate the licensed QNX SDP environment.")
        shutil.copyfile(Path(qnx_target) / "x86_64" / "sbin" / "pipe", output / "pipe")

    policy_hashes = {}
    for case in ("expected", "stale"):
        policy = f"{case}.policy"
        shutil.copyfile(fixtures / policy, output / policy)
        run([sdk["secpolcompile"], "-o", f"{case}.bin", policy], output, output / f"{case}.compile.log")
        policy_hashes[case] = sha256(output / f"{case}.bin")
    if policy_hashes["expected"] == policy_hashes["stale"]:
        raise LabError("The two lab policies compiled to identical bytes.")
    return policy_hashes


def _build_image(
    output: Path,
    case: str,
    scenario: str,
    fixtures: Path,
    sdk: dict[str, str],
    hashes: dict[str, str],
) -> dict:
    directory = output / case
    directory.mkdir()
    files = [
        fixtures / "runtime.build", FIXTURES / "efi-fat.build", output / "app-client", output / scenario,
    ]
    for artifact in files:
        shutil.copyfile(artifact, directory / artifact.name)
    shutil.copyfile(output / f"{case}.bin", directory / "secpol.bin")
    image = directory / "target.efi"
    disk = directory / "boot.img"
    run([sdk["mkifs"], "-nn", "-v", "runtime.build", image.name], directory, directory / "mkifs.log")
    run([sdk["mkfatfsimg"], "-v", "efi-fat.build", disk.name], directory, directory / "mkfatfsimg.log")
    image_digest = sha256(image)
    if read_lab_boot_efi(disk, expected_size=image.stat().st_size) != image.read_bytes():
        raise LabError(f"{case} has different EFI bytes in the built disk and the checked image.")

    manifest = directory / "release-manifest.json"
    manifest.write_text(json.dumps({
        "version": 1,
        "targets": [{
            "name": TARGETS[scenario], "image": image.name,
            "approved_policy": "../expected.bin", "approved_sha256": hashes["expected"],
        }],
    }, indent=2) + "\n", encoding="utf-8")
    report = directory / "release.json"
    wanted_exit = 1 if case == "stale" else 0
    code = run([
        sys.executable, "-m", "qnx_guard", "release", str(manifest), "--format", "json", "--out", str(report),
    ], ROOT, directory / "release.log", allowed=(wanted_exit,))
    release = json.loads(report.read_text(encoding="utf-8"))
    (target,) = release["targets"]
    policy = target["image_verification"]
    if (
        release["exit_code"] != wanted_exit
        or target["image_sha256"] != image_digest
        or target["image_startup"]["status"] != "verified"
        or policy["status"] != ("matched" if case == "expected" else "mismatch")
        or policy["expected_sha256"] != hashes["expected"]
        or policy["embedded_sha256"] != hashes[case]
    ):
        raise LabError(f"{case} release gate outcome did not match the controlled build. See {report}")
    print(f"{case}: {policy['status']} / startup verified / exit {code}", flush=True)

    extracted = directory / "extracted"
    extracted.mkdir()
    paths = [f"/proc/boot/{scenario}", "/proc/boot/app-client"]
    filters = [part for path in paths for part in ("-f", path)]
    run([sdk["dumpifs"], "-d", str(extracted), *filters, image.name], directory, directory / "dumpifs-app.log")
    application_hash = sha256(extracted / paths[0].removeprefix("/"))
    client_hash = sha256(extracted / paths[1].removeprefix("/"))
    return {
        "release_report": report.name, "release_exit_code": code,
        "policy_status": policy["status"], "startup_status": target["image_startup"]["status"],
        "packaged_policy_sha256": policy["embedded_sha256"],
        "image_sha256": image_digest, "boot_disk_sha256": sha256(disk),
        "packaged_application_sha256": application_hash,
        "packaged_client_sha256": client_hash,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--scenario", choices=("pipe", "ticks"), default="pipe")
    parser.add_argument("--ticks-source", type=Path, help="the pinned upstream ticks.c used by the ticks scenario")
    parser.add_argument("--output", type=Path, help="fresh results directory")
    add_qemu_arguments(parser)
    args = parser.parse_args()
    validate_qemu_arguments(parser, args)
    if (args.scenario == "ticks") != (args.ticks_source is not None):
        parser.error("--ticks-source is required for the ticks scenario and applies only to that scenario")
    if os.name != "nt":
        parser.error("run from an activated Windows QNX SDP Command Prompt")
    try:
        if args.output is None:
            reports = ROOT / "reports"
            reports.mkdir(exist_ok=True)
            output = Path(tempfile.mkdtemp(prefix=f"application-{args.scenario}-", dir=reports))
        else:
            output = args.output.resolve()
            output.mkdir(parents=True)
    except OSError as exc:
        parser.error(f"cannot create a fresh evidence directory: {exc}")

    print(f"Application evidence: {output}", flush=True)
    elapsed = monotonic()
    summary = {
        "status": "failed", "scenario": args.scenario, "target": TARGETS[args.scenario],
        "guest_backend": guest_backend(args), "cases": {},
    }
    if args.ticks_source is not None:
        summary["upstream"] = {"revision": TICKS_REVISION, "source_sha256": TICKS_SHA256}
    try:
        sdk = {}
        for tool in SDK_TOOLS:
            executable = shutil.which(f"{tool}.exe")
            if executable is None:
                raise LabError(f"{tool}.exe is unavailable. Activate the licensed QNX SDP environment.")
            sdk[tool] = executable
        replay = guest_replayer(args, output, validate=VALIDATORS[args.scenario])
        fixtures = FIXTURES / "applications" / args.scenario
        hashes = _build_inputs(output, fixtures, sdk, args.ticks_source)
        summary["staged_inputs_sha256"] = {
            "application": sha256(output / args.scenario),
            "client": sha256(output / "app-client"),
        }
        summary["compiled_policy_sha256"] = hashes
        cases = summary["cases"]
        for case in ("stale", "expected"):
            cases[case] = {"host": _build_image(output, case, args.scenario, fixtures, sdk, hashes)}
        for artifact in ("packaged_application_sha256", "packaged_client_sha256"):
            if cases["stale"]["host"][artifact] != cases["expected"]["host"][artifact]:
                raise LabError(f"The packaged application or client differs between candidates ({artifact}).")

        with ThreadPoolExecutor(max_workers=2) as pool:
            futures = {case: pool.submit(replay, output / case) for case in cases}
            for case, future in futures.items():
                guest = future.result()
                host = cases[case]["host"]
                if (guest["efi_from_disk_sha256"], guest["boot_disk_sha256"]) != (
                    host["image_sha256"], host["boot_disk_sha256"],
                ):
                    raise LabError(f"{case} guest boot artifacts differ from the SDK-checked image.")
                guest["serial_sha256"] = sha256(output / case / guest["serial_log"])
                cases[case]["guest"] = guest
        if cases["stale"]["guest"]["after_policy"] == cases["expected"]["guest"]["after_policy"]:
            raise LabError("Both application guests reported the same immutable policy ID.")
        summary["status"] = "passed"
    except (OSError, ValueError, LabError, KeyError) as exc:
        summary["error"] = str(exc)
        if isinstance(exc, (WslError, WindowsQemuError)):
            summary["diagnostic"] = {
                "stage": exc.log.stem, "code": exc.code, "returncode": exc.returncode,
                "log": exc.log.relative_to(output).as_posix(),
            }
    summary["elapsed_seconds"] = round(monotonic() - elapsed, 2)
    (output / "summary.json").write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")
    if summary["status"] != "passed":
        print(f"FAIL: {summary['error']}", file=sys.stderr)
        return 1
    print("PASS: the release gate and both QNX application outcomes were verified.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

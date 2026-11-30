"""Replay a deliberate typed service launch before and after QNX policy activation."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path, PurePosixPath

from qnx_guard.sdk import IMAGE_POLICY_PATH

from .ifs_lab import CURRENT_PATH, FIXTURES, ROOT, LabError, WslError, guest_result, qemu_checks, run, sha256
from .lab_fat import read_lab_boot_efi


PROBE = "bootpolicy-probe"
PROBE_PATH = f"/proc/boot/{PROBE}"
BUILD = "runtime-startup-order.build"
EARLY_LINE = f"on: Not supported ({PROBE_PATH})"
ATTACH_LINE = f"BOOTPOLICY_PROBE attached {CURRENT_PATH}"


def startup_guest_result(serial_log: Path, case: str) -> dict:
    """Accept only a complete, ordered x86-64 QNX guest observation."""
    evidence = [
        line for line in serial_log.read_text(encoding="utf-8", errors="replace").splitlines()
        if line.startswith(("QNX ", "BOOTPOLICY_", "BOOTORDER_", "policy id:", "on:"))
    ]
    if (
        len(evidence) != 13
        or evidence[0] != "BOOTPOLICY_QNX_BOOTED"
        or not re.fullmatch(r"QNX .* 8\.0\.[0-9]+ .* x86_64", evidence[1])
        or evidence[2:8] != [
            "BOOTPOLICY_POLICY_BEFORE", "policy id:0", "BOOTORDER_EARLY_LAUNCH_BEGIN",
            EARLY_LINE, "BOOTORDER_EARLY_LAUNCH_END", "BOOTPOLICY_POLICY_AFTER",
        ]
        or not re.fullmatch(r"policy id:(?!00000000)[0-9a-fA-F]{8} \(immutable\)", evidence[8])
        or evidence[9:] != [
            "BOOTORDER_POST_PUSH_LAUNCH_BEGIN", ATTACH_LINE, "BOOTORDER_POST_PUSH_LAUNCH_END",
            "BOOTPOLICY_PROBE_COMPLETE",
        ]
    ):
        raise LabError(f"{case} guest did not show the expected ordered QNX launch results. See {serial_log}")
    return {
        "qnx_uname": evidence[1],
        "before_policy": "0",
        "after_policy": evidence[8].split(":", 1)[1],
        "early_launch_line": EARLY_LINE,
        "post_push_launch_line": ATTACH_LINE,
        "attached_path": CURRENT_PATH,
        "serial_log": serial_log.name,
    }


def _reference_file(reference: Path, relative: str) -> Path:
    path = (reference / relative).resolve()
    if not path.is_relative_to(reference) or not path.is_file():
        raise LabError(f"Missing reference artifact {relative} under {reference}.")
    return path


def check_reference(reference: Path) -> tuple[Path, Path, Path, dict]:
    manifest = _reference_file(reference, "summary.json")
    summary_bytes = manifest.read_bytes()
    result = json.loads(summary_bytes)
    if not isinstance(result, dict) or (result.get("status"), result.get("scope")) != ("passed", "host_and_guest"):
        raise LabError(f"Use a passed full x86 codelab evidence directory for --reference. See {manifest}")

    verified_guests = {}
    try:
        for case in ("stale", "expected"):
            serial = _reference_file(reference, f"uefi/{case}/serial.log")
            observed = guest_result(serial, case)
            recorded = result["uefi"][case]["guest"]
            if any(recorded[key] != value for key, value in observed.items()):
                raise LabError(f"Reference {case} result differs from its raw serial log. See {serial}")
            verified_guests[case] = observed
        if verified_guests["stale"]["after_policy"] == verified_guests["expected"]["after_policy"]:
            raise LabError("Reference guests reported the same loaded policy ID.")
        approved = _reference_file(reference, "host/expected.bin")
        probe = _reference_file(reference, f"uefi/expected/{PROBE}")
        image = _reference_file(reference, "uefi/expected/target.efi")
        disk = _reference_file(reference, "uefi/expected/boot.img")
        packaged_policy = _reference_file(reference, "uefi/expected/secpol.bin")
        expected = result["uefi"]["expected"]
        image_result = expected["image"]
        approved_hash = sha256(approved)
        efi_hash = sha256(image)
        disk_hash = sha256(disk)
        probe_hash = sha256(probe)
        if (
            (image_result["status"], image_result["exit_code"], image_result["startup"]["status"])
            != ("matched", 0, "verified")
            or any(digest != approved_hash for digest in (
                result["compiled_policy_sha256"]["expected"], image_result["expected_policy_sha256"],
                image_result["embedded_policy_sha256"], sha256(packaged_policy),
            ))
            or probe_hash != expected["probe_sha256"]
            or efi_hash != image_result["image_sha256"]
            or efi_hash != expected["efi_from_disk_sha256"]
            or efi_hash != expected["guest"]["efi_from_disk_sha256"]
            or disk_hash != expected["boot_disk_sha256"]
            or disk_hash != expected["guest"]["boot_disk_sha256"]
            or read_lab_boot_efi(disk, expected_size=image.stat().st_size) != image.read_bytes()
        ):
            raise LabError(f"Reference build and boot artifacts do not match the passed result. See {manifest}")
        evidence = {
            "directory": str(reference),
            "summary_sha256": hashlib.sha256(summary_bytes).hexdigest(),
            "approved_policy_sha256": approved_hash,
            "probe_sha256": probe_hash,
            "packaged_probe_sha256": expected["packaged_probe_sha256"],
            "efi_sha256": efi_hash,
            "boot_disk_sha256": disk_hash,
            "normal_guest": verified_guests["expected"],
        }
    except (KeyError, TypeError) as exc:
        raise LabError(f"Reference summary is missing full x86 codelab evidence. See {manifest}") from exc
    return approved, probe, image, evidence


def _extract_probe(image: Path, directory: Path, dumpifs: str) -> Path:
    destination = directory / "probe-extraction"
    destination.mkdir()
    run([dumpifs, "-d", str(destination), "-f", PROBE_PATH, str(image)], directory, directory / "dumpifs-probe.log")
    return _reference_file(destination, PROBE_PATH.removeprefix("/"))


def require_startup_violation(report: Path, approved_hash: str) -> dict:
    result = json.loads(report.read_text(encoding="utf-8"))
    verification = result["image_verification"]
    startup = result["image_startup"]
    evidence = startup["evidence"]
    typed = ("typed_launch", f"on -T lab_probe_t {PROBE_PATH}")
    if (
        (verification["status"], verification["policy_path"], verification["returncode"],
         verification["expected_origin"], verification["expected_sha256"], verification["embedded_sha256"])
        != ("matched", IMAGE_POLICY_PATH, 0, "approved_binary", approved_hash, approved_hash)
        or (startup["status"], startup["exit_code"], startup["returncode"], startup["script_path"],
            startup["evidence_count"]) != ("violation", 1, 0, "/proc/boot/.script", 3)
        or [(event["kind"], event["text"]) for event in evidence] != [typed, ("default_push", "secpolpush"), typed]
        or not 0 < evidence[0]["ordinal"] < evidence[1]["ordinal"] < evidence[2]["ordinal"]
    ):
        raise LabError(f"Expected matching approved policy and a typed-launch ordering violation. See {report}")
    return {"policy": verification, "startup": startup, "report": report.name, "exit_code": 1}


def build_variant(directory: Path, approved: Path, probe: Path, sdk: dict[str, str], reference: dict) -> dict:
    directory.mkdir()
    for name in (BUILD, "efi-fat.build"):
        shutil.copyfile(FIXTURES / name, directory / name)
    pinned_policy = directory / "approved.bin"
    shutil.copyfile(approved, pinned_policy)
    shutil.copyfile(pinned_policy, directory / "secpol.bin")
    shutil.copyfile(probe, directory / PROBE)
    if sha256(pinned_policy) != reference["approved_policy_sha256"] or sha256(directory / PROBE) != reference["probe_sha256"]:
        raise LabError("Reference policy or probe changed while copying the build inputs.")

    commands = (
        ("mkifs", "-nn", "-v", BUILD, "target.efi"),
        ("mkfatfsimg", "-v", "efi-fat.build", "boot.img"),
        ("dumpifs", "target.efi"),
    )
    for tool, *parameters in commands:
        run([sdk[tool], *parameters], directory, directory / f"{tool}.log")
    image = directory / "target.efi"
    report = directory / "image-check.json"
    run([
        sys.executable, "-m", "qnx_guard", "--image", str(image), "--expected-policy-bin", str(pinned_policy),
        "--check-image-startup", "--format", "json", "--out", str(report),
    ], ROOT, directory / "image-check.log", allowed=(1,))
    validated = require_startup_violation(report, reference["approved_policy_sha256"])
    return {**validated, "image_sha256": sha256(image)}


def main() -> int:
    parser = argparse.ArgumentParser(description="Replay a QNX x86-64 typed launch before and after policy activation.")
    parser.add_argument("--reference", type=Path, required=True, help="directory from a passed full x86 codelab run")
    parser.add_argument("--output", type=Path, help="new results directory (default: a fresh directory under reports)")
    parser.add_argument("--wsl-distro", default="Ubuntu", help="WSL distribution with QEMU support (default: Ubuntu)")
    parser.add_argument("--qemu-root", help="absolute WSL path to an extracted Ubuntu QEMU sysroot")
    parser.add_argument("--boot-timeout", type=int, default=25, help="QEMU timeout in seconds (default: 25)")
    args = parser.parse_args()
    if args.qemu_root and not PurePosixPath(args.qemu_root).is_absolute():
        parser.error("--qemu-root must be an absolute Linux path inside WSL")
    if args.boot_timeout < 1:
        parser.error("--boot-timeout must be positive")
    if os.name != "nt":
        parser.error("run this replay in an activated Windows QNX SDP Command Prompt")

    reference_dir = args.reference.resolve()
    try:
        if args.output is None:
            reports = (ROOT / "reports").resolve()
            if reports.is_relative_to(reference_dir):
                parser.error("use --output to create results outside the reference evidence")
            reports.mkdir(exist_ok=True)
            output = Path(tempfile.mkdtemp(prefix="startup-guest-", dir=reports))
        else:
            output = args.output.resolve()
            if output.is_relative_to(reference_dir):
                parser.error("use an output directory outside the reference evidence")
            output.mkdir(parents=True, exist_ok=False)
    except OSError as exc:
        parser.error(f"cannot create a fresh results directory: {exc}")

    print(f"Lab evidence: {output}", flush=True)
    summary: dict = {
        "status": "failed", "scope": "x86_64_startup_order_guest",
        "command": [sys.executable, "-m", "evaluation.startup_guest_lab", *sys.argv[1:]],
    }
    try:
        sdk = {}
        for tool in ("mkifs", "mkfatfsimg", "dumpifs"):
            executable = shutil.which(f"{tool}.exe")
            if executable is None:
                raise LabError(f"{tool}.exe is unavailable. Activate your licensed QNX SDP environment first.")
            sdk[tool] = executable
        wsl = shutil.which("wsl.exe")
        if wsl is None:
            raise LabError("wsl.exe is unavailable. The startup-order guest replay requires WSL and QEMU.")
        approved, probe, normal_image, reference = check_reference(reference_dir)
        summary["reference"] = reference

        normal_extract = output / "reference-extraction"
        normal_extract.mkdir()
        normal_probe = _extract_probe(normal_image, normal_extract, sdk["dumpifs"])
        normal_probe_bytes = normal_probe.read_bytes()
        if (
            sha256(normal_image) != reference["efi_sha256"]
            or hashlib.sha256(normal_probe_bytes).hexdigest() != reference["packaged_probe_sha256"]
        ):
            raise LabError("SDK extraction from the normal EFI does not match the reference result.")

        variant = output / "early"
        checked = build_variant(variant, approved, probe, sdk, reference)
        summary["variant"] = checked
        packaged_probe = _extract_probe(variant / "target.efi", variant, sdk["dumpifs"])
        if packaged_probe.read_bytes() != normal_probe_bytes:
            raise LabError("The order variant and normal EFI contain different packaged probes.")
        boot_disk = variant / "boot.img"
        efi = (variant / "target.efi").read_bytes()
        extracted = read_lab_boot_efi(boot_disk, expected_size=len(efi))
        if efi != extracted:
            raise LabError("The native FAT12 check found a different EFI inside the order variant disk.")
        checked.update({
            "packaged_probe_sha256": sha256(packaged_probe), "boot_disk_sha256": sha256(boot_disk),
            "efi_from_disk_sha256": hashlib.sha256(extracted).hexdigest(),
        })
        if checked["image_sha256"] != checked["efi_from_disk_sha256"]:
            raise LabError("The order variant EFI changed after the host check.")
        print("Host: approved policy matched; compiled startup order violation (exit 1).", flush=True)

        guest = qemu_checks(
            variant, [wsl, "--distribution", args.wsl_distro], args.qemu_root, args.boot_timeout,
            validate=startup_guest_result,
        )
        if any(guest[key] != checked[key] for key in ("boot_disk_sha256", "efi_from_disk_sha256")):
            raise LabError("The booted disk or mcopy extraction differs from the Windows host checks.")
        if guest["after_policy"] != reference["normal_guest"]["after_policy"]:
            raise LabError("The order variant and normal guest reported different active policy IDs.")
        summary["guest"] = guest
        summary["status"] = "passed"
        print(f"Before push: {guest['early_launch_line']}", flush=True)
        print(f"After push: {guest['post_push_launch_line']}", flush=True)
    except (LabError, OSError, ValueError, KeyError, TypeError, subprocess.TimeoutExpired) as exc:
        summary["error"] = str(exc)
        if isinstance(exc, WslError):
            summary["diagnostic"] = {
                "stage": exc.log.stem, "code": exc.code, "returncode": exc.returncode,
                "log": exc.log.relative_to(output).as_posix(),
            }
        print(f"FAIL: {exc}", file=sys.stderr)
    (output / "summary.json").write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")
    if summary["status"] == "passed":
        print("PASS: QNX startup-order guest replay verified.")
        return 0
    return 1


if __name__ == "__main__":
    raise SystemExit(main())

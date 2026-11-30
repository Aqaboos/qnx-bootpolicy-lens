"""Build and boot two QNX policies with one shared immutable policy ID."""

from __future__ import annotations

import argparse
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
import json
import os
from pathlib import Path
import shutil
import sys
import tempfile
from time import monotonic

from qnx_guard.sdk import IMAGE_POLICY_PATH

from .ifs_lab import (
    FIXTURES, ROOT, SDK_TOOLS, LabError, WslError, add_qemu_arguments, guest_backend,
    guest_replayer, run, sha256, validate_qemu_arguments,
)
from .lab_fat import read_lab_boot_efi
from .windows_qemu import WindowsQemuError


RECEIPT = "boot-policy-receipt"
PROBE = "bootpolicy-probe"
TARGET = "x86-64 UEFI"
POLICY_NUMBER = 1701
ACTIVE_ID = f"{POLICY_NUMBER | 0x80000000:08x}"
RECEIPT_ANCHOR = "    display_msg BOOTPOLICY_POLICY_AFTER\n    secpol -Q\n"


def build_tools(output: Path, sdk: dict[str, str]) -> None:
    for source, libraries in ((RECEIPT, ["-lsecpol", "-lcrypto"]), (PROBE, [])):
        filename = f"{source}.c"
        shutil.copyfile(FIXTURES / filename, output / filename)
        run([
            sdk["qcc"], "-Vgcc_ntox86_64", "-Wall", "-Wextra", "-Werror",
            "-o", source, filename, *libraries,
        ], output, output / f"{source}.qcc.log")
    for case, binary in (("expected", "approved.bin"), ("stale", "stale.bin")):
        filename = f"{case}.policy"
        shutil.copyfile(FIXTURES / filename, output / filename)
        run([
            sdk["secpolcompile"], "-p", str(POLICY_NUMBER), "-o", binary, filename,
        ], output, output / f"{case}.secpolcompile.log")
    if sha256(output / "approved.bin") == sha256(output / "stale.bin"):
        raise LabError("The two policy sources produced identical compiled bytes.")


def build_case(output: Path, case: str, policy: Path, sdk: dict[str, str]) -> dict:
    directory = output / case
    directory.mkdir()
    runtime = (FIXTURES / "runtime.build").read_text(encoding="utf-8")
    if runtime.count(RECEIPT_ANCHOR) != 1:
        raise LabError("The x86 runtime buildfile is missing the unique post-push measurement point.")
    runtime = runtime.replace(RECEIPT_ANCHOR, RECEIPT_ANCHOR + f"    /proc/boot/{RECEIPT}\n")
    runtime += f"\nlibcrypto.so.3\nlibsocket.so.4\n[perms=0755] {RECEIPT}=./{RECEIPT}\n"
    (directory / "runtime.build").write_text(runtime, encoding="utf-8")
    for artifact in (output / RECEIPT, output / PROBE, FIXTURES / "efi-fat.build"):
        shutil.copyfile(artifact, directory / artifact.name)
    shutil.copyfile(policy, directory / "secpol.bin")

    image = directory / "target.efi"
    disk = directory / "boot.img"
    run([sdk["mkifs"], "-nn", "-v", "runtime.build", image.name], directory, directory / "mkifs.log")
    run([sdk["mkfatfsimg"], "-v", "efi-fat.build", disk.name], directory, directory / "mkfatfsimg.log")
    extracted = directory / "extracted"
    extracted.mkdir()
    artifacts = (IMAGE_POLICY_PATH, f"/proc/boot/{RECEIPT}", f"/proc/boot/{PROBE}")
    files = [argument for path in artifacts for argument in ("-f", path)]
    run([sdk["dumpifs"], "-d", str(extracted), *files, image.name], directory, directory / "dumpifs.log")
    policy_sha256, receipt_sha256, probe_sha256 = (
        sha256(extracted / path.removeprefix("/")) for path in artifacts
    )
    if policy_sha256 != sha256(policy):
        raise LabError(f"{case} SDK-extracted policy does not match its compiled build input.")
    efi_from_disk = read_lab_boot_efi(disk, expected_size=image.stat().st_size)
    if efi_from_disk != image.read_bytes():
        raise LabError(f"{case} FAT disk does not contain the SDK-checked EFI.")
    return {
        "image_sha256": sha256(image), "disk_sha256": sha256(disk),
        "policy_sha256": policy_sha256,
        "receipt_executable_sha256": receipt_sha256, "probe_sha256": probe_sha256,
    }


def approve(output: Path, expected: dict) -> Path:
    manifest = output / "release-manifest.json"
    report = output / "approved-release.json"
    manifest.write_text(json.dumps({
        "version": 1,
        "targets": [{
            "name": TARGET, "image": "expected/target.efi", "approved_policy": "approved.bin",
            "approved_sha256": expected["policy_sha256"],
            "expected_policy_id": ACTIVE_ID,
        }],
    }, indent=2) + "\n", encoding="utf-8")
    run([
        sys.executable, "-m", "qnx_guard", "release", str(manifest), "--format", "json", "--out", str(report),
    ], ROOT, output / "release.log")
    (approved,) = json.loads(report.read_text(encoding="utf-8"))["targets"]
    if (
        (approved["status"], approved["image_sha256"]) != ("passed", expected["image_sha256"])
        or approved["expected_policy_id"] != ACTIVE_ID
        or approved["image_startup"]["status"] != "verified"
        or approved["image_verification"]["embedded_sha256"] != expected["policy_sha256"]
    ):
        raise LabError(f"The release gate did not approve the expected QNX image. See {report}.")
    return report


def observe(
    directory: Path, approval: Path, build: dict, approved: dict, replay: Callable[[Path], dict],
) -> dict:
    case = directory.name
    guest = replay(directory)
    if (
        (guest["efi_from_disk_sha256"], guest["boot_disk_sha256"])
        != (build["image_sha256"], build["disk_sha256"])
        or guest["after_policy"] != f"{ACTIVE_ID} (immutable)"
    ):
        raise LabError(f"{case} booted a different EFI or reported another policy ID.")
    serial = directory / "serial.log"
    report = directory / "boot-verification.json"
    expected_code = 0 if case == "expected" else 1
    result = run([
        sys.executable, "-m", "qnx_guard", "verify-boot", str(approval),
        "--target", TARGET, "--serial", str(serial),
        "--format", "json", "--out", str(report),
    ], ROOT, directory / "verify-boot.log", allowed=(expected_code,))
    checked = json.loads(report.read_text(encoding="utf-8"))
    expected_policy_result = "matched" if expected_code == 0 else "mismatch"
    if (
        checked["exit_code"] != result
        or checked["checks"] != {"policy_file": expected_policy_result, "active_policy_id": "matched"}
        or checked["release_image_sha256"] != approved["image_sha256"]
        or checked["approved_policy_sha256"] != approved["policy_sha256"]
        or checked["observed_policy_sha256"] != build["policy_sha256"]
        or checked["expected_active_policy_id"] != ACTIVE_ID
        or checked["observed_active_policy_id"] != ACTIVE_ID
        or checked["observed_immutable"] is not True
    ):
        raise LabError(f"{case} boot receipt did not reproduce the expected comparison. See {report}.")

    # The product CLI accepts one receipt from any point in one trusted log.
    # The lab additionally requires this receipt between activation and the path probes.
    console = serial.read_text(encoding="utf-8", errors="replace").splitlines()
    receipt_index = next(
        index for index, line in enumerate(console) if line.lstrip("\x11\x13").startswith("BOOT_POLICY_V1")
    )
    probe_index = next(index for index, line in enumerate(console) if line.startswith("BOOTPOLICY_PROBE attach"))
    if not console.index(f"policy id:{ACTIVE_ID} (immutable)") < receipt_index < probe_index:
        raise LabError(f"{case} receipt did not appear between activation and the path probes. See {serial}.")

    print(f"{case}: active ID {ACTIVE_ID}, policy file {expected_policy_result} (verify-boot exit {result})",
          flush=True)
    return {"guest": guest, "verification": checked, "verification_report": report.name}


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Use native QNX 8.0 builds and offline QEMU to test one immutable ID against two policy files.",
        epilog="The lab passes only when verify-boot accepts the approved guest and rejects the same-ID stale guest.",
    )
    parser.add_argument("--output", type=Path, help="new evidence directory (default: fresh directory under reports)")
    add_qemu_arguments(parser)
    args = parser.parse_args()
    validate_qemu_arguments(parser, args)
    if os.name != "nt":
        parser.error("run the lab in an activated Windows QNX SDP Command Prompt")

    try:
        if args.output is None:
            reports = ROOT / "reports"
            reports.mkdir(exist_ok=True)
            output = Path(tempfile.mkdtemp(prefix="boot-receipt-", dir=reports))
        else:
            output = args.output.resolve()
            output.mkdir(parents=True, exist_ok=False)
    except OSError as exc:
        parser.error(f"cannot create a fresh evidence directory: {exc}")

    start = monotonic()
    summary: dict = {
        "status": "failed", "scope": "x86_64_boot_receipt", "requested_policy_number": POLICY_NUMBER,
        "expected_active_policy_id": ACTIVE_ID, "cases": {}, "guest_backend": guest_backend(args),
        "command": [sys.executable, "-m", "evaluation.boot_receipt_lab", *sys.argv[1:]],
    }
    print(f"Lab evidence: {output}", flush=True)
    try:
        sdk = {}
        for tool in SDK_TOOLS:
            executable = shutil.which(f"{tool}.exe")
            if executable is None:
                raise LabError(f"{tool}.exe is unavailable. Activate your licensed QNX SDP environment first.")
            sdk[tool] = executable
        replay = guest_replayer(args, output)
        build_tools(output, sdk)
        cases = summary["cases"]
        for case, binary in (("expected", "approved.bin"), ("stale", "stale.bin")):
            cases[case] = {"build": build_case(output, case, output / binary, sdk)}
        approved = cases["expected"]["build"]
        stale = cases["stale"]["build"]
        # mkifs can transform ELF inputs when it packages them. Compare
        # the SDK-extracted binaries that actually went inside each image.
        for artifact in ("receipt_executable_sha256", "probe_sha256"):
            if approved[artifact] != stale[artifact]:
                raise LabError(f"The packaged executable differs between the two guests ({artifact}).")
        report = approve(output, approved)
        summary["approval"] = report.name
        with ThreadPoolExecutor(max_workers=2) as pool:
            guests = {
                case: pool.submit(observe, output / case, report, data["build"], approved, replay)
                for case, data in cases.items()
            }
            for case, future in guests.items():
                cases[case].update(future.result())
        summary["status"] = "passed"
    except (LabError, OSError, ValueError, KeyError, StopIteration) as exc:
        summary["error"] = str(exc)
        if isinstance(exc, (WslError, WindowsQemuError)):
            summary["diagnostic"] = {
                "stage": exc.log.stem, "code": exc.code, "log": str(exc.log), "returncode": exc.returncode,
            }
    summary["elapsed_seconds"] = round(monotonic() - start, 2)
    (output / "summary.json").write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")
    if summary["status"] == "passed":
        print("PASS: both guests reported the same immutable ID and only the approved policy file passed.")
        return 0
    print(f"FAIL: {summary['error']}", file=sys.stderr)
    return 1


if __name__ == "__main__":
    raise SystemExit(main())


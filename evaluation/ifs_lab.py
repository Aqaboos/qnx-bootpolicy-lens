"""Build the BootPolicy Lens lab images and check both QNX guests from Windows."""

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


ROOT = Path(__file__).resolve().parents[1]
FIXTURES = ROOT / "examples" / "ifs"
SDK_TOOLS = ("secpolcompile", "mkifs", "qcc", "mkfatfsimg", "dumpifs")
CURRENT_PATH = "/dev/bootpolicy-lab"
RETIRED_PATH = "/dev/bootpolicy-old"


class LabError(Exception):
    """A prerequisite, command, or result failed."""


def run(
    command: list[str],
    cwd: Path,
    log: Path,
    *,
    allowed: tuple[int, ...] = (0,),
    timeout: int = 120,
) -> int:
    with log.open("xb") as output:
        try:
            result = subprocess.run(
                command,
                cwd=cwd,
                stdin=subprocess.DEVNULL,
                stdout=output,
                stderr=subprocess.STDOUT,
                timeout=timeout,
                check=False,
            )
        except subprocess.TimeoutExpired as exc:
            raise LabError(f"{log.stem} timed out after {timeout}s. See {log}") from exc
    if result.returncode not in allowed:
        raise LabError(f"{log.stem} exited {result.returncode}, expected {allowed}. See {log}")
    return result.returncode


def sha256(path: Path) -> str:
    data = path.read_bytes()
    if not data:
        raise LabError(f"Empty artifact: {path}")
    return hashlib.sha256(data).hexdigest()


def check_image(
    image: Path,
    status: str,
    exit_code: int,
    approved_hash: str,
    packaged_hash: str | None,
) -> dict:
    report = image.with_suffix(".json")
    command = [
        sys.executable, "-m", "qnx_guard", "--policy", str(FIXTURES / "expected.policy"),
        "--image", str(image), "--format", "json", "--out", str(report),
    ]
    code = run(command, ROOT, image.with_name(f"{image.name}.lens.log"), allowed=(exit_code,))
    verification = json.loads(report.read_text(encoding="utf-8"))["image_verification"]
    observed = (
        verification["status"], verification["policy_path"], verification["returncode"],
        verification["expected_sha256"], verification["embedded_sha256"],
    )
    wanted = (status, IMAGE_POLICY_PATH, 0, approved_hash, packaged_hash)
    if observed != wanted:
        raise LabError(f"Unexpected image verification for {image.name}. See {report}")
    print(f"{image.relative_to(image.parents[1])}: {status} (exit {code})", flush=True)
    return {
        "exit_code": code, "status": status, "image_sha256": sha256(image),
        "expected_policy_sha256": approved_hash, "embedded_policy_sha256": packaged_hash,
        "report": report.name,
    }


def host_checks(directory: Path, sdk: dict[str, str], results: dict) -> dict[str, str]:
    directory.mkdir()
    for name in ("boot.build", "stale.policy", "expected.policy"):
        shutil.copyfile(FIXTURES / name, directory / name)

    hashes = {}
    for policy in ("stale", "expected"):
        run(
            [sdk["secpolcompile"], "-o", f"{policy}.bin", f"{policy}.policy"],
            directory, directory / f"{policy}.compile.log",
        )
        hashes[policy] = sha256(directory / f"{policy}.bin")
    if hashes["stale"] == hashes["expected"]:
        raise LabError("The stale and approved source policies compiled to identical bytes.")

    build_text = (directory / "boot.build").read_text(encoding="utf-8")
    (directory / "image.build").write_text(
        build_text + f"\n[uid=0 gid=0 perms=0444] {IMAGE_POLICY_PATH}=./secpol.bin\n",
        encoding="utf-8",
    )
    for case, policy, status, code in (
        ("stale", "stale", "mismatch", 1),
        ("fixed", "expected", "matched", 0),
        ("missing", None, "missing", 1),
    ):
        buildfile = "boot.build"
        if policy:
            shutil.copyfile(directory / f"{policy}.bin", directory / "secpol.bin")
            buildfile = "image.build"
        image = directory / f"{case}.ifs"
        run([sdk["mkifs"], "-nn", buildfile, image.name], directory, directory / f"{case}.mkifs.log")
        results[case] = check_image(image, status, code, hashes["expected"], hashes.get(policy))
    return hashes


def guest_result(serial_log: Path, case: str) -> dict:
    console = serial_log.read_text(encoding="utf-8", errors="replace").splitlines()
    evidence = [
        line for line in console
        if line.startswith(("QNX ", "BOOTPOLICY_", "policy id:"))
    ]
    allowed_path, denied_path = (
        (RETIRED_PATH, CURRENT_PATH) if case == "stale" else (CURRENT_PATH, RETIRED_PATH)
    )
    allow_line = f"BOOTPOLICY_PROBE attached {allowed_path}"
    deny_line = f"BOOTPOLICY_PROBE attach {denied_path} failed: Permission denied (13)"
    paths = [deny_line, allow_line] if case == "stale" else [allow_line, deny_line]
    if (
        len(evidence) != 9
        or evidence[0] != "BOOTPOLICY_QNX_BOOTED"
        or not re.fullmatch(r"QNX .* 8\.0\.[0-9]+ .* x86_64", evidence[1])
        or evidence[2:5] != ["BOOTPOLICY_POLICY_BEFORE", "policy id:0", "BOOTPOLICY_POLICY_AFTER"]
        or not re.fullmatch(r"policy id:[0-9a-fA-F]{8} \(immutable\)", evidence[5])
        or evidence[6:] != [*paths, "BOOTPOLICY_PROBE_COMPLETE"]
    ):
        raise LabError(f"{case} guest did not show the expected QNX version, policy transition, and attachments. See {serial_log}")
    return {
        "qnx_uname": evidence[1], "before_policy": "0", "after_policy": evidence[5].split(":", 1)[1],
        "allowed_path": allowed_path, "denied_path": denied_path, "denied_errno": 13,
        "serial_log": serial_log.name,
    }


def qemu_checks(directory: Path, wsl: list[str], qemu_root: str | None, boot_timeout: int) -> dict:
    with (directory / "wsl-path.log").open("xb") as errors:
        translated = subprocess.run(
            [*wsl, "--exec", "wslpath", "-a", "-u", str(directory)],
            stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=errors, timeout=30, check=False,
        )
    mounted = translated.stdout.decode("utf-8", errors="replace").strip()
    if translated.returncode != 0 or not mounted.startswith("/"):
        raise LabError(f"WSL could not resolve {directory}. See {directory / 'wsl-path.log'}")
    launch = [*wsl, "--cd", mounted, "--exec"]
    usr = PurePosixPath(qemu_root or "/", "usr")
    firmware = usr / "share" / "OVMF"
    env = ["env"]
    qemu = "qemu-system-x86_64"
    mcopy = "mcopy"
    if qemu_root:
        libs = usr / "lib" / "x86_64-linux-gnu"
        env.extend([f"LD_LIBRARY_PATH={libs}", f"QEMU_MODULE_DIR={libs / 'qemu'}"])
        qemu = str(usr / "bin" / qemu)
        mcopy = str(usr / "bin" / mcopy)

    copy = [*launch, *env, "MTOOLS_SKIP_CHECK=1", mcopy]
    run([*copy, "-i", "boot.img", "::/EFI/BOOT/BOOTX64.EFI", "efi-from-disk.efi"], directory, directory / "fat-extract.log")
    checked_efi = directory / "target.efi"
    boot_efi = directory / "efi-from-disk.efi"
    if checked_efi.read_bytes() != boot_efi.read_bytes():
        raise LabError(f"EFI extracted from the FAT disk does not match the checked EFI in {directory}")

    vars_name = "OVMF_VARS_4M.fd"
    run([*launch, "cp", "--", str(firmware / vars_name), vars_name], directory, directory / "ovmf-copy.log")
    # QEMU's legacy -drive option uses doubled commas to escape commas in paths.
    code_firmware = str(firmware / "OVMF_CODE_4M.fd").replace(",", ",,")
    console = directory / "serial.log"
    command = [
        *launch, "timeout", "--kill-after=3s", f"{boot_timeout}s", *env, qemu,
        "-L", str(usr / "share" / "qemu"), "-machine", "q35,accel=tcg", "-cpu", "max",
        "-m", "512", "-nodefaults", "-display", "none", "-monitor", "none", "-serial", "stdio",
        "-nic", "none", "-no-reboot", "-drive", f"if=pflash,format=raw,readonly=on,file={code_firmware}",
        "-drive", f"if=pflash,format=raw,file={vars_name}",
        "-drive", "file=boot.img,format=raw,if=ide,snapshot=on",
    ]
    code = run(command, directory, console, allowed=(0, 124), timeout=boot_timeout + 15)
    observed = guest_result(console, directory.name)
    print(f"QEMU {directory.name}: allowed {observed['allowed_path']}; denied {observed['denied_path']}", flush=True)
    return {
        "boot_disk_sha256": sha256(directory / "boot.img"),
        "efi_from_disk_sha256": sha256(boot_efi),
        "qemu_exit_code": code,
        **observed,
    }


def uefi_checks(output: Path, sdk: dict[str, str], args: argparse.Namespace, hashes: dict, results: dict) -> None:
    wsl = [str(shutil.which("wsl.exe")), "--distribution", args.wsl_distro]
    for case, status, code in (("stale", "mismatch", 1), ("expected", "matched", 0)):
        directory = output / case
        directory.mkdir(parents=True)
        for name in ("runtime.build", "bootpolicy-probe.c", "efi-fat.build"):
            shutil.copyfile(FIXTURES / name, directory / name)
        shutil.copyfile(FIXTURES / f"{case}.policy", directory / "source.policy")
        commands = (
            ("qcc", "-Vgcc_ntox86_64", "-Wall", "-Wextra", "-Werror", "-o", "bootpolicy-probe", "bootpolicy-probe.c"),
            ("secpolcompile", "-o", "secpol.bin", "source.policy"),
            ("mkifs", "-nn", "-v", "runtime.build", "target.efi"),
            ("mkfatfsimg", "-v", "efi-fat.build", "boot.img"),
            ("dumpifs", "target.efi"),
        )
        for tool, *parameters in commands:
            run([sdk[tool], *parameters], directory, directory / f"{tool}.log")
        if sha256(directory / "secpol.bin") != hashes[case]:
            raise LabError(f"The UEFI {case} policy does not match the independently compiled lab policy.")
        results[case] = {
            "image": check_image(directory / "target.efi", status, code, hashes["expected"], hashes[case]),
            "probe_sha256": sha256(directory / "bootpolicy-probe"),
        }
        results[case]["guest"] = qemu_checks(directory, wsl, args.qemu_root, args.boot_timeout)
    if results["expected"]["probe_sha256"] != results["stale"]["probe_sha256"]:
        raise LabError("The two guest probe binaries differ.")
    if results["expected"]["guest"]["after_policy"] == results["stale"]["guest"]["after_policy"]:
        raise LabError("Both guests reported the same loaded policy ID.")


def main() -> int:
    parser = argparse.ArgumentParser(description="Run the Windows QNX SDK and WSL QEMU codelab checks.")
    parser.add_argument("--output", type=Path, help="new results directory (default: a fresh directory under reports)")
    parser.add_argument("--wsl-distro", default="Ubuntu", help="WSL distribution with QEMU support (default: Ubuntu)")
    parser.add_argument("--qemu-root", help="absolute WSL path to an extracted Ubuntu QEMU sysroot; defaults to system packages")
    parser.add_argument("--boot-timeout", type=int, default=25, help="QEMU timeout in seconds per guest (default: 25)")
    args = parser.parse_args()
    if args.qemu_root and not PurePosixPath(args.qemu_root).is_absolute():
        parser.error("--qemu-root must be an absolute Linux path inside WSL")
    if args.boot_timeout < 1:
        parser.error("--boot-timeout must be positive")
    if os.name != "nt":
        parser.error("run this lab on Windows using an activated QNX SDP Command Prompt")
    try:
        if args.output is None:
            reports = ROOT / "reports"
            reports.mkdir(exist_ok=True)
            output = Path(tempfile.mkdtemp(prefix="ifs-lab-", dir=reports))
        else:
            output = args.output.resolve()
            output.mkdir(parents=True, exist_ok=False)
    except OSError as exc:
        parser.error(f"cannot create a fresh results directory: {exc}")

    print(f"Lab evidence: {output}", flush=True)
    summary: dict = {"status": "failed", "host": {}, "uefi": {}}
    try:
        sdk = {}
        for tool in SDK_TOOLS:
            path = shutil.which(f"{tool}.exe")
            if path is None:
                raise LabError(f"{tool}.exe is unavailable. Activate your licensed QNX SDP environment and try again.")
            sdk[tool] = path
        if shutil.which("wsl.exe") is None:
            raise LabError("wsl.exe is unavailable. Install WSL with Ubuntu and QEMU support.")
        hashes = host_checks(output / "host", sdk, summary["host"])
        summary["compiled_policy_sha256"] = hashes
        uefi_checks(output / "uefi", sdk, args, hashes, summary["uefi"])
        summary["status"] = "passed"
    except (LabError, OSError, ValueError, KeyError, subprocess.TimeoutExpired) as exc:
        summary["error"] = str(exc)
        print(f"FAIL: {exc}", file=sys.stderr)
    (output / "summary.json").write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")
    if summary["status"] == "passed":
        print("PASS: three IFS checks and both QNX guests verified.")
        return 0
    return 1


if __name__ == "__main__":
    raise SystemExit(main())

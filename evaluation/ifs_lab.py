"""Build the BootPolicy Lens lab images and check both QNX guests from Windows."""

from __future__ import annotations

import argparse
import codecs
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from collections.abc import Callable
from functools import partial
from pathlib import Path, PurePosixPath

from evaluation.lab_fat import read_lab_boot_efi
from evaluation.lab_report import render_lab_report
from evaluation.windows_qemu import WindowsQemuError, configure_windows_qemu, windows_qemu_checks
from qnx_guard.sdk import IMAGE_POLICY_PATH


ROOT = Path(__file__).resolve().parents[1]
FIXTURES = ROOT / "examples" / "ifs"
SDK_TOOLS = ("secpolcompile", "mkifs", "qcc", "mkfatfsimg", "dumpifs")
CURRENT_PATH = "/dev/bootpolicy-lab"
RETIRED_PATH = "/dev/bootpolicy-old"
WSL_ERROR_CODE = re.compile(r"(?:^|[:：])[ \t]*(Wsl(?:/[A-Za-z0-9_-]+)+)[ \t]*$", re.MULTILINE)


class LabError(Exception):
    """A prerequisite, command, or result failed."""


class WslError(LabError):
    def __init__(self, log: Path, code: str, message: str, returncode: int | None = None):
        self.log = log
        self.code = code
        self.returncode = returncode
        if code.endswith("/E_ACCESSDENIED"):
            message += " Windows denied WSL access. Run from a Windows session with access to the WSL distribution."
        if code.endswith("/WSL_E_DISTRO_NOT_FOUND"):
            message += " Select an installed distribution with --wsl-distro."
        super().__init__(f"{log.stem} ({code}): {message} See {log}")


def run(
    command: list[str],
    cwd: Path,
    log: Path,
    *,
    allowed: tuple[int, ...] = (0,),
    timeout: int = 120,
) -> int:
    with log.open("xb") as output:
        output.write(("[command]\n" + json.dumps(command) + "\n[output]\n").encode("utf-8"))
        output.flush()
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


def decode_wsl_output(data: bytes | None) -> str:
    if not data:
        return ""
    if data.startswith((codecs.BOM_UTF16_LE, codecs.BOM_UTF16_BE)):
        encoding = "utf-16"
    else:
        # wsl.exe can emit BOM-less UTF-16LE diagnostics; Linux tools emit UTF-8.
        sample = data[:1024]
        odd_nuls = sample[1::2].count(0)
        even_nuls = sample[::2].count(0)
        looks_utf16le = odd_nuls >= max(2, len(sample) // 8) and odd_nuls > 2 * even_nuls
        encoding = "utf-16-le" if looks_utf16le or b"W\x00s\x00l\x00/\x00" in data else "utf-8-sig"
    return data.decode(encoding, errors="replace").replace("\r\n", "\n")


def capture_wsl_log(log: Path, stdout: bytes | None, stderr: bytes | None) -> tuple[str, str]:
    stdout_text = decode_wsl_output(stdout)
    stderr_text = decode_wsl_output(stderr)
    stdout_section = stdout_text.rstrip("\n") or "(empty)"
    stderr_section = stderr_text.rstrip("\n") or "(empty)"
    with log.open("x", encoding="utf-8", newline="\n") as output:
        output.write(f"[stdout]\n{stdout_section}\n[stderr]\n{stderr_section}\n")
    return stdout_text, stderr_text


def run_wsl(
    command: list[str],
    cwd: Path,
    log: Path,
    *,
    allowed: tuple[int, ...] = (0,),
    timeout: int = 120,
) -> subprocess.CompletedProcess[str]:
    try:
        result = subprocess.run(
            command, cwd=cwd, stdin=subprocess.DEVNULL, capture_output=True, timeout=timeout, check=False,
        )
    except subprocess.TimeoutExpired as exc:
        stdout, stderr = capture_wsl_log(log, exc.stdout, exc.stderr)
        error = WSL_ERROR_CODE.search(stdout) or WSL_ERROR_CODE.search(stderr)
        code = error.group(1) if error else "wsl_timeout"
        raise WslError(log, code, f"WSL command timed out after {timeout}s.") from exc
    except OSError as exc:
        capture_wsl_log(log, None, str(exc).encode("utf-8"))
        raise WslError(log, "wsl_launch_failed", "Could not launch the WSL command.") from exc

    stdout, stderr = capture_wsl_log(log, result.stdout, result.stderr)
    error = WSL_ERROR_CODE.search(stdout) or WSL_ERROR_CODE.search(stderr)
    if error:
        raise WslError(log, error.group(1), f"WSL reported a diagnostic and exited {result.returncode}.", result.returncode)
    if result.returncode not in allowed:
        raise WslError(log, "wsl_command_failed", f"WSL command exited {result.returncode}, expected {allowed}.", result.returncode)
    return subprocess.CompletedProcess(command, result.returncode, stdout, stderr)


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
    *,
    check_startup: bool = False,
) -> dict:
    report = image.with_suffix(".json")
    command = [
        sys.executable, "-m", "qnx_guard", "--policy", str(FIXTURES / "expected.policy"),
        "--image", str(image), "--format", "json", "--out", str(report),
    ]
    if check_startup:
        command.append("--check-image-startup")
    code = run(command, ROOT, image.with_name(f"{image.name}.lens.log"), allowed=(exit_code,))
    document = json.loads(report.read_text(encoding="utf-8"))
    verification = document["image_verification"]
    observed = (
        verification["status"], verification["policy_path"], verification["returncode"],
        verification["expected_sha256"], verification["embedded_sha256"],
    )
    wanted = (status, IMAGE_POLICY_PATH, 0, approved_hash, packaged_hash)
    if observed != wanted:
        raise LabError(f"Unexpected image verification for {image.name}. See {report}")
    print(f"{image.relative_to(image.parents[1])}: {status} (exit {code})", flush=True)
    result = {
        "exit_code": code, "status": status, "image_sha256": sha256(image),
        "expected_policy_sha256": approved_hash, "embedded_policy_sha256": packaged_hash,
        "report": report.name,
    }
    if check_startup:
        order = document["image_startup"]
        expected_commands = ["default_push", "typed_launch", "typed_launch"]
        if order["status"] != "verified" or [event["kind"] for event in order["evidence"]] != expected_commands:
            raise LabError(f"Unexpected compiled startup order in {image.name}. See {report}")
        result["startup"] = order
    return result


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
        or not re.fullmatch(r"policy id:(?!00000000)[0-9a-fA-F]{8} \(immutable\)", evidence[5])
        or evidence[6:] != [*paths, "BOOTPOLICY_PROBE_COMPLETE"]
    ):
        raise LabError(f"{case} guest did not show the expected QNX version, policy transition, and attachments. See {serial_log}")
    return {
        "qnx_uname": evidence[1], "before_policy": "0", "after_policy": evidence[5].split(":", 1)[1],
        "allowed_path": allowed_path, "denied_path": denied_path, "denied_errno": 13,
        "serial_log": serial_log.name,
    }


def qemu_checks(
    directory: Path,
    wsl: list[str],
    qemu_root: str | None,
    boot_timeout: int,
    *,
    validate: Callable[[Path, str], dict] = guest_result,
) -> dict:
    path_log = directory / "wsl-path.log"
    translated = run_wsl([*wsl, "--exec", "wslpath", "-a", "-u", str(directory)], directory, path_log, timeout=30)
    mounted = translated.stdout.rstrip("\n")
    if not mounted.startswith("/") or any(character in mounted for character in "\n\r\x00\ufffd"):
        raise WslError(path_log, "invalid_wsl_path", "wslpath did not return one absolute Linux path.", translated.returncode)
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
    run_wsl([*copy, "-i", "boot.img", "::/EFI/BOOT/BOOTX64.EFI", "efi-from-disk.efi"], directory, directory / "fat-extract.log")
    checked_efi = directory / "target.efi"
    boot_efi = directory / "efi-from-disk.efi"
    if checked_efi.read_bytes() != boot_efi.read_bytes():
        raise LabError(f"EFI extracted from the FAT disk does not match the checked EFI in {directory}")

    vars_name = "OVMF_VARS_4M.fd"
    run_wsl([*launch, "cp", "--", str(firmware / vars_name), vars_name], directory, directory / "ovmf-copy.log")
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
    code = run_wsl(command, directory, console, allowed=(0, 124), timeout=boot_timeout + 15).returncode
    observed = validate(console, directory.name)
    return {
        "backend": "wsl_qemu",
        "boot_disk_sha256": sha256(directory / "boot.img"),
        "efi_from_disk_sha256": sha256(boot_efi),
        "qemu_exit_code": code,
        "command": command,
        **observed,
    }


def add_qemu_arguments(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--wsl-distro", help="WSL distribution with QEMU support (default: Ubuntu)")
    backend = parser.add_mutually_exclusive_group()
    backend.add_argument("--qemu-root", help="absolute WSL path to an extracted Ubuntu QEMU sysroot")
    backend.add_argument("--qemu-windows-exe", type=Path, help="path to Windows qemu-system-x86_64.exe and its adjacent share folder")
    parser.add_argument("--boot-timeout", type=int, default=25, help="QEMU timeout in seconds per guest (default: 25)")


def validate_qemu_arguments(parser: argparse.ArgumentParser, args: argparse.Namespace) -> None:
    if args.qemu_windows_exe is not None and args.wsl_distro is not None:
        parser.error("--wsl-distro cannot be used with --qemu-windows-exe")
    if args.qemu_root and not PurePosixPath(args.qemu_root).is_absolute():
        parser.error("--qemu-root must be an absolute Linux path inside WSL")
    if args.boot_timeout < 1:
        parser.error("--boot-timeout must be positive")


def guest_backend(args: argparse.Namespace) -> str:
    return "windows_qemu" if args.qemu_windows_exe is not None else "wsl_qemu"


def guest_replayer(
    args: argparse.Namespace, evidence: Path, *, validate: Callable[[Path, str], dict] = guest_result,
) -> Callable[[Path], dict]:
    if args.qemu_windows_exe is not None:
        qemu = configure_windows_qemu(args.qemu_windows_exe, evidence)
        print(f"Guest backend: native Windows QEMU ({qemu.version}).", flush=True)
        return partial(windows_qemu_checks, qemu=qemu, boot_timeout=args.boot_timeout, validate=validate)
    wsl_exe = shutil.which("wsl.exe")
    if wsl_exe is None:
        raise LabError("wsl.exe is unavailable. Use WSL with QEMU or pass --qemu-windows-exe for native Windows QEMU.")
    distro = "Ubuntu" if args.wsl_distro is None else args.wsl_distro
    wsl = [wsl_exe, "--distribution", distro]
    return partial(qemu_checks, wsl=wsl, qemu_root=args.qemu_root, boot_timeout=args.boot_timeout, validate=validate)


def uefi_checks(output: Path, sdk: dict[str, str], hashes: dict, results: dict) -> None:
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
        efi = directory / "target.efi"
        boot_disk = directory / "boot.img"
        verification = check_image(efi, status, code, hashes["expected"], hashes[case], check_startup=True)
        extracted = read_lab_boot_efi(boot_disk, expected_size=efi.stat().st_size)
        if efi.read_bytes() != extracted:
            raise LabError(f"Host FAT12 check found a different EFI inside {boot_disk}.")
        probe_directory = directory / "probe-extraction"
        probe_directory.mkdir()
        run(
            [sdk["dumpifs"], "-d", str(probe_directory), "-f", "/proc/boot/bootpolicy-probe", efi.name],
            directory, directory / "packaged-probe.log",
        )
        packaged_probe = probe_directory / "proc" / "boot" / "bootpolicy-probe"
        if not packaged_probe.is_file() or not packaged_probe.resolve().is_relative_to(probe_directory.resolve()):
            raise LabError(f"QNX dumpifs did not extract a packaged probe from {efi}.")
        results[case] = {
            "image": verification,
            "boot_disk_sha256": sha256(boot_disk),
            "efi_from_disk_sha256": hashlib.sha256(extracted).hexdigest(),
            "probe_sha256": sha256(directory / "bootpolicy-probe"),
            "packaged_probe_sha256": sha256(packaged_probe),
        }
        print(f"uefi/{case}: EFI in FAT12 matches the SDK-checked file byte for byte", flush=True)
    for digest in ("probe_sha256", "packaged_probe_sha256"):
        if results["expected"][digest] != results["stale"][digest]:
            raise LabError(f"The two guest probe binaries differ ({digest}).")


def replay_uefi_guests(output: Path, args: argparse.Namespace, results: dict) -> None:
    replay = guest_replayer(args, output.parent)
    for case in ("stale", "expected"):
        result = results[case]
        guest = replay(output / case)
        if (guest["boot_disk_sha256"], guest["efi_from_disk_sha256"]) != (
            result["boot_disk_sha256"], result["efi_from_disk_sha256"],
        ):
            raise LabError(f"The QEMU {case} boot artifacts differ from the Windows host checks.")
        result["guest"] = guest
        print(f"QEMU {case}: allowed {guest['allowed_path']}; denied {guest['denied_path']}", flush=True)
    if results["expected"]["guest"]["after_policy"] == results["stale"]["guest"]["after_policy"]:
        raise LabError("Both guests reported the same loaded policy ID.")


def startup_controls(output: Path, sdk: dict[str, str], approved: Path, probe: Path, results: dict) -> None:
    output.mkdir()
    approved_hash = sha256(approved)
    shutil.copyfile(approved, output / "expected.bin")
    shutil.copyfile(probe, output / "bootpolicy-probe")
    for case, status, code in (
        ("early", "violation", 1),
        ("fixed", "verified", 0),
        ("grouped-fixed", "verified", 0),
    ):
        buildfile = f"startup-order-{case}.build"
        shutil.copyfile(FIXTURES / buildfile, output / buildfile)
        image = output / f"{case}.ifs"
        report = output / f"{case}.json"
        run([sdk["mkifs"], "-nn", buildfile, image.name], output, output / f"{case}.mkifs.log")
        command = [
            sys.executable, "-m", "qnx_guard", "--image", str(image), "--expected-policy-bin",
            str(output / "expected.bin"), "--check-image-startup", "--format", "json", "--out", str(report),
        ]
        run(command, ROOT, output / f"{case}.lens.log", allowed=(code,))
        observed = json.loads(report.read_text(encoding="utf-8"))
        policy = observed["image_verification"]
        startup = observed["image_startup"]
        order = [event["kind"] for event in startup["evidence"]]
        expected_order = ["typed_launch", "default_push"] if case == "early" else ["default_push", "typed_launch"]
        if (
            (policy["status"], policy["expected_sha256"], policy["embedded_sha256"])
            != ("matched", approved_hash, approved_hash)
            or (startup["status"], startup["exit_code"], order) != (status, code, expected_order)
        ):
            raise LabError(f"Unexpected compiled startup control for {case}. See {report}")
        print(f"startup/{image.name}: policy matched; startup order {status} (exit {code})", flush=True)
        results[case] = {
            "report": report.name, "exit_code": code, "startup_status": status, "evidence": startup["evidence"],
            "image_sha256": sha256(image), "policy_sha256": approved_hash,
        }


def main() -> int:
    parser = argparse.ArgumentParser(description="Run the Windows QNX SDK and x86-64 QEMU codelab checks.")
    parser.add_argument("--output", type=Path, help="new results directory (default: a fresh directory under reports)")
    parser.add_argument("--host-only", action="store_true", help="build and inspect with the QNX SDK without guest replay")
    add_qemu_arguments(parser)
    args = parser.parse_args()
    validate_qemu_arguments(parser, args)
    if args.host_only and args.qemu_windows_exe is not None:
        parser.error("--host-only skips guest replay and cannot be used with --qemu-windows-exe")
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
    summary: dict = {
        "status": "failed", "scope": "host_only" if args.host_only else "host_and_guest",
        "guest_backend": None if args.host_only else guest_backend(args),
        "host": {}, "uefi": {}, "startup": {},
    }
    try:
        sdk = {}
        for tool in SDK_TOOLS:
            path = shutil.which(f"{tool}.exe")
            if path is None:
                raise LabError(f"{tool}.exe is unavailable. Activate your licensed QNX SDP environment and try again.")
            sdk[tool] = path
        hashes = host_checks(output / "host", sdk, summary["host"])
        summary["compiled_policy_sha256"] = hashes
        uefi_checks(output / "uefi", sdk, hashes, summary["uefi"])
        startup_controls(
            output / "startup", sdk, output / "host" / "expected.bin",
            output / "uefi" / "expected" / "bootpolicy-probe", summary["startup"],
        )
        if not args.host_only:
            replay_uefi_guests(output / "uefi", args, summary["uefi"])
        summary["status"] = "passed"
    except (LabError, OSError, ValueError, KeyError, subprocess.TimeoutExpired) as exc:
        summary["error"] = str(exc)
        if isinstance(exc, (WslError, WindowsQemuError)):
            summary["diagnostic"] = {
                "stage": exc.log.stem,
                "code": exc.code,
                "returncode": exc.returncode,
                "log": exc.log.relative_to(output).as_posix(),
            }
        print(f"FAIL: {exc}", file=sys.stderr)
    (output / "summary.json").write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")
    (output / "summary.html").write_text(render_lab_report(summary) + "\n", encoding="utf-8")
    if summary["status"] == "passed":
        if args.host_only:
            print("PASS: policy and startup checks verified on the host. Guest replay was skipped.")
        else:
            print("PASS: policy and startup checks and both QNX guests verified.")
        return 0
    return 1


if __name__ == "__main__":
    raise SystemExit(main())

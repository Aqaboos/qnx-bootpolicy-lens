"""Check BootPolicy Lens on an AArch64 QNX virt guest using a supplied startup."""

from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path, PurePosixPath

from qnx_guard.sdk import IMAGE_POLICY_PATH

from .ifs_lab import (
    CURRENT_PATH,
    FIXTURES,
    RETIRED_PATH,
    ROOT,
    LabError,
    WslError,
    run,
    run_wsl,
    sha256,
)
from .windows_qemu import WindowsQemuError, identify_windows_qemu, run_windows_qemu


ARCHITECTURE = "aarch64le"
MACHINE = "virt-4.2,gic-version=3,accel=tcg"
WINDOWS_MACHINE = "virt-8.2,gic-version=3,accel=tcg"
CPU = "cortex-a57"
IMAGE_NAME = "target.ifs"
STARTUP_NAME = "startup-qemu-virt"
PROBE_NAME = "bootpolicy-probe"
STARTUP_BUILD = "runtime-aarch64.build"
CASES = (("stale", "mismatch", 1), ("expected", "matched", 0), ("missing", "missing", 1))
GUEST_UNAME = re.compile(r"QNX \S+ 8\.0\.\d+ .+ aarch64le")
POLICY_ID = re.compile(r"policy id:([0-9a-fA-F]{8}) \(immutable\)")


def require_aarch64_elf(path: Path) -> None:
    with path.open("rb") as source:
        header = source.read(64)
    # ELF magic, ELF64, little-endian, current identification version and EM_AARCH64.
    if len(header) != 64 or header[:7] != b"\x7fELF\x02\x01\x01" or header[18:20] != b"\xb7\x00":
        raise LabError(f"Expected a little-endian AArch64 ELF at {path}.")


def sdk_tools() -> dict[str, str]:
    qnx_host = os.environ.get("QNX_HOST")
    qnx_target = os.environ.get("QNX_TARGET")
    if not qnx_host or not qnx_target:
        raise LabError("Activate your licensed Windows QNX SDP 8.0 environment first.")
    if not (Path(qnx_target) / ARCHITECTURE / "boot" / "sys" / "raw.boot").is_file():
        raise LabError("QNX_TARGET lacks the AArch64 raw boot components. Install the AArch64 SDP target.")
    sdk_bin = (Path(qnx_host) / "usr" / "bin").resolve()
    tools = {}
    for name in ("qcc", "secpolcompile", "mkifs", "dumpifs"):
        executable = sdk_bin / f"{name}.exe"
        on_path = shutil.which(executable.name)
        if not executable.is_file() or on_path is None or Path(on_path).resolve() != executable.resolve():
            raise LabError(f"Expected {executable.name} from the active QNX_HOST at the front of PATH.")
        tools[name] = str(executable)
    return tools


def verify_image(
    image: Path,
    approved: Path,
    status: str,
    exit_code: int,
    approved_hash: str,
    packaged_hash: str | None,
) -> dict:
    report = image.with_suffix(".json")
    command = [
        sys.executable, "-m", "qnx_guard", "--image", str(image),
        "--expected-policy-bin", str(approved), "--check-image-startup",
        "--format", "json", "--out", str(report),
    ]
    code = run(command, ROOT, image.with_name("lens.log"), allowed=(exit_code,))
    result = json.loads(report.read_text(encoding="utf-8"))
    verification = result["image_verification"]
    observed = (
        verification["status"], verification["policy_path"], verification["returncode"],
        verification["expected_sha256"], verification["embedded_sha256"], verification["expected_origin"],
    )
    wanted = (status, IMAGE_POLICY_PATH, 0, approved_hash, packaged_hash, "approved_binary")
    if observed != wanted:
        raise LabError(f"Unexpected policy packaging result. See {report}")
    startup = result["image_startup"]
    order = startup["evidence"]
    typed_probe = ("typed_launch", f"on -T lab_probe_t /proc/boot/{PROBE_NAME}")
    if (
        startup["status"] != "verified"
        or startup["exit_code"] != 0
        or startup["returncode"] != 0
        or startup["script_path"] != "/proc/boot/.script"
        or startup["evidence_count"] != 3
        or [(entry["kind"], entry["text"]) for entry in order]
        != [("default_push", "secpolpush"), typed_probe, typed_probe]
        or not 0 < order[0]["ordinal"] < order[1]["ordinal"] < order[2]["ordinal"]
    ):
        raise LabError(f"Unexpected packaged startup order. See {report}")
    print(f"{image.parent.name}/{image.name}: {status} and startup order verified (exit {code})", flush=True)
    return {
        "exit_code": code,
        "status": status,
        "image_sha256": sha256(image),
        "expected_policy_sha256": approved_hash,
        "embedded_policy_sha256": packaged_hash,
        "startup_order": startup,
        "gate_command": command,
        "report": report.name,
    }


def build_images(output: Path, tools: dict[str, str], startup: Path, summary: dict) -> None:
    inputs = output / "inputs"
    inputs.mkdir()
    probe_source = inputs / f"{PROBE_NAME}.c"
    shutil.copyfile(FIXTURES / probe_source.name, probe_source)
    shutil.copyfile(startup, inputs / STARTUP_NAME)
    probe_command = [
        tools["qcc"], "-Vgcc_ntoaarch64le", "-Wall", "-Wextra", "-Werror",
        "-o", PROBE_NAME, probe_source.name,
    ]
    run(probe_command, inputs, inputs / "qcc.log")
    probe = inputs / PROBE_NAME
    require_aarch64_elf(probe)
    summary["startup"]["sha256"] = sha256(inputs / STARTUP_NAME)
    summary["probe"] = {"sha256": sha256(probe), "command": probe_command}
    summary["compiled_policy_sha256"] = policies = {}
    for policy in ("stale", "expected"):
        source = f"{policy}.policy"
        artifact = f"{policy}.bin"
        shutil.copyfile(FIXTURES / source, inputs / source)
        run([tools["secpolcompile"], "-o", artifact, source], inputs, inputs / f"{policy}.compile.log")
        policies[policy] = sha256(inputs / artifact)
    if policies["stale"] == policies["expected"]:
        raise LabError("The stale and approved source policies compiled to identical bytes.")

    template = (FIXTURES / STARTUP_BUILD).read_text(encoding="utf-8")
    embedded_probes = set()
    for case, status, exit_code in CASES:
        directory = output / case
        directory.mkdir()
        shutil.copyfile(inputs / STARTUP_NAME, directory / STARTUP_NAME)
        shutil.copyfile(probe, directory / PROBE_NAME)
        buildfile = directory / STARTUP_BUILD
        build = template
        if case != "missing":
            shutil.copyfile(inputs / f"{case}.bin", directory / "secpol.bin")
            build += "\n[uid=0 gid=0 perms=0444] secpol.bin=./secpol.bin\n"
        buildfile.write_text(build, encoding="utf-8", newline="\n")
        command = [tools["mkifs"], "-nn", "-v", buildfile.name, IMAGE_NAME]
        summary["host"][case] = {"build_command": command}
        run(command, directory, directory / "mkifs.log")
        summary["host"][case].update(
            verify_image(
                directory / IMAGE_NAME, inputs / "expected.bin", status, exit_code,
                policies["expected"], policies.get(case),
            )
        )
        extraction = directory / "probe-extraction"
        extraction.mkdir()
        run(
            [tools["dumpifs"], "-d", extraction.name, "-f", f"/proc/boot/{PROBE_NAME}", IMAGE_NAME],
            directory, directory / "probe-extraction.log",
        )
        embedded = extraction / "proc" / "boot" / PROBE_NAME
        if not embedded.is_file() or not embedded.resolve().is_relative_to(extraction.resolve()):
            raise LabError(f"The image lacks the expected regular AArch64 probe at /proc/boot/{PROBE_NAME}.")
        require_aarch64_elf(embedded)
        summary["host"][case]["embedded_probe_sha256"] = embedded_digest = sha256(embedded)
        embedded_probes.add(embedded_digest)
    if len(embedded_probes) != 1:
        raise LabError("The raw IFS images contain different probe binaries.")


def guest_result(serial: str, log: Path, case: str) -> dict:
    # PL011 can emit XON before the first line after the startup script reopens the console.
    lines = (line.lstrip("\x11\x13") for line in serial.splitlines())
    evidence = [line for line in lines if line.startswith(("QNX ", "BOOTPOLICY_", "policy id:"))]
    allowed, denied = (RETIRED_PATH, CURRENT_PATH) if case == "stale" else (CURRENT_PATH, RETIRED_PATH)
    allow_line = f"BOOTPOLICY_PROBE attached {allowed}"
    deny_line = f"BOOTPOLICY_PROBE attach {denied} failed: Permission denied (13)"
    decisions = [deny_line, allow_line] if case == "stale" else [allow_line, deny_line]
    after = POLICY_ID.fullmatch(evidence[5]) if len(evidence) == 9 else None
    if (
        after is None
        or int(after[1], 16) == 0
        or evidence[0] != "BOOTPOLICY_QNX_BOOTED"
        or not GUEST_UNAME.fullmatch(evidence[1])
        or evidence[2:5] != ["BOOTPOLICY_POLICY_BEFORE", "policy id:0", "BOOTPOLICY_POLICY_AFTER"]
        or evidence[6:] != [*decisions, "BOOTPOLICY_PROBE_COMPLETE"]
    ):
        raise LabError(f"{case} guest did not show the expected AArch64 QNX 8.0 boot, applied policy, and attachments. See {log}")
    return {
        "qnx_uname": evidence[1],
        "before_policy": "0",
        "after_policy": after[1].lower(),
        "after_policy_immutable": True,
        "allowed_path": allowed,
        "denied_path": denied,
        "denied_errno": 13,
        "serial_log": log.name,
    }


def qemu_binary(qemu_root: str | None) -> list[str]:
    if qemu_root is None:
        return ["qemu-system-aarch64"]
    usr = PurePosixPath(qemu_root, "usr")
    libs = usr / "lib" / "x86_64-linux-gnu"
    return [
        "env", f"LD_LIBRARY_PATH={libs}", f"QEMU_MODULE_DIR={libs / 'qemu'}",
        str(usr / "bin" / "qemu-system-aarch64"), "-L", str(usr / "share" / "qemu"),
    ]


def verify_kernel(launch: list[str], directory: Path, log: Path, expected: str) -> None:
    result = run_wsl([*launch, "sha256sum", "--", IMAGE_NAME], directory, log, timeout=30)
    checksum = re.fullmatch(r"([0-9a-f]{64}) [ *]target\.ifs\n?", result.stdout)
    if checksum is None or checksum[1] != expected:
        raise LabError(f"WSL does not see the same IFS bytes that the Windows SDK checked. See {log}")


def guest_arguments(machine: str, serial: str, image: str) -> list[str]:
    return [
        "-machine", machine, "-cpu", CPU, "-smp", "1", "-m", "256",
        "-nodefaults", "-display", "none", "-monitor", "none", "-serial", serial,
        "-nic", "none", "-no-reboot", "-kernel", image,
    ]


def boot_wsl_guests(output: Path, args: argparse.Namespace, summary: dict) -> None:
    wsl_path = shutil.which("wsl.exe")
    if wsl_path is None:
        raise LabError("wsl.exe is unavailable. Install WSL with a distribution that has QEMU.")
    wsl = [wsl_path, "--distribution", args.wsl_distro]
    qemu = qemu_binary(args.qemu_root)
    version_log = output / "qemu-version.log"
    version = run_wsl([*wsl, "--exec", *qemu, "--version"], output, version_log, timeout=30).stdout
    if not version.startswith("QEMU emulator version "):
        raise LabError(f"The selected AArch64 QEMU binary did not identify itself. See {version_log}")
    summary["qemu"]["version"] = version.splitlines()[0]

    for case in ("stale", "expected"):
        directory = output / case
        path_log = directory / "wsl-path.log"
        translated = run_wsl([*wsl, "--exec", "wslpath", "-a", "-u", str(directory)], directory, path_log, timeout=30)
        mounted = translated.stdout.rstrip("\n")
        if not mounted.startswith("/") or any(character in mounted for character in "\n\r\x00\ufffd"):
            raise WslError(path_log, "invalid_wsl_path", "wslpath did not return one absolute Linux path.", translated.returncode)
        launch = [*wsl, "--cd", mounted, "--exec"]
        checked_hash = summary["host"][case]["image_sha256"]
        verify_kernel(launch, directory, directory / "kernel-before.log", checked_hash)
        command = [
            *launch, "timeout", "--kill-after=3s", f"{args.boot_timeout}s", *qemu,
            *guest_arguments(MACHINE, "stdio", IMAGE_NAME),
        ]
        serial_log = directory / "serial.log"
        results = summary["guest"][case] = {"command": command, "checked_ifs_sha256": checked_hash}
        boot = run_wsl(command, directory, serial_log, allowed=(0, 124), timeout=args.boot_timeout + 15)
        results["qemu_exit_code"] = boot.returncode
        verify_kernel(launch, directory, directory / "kernel-after.log", checked_hash)
        results.update(guest_result(boot.stdout, serial_log, case))
        print(f"QEMU {case}: allowed {results['allowed_path']}, denied {results['denied_path']}", flush=True)


def verify_windows_kernel(image: Path, log: Path, expected: str) -> str:
    actual = sha256(image)
    with log.open("x", encoding="utf-8", newline="\n") as output:
        output.write(f"{actual}  {image}\n")
    if actual != expected:
        raise WindowsQemuError(log, "qemu_image_changed", "The raw IFS differs from the Windows SDK checked image.")
    return actual


def boot_windows_guests(output: Path, args: argparse.Namespace, summary: dict) -> None:
    executable, version, version_log = identify_windows_qemu(
        args.qemu_windows_exe, output, expected_name="qemu-system-aarch64.exe",
    )
    share = executable.parent / "share"
    if not share.is_dir():
        raise LabError(f"Windows QEMU share directory is missing: {share}. Keep the full package layout.")
    summary["qemu"].update(executable=str(executable), version=version, version_log=version_log)
    for case in ("stale", "expected"):
        directory = output / case
        image = (directory / IMAGE_NAME).resolve(strict=True)
        serial = directory / "serial.log"
        log = directory / "qemu-output.log"
        command = [
            str(executable), "-L", str(share),
            *guest_arguments(WINDOWS_MACHINE, f"file:{serial.name}", str(image)),
        ]
        checked_hash = summary["host"][case]["image_sha256"]
        results = summary["guest"][case] = {
            "command": command,
            "checked_ifs_sha256": checked_hash,
            "qemu_output_log": log.name,
        }
        results["kernel_sha256_before"] = verify_windows_kernel(image, directory / "kernel-before.log", checked_hash)
        returncode, timed_out = run_windows_qemu(command, directory, log, args.boot_timeout)
        results.update(qemu_exit_code=returncode, qemu_timed_out=timed_out)
        results["kernel_sha256_after"] = verify_windows_kernel(image, directory / "kernel-after.log", checked_hash)
        if returncode not in (0, None):
            raise WindowsQemuError(log, "qemu_process_failed", f"Windows QEMU exited {returncode}.", returncode)
        if not serial.is_file():
            raise WindowsQemuError(log, "qemu_serial_missing", f"No guest serial log was produced at {serial}.", returncode)
        results.update(guest_result(serial.read_text(encoding="utf-8", errors="replace"), serial, case))
        print(f"QEMU {case}: allowed {results['allowed_path']}, denied {results['denied_path']}", flush=True)


def boot_guests(output: Path, args: argparse.Namespace, summary: dict) -> None:
    replay = boot_windows_guests if args.qemu_windows_exe else boot_wsl_guests
    replay(output, args, summary)
    if summary["guest"]["stale"]["after_policy"] == summary["guest"]["expected"]["after_policy"]:
        raise LabError("Both guests reported the same applied policy ID.")


def main() -> int:
    parser = argparse.ArgumentParser(description="Replay the packaging and enforcement lab on an AArch64 QNX virt guest.")
    parser.add_argument("--startup", type=Path, required=True, help="local AArch64 startup-qemu-virt ELF you supply")
    parser.add_argument("--startup-origin", default="caller supplied", help="label for startup provenance in the report")
    parser.add_argument("--output", type=Path, help="new results directory (default: a fresh directory under reports)")
    parser.add_argument("--wsl-distro", default="Ubuntu", help="WSL distribution with QEMU support (default: Ubuntu)")
    parser.add_argument("--qemu-root", help="absolute WSL path to an extracted x86-64 Ubuntu QEMU sysroot")
    parser.add_argument("--qemu-windows-exe", type=Path, help="native Windows qemu-system-aarch64.exe instead of WSL QEMU")
    parser.add_argument("--boot-timeout", type=int, default=15, help="QEMU timeout in seconds per guest (default: 15)")
    args = parser.parse_args()
    if args.qemu_windows_exe and args.qemu_root:
        parser.error("--qemu-windows-exe and --qemu-root select different QEMU backends")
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
            output = Path(tempfile.mkdtemp(prefix="arm-ifs-lab-", dir=reports))
        else:
            output = args.output.resolve()
            output.mkdir(parents=True, exist_ok=False)
    except OSError as exc:
        parser.error(f"cannot create a fresh results directory: {exc}")

    print(f"AArch64 evidence: {output}", flush=True)
    summary: dict = {
        "status": "failed",
        "architecture": ARCHITECTURE,
        "startup": {"path": str(args.startup), "origin": args.startup_origin},
        "qemu": {"cpu": CPU},
        "host": {},
        "guest": {},
    }
    if args.qemu_windows_exe:
        summary["qemu"].update(backend="windows_qemu", machine=WINDOWS_MACHINE)
    else:
        summary["qemu"].update(backend="wsl_qemu", machine=MACHINE, wsl_distro=args.wsl_distro, root=args.qemu_root)
    try:
        startup = args.startup.resolve(strict=True)
        summary["startup"]["path"] = str(startup)
        if not startup.is_file():
            raise LabError(f"Startup must be a local file: {startup}")
        require_aarch64_elf(startup)
        tools = sdk_tools()
        summary["sdk"] = tools
        build_images(output, tools, startup, summary)
        boot_guests(output, args, summary)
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
    if summary["status"] == "passed":
        print("PASS: three AArch64 IFS checks and both QNX guests verified.")
        return 0
    return 1


if __name__ == "__main__":
    raise SystemExit(main())

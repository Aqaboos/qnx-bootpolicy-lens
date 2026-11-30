"""Run the x86-64 QNX guest with packaged Windows QEMU and EDK2 firmware."""

from __future__ import annotations

import hashlib
import json
import shutil
import subprocess
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path

from .lab_fat import read_lab_boot_efi


class WindowsQemuError(ValueError):
    def __init__(self, log: Path, code: str, message: str, returncode: int | None = None):
        self.log = log
        self.code = code
        self.returncode = returncode
        super().__init__(f"{log.stem} ({code}): {message} See {log}")


@dataclass(frozen=True)
class WindowsQemu:
    executable: Path
    share: Path
    code: Path
    variables: Path
    version: str
    version_log: str


def _command_header(command: list[str]) -> bytes:
    return ("[command]\n" + json.dumps(command) + "\n[output]\n").encode("utf-8")


def _sha256(path: Path) -> str:
    with path.open("rb") as handle:
        digest = hashlib.sha256()
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
        return digest.hexdigest()


def identify_windows_qemu(executable: Path, evidence: Path, *, expected_name: str) -> tuple[Path, str, str]:
    executable = executable.resolve()
    if executable.name.lower() != expected_name or not executable.is_file():
        raise ValueError(f"--qemu-windows-exe must point to an existing {expected_name}.")

    command = [str(executable), "--version"]
    log = evidence / "qemu-version.log"
    with log.open("xb") as recorded:
        recorded.write(_command_header(command))
        try:
            result = subprocess.run(
                command, cwd=evidence, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                timeout=15, creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
            )
        except subprocess.TimeoutExpired as exc:
            recorded.write(exc.stdout or b"")
            raise WindowsQemuError(log, "qemu_version_timeout", "Windows QEMU version check timed out.") from exc
        except OSError as exc:
            recorded.write(str(exc).encode("utf-8", errors="replace"))
            raise WindowsQemuError(log, "qemu_launch_failed", "Could not start the Windows QEMU executable.") from exc
        recorded.write(result.stdout)
    lines = result.stdout.decode("utf-8", errors="replace").splitlines()
    version = next((line for line in lines if line.startswith("QEMU emulator version ")), "")
    if result.returncode or not version:
        raise WindowsQemuError(log, "qemu_version_failed", "The executable did not report a QEMU version.", result.returncode)
    return executable, version, log.name


def configure_windows_qemu(executable: Path, evidence: Path) -> WindowsQemu:
    executable, version, version_log = identify_windows_qemu(executable, evidence, expected_name="qemu-system-x86_64.exe")
    share = executable.parent / "share"
    code = share / "edk2-x86_64-code.fd"
    variables = share / "edk2-i386-vars.fd"
    for firmware in (code, variables):
        if not firmware.is_file() or not firmware.stat().st_size:
            raise ValueError(f"Windows QEMU firmware is missing or empty: {firmware}. Keep the full package layout.")
    return WindowsQemu(executable, share, code, variables, version, version_log)


def run_windows_qemu(
    command: list[str], directory: Path, log: Path, boot_timeout: int,
) -> tuple[int | None, bool]:
    """Capture a native QEMU process and keep a timeout distinct from a return code."""
    with log.open("xb") as recorded:
        recorded.write(_command_header(command))
        recorded.flush()
        try:
            returncode = subprocess.run(
                command, cwd=directory, stdin=subprocess.DEVNULL, stdout=recorded, stderr=subprocess.STDOUT,
                timeout=boot_timeout, creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
            ).returncode
        except subprocess.TimeoutExpired:
            recorded.write(f"\n[process timed out after {boot_timeout}s]\n".encode("utf-8"))
            return None, True
        except OSError as exc:
            recorded.write(f"\n[launch error] {exc}\n".encode("utf-8", errors="replace"))
            raise WindowsQemuError(log, "qemu_launch_failed", "Could not start Windows QEMU.") from exc
        recorded.write(f"\n[process exit {returncode}]\n".encode("utf-8"))
    return returncode, False


def windows_qemu_checks(
    directory: Path,
    qemu: WindowsQemu,
    boot_timeout: int,
    *,
    validate: Callable[[Path, str], dict],
) -> dict:
    disk = directory / "boot.img"
    before = _sha256(disk)
    efi = (directory / "target.efi").read_bytes()
    extracted = read_lab_boot_efi(disk, expected_size=len(efi))
    if extracted != efi or _sha256(disk) != before:
        raise ValueError(f"Windows FAT12 extraction does not match the checked EFI in {directory}.")
    with (directory / "efi-from-disk.efi").open("xb") as output:
        output.write(extracted)

    vars_name = "edk2-vars.fd"
    with qemu.variables.open("rb") as source, (directory / vars_name).open("xb") as destination:
        shutil.copyfileobj(source, destination)
    console = directory / "serial.log"
    # Escape the legacy -drive comma separator inside the firmware path value.
    code = str(qemu.code).replace(",", ",,")
    command = [
        str(qemu.executable), "-L", str(qemu.share), "-machine", "q35,accel=tcg", "-cpu", "max", "-m", "512",
        "-nodefaults", "-display", "none", "-monitor", "none", "-serial", f"file:{console.name}",
        "-nic", "none", "-no-reboot", "-drive", f"if=pflash,format=raw,readonly=on,file={code}",
        "-drive", f"if=pflash,format=raw,file={vars_name}",
        "-drive", "file=boot.img,format=raw,if=ide,snapshot=on",
    ]
    log = directory / "qemu-output.log"
    returncode, timed_out = run_windows_qemu(command, directory, log, boot_timeout)

    after = _sha256(disk)
    if before != after:
        raise WindowsQemuError(log, "qemu_disk_changed", "The base boot disk changed during the QEMU run.", returncode)
    if returncode not in (0, None):
        raise WindowsQemuError(log, "qemu_process_failed", f"Windows QEMU exited {returncode}.", returncode)
    if not console.is_file():
        raise WindowsQemuError(log, "qemu_serial_missing", f"No guest serial log was produced at {console}.", returncode)
    observed = validate(console, directory.name)
    return {
        **observed,
        "backend": "windows_qemu",
        "qemu_version": qemu.version,
        "qemu_version_log": qemu.version_log,
        "qemu_output_log": log.name,
        "command": command,
        "qemu_exit_code": returncode,
        "qemu_timed_out": timed_out,
        "boot_disk_sha256": after,
        "boot_disk_sha256_before": before,
        "boot_disk_sha256_after": after,
        "efi_from_disk_sha256": hashlib.sha256(extracted).hexdigest(),
    }

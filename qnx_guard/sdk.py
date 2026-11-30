"""Optional validation with QNX SDP host tools."""

from __future__ import annotations

import hashlib
import os
import re
import shutil
import subprocess
import tempfile
from dataclasses import dataclass
from functools import partial
from pathlib import Path
from typing import Literal, Sequence


VerificationStatus = Literal["accepted", "rejected", "unavailable", "license_error", "timeout", "execution_error"]
ImageStatus = Literal["matched", "mismatch", "missing", "policy_rejected", "unavailable", "license_error", "timeout", "execution_error"]
IMAGE_POLICY_PATH = "/proc/boot/secpol.bin"
_DIAGNOSTIC_LIMIT = 16 * 1024
_LICENSE_ERRORS = {
    129: "QNX license was not found.",
    130: "The QNX license does not cover this product.",
    131: "The QNX license has expired.",
    132: "The QNX license is not activated.",
    133: "The QNX license server could not be reached.",
}


def normalize_immutable_policy_id(value: object) -> str:
    """Validate a QNX policy ID with the immutable bit set."""
    if not isinstance(value, str) or not re.fullmatch(r"[89a-fA-F][0-9a-fA-F]{7}", value):
        raise ValueError("The approved policy ID must be eight hex digits with its immutable bit set.")
    return value.lower()


def discover_compiler() -> Path | None:
    """Find the same host compiler that verify_policy would use from PATH."""
    return _discover_tool("secpolcompile")


def discover_dumpifs() -> Path | None:
    return _discover_tool("dumpifs")


def _discover_tool(name: str) -> Path | None:
    found = shutil.which(f"{name}.exe" if os.name == "nt" else name)
    return Path(found) if found is not None else None


def _resolve_tool(executable: Path) -> Path:
    tool = executable.resolve(strict=True)
    # Windows may run batch files in the command processor even with shell=False.
    if not tool.is_file() or (os.name == "nt" and tool.suffix.lower() != ".exe"):
        raise FileNotFoundError(tool)
    return tool


@dataclass(frozen=True)
class PolicyVerification:
    status: VerificationStatus
    message: str
    returncode: int | None = None
    diagnostics: str | None = None

    def summary(self) -> dict[str, str | int | None]:
        """Serialize the verification without exposing raw compiler output."""
        return {
            "tool": "secpolcompile",
            "status": self.status,
            "message": self.message,
            "returncode": self.returncode,
        }

    def to_dict(self) -> dict[str, str | int | None]:
        result = self.summary()
        if self.diagnostics is not None:
            result["diagnostics"] = self.diagnostics
        return result


@dataclass(frozen=True)
class ImageVerification:
    status: ImageStatus
    image: str
    message: str
    tool: str | None = None
    returncode: int | None = None
    expected_sha256: str | None = None
    embedded_sha256: str | None = None
    expected_origin: Literal["compiled_source", "approved_binary"] = "compiled_source"
    expected_artifact: str | None = None

    def summary(self) -> dict[str, str | int | None]:
        return {
            "status": self.status,
            "image": self.image,
            "policy_path": IMAGE_POLICY_PATH,
            "message": self.message,
            "tool": self.tool,
            "returncode": self.returncode,
            "expected_sha256": self.expected_sha256,
            "embedded_sha256": self.embedded_sha256,
            "expected_origin": self.expected_origin,
            "expected_artifact": self.expected_artifact,
        }


def _read_diagnostics(output, include_diagnostics: bool) -> str | None:
    if not include_diagnostics:
        return None
    output.seek(0)
    data = output.read(_DIAGNOSTIC_LIMIT + 1)
    diagnostic = data[:_DIAGNOSTIC_LIMIT].decode("utf-8", errors="replace").strip()
    if len(data) > _DIAGNOSTIC_LIMIT:
        diagnostic += "\n[Compiler output truncated.]"
    return diagnostic


def verify_policy(
    policies: Sequence[Path],
    *,
    executable: Path | None = None,
    timeout_seconds: float = 30,
    include_diagnostics: bool = False,
) -> PolicyVerification:
    """Send ordered policy paths to secpolcompile without asking it for a binary."""
    return _run_policy_compiler(policies, executable, timeout_seconds, include_diagnostics)


def _run_policy_compiler(
    policies: Sequence[Path],
    executable: Path | None,
    timeout_seconds: float,
    include_diagnostics: bool = False,
    *,
    binary: Path | None = None,
) -> PolicyVerification:
    if not policies:
        raise ValueError("Policy verification requires at least one policy file.")

    discovered = executable if executable is not None else discover_compiler()
    if discovered is None:
        return PolicyVerification("unavailable", "secpolcompile was not found on PATH.")

    try:
        compiler = _resolve_tool(discovered)
        arguments = [str(compiler)]
        if binary is not None:
            arguments.extend(["-o", str(binary)])
        arguments.extend(str(policy.absolute()) for policy in policies)
        with tempfile.TemporaryFile(mode="w+b") as output:
            try:
                completed = subprocess.run(
                    arguments,
                    stdin=subprocess.DEVNULL,
                    stdout=output if include_diagnostics else subprocess.DEVNULL,
                    stderr=subprocess.STDOUT,
                    timeout=timeout_seconds,
                    check=False,
                    shell=False,
                )
            except subprocess.TimeoutExpired:
                return PolicyVerification(
                    "timeout", f"secpolcompile exceeded the {timeout_seconds:g}-second timeout.",
                    diagnostics=_read_diagnostics(output, include_diagnostics),
                )
            diagnostics = _read_diagnostics(output, include_diagnostics)
    except FileNotFoundError:
        return PolicyVerification("unavailable", "The secpolcompile executable could not be found.")
    except OSError:
        return PolicyVerification("execution_error", "The secpolcompile check could not run.")

    code = completed.returncode
    if code == 0:
        return PolicyVerification("accepted", "secpolcompile accepted the supplied policy text.", code, diagnostics)
    if code in _LICENSE_ERRORS:
        return PolicyVerification("license_error", _LICENSE_ERRORS[code], code, diagnostics)
    if code < 0:
        return PolicyVerification("execution_error", "secpolcompile was terminated by a signal.", code, diagnostics)
    return PolicyVerification("rejected", "secpolcompile returned a nonzero status for the supplied policy text.", code, diagnostics)


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(64 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def verify_image(
    image: Path,
    policies: Sequence[Path],
    *,
    compiler: Path | None = None,
    dumpifs: Path | None = None,
    timeout_seconds: float = 30,
    expected_policy_bin: Path | None = None,
) -> ImageVerification:
    """Compare the default IFS policy with approved bytes or a fresh SDP compilation."""
    if expected_policy_bin is None and not policies:
        raise ValueError("Image verification requires policy source or an approved policy binary.")
    if expected_policy_bin is not None and compiler is not None:
        raise ValueError("An approved policy binary does not use a policy compiler.")
    label = str(image)
    report = partial(
        ImageVerification,
        expected_origin="approved_binary" if expected_policy_bin is not None else "compiled_source",
        expected_artifact=str(expected_policy_bin) if expected_policy_bin is not None else None,
    )
    inspector = dumpifs if dumpifs is not None else discover_dumpifs()
    if inspector is None:
        return report("unavailable", label, "dumpifs was not found on PATH.", "dumpifs")
    try:
        inspector = _resolve_tool(inspector)
    except FileNotFoundError:
        return report("unavailable", label, "The dumpifs executable could not be found.", "dumpifs")
    except OSError:
        return report("execution_error", label, "The dumpifs executable could not be accessed.", "dumpifs")

    try:
        if not image.is_file():
            return report("execution_error", label, "Provide a readable IFS image file.")
        with tempfile.TemporaryDirectory(prefix="bootpolicy-ifs-") as temporary:
            workspace = Path(temporary)
            if expected_policy_bin is None:
                compiled = workspace / "expected.bin"
                check = _run_policy_compiler(policies, compiler, timeout_seconds, binary=compiled)
                if check.status != "accepted":
                    status = "policy_rejected" if check.status == "rejected" else check.status
                    return report(status, label, check.message, "secpolcompile", check.returncode)
                if not compiled.is_file() or not compiled.stat().st_size:
                    return report(
                        "execution_error", label, "secpolcompile did not produce a policy binary.", "secpolcompile", 0,
                    )
            else:
                compiled = expected_policy_bin
                if not compiled.is_file() or not compiled.stat().st_size:
                    return report("execution_error", label, "Provide a readable, nonempty approved policy binary.")
            expected = _sha256(compiled)

            extraction = workspace / "extracted"
            extraction.mkdir()
            arguments = [str(inspector), "-d", str(extraction), "-f", IMAGE_POLICY_PATH, str(image.absolute())]
            completed = subprocess.run(
                arguments, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                timeout=timeout_seconds, check=False, shell=False,
            )
            if completed.returncode != 0:
                return report(
                    "execution_error", label, "dumpifs could not inspect the image. Check it with the QNX SDK.",
                    "dumpifs", completed.returncode, expected,
                )
            embedded = extraction / IMAGE_POLICY_PATH.lstrip("/")
            if embedded.is_symlink() or (embedded.exists() and not embedded.is_file()):
                return report(
                    "execution_error", label, "The extracted policy is not a regular file.", "dumpifs", 0, expected,
                )
            if not embedded.is_file():
                return report(
                    "missing", label, f"dumpifs extracted no regular file at archive path {IMAGE_POLICY_PATH}.",
                    "dumpifs", 0, expected,
                )
            if not embedded.resolve().is_relative_to(extraction.resolve()):
                return report(
                    "execution_error", label, "The extracted policy path left the workspace.", "dumpifs", 0, expected,
                )
            actual = _sha256(embedded)
    except subprocess.TimeoutExpired:
        return report("timeout", label, f"dumpifs exceeded the {timeout_seconds:g}-second timeout.", "dumpifs")
    except OSError:
        return report("execution_error", label, "The IFS verification files could not be processed.")

    if expected == actual:
        basis = "approved policy binary" if expected_policy_bin is not None else "freshly compiled policy"
        return report("matched", label, f"The embedded policy SHA-256 matches the {basis}.", "dumpifs", 0, expected, actual)
    return report(
        "mismatch", label,
        "The policy digests differ. Check which compiled policy the build packaged.", "dumpifs", 0, expected, actual,
    )

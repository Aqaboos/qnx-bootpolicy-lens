"""Optional validation of policy text with the QNX SDP host compiler."""

from __future__ import annotations

import os
import shutil
import subprocess
import tempfile
from dataclasses import dataclass
from pathlib import Path
from typing import Literal, Sequence


VerificationStatus = Literal["accepted", "rejected", "unavailable", "license_error", "timeout", "execution_error"]
_DIAGNOSTIC_LIMIT = 16 * 1024
_LICENSE_ERRORS = {
    129: "QNX license was not found.",
    130: "The QNX license does not cover this product.",
    131: "The QNX license has expired.",
    132: "The QNX license is not activated.",
    133: "The QNX license server could not be reached.",
}


def discover_compiler() -> Path | None:
    """Find the same host compiler that verify_policy would use from PATH."""
    name = "secpolcompile.exe" if os.name == "nt" else "secpolcompile"
    found = shutil.which(name)
    return Path(found) if found is not None else None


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
    if not policies:
        raise ValueError("Policy verification requires at least one policy file.")

    discovered = executable if executable is not None else discover_compiler()
    if discovered is None:
        return PolicyVerification("unavailable", "secpolcompile was not found on PATH.")

    try:
        compiler = Path(discovered).resolve(strict=True)
        # Windows batch files may invoke the command processor even with shell=False.
        if not compiler.is_file() or (os.name == "nt" and compiler.suffix.lower() != ".exe"):
            return PolicyVerification("unavailable", "Provide a secpolcompile executable file.")
        arguments = [str(compiler), *(str(policy.absolute()) for policy in policies)]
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

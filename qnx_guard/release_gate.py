"""Run release gates against the artifacts named in a versioned manifest."""

from __future__ import annotations

import argparse
from dataclasses import dataclass
import json
import os
from pathlib import Path
import re
import stat
import sys
import tempfile
from typing import Sequence

from .image_startup import inspect_image_startup
from .reports import terminal_safe
from .sdk import _sha256, discover_dumpifs, normalize_immutable_policy_id, verify_image


_MANIFEST_LIMIT = 256 * 1024
_TARGET_LIMIT = 32
_REQUIRED_KEYS = {"name", "image", "approved_policy", "approved_sha256"}
_TARGET_KEYS = _REQUIRED_KEYS | {"check_startup", "expected_policy_id"}
_STATUS = {0: "passed", 1: "failed", 2: "incomplete"}


class ManifestError(ValueError):
    pass


@dataclass(frozen=True)
class ReleaseTarget:
    name: str
    image: Path
    approved_policy: Path
    approved_sha256: str
    check_startup: bool
    expected_policy_id: str | None


def _unique_keys(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result: dict[str, object] = {}
    for key, value in pairs:
        if key in result:
            raise ManifestError(f"Duplicate JSON key {key!r}.")
        result[key] = value
    return result


def _invalid_constant(value: str) -> None:
    raise ManifestError(f"Invalid JSON constant {value!r}.")


def _artifact_path(parent: Path, value: object, field: str) -> Path:
    if (not isinstance(value, str) or not value.strip() or len(value) > 4096
            or not value.isprintable()):
        raise ManifestError(f"{field} must be a nonempty path string.")
    path = Path(value)
    if path.anchor and not path.is_absolute():
        raise ManifestError(f"{field} must be absolute or relative to the manifest directory.")
    return parent / path


def _read_manifest(path: Path) -> list[ReleaseTarget]:
    if not path.is_file():
        raise ManifestError("Provide a readable release manifest file.")
    with path.open("rb") as stream:
        content = stream.read(_MANIFEST_LIMIT + 1)
    if len(content) > _MANIFEST_LIMIT:
        raise ManifestError(f"The release manifest exceeds {_MANIFEST_LIMIT // 1024} KiB.")
    try:
        document = json.loads(
            content.decode("utf-8-sig"), object_pairs_hook=_unique_keys, parse_constant=_invalid_constant,
        )
    except (ValueError, RecursionError) as exc:
        raise ManifestError(f"Invalid release manifest JSON. {exc}") from exc
    if not isinstance(document, dict) or set(document) != {"version", "targets"}:
        raise ManifestError("A release manifest must contain exactly version and targets.")
    if type(document["version"]) is not int or document["version"] != 1:
        raise ManifestError("Release manifest version must be 1.")
    targets = document["targets"]
    if not isinstance(targets, list) or not 1 <= len(targets) <= _TARGET_LIMIT:
        raise ManifestError(f"A release manifest must list 1 to {_TARGET_LIMIT} targets.")

    result = []
    names = set()
    for index, target in enumerate(targets, start=1):
        if not isinstance(target, dict) or not _REQUIRED_KEYS <= target.keys() <= _TARGET_KEYS:
            raise ManifestError(f"Target {index} must contain name, image, approved_policy and "
                                "approved_sha256, with optional check_startup and expected_policy_id.")
        name = target["name"]
        if (not isinstance(name, str) or not 1 <= len(name) <= 80 or name != name.strip()
                or not name.isprintable()):
            raise ManifestError(f"Target {index} must have a printable name of 1 to 80 characters.")
        if name.casefold() in names:
            raise ManifestError(f"Duplicate target name {name!r}.")
        names.add(name.casefold())
        digest = target["approved_sha256"]
        check_startup = target.get("check_startup", True)
        if not isinstance(digest, str) or not re.fullmatch(r"[0-9a-fA-F]{64}", digest):
            raise ManifestError(f"{name!r} approved_sha256 must be a 64-digit SHA-256 hex value.")
        if not isinstance(check_startup, bool):
            raise ManifestError(f"{name!r} check_startup must be true or false.")
        expected_id = None
        if "expected_policy_id" in target:
            try:
                expected_id = normalize_immutable_policy_id(target["expected_policy_id"])
            except ValueError as exc:
                raise ManifestError(f"{name!r} expected_policy_id is invalid. {exc}") from exc
        result.append(ReleaseTarget(
            name,
            _artifact_path(path.parent, target["image"], "image"),
            _artifact_path(path.parent, target["approved_policy"], "approved_policy"),
            digest.lower(), check_startup, expected_id,
        ))
    return result


def _identity(path: Path) -> tuple[int, ...]:
    metadata = path.stat()
    if not stat.S_ISREG(metadata.st_mode) or not metadata.st_size:
        raise OSError("Expected a nonempty regular file.")
    return metadata.st_dev, metadata.st_ino, metadata.st_size, metadata.st_mtime_ns, metadata.st_ctime_ns


def _bound_digest(path: Path, initial: tuple[int, ...]) -> str:
    if _identity(path) != initial:
        raise OSError("The artifact changed during the release gate.")
    digest = _sha256(path)
    if _identity(path) != initial:
        raise OSError("The artifact changed while it was being hashed.")
    return digest


def _skipped(message: str) -> dict[str, str]:
    return {"status": "not_run", "message": message}


def _check_target(target: ReleaseTarget, dumpifs: Path | None) -> dict:
    reference = {"status": "unavailable", "expected_sha256": target.approved_sha256}
    response = {
        "name": target.name, "image": str(target.image),
        "approved_policy": str(target.approved_policy), "check_startup": target.check_startup,
        "approved_reference": reference, "image_verification": None, "image_startup": None,
    }
    if target.expected_policy_id is not None:
        response["expected_policy_id"] = target.expected_policy_id
    exit_code = 0
    try:
        reference_identity = _identity(target.approved_policy)
        digest = _bound_digest(target.approved_policy, reference_identity)
        reference["observed_sha256"] = digest
        if digest == target.approved_sha256:
            reference.update(status="matched", message="Approved policy reference matches its pinned SHA-256.")
        else:
            reference.update(status="mismatch", message="Approved policy reference differs from its pinned SHA-256.")
            exit_code = 1
    except OSError:
        reference["message"] = "The approved policy reference could not be read as a stable, nonempty file."
        exit_code = 2

    try:
        image_identity = _identity(target.image)
    except OSError:
        response["image_verification"] = _skipped("Provide a readable, nonempty IFS image.")
        if target.check_startup:
            response["image_startup"] = _skipped("Provide a readable, nonempty IFS image.")
        return {**response, "status": "incomplete", "exit_code": 2}

    inspected = False
    if reference["status"] != "matched":
        response["image_verification"] = _skipped("An approved reference matching the manifest pin is required.")
    else:
        verification = verify_image(target.image, [], expected_policy_bin=target.approved_policy, dumpifs=dumpifs)
        response["image_verification"] = verification.summary()
        policy_outcomes = {"matched": 0, "mismatch": 1, "missing": 1}
        exit_code = max(exit_code, policy_outcomes.get(verification.status, 2))
        inspected = verification.status in policy_outcomes
        try:
            if (_identity(target.approved_policy) != reference_identity
                    or (inspected and verification.expected_sha256 != target.approved_sha256)):
                raise OSError("The approved policy reference changed.")
        except OSError:
            reference.update(status="unavailable", message="The approved policy reference changed during inspection.")
            response["image_verification"] = {
                "status": "unbound", "message": "The comparison could not be tied to the pinned approved reference.",
            }
            exit_code = 2

    if target.check_startup:
        startup = inspect_image_startup(target.image, dumpifs=dumpifs)
        response["image_startup"] = startup.summary()
        inspected |= startup.returncode == 0
        exit_code = max(exit_code, startup.exit_code)

    try:
        if inspected:
            response["image_sha256"] = _bound_digest(target.image, image_identity)
    except OSError:
        reason = "The IFS image did not remain readable and unchanged through verification and hashing."
        for key in ("image_verification", "image_startup"):
            check = response[key]
            if check is not None and check["status"] != "not_run":
                response[key] = {"status": "unbound", "message": reason}
        response["message"] = reason
        exit_code = 2
    return {**response, "status": _STATUS[exit_code], "exit_code": exit_code}


def _check_output(out: Path, inputs: Sequence[Path]) -> None:
    destination = out.resolve()
    for path in inputs:
        if destination == path.resolve() or (out.exists() and path.exists() and out.samefile(path)):
            raise ManifestError(f"The report output would overwrite an input file {path}.")


def _write_report(out: Path, text: str) -> None:
    out.parent.mkdir(parents=True, exist_ok=True)
    temporary: Path | None = None
    try:
        # Replace the destination in one operation instead of writing through
        # a symlink or modifying a shared inode.
        with tempfile.NamedTemporaryFile(
            mode="w", encoding="utf-8", newline="\n", dir=out.parent,
            prefix="bootpolicy-release-", suffix=".tmp", delete=False,
        ) as stream:
            temporary = Path(stream.name)
            stream.write(text + "\n")
        os.replace(temporary, out)
    finally:
        if temporary is not None:
            temporary.unlink(missing_ok=True)


def _render_text(report: dict) -> str:
    lines = [f"BootPolicy Lens release gate [{report['status']}]", f"  Manifest {report['manifest']}"]
    for target in report["targets"]:
        lines.extend([
            "", f"{target['name']} [{target['status']}]", f"  Image {target['image']}",
            f"  Approved reference {target['approved_policy']}",
        ])
        if "image_sha256" in target:
            lines.append(f"  Image SHA-256 {target['image_sha256']}")
        if "expected_policy_id" in target:
            lines.append(f"  Expected active policy ID {target['expected_policy_id']}")
        for title, key in (
            ("Reference pin", "approved_reference"),
            ("Packaged policy", "image_verification"),
            ("Startup order", "image_startup"),
        ):
            check = target[key]
            if check is None:
                lines.append(f"  {title} [disabled by manifest]")
            else:
                lines.append(f"  {title} [{check['status']}] {check['message']}")
        if "message" in target:
            lines.append(f"  {target['message']}")
    return "\n".join(terminal_safe(line) for line in lines)


def _print(message: str, stream) -> None:
    encoding = stream.encoding or "utf-8"
    print(message.encode(encoding, errors="backslashreplace").decode(encoding), file=stream)


def release_main(argv: list[str] | None = None) -> int:
    """Run the manifest gate, with no deployment or modification of inputs."""
    parser = argparse.ArgumentParser(prog="bootpolicy-lens release")
    parser.add_argument("manifest", type=Path, help="version 1 release manifest")
    parser.add_argument("--dumpifs-exe", type=Path, help="trusted QNX dumpifs executable")
    parser.add_argument("--out", type=Path, help="write the report to this file")
    parser.add_argument("--format", choices=("text", "json"), default="text")
    arguments = parser.parse_args(argv)

    try:
        manifest = arguments.manifest.resolve(strict=True)
        targets = _read_manifest(manifest)
        dumpifs = arguments.dumpifs_exe if arguments.dumpifs_exe is not None else discover_dumpifs()
        if arguments.out is not None:
            inputs = [arguments.manifest, manifest, *(path for target in targets
                                                     for path in (target.image, target.approved_policy))]
            if dumpifs is not None:
                inputs.append(dumpifs)
            _check_output(arguments.out, inputs)
        results = [_check_target(target, dumpifs) for target in targets]
        exit_code = max(result["exit_code"] for result in results)
        report = {
            "version": 1, "manifest": str(manifest), "status": _STATUS[exit_code],
            "exit_code": exit_code, "targets": results,
        }
        text = json.dumps(report, indent=2) if arguments.format == "json" else _render_text(report)
        if arguments.out is None:
            _print(text, sys.stdout)
        else:
            _write_report(arguments.out, text)
        return exit_code
    except (ManifestError, OSError, RuntimeError) as exc:
        _print(terminal_safe(f"bootpolicy-lens release: {exc}"), sys.stderr)
        return 2


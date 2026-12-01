"""Read the startup script selected by a QNX 8.0 IFS image header."""

from __future__ import annotations

from dataclasses import asdict, dataclass
from functools import partial
from pathlib import Path, PurePosixPath
import re
import subprocess
import tempfile
from time import monotonic
from typing import BinaryIO, Literal

from .scanner import _on_target
from .sdk import IMAGE_POLICY_PATH, _LICENSE_ERRORS, _resolve_tool, discover_dumpifs


StartupStatus = Literal[
    "verified", "violation", "no_typed_launches", "no_script", "ambiguous",
    "unavailable", "license_error", "execution_error", "timeout",
]
_EVIDENCE_LIMIT = 16
_LISTING_LIMIT = 8 * 1024 * 1024
_SCRIPT_LIMIT = 1024 * 1024
_ENTRY = re.compile(r"^\s{0,12}(?:[0-9a-f]+|----) +([0-9a-f]+|----) +(?:[0-9a-f]+|----) +(\S.*)$")
_ARCHIVE_PATH = re.compile(r"/?[A-Za-z0-9_.+-]+(?:/[A-Za-z0-9_.+-]+)*")
# QNX SDP 8.0 <sys/image.h>, script_hdr and script_external.
_HEADER_SIZE = 4
_EXTERNAL_SIZE = 12
_BACKGROUND = 0x20
_BUILTIN_TYPES = {1, 2, 3, 4, 5}


@dataclass(frozen=True)
class StartupEvidence:
    ordinal: int
    kind: Literal["default_push", "typed_launch", "unsupported_push", "unsupported_launch"]
    text: str
    detail: str


@dataclass(frozen=True)
class ImageStartupInspection:
    status: StartupStatus
    image: str
    message: str
    tool: str = "dumpifs"
    returncode: int | None = None
    script_path: str | None = None
    script_inode: int | None = None
    command_count: int | None = None
    evidence: tuple[StartupEvidence, ...] = ()
    evidence_count: int = 0

    @property
    def exit_code(self) -> int:
        return {"verified": 0, "violation": 1}.get(self.status, 2)

    def summary(self) -> dict:
        result = asdict(self)
        result["evidence"] = list(result["evidence"])
        result["exit_code"] = self.exit_code
        return result


@dataclass(frozen=True)
class _Selection:
    path: str
    basename: str
    inode: int
    size: int


class _UnsupportedImage(ValueError):
    pass


def _select_script(listing: str) -> _Selection | None:
    """Resolve the active script by inode, even when its basename is not .script."""
    lines = listing.splitlines()
    entries = [(index, *match.groups()) for index, line in enumerate(lines)
               if (match := _ENTRY.fullmatch(line))]
    try:
        (header,) = [index for index, _, name in entries if name.startswith("Image-header mountpoint=")]
        (directory,) = [index for index, _, name in entries if name == "Image-directory"]
        (trailer,) = [index for index, _, name in entries if name == "Image-trailer"]
        (metadata,) = [line.strip() for line in lines[header + 1:directory] if line.lstrip().startswith("flags=")]
    except ValueError as exc:
        raise _UnsupportedImage("dumpifs did not return one complete QNX IFS directory listing.") from exc
    if not header < directory < trailer or not re.match(r"flags=0x[0-9a-f]+\b", metadata):
        raise _UnsupportedImage("The dumpifs image header metadata could not be read.")
    script_fields = [token.removeprefix("script=") for token in metadata.split() if token.startswith("script=")]
    if not script_fields or script_fields == ["0"]:
        return None
    if len(script_fields) != 1 or not re.fullmatch(r"[1-9][0-9]{0,9}", script_fields[0]):
        raise _UnsupportedImage("The image header does not identify one startup script inode.")
    script_inode = int(script_fields[0])

    directory_entries = [(index, size, name) for index, size, name in entries if directory < index < trailer]
    selected = []
    for (index, size, name), (next_index, _, _) in zip(
        directory_entries, [*directory_entries[1:], (trailer, "", "")],
    ):
        for line in lines[index + 1:next_index]:
            inode = re.fullmatch(r"\s+gid=\d+ uid=\d+ mode=[0-7]+ ino=(\d+)(?: .*)?", line)
            if inode and inode[1] == str(script_inode):
                selected.append((size, name))
    if len(selected) != 1:
        raise _UnsupportedImage("The startup script inode does not resolve to a single directory entry.")
    (size, path), = selected
    basename = PurePosixPath(path).name
    if (
        not _ARCHIVE_PATH.fullmatch(path)
        or any(part in {".", ".."} for part in path.split("/"))
        or basename.startswith("-")
        or basename.endswith(".")
        or re.fullmatch(r"(?:CON|PRN|AUX|NUL|COM[1-9]|LPT[1-9])(?:\..*)?", basename, re.IGNORECASE)
        or size == "----"
    ):
        raise _UnsupportedImage("The selected startup script does not have a supported archive path.")
    same_name = sum(
        PurePosixPath(name.partition(" -> ")[0]).name.casefold() == basename.casefold()
        for _, _, name in directory_entries
    )
    if same_name != 1:
        raise _UnsupportedImage("The startup script basename is ambiguous for dumpifs extraction.")
    return _Selection("/" + path.lstrip("/"), basename, script_inode, int(size, 16))


def _external_command(record: bytes) -> tuple[str, tuple[str, ...]]:
    if len(record) < _EXTERNAL_SIZE or not record[10]:
        raise _UnsupportedImage("An external startup command is incomplete.")
    argc, envc = record[10:12]
    fields = record[_EXTERNAL_SIZE:].split(b"\0", 1 + argc + envc)
    if (len(fields) != 2 + argc + envc or len(fields[-1]) > 3
            or fields[-1].strip(b"\0") or not fields[0]):
        raise _UnsupportedImage("An external startup command has unsupported argument boundaries.")
    # Keep undecodable bytes distinct from one another. The report formats only
    # show short, escaped command excerpts and never include environment values.
    executable, *argv = (value.decode("utf-8", errors="surrogateescape")
                          for value in fields[:1 + argc])
    return executable, tuple(argv[1:])


def _excerpt(*words: str) -> str:
    text = " ".join(ascii(word) if not word.isascii() or not word.isprintable()
                    or any(character.isspace() for character in word) else word
                    for word in words)
    return text if len(text) <= 220 else text[:217] + "..."


def _supported_on_prefix(options: tuple[str, ...]) -> bool:
    # These literal options preserve the kind of launch being checked.
    # Other modifiers can change what on does (e.g. -w or -h).
    seen = set()
    index = 0
    while index < len(options):
        option = options[index]
        flag = option[:2]
        if flag in seen or flag not in {"-T", "-S", "-d", "-u", "-p"}:
            return False
        seen.add(flag)
        if flag == "-d":
            if option != flag:
                return False
        elif option == flag:
            index += 1
            if index >= len(options) or not options[index] or options[index].startswith("-"):
                return False
        index += 1
    return True


def _expand_supported_on_groups(arguments: tuple[str, ...]) -> tuple[str, ...]:
    """Expand a documented ``-d`` group without broadening the gate's scope.

    QNX permits a no-argument option to precede another option after the same
    dash. Of the modifiers accepted by the compiled-order gate, only ``-d``
    takes no argument, so ``-dTtype`` is equivalent to ``-d -Ttype``. Leave
    every other token intact so unknown or duplicate groups remain ambiguous.
    """
    expanded: list[str] = []
    for argument in arguments:
        if argument.startswith("-d") and argument[2:3] in {"T", "S", "u", "p"}:
            expanded.extend(("-d", "-" + argument[2:]))
        else:
            expanded.append(argument)
    return tuple(expanded)


def _inspect_on(
    executable: str, arguments: tuple[str, ...], ordinal: int, *, background: bool,
) -> StartupEvidence | None:
    # The source parser recognizes QNX option boundaries. Use it only to
    # find the target, then accept a smaller set of options for the gate.
    words = (executable, *_expand_supported_on_groups(arguments))
    security_type, policy_path, detached, _, target_index = _on_target(words)
    options = words[1:target_index]
    target = words[target_index] if target_index < len(words) else ""
    if not target or target.startswith("-") or not _supported_on_prefix(options):
        return StartupEvidence(ordinal, "unsupported_launch", "on ...",
                               "Launch options or target boundaries could not be verified.")
    if security_type is None and policy_path is None:
        return None
    if (executable not in {"on", "/proc/boot/on"} or not security_type
            or not re.fullmatch(r"[A-Za-z_][A-Za-z_0-9]*", security_type)):
        return StartupEvidence(ordinal, "unsupported_launch", "on -T ...",
                               "The launch uses an unsupported executable, security type or option sequence.")
    snippet = _excerpt(executable, "-T", security_type, target)
    if policy_path is not None and policy_path != IMAGE_POLICY_PATH:
        return StartupEvidence(ordinal, "unsupported_launch", snippet,
                               f"The launch selects a policy path other than {IMAGE_POLICY_PATH}.")
    detail = "Explicit security type"
    if background or detached:
        detail += " (background or detached launch)"
    return StartupEvidence(ordinal, "typed_launch", snippet, detail)


def _inspect_external(record: bytes, ordinal: int) -> StartupEvidence | None:
    executable, arguments = _external_command(record)
    basename = PurePosixPath(executable).name
    background = bool(record[5] & _BACKGROUND)
    if basename == "secpolpush":
        if executable not in {"secpolpush", "/proc/boot/secpolpush"}:
            detail = "The startup script invokes secpolpush from another executable path."
        elif background:
            detail = "The script launches secpolpush in the background."
        elif arguments and arguments != (IMAGE_POLICY_PATH,):
            detail = "The secpolpush arguments select another path or use unsupported options."
        else:
            return StartupEvidence(ordinal, "default_push", _excerpt(executable, *arguments),
                                   f"Foreground push of {IMAGE_POLICY_PATH}")
        return StartupEvidence(ordinal, "unsupported_push", "secpolpush ...", detail)
    if basename in {"on", "qon"}:
        return _inspect_on(executable, arguments, ordinal, background=background)
    return None


def _decode_script(data: bytes) -> tuple[int, list[StartupEvidence]]:
    evidence: list[StartupEvidence] = []
    offset = 0
    ordinal = 0
    while offset < len(data):
        header = data[offset:offset + _HEADER_SIZE]
        if header == b"\0" * _HEADER_SIZE and offset + _HEADER_SIZE == len(data):
            return ordinal, evidence
        size = int.from_bytes(header[:2], "little")
        if size < _HEADER_SIZE or size % 4 or offset + size > len(data) or header[3] != 0:
            raise _UnsupportedImage("The startup script has an unsupported command record.")
        ordinal += 1
        opcode = header[2]
        if opcode == 0:
            command = _inspect_external(data[offset:offset + size], ordinal)
            if command is not None:
                evidence.append(command)
        elif opcode not in _BUILTIN_TYPES:
            raise _UnsupportedImage("The startup script contains an unsupported command type.")
        offset += size
    raise _UnsupportedImage("The startup script terminator is missing.")


def _assess(evidence: list[StartupEvidence]) -> tuple[StartupStatus, str, StartupEvidence | None]:
    seen_push = False
    uncertainty = None
    typed_count = 0
    for command in evidence:
        if command.kind == "default_push":
            seen_push = True
        elif command.kind in {"unsupported_push", "unsupported_launch"}:
            uncertainty = uncertainty or command
        else:
            typed_count += 1
            if not seen_push and uncertainty is None:
                return ("violation", f"Typed launch #{command.ordinal} appears before a foreground "
                        f"push of {IMAGE_POLICY_PATH} in the selected startup script.", command)
    if uncertainty is not None:
        return ("ambiguous", f"Command #{uncertainty.ordinal} prevents a verified ordering result. "
                f"{uncertainty.detail}", uncertainty)
    if not typed_count:
        return "no_typed_launches", "No explicit on -T launch was found in the selected startup script.", None
    return ("verified", f"A foreground push of {IMAGE_POLICY_PATH} precedes all explicitly typed launches "
            f"({typed_count}) in the selected startup script.", None)


def _file_identity(image: Path) -> tuple[int, ...]:
    stat = image.stat()
    return stat.st_dev, stat.st_ino, stat.st_size, stat.st_mtime_ns, stat.st_ctime_ns


def inspect_image_startup(
    image: Path, *, dumpifs: Path | None = None, timeout_seconds: float = 30,
) -> ImageStartupInspection:
    """Check foreground default-policy push order for direct typed launches."""
    report = partial(ImageStartupInspection, image=str(image))
    tool = dumpifs if dumpifs is not None else discover_dumpifs()
    if tool is None:
        return report("unavailable", message="dumpifs was not found on PATH.")
    try:
        inspector = _resolve_tool(tool)
    except FileNotFoundError:
        return report("unavailable", message="The dumpifs executable could not be found.")
    except (OSError, RuntimeError):
        return report("execution_error", message="The dumpifs executable could not be accessed.")

    deadline = monotonic() + timeout_seconds

    def run(arguments: list[str], *, stdout: BinaryIO | int = subprocess.DEVNULL) -> int:
        return subprocess.run(
            [str(inspector), *arguments, str(image.absolute())],
            stdin=subprocess.DEVNULL, stdout=stdout, stderr=subprocess.DEVNULL,
            timeout=max(0, deadline - monotonic()), check=False, shell=False,
        ).returncode

    def failed(code: int) -> ImageStartupInspection:
        if code in _LICENSE_ERRORS:
            return report("license_error", message=_LICENSE_ERRORS[code], returncode=code)
        return report("execution_error", message="dumpifs could not inspect the image startup script. "
                      "Run dumpifs -vv on the image with the QNX SDK for details.", returncode=code)

    try:
        if not image.is_file():
            return report("execution_error", message="Provide a readable IFS image file.")
        initial = _file_identity(image)
        with tempfile.TemporaryFile(mode="w+b") as listing:
            code = run(["-v"], stdout=listing)
            if code != 0:
                return failed(code)
            listing.seek(0)
            data = listing.read(_LISTING_LIMIT + 1)
            if len(data) > _LISTING_LIMIT:
                raise _UnsupportedImage("The dumpifs listing exceeds the inspection size limit.")
        selection = _select_script(data.decode("utf-8", errors="replace"))
        if initial != _file_identity(image):
            raise _UnsupportedImage("The image changed during startup inspection.")
        if selection is None:
            return report("no_script", message="The image header does not select a startup script.", returncode=0)
        report = partial(report, script_path=selection.path, script_inode=selection.inode)
        if not _HEADER_SIZE <= selection.size <= _SCRIPT_LIMIT:
            raise _UnsupportedImage("The selected startup script is outside the inspection size limits.")
        with tempfile.TemporaryDirectory(prefix="bootpolicy-startup-") as temporary:
            code = run(["-d", temporary, "-b", "-f", selection.basename])
            if code != 0:
                return failed(code)
            extracted = Path(temporary, selection.basename)
            if (extracted.is_symlink() or not extracted.is_file()
                    or extracted.resolve().parent != Path(temporary).resolve()):
                raise _UnsupportedImage("dumpifs did not extract the selected startup script as a regular file.")
            with extracted.open("rb") as stream:
                script = stream.read(selection.size + 1)
            if len(script) != selection.size or initial != _file_identity(image):
                raise _UnsupportedImage("The extracted startup script does not match the inspected image directory.")
        command_count, evidence = _decode_script(script)
        status, message, decisive = _assess(evidence)
        shown = evidence[:_EVIDENCE_LIMIT]
        if decisive is not None and decisive not in shown:
            shown[-1] = decisive
        return report(status, message=message, returncode=0, command_count=command_count,
                      evidence=tuple(shown), evidence_count=len(evidence))
    except subprocess.TimeoutExpired:
        return report("timeout", message=f"dumpifs exceeded the {timeout_seconds:g}-second inspection timeout.")
    except _UnsupportedImage as exc:
        return report("ambiguous", message=str(exc), returncode=0)
    except (OSError, RuntimeError):
        return report("execution_error", message="The IFS startup inspection files could not be processed.")


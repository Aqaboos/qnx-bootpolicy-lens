"""Command-line entry point for BootPolicy Lens."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import TextIO

from . import __version__
from .image_startup import inspect_image_startup
from .model import InputFile
from .reports import render_html, render_sarif, render_text, terminal_safe
from .scanner import scan
from .sdk import discover_compiler, discover_dumpifs, verify_image, verify_policy


def parser() -> argparse.ArgumentParser:
    result = argparse.ArgumentParser(
        prog="bootpolicy-lens",
        description="Review QNX OS 8.0 deployment inputs on a host computer.",
        epilog="Use release --help for multiple images, or verify-boot --help for recorded QNX boot evidence.",
    )
    result.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    result.add_argument("--buildfile", action="append", type=Path, default=[], help="mkifs buildfile (repeatable)")
    result.add_argument("--policy", action="append", type=Path, default=[], help="text security policy (repeatable)")
    sdk_check = result.add_mutually_exclusive_group()
    sdk_check.add_argument("--verify-policy", action="store_true", help="check supplied policy text with QNX SDP secpolcompile")
    sdk_check.add_argument("--image", type=Path, help="inspect a trusted QNX IFS with dumpifs")
    result.add_argument(
        "--expected-policy-bin", type=Path,
        help="compare --image against an approved compiled policy binary without recompiling source",
    )
    result.add_argument(
        "--check-image-startup", action="store_true",
        help="require a synchronous default policy push before typed launches in the built IFS startup script",
    )
    result.add_argument("--secpolcompile-exe", type=Path, help="trusted compiler for --verify-policy or --image")
    result.add_argument("--dumpifs-exe", type=Path, help="trusted dumpifs executable for --image")
    command = result.add_mutually_exclusive_group()
    command.add_argument("--mkqnximage-cmd", help="mkqnximage invocation to inspect")
    command.add_argument("--mkqnximage-command-file", type=Path, help="file containing a mkqnximage invocation")
    result.add_argument("--profile", choices=["production", "development"], default="production")
    result.add_argument("--format", choices=["text", "json", "sarif", "html"], default="text")
    result.add_argument("--include-source", action="store_true", help="include full input text in JSON (findings always include evidence excerpts)")
    result.add_argument("--out", type=Path, help="write report to a file instead of standard output")
    result.add_argument(
        "--fail-on",
        choices=["none", "high", "medium", "low"],
        default="high",
        help="return exit code 1 when a finding reaches this level (default: high)",
    )
    return result


def _read(path: Path) -> str:
    return path.read_text(encoding="utf-8-sig", errors="replace")


def _print_report(value: str, stream: TextIO, *, json_format: bool = False) -> None:
    encoding = stream.encoding
    if encoding:
        try:
            value.encode(encoding)
        except UnicodeEncodeError:
            if json_format:
                value = json.dumps(json.loads(value), indent=2, ensure_ascii=True)
            else:
                value = value.encode(encoding, errors="backslashreplace").decode(encoding)
    print(value, file=stream)


def main(argv: list[str] | None = None) -> int:
    argv = sys.argv[1:] if argv is None else argv
    if argv[:1] == ["release"]:
        from .release_gate import release_main

        return release_main(argv[1:])
    if argv[:1] == ["verify-boot"]:
        from .boot_receipt import boot_receipt_main

        return boot_receipt_main(argv[1:])
    argument_parser = parser()
    args = argument_parser.parse_args(argv)
    if args.include_source and args.format != "json":
        argument_parser.error("--include-source requires --format json")
    if args.verify_policy and not args.policy:
        argument_parser.error("--verify-policy requires at least one --policy")
    if args.expected_policy_bin is not None and args.image is None:
        argument_parser.error("--expected-policy-bin requires --image")
    if args.check_image_startup and args.image is None:
        argument_parser.error("--check-image-startup requires --image")
    image_policy_requested = args.image is not None and bool(args.policy or args.expected_policy_bin)
    if args.image is not None and not (image_policy_requested or args.check_image_startup):
        argument_parser.error("--image requires --policy, --expected-policy-bin, or --check-image-startup")
    if args.expected_policy_bin is not None and args.secpolcompile_exe is not None:
        argument_parser.error("--expected-policy-bin does not use --secpolcompile-exe")
    compiler_requested = args.verify_policy or (image_policy_requested and args.expected_policy_bin is None)
    if args.secpolcompile_exe and not compiler_requested:
        argument_parser.error("--secpolcompile-exe requires --verify-policy or --image with policy source")
    if args.dumpifs_exe and args.image is None:
        argument_parser.error("--dumpifs-exe requires --image")
    inputs: list[InputFile] = []
    try:
        for path in args.buildfile:
            inputs.append(InputFile(kind="buildfile", path=str(path), text=_read(path)))
        for path in args.policy:
            inputs.append(InputFile(kind="policy", path=str(path), text=_read(path)))
        if args.mkqnximage_cmd:
            inputs.append(InputFile(kind="mkqnximage", path="<command>", text=args.mkqnximage_cmd))
        elif args.mkqnximage_command_file:
            path = args.mkqnximage_command_file
            inputs.append(InputFile(kind="mkqnximage", path=str(path), text=_read(path)))
    except OSError as exc:
        _print_report(terminal_safe(f"bootpolicy-lens: {exc}"), sys.stderr)
        return 2

    if not inputs and args.image is None:
        argument_parser.error("supply at least one --buildfile, --policy, or mkqnximage command")

    compiler = (args.secpolcompile_exe or discover_compiler()) if compiler_requested else None
    dumpifs = (args.dumpifs_exe or discover_dumpifs()) if args.image is not None else None
    if args.out:
        try:
            input_paths = [*args.buildfile, *args.policy]
            image_inputs = [path for path in (args.image, args.expected_policy_bin) if path is not None]
            input_paths.extend(
                path for path in (args.mkqnximage_command_file, compiler, dumpifs, *image_inputs)
                if path is not None and path.exists()
            )
            names_image_input = any(args.out.resolve() == path.resolve() for path in image_inputs)
            aliases_input = args.out.exists() and any(args.out.samefile(path) for path in input_paths)
            if names_image_input or aliases_input:
                _print_report(terminal_safe(
                    f"bootpolicy-lens: report output would overwrite an input file: {args.out}"
                ), sys.stderr)
                return 2
        except (OSError, RuntimeError) as exc:
            _print_report(terminal_safe(f"bootpolicy-lens: {exc}"), sys.stderr)
            return 2

    result = scan(inputs, production=args.profile == "production")
    if not inputs:
        result.scope_notes.append("This report verifies an image artifact. Supply source inputs for static review.")
    verification = verify_policy(args.policy, executable=compiler) if args.verify_policy else None
    image_verification = (
        verify_image(
            args.image, args.policy, compiler=compiler, dumpifs=dumpifs, expected_policy_bin=args.expected_policy_bin,
        ) if image_policy_requested else None
    )
    image_startup = inspect_image_startup(args.image, dumpifs=dumpifs) if args.check_image_startup else None
    if args.format == "json":
        document = result.to_dict()
        if not args.include_source:
            for source in document["inputs"]:
                source.pop("text", None)
        if verification is not None:
            document["policy_verification"] = verification.summary()
        if image_verification is not None:
            document["image_verification"] = image_verification.summary()
        if image_startup is not None:
            document["image_startup"] = image_startup.summary()
        rendered = json.dumps(document, indent=2, ensure_ascii=False)
    elif args.format == "sarif":
        rendered = render_sarif(
            result, verification=verification, image_verification=image_verification, image_startup=image_startup,
        )
    elif args.format == "html":
        rendered = render_html(
            result, verification=verification, image_verification=image_verification, image_startup=image_startup,
        )
    else:
        rendered = render_text(
            result, verification=verification, image_verification=image_verification, image_startup=image_startup,
        )

    if args.out:
        try:
            args.out.parent.mkdir(parents=True, exist_ok=True)
            args.out.write_text(rendered + "\n", encoding="utf-8")
        except OSError as exc:
            _print_report(terminal_safe(f"bootpolicy-lens: {exc}"), sys.stderr)
            return 2
    else:
        _print_report(rendered, sys.stdout, json_format=args.format in {"json", "sarif"})

    artifact_exit = image_startup.exit_code if image_startup is not None else 0
    if image_verification is not None:
        if image_verification.status in {"mismatch", "missing", "policy_rejected"}:
            artifact_exit = max(artifact_exit, 1)
        elif image_verification.status != "matched":
            artifact_exit = 2
    if artifact_exit:
        return artifact_exit
    if verification is not None:
        if verification.status == "rejected":
            return 1
        if verification.status != "accepted":
            return 2

    if args.fail_on != "none":
        rank = {"high": 3, "medium": 2, "low": 1, "info": 0}
        cutoff = rank[args.fail_on]
        if any(rank.get(finding.severity.lower(), 0) >= cutoff for finding in result.findings):
            return 1
    return 0

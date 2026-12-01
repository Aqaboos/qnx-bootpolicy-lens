"""Tests for the optional QNX startup order gate."""

import struct
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from qnx_guard.image_startup import inspect_image_startup


END = bytes(4)
PUSH = "secpolpush"
TYPED = ("on", "-T", "demo_t", "/proc/boot/demo")


def external(executable, *argv, environment=(), flags=0):
    """Generate only the QNX 8 external-command records these tests need."""
    basename = executable.rsplit("/", 1)[-1]
    args = (executable, basename, *argv, *environment)
    encoded = b"".join(argument.encode("utf-8") + b"\0" for argument in args)
    encoded += bytes(-len(encoded) % 4)
    return struct.pack("<H10B", 12 + len(encoded), 0, 0, 0, flags, 0, 0, 0, 0,
                       len(argv) + 1, len(environment)) + encoded


def listing(script, path="proc/boot/.script", *, header="script=3", additional=""):
    entry = "" if script is None else (
        f"  430478 {len(script):8x}     ---- {path}\n"
        "                           gid=0 uid=0 mode=0644 ino=3 mtime=0\n"
    )
    return (
        "  430348       5c     ---- Image-header mountpoint=/\n"
        f"                           flags=0x1c {header} boot=2684354562 mntflg=0\n"
        "  4303a4       d4     ---- Image-directory\n"
        "    ----     ----     ---- Root-dirent\n"
        "                           gid=0 uid=0 mode=0755 ino=1 mtime=0\n"
        f"{entry}{additional}"
        "  521000       44     ---- Image-trailer\n"
        "Image SHA512=0\n"
    ).encode("utf-8")


class ImageStartupTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory(prefix="QNX startup tests ")
        self.addCleanup(temporary.cleanup)
        root = Path(temporary.name).resolve()
        self.image = root / "boot image.ifs"
        self.image.write_bytes(b"mock image")
        suffix = ".exe" if sys.platform == "win32" else ""
        self.tool = root / f"dumpifs{suffix}"
        self.tool.write_bytes(b"mock dumpifs")

    def inspect(self, script, *, path="proc/boot/.script", content=None, extracted=None):
        if content is None:
            content = listing(script, path)
        if extracted is None:
            extracted = script
        basename = path.rsplit("/", 1)[-1]
        extraction_paths = []

        def dumpifs(arguments, **kwargs):
            self.assertEqual(arguments[0], str(self.tool))
            self.assertEqual(arguments[-1], str(self.image))
            self.assertIs(kwargs["shell"], False)
            self.assertEqual(kwargs["stdin"], subprocess.DEVNULL)
            if arguments[1] == "-v":
                self.assertEqual(arguments[1:-1], ["-v"])
                kwargs["stdout"].write(content)
            else:
                self.assertEqual(arguments[1], "-d")
                self.assertEqual(arguments[3:-1], ["-b", "-f", basename])
                directory = Path(arguments[2])
                self.assertTrue(directory.is_absolute())
                self.assertFalse(list(directory.iterdir()))
                extraction_paths.append(directory)
                if extracted is not None:
                    (directory / basename).write_bytes(extracted)
            return subprocess.CompletedProcess(arguments, 0)

        with patch("qnx_guard.image_startup.subprocess.run", side_effect=dumpifs) as commands:
            result = inspect_image_startup(self.image, dumpifs=self.tool)
        self.assertTrue(all(not path.exists() for path in extraction_paths))
        return result, commands.call_count

    def test_same_commands_opposite_order(self):
        push, launch = external(PUSH), external(*TYPED)
        for commands, expected in ((launch + push, ("violation", 1)), (push + launch, ("verified", 0))):
            with self.subTest(expected=expected):
                result, calls = self.inspect(commands + END)
                self.assertEqual((result.status, result.exit_code), expected)
                self.assertEqual(calls, 2)
                self.assertEqual(result.script_path, "/proc/boot/.script")
                self.assertEqual(result.script_inode, 3)
                self.assertEqual(result.command_count, 2)
                self.assertEqual([row["ordinal"] for row in result.summary()["evidence"]], [1, 2])

    def test_header_inode_overrules_another_file_named_dot_script(self):
        unrelated = (
            "  43047c       10     ---- proc/boot/.script\n"
            "                           gid=0 uid=0 mode=0644 ino=4 mtime=0\n"
        )
        script = external(PUSH) + external(*TYPED) + END
        path = "proc/boot/actual-script"
        result, calls = self.inspect(script, path=path, content=listing(script, path, additional=unrelated))
        self.assertEqual((result.status, calls), ("verified", 2))
        self.assertEqual(result.script_path, "/proc/boot/actual-script")

    def test_missing_script_or_empty_script_never_passes(self):
        cases = ((None, "no_script", ""), (END, "no_typed_launches", "script=3"))
        for script, status, header in cases:
            with self.subTest(status=status):
                result, calls = self.inspect(script, content=listing(script, header=header))
                self.assertEqual((result.status, result.exit_code), (status, 2))
                self.assertEqual(calls, 1 if script is None else 2)

    def test_selected_inode_must_be_unique_and_basename_safe(self):
        script = external(PUSH) + external(*TYPED) + END
        duplicate_inode = (
            "  43047c       10     ---- proc/boot/duplicate\n"
            "                           gid=0 uid=0 mode=0644 ino=3 mtime=0\n"
        )
        duplicate_basename = (
            "  43047c       10     ---- etc/.SCRIPT\n"
            "                           gid=0 uid=0 mode=0644 ino=4 mtime=0\n"
        )
        for content in (listing(script, additional=duplicate_inode),
                        listing(script, additional=duplicate_basename),
                        listing(script, path="proc/../.script"),
                        listing(script, path="proc/boot/NUL")):
            with self.subTest(content=content):
                result, calls = self.inspect(script, content=content)
                self.assertEqual((result.status, result.exit_code, calls), ("ambiguous", 2, 1))

    def test_background_unknown_flags_and_other_policy_paths_cannot_pass(self):
        launch = external(*TYPED)
        for push in (external(PUSH, flags=0x20), external(PUSH, "/alternate/secpol.bin"),
                     external(PUSH, "-r", "/proc/boot/ranges"), external("/unexpected/secpolpush")):
            with self.subTest(push=push):
                result, _ = self.inspect(push + launch + END)
                self.assertEqual((result.status, result.exit_code), ("ambiguous", 2))
                self.assertEqual(result.evidence[0].kind, "unsupported_push")
        result, _ = self.inspect(external(PUSH) + external("on", "-S", "/alt.bin", "-T", "demo_t", "demo") + END)
        self.assertEqual((result.status, result.exit_code), ("ambiguous", 2))
        self.assertEqual(result.evidence[1].kind, "unsupported_launch")

    def test_compiled_argument_boundaries_and_background_bit_are_independent(self):
        launch = external("/proc/boot/on", "-d", "-Tdemo_t", "/proc/boot/driver debug",
                          "TOKEN=test-secret-arg", "-S", "/private/token.file", flags=0x20)
        foreground = external("/proc/boot/secpolpush", "/proc/boot/secpol.bin",
                              environment=("VALUE=test secret env",))
        result, _ = self.inspect(foreground + launch + END)
        self.assertEqual((result.status, result.exit_code), ("verified", 0))
        self.assertNotIn("secret", repr(result.summary()))
        self.assertNotIn("/private/token.file", repr(result.summary()))
        self.assertEqual(result.evidence[1].text, "/proc/boot/on -T demo_t '/proc/boot/driver debug'")
        self.assertIn("background", result.evidence[1].detail)
        called_argument = external("on", "echo", "-T", "demo_t", "-S", "/private/token.file")
        result, _ = self.inspect(foreground + called_argument + END)
        self.assertEqual(result.status, "no_typed_launches")

    def test_unsupported_and_duplicate_launch_options_never_pass(self):
        foreground = external(PUSH)
        supported = external("on", "-S/proc/boot/secpol.bin", "-T", "demo_t", "demo")
        result, _ = self.inspect(foreground + supported + END)
        self.assertEqual((result.status, result.exit_code), ("verified", 0))
        for options in (
            ("-S", "/hidden/token.file", "-S", "/proc/boot/secpol.bin", "-T", "demo_t"),
            ("-T", "first_t", "-Tsecond_t"),
            ("-S", "-T", "demo_t"),
            ("-T", "white space"),
            ("-T", "demo_t", "-w", "/dev/ready"),
            ("-T", "demo_t", "-h"),
            ("-e", "TOKEN=test-secret", "-T", "demo_t"),
            ("-Q", "-Tdemo_t"),
        ):
            with self.subTest(options=options):
                result, _ = self.inspect(foreground + external("on", *options, "demo") + supported + END)
                self.assertEqual((result.status, result.exit_code), ("ambiguous", 2))
                self.assertEqual(result.evidence[1].kind, "unsupported_launch")
                self.assertNotIn("secret", repr(result.summary()))
                self.assertNotIn("/hidden/token.file", repr(result.summary()))

    def test_missing_typed_launch_target_and_unknown_push_args_never_leak(self):
        result, _ = self.inspect(external(PUSH, "--token", "test-secret") + external("on", "-T", "demo_t") + END)
        self.assertEqual((result.status, result.exit_code), ("ambiguous", 2))
        self.assertEqual([row.kind for row in result.evidence], ["unsupported_push", "unsupported_launch"])
        self.assertNotIn("secret", repr(result.summary()))

    def test_documented_grouped_detach_keeps_typed_launch_visible(self):
        push = external(PUSH)
        cases = (
            ("-dTdemo_t",),
            ("-dT", "demo_t"),
            ("-dS/proc/boot/secpol.bin", "-Tdemo_t"),
            ("-dp21r", "-Tdemo_t"),
            ("-du22:22,23", "-Tdemo_t"),
        )
        for options in cases:
            with self.subTest(options=options):
                launch = external("on", *options, "demo")
                early, _ = self.inspect(launch + push + END)
                late, _ = self.inspect(push + launch + END)
                self.assertEqual((early.status, early.exit_code), ("violation", 1))
                self.assertEqual((late.status, late.exit_code), ("verified", 0))
                self.assertIn("detached", early.evidence[0].detail)

    def test_unresolved_or_duplicate_grouped_launch_before_push_does_not_disappear(self):
        for option in ("-dd", "-dQ", "-Q"):
            with self.subTest(option=option):
                early = external("on", option, "demo_t", "demo")
                result, _ = self.inspect(early + external(PUSH) + external(*TYPED) + END)
                self.assertEqual((result.status, result.exit_code), ("ambiguous", 2))
                self.assertEqual(result.evidence[0].kind, "unsupported_launch")
                self.assertEqual(result.evidence[0].ordinal, 1)

    def test_user_and_priority_options_keep_typed_launch_visible(self):
        launch = external("on", "-u", "22:22,23", "-p21r", "-T", "demo_t", "demo")
        push = external(PUSH)
        for data, status in ((launch + push, "violation"), (push + launch, "verified")):
            with self.subTest(status=status):
                result, _ = self.inspect(data + END)
                self.assertEqual(result.status, status)
                self.assertNotIn("22:22", repr(result.summary()))


    def test_definite_missing_push_and_builtin_ordinal(self):
        display_message = struct.pack("<H2B", 8, 3, 0) + b"ok\0\0"
        result, _ = self.inspect(display_message + external(*TYPED) + END)
        self.assertEqual((result.status, result.exit_code), ("violation", 1))
        self.assertEqual(result.evidence[0].ordinal, 2)
        self.assertEqual(result.command_count, 2)

    def test_cannot_infer_a_pass_from_truncated_or_unknown_records(self):
        cases = [
            external(PUSH) + external(*TYPED),
            external(PUSH)[0:-1] + END,
            struct.pack("<H2B", 4, 99, 0) + external(PUSH) + external(*TYPED) + END,
            external(PUSH) + END + END,
        ]
        for script in cases:
            with self.subTest(script=script):
                result, _ = self.inspect(script)
                self.assertEqual((result.status, result.exit_code), ("ambiguous", 2))
        valid = external(PUSH) + external(*TYPED) + END
        result, _ = self.inspect(valid, extracted=valid[:-1])
        self.assertEqual((result.status, result.exit_code), ("ambiguous", 2))

    def test_tool_errors_and_timeout_are_distinct(self):
        for code, status in ((1, "execution_error"), (129, "license_error")):
            with self.subTest(code=code), patch("qnx_guard.image_startup.subprocess.run",
                                               return_value=subprocess.CompletedProcess([], code)):
                result = inspect_image_startup(self.image, dumpifs=self.tool)
                self.assertEqual((result.status, result.exit_code, result.returncode), (status, 2, code))
        with patch("qnx_guard.image_startup.subprocess.run", side_effect=subprocess.TimeoutExpired([], 0)):
            result = inspect_image_startup(self.image, dumpifs=self.tool)
            self.assertEqual((result.status, result.exit_code), ("timeout", 2))

    def test_evidence_cap_retains_decisive_row(self):
        script = external(PUSH) + external(*TYPED) * 25 + external(PUSH, "/alternate.bin") + END
        result, _ = self.inspect(script)
        self.assertEqual((result.status, result.evidence_count, len(result.evidence)), ("ambiguous", 27, 16))
        self.assertEqual(result.evidence[-1].ordinal, 27)


if __name__ == "__main__":
    unittest.main()


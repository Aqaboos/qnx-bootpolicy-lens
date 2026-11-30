from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from evaluation import boot_receipt_lab as lab


class BootReceiptLabTests(unittest.TestCase):
    def test_sdk_drivers_receive_local_sources_from_spaced_checkout(self):
        fixture_names = ("boot-policy-receipt.c", "bootpolicy-probe.c", "expected.policy", "stale.policy")
        with tempfile.TemporaryDirectory(prefix="BootPolicy spaced checkout ") as work:
            source, build = Path(work, "fixture source"), Path(work, "lab output")
            source.mkdir()
            build.mkdir()
            for name in fixture_names:
                (source / name).write_text(name, encoding="utf-8")

            observed = []

            def verify_invocation(command, cwd, _log):
                self.assertEqual(cwd, build)
                output_index = command.index("-o") + 1
                expected_file = command[output_index + 1]
                self.assertEqual(Path(expected_file).name, expected_file)
                self.assertEqual((cwd / expected_file).read_text(encoding="utf-8"), expected_file)
                (cwd / command[output_index]).write_bytes(expected_file.encode("ascii"))
                observed.append(expected_file)

            with patch.object(lab, "FIXTURES", source), patch.object(lab, "run", side_effect=verify_invocation):
                lab.build_tools(build, {"qcc": "qcc.exe", "secpolcompile": "secpolcompile.exe"})
            self.assertEqual(tuple(observed), fixture_names)

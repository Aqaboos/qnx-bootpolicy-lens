"""Edge behavior grounded in the labeled, synthetic QNX OS 8.0 corpus."""

import unittest
from collections import Counter

from evaluation.cases import CASES, SOURCES
from qnx_guard.model import InputFile
from qnx_guard.scanner import scan


BY_NAME = {case.name: case for case in CASES}


def result_for(name):
    case = BY_NAME[name]
    return scan([InputFile(case.kind, case.path, case.text)], production=case.production)


class CorpusLabelTests(unittest.TestCase):
    def test_labels_and_source_references_are_well_formed(self):
        self.assertEqual(len(CASES), len(BY_NAME))
        self.assertTrue(any(not case.scored for case in CASES))
        for case in CASES:
            with self.subTest(case=case.name):
                self.assertIn(case.kind, {"mkqnximage", "buildfile", "policy"})
                self.assertTrue(case.reason)
                self.assertTrue(case.sources)
                self.assertTrue(all(source in SOURCES for source in case.sources))
                self.assertEqual(len(case.expected), len(set(case.expected)))

    def test_scored_rule_labels_match_visible_evidence(self):
        for case in CASES:
            if not case.scored:
                continue
            with self.subTest(case=case.name):
                result = result_for(case.name)
                actual = Counter(finding.rule_id for finding in result.findings)
                self.assertEqual(Counter(case.expected), actual)


class ScriptParsingEdgeTests(unittest.TestCase):
    def test_mqueue_resource_manager_is_checked_against_policy_push(self):
        for first, second, expected in (
            ("mqueue", "secpolpush", ["QNX-BOOT-PUSH-AFTER-SERVICE"]),
            ("secpolpush", "mqueue", []),
        ):
            with self.subTest(first=first):
                source = f"[+script] boot = {{\n{first}\n{second}\n}}\n"
                report = scan([InputFile("buildfile", "startup.build", source)])
                self.assertEqual(expected, [finding.rule_id for finding in report.findings])
                event = next(event for event in report.timeline if event.command == "mqueue")
                self.assertEqual("service_start", event.event)
                self.assertEqual(2 if first == "mqueue" else 3, event.line)

    def test_generic_script_filename_keeps_command_source_line(self):
        result = result_for("generic_script_name_default")
        self.assertEqual(("QNX-BOOT-DEFAULT-TYPE", 3),
                         (result.findings[0].rule_id, result.findings[0].line))

    def test_multiple_scripts_preserve_source_order(self):
        result = result_for("multiple_scripts_late_push")
        self.assertEqual(["typed_process_start", "policy_push"],
                         [event.event for event in result.timeline])
        self.assertEqual([2, 5], [event.line for event in result.timeline])
        self.assertEqual(2, result.findings[0].line)
        early = result_for("multiple_scripts_early_push")
        self.assertEqual(["policy_push", "typed_process_start"],
                         [event.event for event in early.timeline])
        self.assertFalse(early.findings)

    def test_unknown_include_or_external_script_suppresses_order_inference(self):
        for name in ("include_makes_order_unknown", "external_script_makes_order_unknown",
                     "external_script_target_host_order_unknown"):
            with self.subTest(case=name):
                result = result_for(name)
                self.assertNotIn("QNX-BOOT-PUSH-AFTER-SERVICE",
                                 {finding.rule_id for finding in result.findings})
                self.assertTrue(any("no enforcement-order finding was inferred" in note
                                    for note in result.scope_notes))

    def test_untyped_service_before_push_has_precise_evidence(self):
        result = result_for("untyped_known_service_before_push")
        self.assertEqual("service_start", result.timeline[0].event)
        self.assertEqual(2, result.findings[0].line)
        self.assertIn("slogger2", result.findings[0].evidence)
        self.assertIn("secpolpush", result.findings[0].evidence)

    def test_optional_file_line_does_not_become_a_startup_command(self):
        result = result_for("optional_file_entry")
        self.assertEqual(["policy_push", "typed_process_start"],
                         [event.event for event in result.timeline])
        self.assertEqual([3, 4], [event.line for event in result.timeline])
        self.assertFalse(result.findings)

    def test_attached_on_option_values_leave_later_flags_visible(self):
        cases = (
            ("on_attached_priority_default_type", "QNX-BOOT-DEFAULT-TYPE"),
            ("on_attached_scheduler_aslr", "QNX-BOOT-ASLR-DISABLED"),
            ("on_attached_options_before_push", "QNX-BOOT-PUSH-AFTER-SERVICE"),
        )
        for name, rule in cases:
            with self.subTest(case=name):
                result = result_for(name)
                self.assertEqual([(rule, 3 if name != "on_attached_options_before_push" else 2)],
                                 [(finding.rule_id, finding.line) for finding in result.findings])


class NegativeAndMultilineTests(unittest.TestCase):
    def test_secure_none_continuation_is_one_command(self):
        result = result_for("image_secure_none_continued")
        self.assertEqual([("QNX-IMG-SECURE-WITHOUT-POLICY", 1)],
                         [(finding.rule_id, finding.line) for finding in result.findings])

    def test_secure_without_visible_policy_has_scope_note(self):
        result = scan([InputFile("mkqnximage", "review.cmd", "mkqnximage --secpol=secure")])
        self.assertFalse(result.findings)
        self.assertTrue(any("policy source is not" in note for note in result.scope_notes))

    def test_multiline_policy_reports_statement_start(self):
        result = result_for("policy_multiline_attachment")
        self.assertEqual([("QNX-POL-ATTACH-ROOT-RECURSIVE", 2)],
                         [(finding.rule_id, finding.line) for finding in result.findings])

    def test_comments_and_non_script_inline_data_are_negative_controls(self):
        for name in ("image_commented_command", "commented_buildfile_command",
                     "non_script_inline_file", "policy_commented_broad_rule",
                     "policy_narrow_attachment", "policy_other_link"):
            with self.subTest(case=name):
                self.assertFalse(result_for(name).findings)


if __name__ == "__main__":
    unittest.main()

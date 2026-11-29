import json
import unittest

from qnx_guard.model import Finding, InputFile, ScanResult, TimelineEvent
from qnx_guard.reports import render_html, render_sarif, render_text
from qnx_guard.sdk import PolicyVerification


class ReportTests(unittest.TestCase):
    def setUp(self):
        self.result = ScanResult(
            findings=[
                Finding(
                    rule_id="QNX-TEST",
                    severity="high",
                    file="example.build",
                    line=3,
                    evidence='<script>alert("x")</script>',
                    explanation="Test finding",
                    remediation="Review the command",
                    doc_url="https://qnx.com/developers/docs/8.0/example",
                )
            ],
            timeline=[TimelineEvent(1, "example.build", 3, "launch", "on -T test_t random", "test")],
            inputs=[InputFile("buildfile", "example.build", "on -T test_t random")],
            scope_notes=["Static review only"],
        )

    def test_html_escapes_input_and_preserves_evidence(self):
        page = render_html(self.result)
        self.assertIn("&lt;script&gt;", page)
        self.assertNotIn('<script>alert("x")</script>', page)
        self.assertIn("example.build:3", page)

    def test_sarif_has_locations_and_rule(self):
        sarif = json.loads(render_sarif(self.result))
        self.assertEqual("2.1.0", sarif["version"])
        output = sarif["runs"][0]["results"][0]
        self.assertEqual("QNX-TEST", output["ruleId"])
        self.assertEqual(3, output["locations"][0]["physicalLocation"]["region"]["startLine"])

    def test_text_mentions_scope_limit(self):
        output = render_text(self.result)
        self.assertIn("Static review only", output)
        self.assertIn("QNX-TEST", output)

    def test_sarif_preserves_scope_notes_with_and_without_compiler_verification(self):
        verification = PolicyVerification("accepted", "Accepted", 0)
        for check in (None, verification):
            with self.subTest(check=check):
                sarif = json.loads(render_sarif(self.result, verification=check))
                properties = sarif["runs"][0]["properties"]
                self.assertEqual(properties["scopeNotes"], ["Static review only"])
                if check:
                    self.assertEqual(properties["policyVerification"], check.summary())


if __name__ == "__main__":
    unittest.main()

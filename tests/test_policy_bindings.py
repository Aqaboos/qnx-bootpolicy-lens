import json
import unittest

from qnx_guard.model import InputFile
from qnx_guard.reports import render_html, render_sarif, render_text
from qnx_guard.scanner import scan


def build(*commands):
    return InputFile("buildfile", "boot image.build", "[+script] startup = {\n" + "\n".join(commands) + "\n}")


def policy(text, path="deployment.policy"):
    return InputFile("policy", path, text)


class StartupPolicyBindingTests(unittest.TestCase):
    def test_type_launch_declaration_and_rule_keep_separate_source_lines(self):
        result = scan([
            build("secpolpush", "on -u 22:22 -T random_t random"),
            policy("# policy\n type random_t;\nallow_attach\n random_t /dev/random;"),
        ])

        binding, = result.startup_policy_bindings
        declaration, = binding.declarations
        rule, = binding.path_rules
        self.assertEqual(("random", "random_t"), (binding.executable, binding.type_name))
        self.assertEqual(("boot image.build", 3), (binding.launch.file, binding.launch.line))
        self.assertEqual(("deployment.policy", 2, "type random_t;"),
                         (declaration.file, declaration.line, declaration.text))
        self.assertEqual(("allow_attach", 3, "allow_attach random_t /dev/random;"),
                         (rule.kind, rule.source.line, rule.source.text))
        self.assertIsNone(rule.attribute)
        self.assertFalse(result.findings)

    def test_declared_attribute_links_rules_with_its_source_line(self):
        result = scan([
            build("on -T first_t random", "on -T second_t pipe"),
            policy(
                "attribute paths;\n"
                "type first_t, missing, paths;\n"
                "type second_t;\n"
                "allow_attach paths /dev/sample/*;\n"
                "allow_attach missing /dev/other;\n"
                "allow_attach first_t mount+:/system;\n"
            ),
        ])

        first, second = result.startup_policy_bindings
        shared, direct = first.path_rules
        self.assertEqual((4, 1, "attribute paths;"),
                         (shared.source.line, shared.attribute.line, shared.attribute.text))
        self.assertEqual(6, direct.source.line)
        self.assertIsNone(direct.attribute)
        self.assertFalse(second.path_rules)

    def test_multiple_policies_are_reviewed_independently(self):
        result = scan([
            policy("attribute paths;\ntype service_t, paths;", "a.policy"),
            build("on -T service_t random"),
            policy("allow_attach paths /dev/random;\nallow_attach service_t /dev/sample;", "b.policy"),
        ])

        first, second = result.startup_policy_bindings
        self.assertEqual(("a.policy", "b.policy"), (first.policy_file, second.policy_file))
        self.assertEqual(1, len(first.declarations))
        self.assertFalse(first.path_rules)
        self.assertFalse(second.declarations)
        self.assertEqual(["allow_attach service_t /dev/sample;"],
                         [rule.source.text for rule in second.path_rules])

    def test_explicit_policy_paths_are_candidates_and_sarif_links_only_default_launch(self):
        result = scan([
            build(
                'on -S "/proc/boot/alternate policy.bin" -T service_t random',
                "on -Tservice_t -S/proc/boot/secpol.bin random",
                "on -T service_t random -S app-option",
            ),
            policy("type service_t;\nallow_attach service_t /...;", "default.policy"),
        ])

        separate, attached, default = result.startup_policy_bindings
        self.assertEqual("/proc/boot/alternate policy.bin", separate.explicit_policy_path)
        self.assertEqual("/proc/boot/secpol.bin", attached.explicit_policy_path)
        self.assertIsNone(default.explicit_policy_path)
        self.assertEqual(["candidate", "candidate", "source_review"],
                         [binding.policy_association for binding in result.startup_policy_bindings])
        self.assertTrue(all(binding.path_rules for binding in (separate, attached, default)))
        self.assertIn("Candidate source evidence", render_text(result))
        self.assertIn("-S /proc/boot/alternate policy.bin", render_html(result))
        serialized = json.loads(result.to_json())["startup_policy_bindings"][0]
        self.assertEqual("candidate", serialized["policy_association"])
        self.assertEqual("/proc/boot/alternate policy.bin", serialized["explicit_policy_path"])
        finding, = json.loads(render_sarif(result))["runs"][0]["results"]
        linked, = finding["relatedLocations"]
        self.assertEqual(4, linked["physicalLocation"]["region"]["startLine"])

    def test_attribute_only_has_source_evidence_without_matching_process_rule(self):
        result = scan([
            build("on -T shared random", "on -T service_t random"),
            policy("attribute shared;\ntype service_t, shared;\nallow_attach shared /...;"),
        ])

        attribute_only, member = result.startup_policy_bindings
        self.assertEqual("attribute shared;", attribute_only.attribute_only.text)
        self.assertFalse(attribute_only.declarations)
        self.assertFalse(attribute_only.path_rules)
        self.assertEqual("allow_attach shared /...;", member.path_rules[0].source.text)
        self.assertIn("attribute only in this source", render_text(result))
        self.assertIn("Attribute only in this source", render_html(result))
        finding, = json.loads(render_sarif(result))["runs"][0]["results"]
        linked, = finding["relatedLocations"]
        self.assertEqual(3, linked["physicalLocation"]["region"]["startLine"])

    def test_path_evidence_requires_supported_balanced_statement_shape(self):
        result = scan([
            build("on -T service_t random"),
            policy(
                "type service_t;\n"
                "allow_attach service_t /dev/random };\n"
                "allow_attach service_t { /dev/random;\n"
                "allow_attach service_t /dev/random /dev/unbraced;\n"
                "allow_attach service_t /dev/random channel_t extra;\n"
                "allow_link service_t /dev/random channel_t;\n"
                "allow_attach service_t unrelated;\n"
                'allow_attach service_t { /dev/random mount+:"/mount point" } channel_t;\n'
                'allow_link service_t "/dev/path {literal}";\n'
                "allow_attach service_t *:/dev/random;\n"
            ),
        ])

        binding, = result.startup_policy_bindings
        self.assertEqual([8, 9, 10], [rule.source.line for rule in binding.path_rules])

    def test_ambiguous_and_nonliteral_launches_do_not_create_bindings(self):
        duplicate = InputFile("buildfile", "duplicate.build", (
            "[+script] boot = {\non -T service_t random\n}\n"
            "[+script] boot = {\non -T service_t pipe\n}\n"
        ))
        result = scan([
            duplicate, build("# on -T service_t random", "on -T $TYPE random", "random -T service_t"),
            policy("type service_t;\nallow_attach service_t /dev/random;"),
        ])
        self.assertFalse(result.startup_policy_bindings)

    def test_outputs_keep_evidence_and_only_link_matching_findings(self):
        result = scan([
            build("on -T first_t random", "on -T second_t pipe"),
            policy(
                "type first_t;\n"
                "type second_t;\n"
                "allow_attach first_t /...;\n"
                "allow_link second_t /usr/lib/ldqnx-64.so.2;\n"
                "allow_attach third_t /...;\n",
                "deploy<sample>.policy",
            ),
        ])

        text = render_text(result)
        self.assertIn("boot image.build:2 random", text)
        self.assertIn("deploy<sample>.policy:3 allow_attach first_t /...;", text)
        html = render_html(result)
        self.assertIn("Startup policy bindings", html)
        self.assertIn("deploy&lt;sample&gt;.policy:3", html)
        document = json.loads(result.to_json())
        self.assertEqual("first_t", document["startup_policy_bindings"][0]["type_name"])
        first, second, third = json.loads(render_sarif(result))["runs"][0]["results"]
        for finding, line in ((first, 2), (second, 3)):
            linked, = finding["relatedLocations"]
            location = linked["physicalLocation"]
            self.assertEqual("boot%20image.build", location["artifactLocation"]["uri"])
            self.assertEqual(line, location["region"]["startLine"])
        self.assertNotIn("relatedLocations", third)

    def test_html_evidence_neutralizes_direction_formatting_controls(self):
        buildfile = InputFile(
            "buildfile", "bo\u202eot.build",
            "[+script] startup = {\non -T service_t random \"arg\u2066ument\"\n}",
        )
        result = scan([buildfile, policy("type service_t;\nallow_attach service_t /...;", "de\u202eploy.policy")])

        page = render_html(result)
        self.assertIn(r"bo\u202eot.build:2", page)
        self.assertIn(r"de\u202eploy.policy:2", page)
        self.assertIn(r"arg\u2066ument", page)
        self.assertNotIn("\u202e", page)
        self.assertNotIn("\u2066", page)


if __name__ == "__main__":
    unittest.main()

import unittest

from qnx_guard.model import InputFile
from qnx_guard.scanner import scan


def ids(kind, text, *, production=True):
    result = scan([InputFile(kind, "case.txt", text)], production=production)
    return {finding.rule_id for finding in result.findings}, result


class DeploymentDecisionTests(unittest.TestCase):
    def test_explicit_open_mode_is_a_production_warning_only(self):
        text = "mkqnximage --secpol=open --policy=deployment.txt"
        found, _ = ids("mkqnximage", text)
        self.assertIn("QNX-IMG-SECPOL-OPEN", found)
        development, _ = ids("mkqnximage", text, production=False)
        self.assertNotIn("QNX-IMG-SECPOL-OPEN", development)

    def test_whole_quoted_secpol_option_keeps_open_mode(self):
        found, _ = ids("mkqnximage", 'mkqnximage "--secpol=open"')
        self.assertIn("QNX-IMG-SECPOL-OPEN", found)

    def test_explicit_secure_mode_is_not_flagged(self):
        found, _ = ids("mkqnximage", "mkqnximage --secpol=secure --policy=deployment.txt")
        self.assertFalse(any(rule.startswith("QNX-IMG-") for rule in found))

    def test_service_before_policy_push_is_distinguished_from_after(self):
        before = "[+script] startup-script = {\non -T logger_t slogger2\nsecpolpush\n}"
        after = "[+script] startup-script = {\nsecpolpush\non -T logger_t slogger2\n}"
        self.assertIn("QNX-BOOT-PUSH-AFTER-SERVICE", ids("buildfile", before)[0])
        self.assertNotIn("QNX-BOOT-PUSH-AFTER-SERVICE", ids("buildfile", after)[0])

    def test_secure_monitoring_is_not_misclassified_as_generation(self):
        text = "[+script] startup-script = {\nsecpolpush\non -T monitor_t secpolgenerate\n}"
        found, _ = ids("buildfile", text)
        self.assertNotIn("QNX-BOOT-GENERATOR-IN-DEPLOYMENT", found)

    def test_generator_unrestricted_mode_is_flagged(self):
        text = "[+script] startup-script = {\nsecpolpush\nsecpolgenerate -u\n}"
        self.assertIn("QNX-BOOT-GENERATOR-IN-DEPLOYMENT", ids("buildfile", text)[0])

    def test_comments_do_not_create_findings(self):
        text = "[+script] startup-script = {\n# on -T default random\nsecpolpush\n}"
        found, _ = ids("buildfile", text)
        self.assertNotIn("QNX-BOOT-DEFAULT-TYPE", found)


class PolicyScopeTests(unittest.TestCase):
    def test_recursive_root_attachment_is_caught_but_specific_path_is_not(self):
        broad = "type service_t;\nallow_attach service_t /...;"
        narrow = "type service_t;\nallow_attach service_t /dev/random;"
        self.assertIn("QNX-POL-ATTACH-ROOT-RECURSIVE", ids("policy", broad)[0])
        self.assertNotIn("QNX-POL-ATTACH-ROOT-RECURSIVE", ids("policy", narrow)[0])

    def test_multiline_policy_statement_keeps_start_line(self):
        text = "# comment\ntype service_t;\nallow_attach\n  service_t\n  /...;"
        _, result = ids("policy", text)
        finding = next(f for f in result.findings if f.rule_id == "QNX-POL-ATTACH-ROOT-RECURSIVE")
        self.assertEqual(3, finding.line)

    def test_mount_point_only_policy_does_not_imply_push_is_needed(self):
        text = "mount_point 1000:1000 rw-r----- /dev/example;"
        found, _ = ids("policy", text)
        self.assertFalse(any("PUSH" in rule for rule in found))

    def test_comment_is_ignored_in_policy(self):
        text = "# allow_attach service_t /...;\nallow_attach service_t /dev/random;"
        self.assertNotIn("QNX-POL-ATTACH-ROOT-RECURSIVE", ids("policy", text)[0])


if __name__ == "__main__":
    unittest.main()

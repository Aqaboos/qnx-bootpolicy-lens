import unittest

from qnx_guard.model import InputFile
from qnx_guard.scanner import scan


def scan_startup(command, *, prefix=""):
    build = f"{prefix}[+script] startup = {{\n{command}\nsecpolpush\n}}\n"
    return scan([InputFile(kind="buildfile", path="startup.build", text=build)])


class StartupOrderTests(unittest.TestCase):
    def test_duplicate_inline_script_target_withholds_enforcement_order(self):
        build = (
            "[+dupignore]\n"
            "[+script] startup = {\npipe\n}\n"
            "[+script] startup = {\non -T default secpolpush\n}\n"
        )
        result = scan([InputFile(kind="buildfile", path="startup.build", text=build)])
        self.assertEqual(result.findings, [])
        self.assertTrue(any("duplicate inline startup-script" in note
                            for note in result.scope_notes))

    def test_local_environment_assignments_preserve_commands_and_order(self):
        result = scan_startup('VAR=global\n[+session] VAR="local value" EMPTY= on -T default pipe')
        self.assertEqual([event.line for event in result.timeline], [3, 4])
        self.assertEqual({finding.rule_id for finding in result.findings}, {
            "QNX-BOOT-DEFAULT-TYPE", "QNX-BOOT-PUSH-AFTER-SERVICE",
        })
        result = scan_startup("VAR=value secpolpush\npipe")
        self.assertEqual([event.event for event in result.timeline], [
            "policy_push", "service_start", "policy_push",
        ])
        self.assertEqual(result.findings, [])

    def test_background_push_does_not_establish_enforcement_order(self):
        for command in ("secpolpush &", "on -d secpolpush", "on -t ser1 secpolpush"):
            with self.subTest(command=command):
                result = scan_startup(f"{command}\npipe")
                self.assertTrue(any("background secpolpush" in note for note in result.scope_notes))
                serialized = scan_startup(f"{command}\nsecpolpush\npipe")
                self.assertFalse(any("background secpolpush" in note for note in serialized.scope_notes))

    def test_missing_visible_push_is_a_coverage_note(self):
        build = "[+script] startup = {\npipe\n}\n"
        result = scan([InputFile(kind="buildfile", path="startup.build", text=build)])
        self.assertEqual(result.findings, [])
        self.assertTrue(any("no direct secpolpush was observed" in note for note in result.scope_notes))

    def test_custom_background_commands_are_visible_before_the_push(self):
        for command in (
            "custom-service & # background",
            "custom-service&",
            "on -t ser1 custom-service",
            "on -tser1 custom-service",
        ):
            with self.subTest(command=command):
                result = scan_startup(command)
                self.assertEqual(result.timeline[0].event, "background_process_start")
                [finding] = result.findings
                self.assertEqual(finding.rule_id, "QNX-BOOT-PUSH-AFTER-SERVICE")
                self.assertEqual(finding.line, 2)
                self.assertIn("custom-service", finding.evidence)

    def test_literal_ampersands_and_boot_builtins_are_not_detached_services(self):
        for command in ('echo "&"', r"echo \&", "display_msg setup &", "on -s custom-service"):
            with self.subTest(command=command):
                self.assertEqual(scan_startup(command).findings, [])

    def test_on_accepts_attached_option_values_without_guessing_unknown_options(self):
        for command, expect_aslr in (
            ("on -T default -ad -p64 random", True),
            ("on -p64 -T default random", False),
            ("on -Xfifo -T default random", False),
        ):
            with self.subTest(command=command):
                found = {finding.rule_id for finding in scan_startup(command).findings}
                self.assertIn("QNX-BOOT-DEFAULT-TYPE", found)
                self.assertIn("QNX-BOOT-PUSH-AFTER-SERVICE", found)
                self.assertEqual("QNX-BOOT-ASLR-DISABLED" in found, expect_aslr)

        result = scan_startup("on --unrecognized -T default random")
        self.assertEqual(result.findings, [])

    def test_external_script_suppresses_order_findings_but_preserves_timeline(self):
        for prefix in (
            "[+script] early = ./early.script\n",
            "[+script] early.script\n",
            '[+script]\n"early script" = "./early script"\n[-script]\n',
        ):
            with self.subTest(prefix=prefix):
                result = scan_startup("custom-service &", prefix=prefix)
                self.assertEqual(result.findings, [])
                self.assertEqual(len(result.timeline), 2)
                self.assertTrue(any("external script content" in note for note in result.scope_notes))

    def test_non_script_file_mapping_does_not_suppress_order_findings(self):
        result = scan_startup("custom-service &", prefix="early = ./early.script\n")
        self.assertEqual(result.findings[0].rule_id, "QNX-BOOT-PUSH-AFTER-SERVICE")


class AttachmentSyntaxTests(unittest.TestCase):
    def test_path_findings_keep_type_sets_path_sets_and_whole_quoted_paths(self):
        source = (
            'allow_attach { first_t second_t } { /dev/random mount:"/..." } channel_t;\n'
            'allow_link { first_t second_t } { "/usr/lib/ldqnx-64.so.2" /dev/other };\n'
            'allow_link first_t { "/usr/lib/*" "/dev/example {literal}" };\n'
        )
        result = scan([InputFile("policy", "test.policy", source)])
        self.assertEqual(
            [(item.line, item.rule_id, item.severity) for item in result.findings],
            [
                (1, "QNX-POL-ATTACH-ROOT-RECURSIVE", "medium"),
                (2, "QNX-POL-LINK-LOADER", "high"),
                (3, "QNX-POL-LINK-LOADER-WILDCARD", "medium"),
            ],
        )

    def test_documented_file_type_prefixes_are_distinct_from_path_wildcards(self):
        source = (
            "allow_attach svc_t */...;\n"
            "allow_attach svc_t */dev/random;\n"
            "allow_attach svc_t *:/dev/random;\n"
            "allow_attach svc_t /dev/socket/*;\n"
            "allow_attach svc_t mount+:/...;\n"
            "allow_attach svc_t /...;\n"
        )
        result = scan([InputFile(kind="policy", path="test.policy", text=source)])
        self.assertEqual(
            [(finding.line, finding.rule_id, finding.severity) for finding in result.findings],
            [
                (1, "QNX-POL-ATTACH-ROOT-RECURSIVE", "high"),
                (1, "QNX-POL-ATTACH-ANY-FTYPE", "medium"),
                (2, "QNX-POL-ATTACH-ANY-FTYPE", "medium"),
                (5, "QNX-POL-ATTACH-ROOT-RECURSIVE", "high"),
                (6, "QNX-POL-ATTACH-ROOT-RECURSIVE", "high"),
            ],
        )

    def test_link_wildcards_cover_only_the_documented_loader_scope(self):
        source = (
            "allow_link app_t /...;\n"
            "allow_link app_t /usr/lib/*;\n"
            "allow_link app_t /usr/lib/...;\n"
            "allow_link app_t /usr/lib/ldqnx-64.so.2;\n"
            "allow_link app_t /usr/lib64/*;\n"
            "allow_link app_t /usr/lib/*/plugin;\n"
            "allow_attach app_t /usr/lib/*;\n"
        )
        result = scan([InputFile(kind="policy", path="test.policy", text=source)])
        self.assertEqual(
            [(finding.line, finding.rule_id, finding.severity) for finding in result.findings],
            [
                (1, "QNX-POL-LINK-LOADER-WILDCARD", "medium"),
                (2, "QNX-POL-LINK-LOADER-WILDCARD", "medium"),
                (3, "QNX-POL-LINK-LOADER-WILDCARD", "medium"),
                (4, "QNX-POL-LINK-LOADER", "high"),
            ],
        )
        self.assertIn("/...", result.findings[0].explanation)
        self.assertIn("/usr/lib/*", result.findings[1].explanation)

    def test_link_wildcard_in_parent_component_covers_loader(self):
        source = (
            "allow_link app_t /usr/*/ldqnx-64.so.2;\n"
            "allow_link app_t /usr/...;\n"
            "allow_link app_t /usr/*/other;\n"
            "allow_link app_t /usr/lib64/*;\n"
        )
        result = scan([InputFile("policy", "test.policy", source)])
        self.assertEqual(
            [(finding.line, finding.rule_id) for finding in result.findings],
            [
                (1, "QNX-POL-LINK-LOADER-WILDCARD"),
                (2, "QNX-POL-LINK-LOADER-WILDCARD"),
            ],
        )
        self.assertIn("/usr/*/ldqnx-64.so.2", result.findings[0].explanation)

    def test_mount_plus_root_scope_includes_regular_opens(self):
        result = scan([InputFile("policy", "test.policy",
                                 "allow_attach svc_t mount+:/...;\n")])
        self.assertEqual([(finding.rule_id, finding.severity)
                          for finding in result.findings],
                         [("QNX-POL-ATTACH-ROOT-RECURSIVE", "high")])
        self.assertIn("regular opens", result.findings[0].explanation)

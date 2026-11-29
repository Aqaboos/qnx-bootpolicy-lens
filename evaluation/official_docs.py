"""Replay QNX 8.0 documentation examples without saving third-party text."""

from __future__ import annotations

from hashlib import sha256
from html.parser import HTMLParser
from urllib.request import urlopen

from qnx_guard.model import InputFile
from qnx_guard.scanner import scan

BASE_URL = (
    "https://www.qnx.com/developers/docs/8.0/"
    "com.qnx.doc.security.system/topic/manual/"
)


class PreformattedBlocks(HTMLParser):
    def __init__(self):
        super().__init__()
        self.parts = None
        self.blocks = []

    def handle_starttag(self, tag, attrs):
        if tag == "pre":
            self.parts = []

    def handle_data(self, data):
        if self.parts is not None:
            self.parts.append(data)

    def handle_endtag(self, tag):
        if tag == "pre" and self.parts is not None:
            self.blocks.append("".join(self.parts).strip("\n"))
            self.parts = None


def fetch(page):
    with urlopen(BASE_URL + page, timeout=15) as response:
        document = response.read().decode("utf-8")
    parser = PreformattedBlocks()
    parser.feed(document)
    parser.close()
    return parser.blocks


def pinned(blocks, index, expected, label):
    snippet = blocks[index]
    actual = sha256(snippet.encode("utf-8")).hexdigest()
    if actual != expected:
        raise SystemExit(f"Source changed for {label}: expected {expected}, got {actual}")
    return snippet


def expect(actual, expected, label):
    if actual != expected:
        raise SystemExit(f"{label}: expected {expected}, got {actual}")


def main():
    print("QNX 8.0 documentation replay | host-only static review")
    print("Startup line numbers refer to author-composed mkifs wrappers.")

    for page, digest, events, findings in (
        (
            "boot_system.html",
            "20880caf9cfe1801fb79c4202252cf7191670b5ce77129bc5fca452fdb1c6993",
            [("policy_generator_start", 2), ("policy_push", 5)],
            [("QNX-BOOT-GENERATOR-IN-DEPLOYMENT", "high", 2)],
        ),
        (
            "boot_securely.html",
            "1cc2380ff3cc30190912fb1c0678e8b685f88e2d8cf2796e6f628fd3c8b6d61d",
            [("policy_push", 5)],
            [],
        ),
    ):
        label = f"{page} <pre>[0]"
        fragment = pinned(fetch(page), 0, digest, label)
        text = "[+script] startup-script = {\n" + fragment + "\n}"
        inputs = [InputFile(kind="buildfile", path=label, text=text)]
        for production in (True, False):
            result = scan(inputs, production=production)
            actual_events = [(event.event, event.line) for event in result.timeline]
            actual_findings = [
                (finding.rule_id, finding.severity, finding.line) for finding in result.findings
            ]
            mode = "production" if production else "development"
            expect(actual_events, events, label)
            expect(actual_findings, findings if production else [], label)
            print(f"{label} ({mode}): {actual_findings or '0 findings'}, {actual_events}")

    page = "secpol_language.html"
    blocks = fetch(page)
    policy = pinned(
        blocks, 41, "7274925a65af29f9908f7a876f93cfdd9ae59a81e973c8d008dbfb8974a458f2",
        f"{page} <pre>[41]",
    )
    process = pinned(
        blocks, 43, "9d904e8ff1794618a9cf3420c1eadc1c2ddf26dbb4f0ec102be38273fcf7655c",
        f"{page} <pre>[43]",
    )
    # The documentation's preceding workflow step calls for the startup push.
    startup = "[+script] startup-script = {\nsecpolpush\n" + process + "\n}"
    result = scan([
        InputFile(kind="buildfile", path=f"{page} <pre>[43]", text=startup),
        InputFile(kind="policy", path=f"{page} <pre>[41]", text=policy),
    ])
    expect(len(result.findings), 0, "binding findings")
    expect([(event.event, event.line) for event in result.timeline],
           [("policy_push", 2), ("typed_process_start", 3)], "binding timeline")
    expect(len(result.startup_policy_bindings), 1, "binding count")
    binding = result.startup_policy_bindings[0]
    expect((binding.executable, binding.type_name, binding.launch.line),
           ("random", "random_t", 3), "binding launch")
    expect([declaration.line for declaration in binding.declarations], [2], "declarations")
    expect([(rule.kind, rule.source.line) for rule in binding.path_rules],
           [("allow_attach", 6)], "attachment rules")
    print(f"{page} <pre>[41,43]: 0 findings, push line 2, binding at startup line 3, "
          "declaration policy line 2, attachment policy line 6.")
    print("PASS. Host-only review of published QNX examples. No image built or target run.")


if __name__ == "__main__":
    main()

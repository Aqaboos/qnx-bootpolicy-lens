"""Reproduce the static QNX SDP 8.0 BSP evaluation using public source."""

from __future__ import annotations

from dataclasses import dataclass
from hashlib import sha256
from urllib.request import urlopen

from qnx_guard.model import InputFile, ScanResult
from qnx_guard.reports import render_text
from qnx_guard.scanner import scan


@dataclass(frozen=True)
class Fixture:
    repository: str
    revision: str
    filename: str
    digest: str
    event_lines: tuple[int, ...]

    @property
    def url(self) -> str:
        return f"https://raw.githubusercontent.com/qnx/{self.repository}/{self.revision}/images/{self.filename}"


FIXTURES = (
    Fixture(
        "bsp_raspberrypi-bcm2711-rpi4", "0e193945ce81c39845ebaec915d6b538bc5a8461",
        "rpi4.build", "933b999fcd8918defcadc4751cf8b18fc97b825774235a56501f260dbbff9c33",
        (23, 29, 31, 32, 59, 67, 88, 109, 130, 133, 147),
    ),
    Fixture(
        "bsp_raspberrypi-bcm2712-rpi5", "573dda1a1ca387551e5413eeb84db5a4721e5ce3",
        "rpi5.build", "5171f670b64e49f9057dfd96a6b2531e14dee236a43dfdfcbf4bd69e56176b35",
        (23, 29, 31, 32, 55, 114),
    ),
)


def fetch(fixture: Fixture) -> str:
    with urlopen(fixture.url, timeout=30) as response:
        content = response.read(128 * 1024)
    if sha256(content).hexdigest() != fixture.digest:
        raise ValueError(f"Unexpected SHA-256 for {fixture.filename}")
    return content.decode("utf-8")


def check_source(fixture: Fixture, source: str) -> ScanResult:
    report = scan([InputFile("buildfile", fixture.filename, source)])
    if report.findings or tuple(event.line for event in report.timeline) != fixture.event_lines:
        raise ValueError(f"Unexpected findings or timeline for {fixture.filename}")
    lines = source.splitlines()
    for event in report.timeline:
        command = lines[event.line - 1].strip().removeprefix("[+session] ")
        if event.command.split() != command.split():
            raise ValueError(f"Timeline command differs from {fixture.filename}:{event.line}")
    return report


def check_controls(source: str) -> tuple[ScanResult, ScanResult]:
    lines = source.splitlines()
    if lines[22].strip() != "pipe" or lines[31].strip() != "random":
        raise ValueError("Control insertion point or expected service changed")
    push = "    secpolpush /proc/boot/secpol.bin"
    late = lines[:32] + [push] + lines[32:]
    report = scan([InputFile("buildfile", "rpi4-late-push-control.build", "\n".join(late))])
    findings = [(finding.rule_id, finding.line, finding.evidence) for finding in report.findings]
    if findings != [("QNX-BOOT-PUSH-AFTER-SERVICE", 23, "23: pipe  |  33: secpolpush /proc/boot/secpol.bin")]:
        raise ValueError("Expected one late-push finding on the edited control")
    early = lines[:22] + [push] + lines[22:]
    repaired = scan([InputFile("buildfile", "rpi4-early-push-control.build", "\n".join(early))])
    if repaired.findings or not repaired.timeline or (
        repaired.timeline[0].event, repaired.timeline[0].line
    ) != ("policy_push", 23):
        raise ValueError("Expected policy push before all recognized service starts on the early control")
    return report, repaired


def check_binding_control(source: str) -> ScanResult:
    lines = source.splitlines()
    if lines[22].strip() != "pipe" or lines[31].strip() != "random":
        raise ValueError("Binding control insertion point or expected service changed")
    lines[31] = lines[31].replace("random", "on -T random_t random")
    lines.insert(22, "    secpolpush /proc/boot/secpol.bin")
    report = scan([
        InputFile("buildfile", "rpi4-typed-random-control.build", "\n".join(lines)),
        InputFile("policy", "original-random-control.policy", (
            "# Original policy excerpt for the host-only evaluation\n"
            "type random_t;\n"
            "allow_attach random_t /dev/random;\n"
        )),
    ])
    if report.findings or len(report.startup_policy_bindings) != 1:
        raise ValueError("Expected one explicit startup type binding on the typed-random control")
    binding = report.startup_policy_bindings[0]
    if (binding.launch.line, binding.executable, binding.type_name) != (33, "random", "random_t"):
        raise ValueError("Unexpected startup evidence on the typed-random control")
    if [(item.line, item.text) for item in binding.declarations] != [(2, "type random_t;")]:
        raise ValueError("Expected the explicit type declaration on the typed-random control")
    if [(item.source.line, item.source.text) for item in binding.path_rules] != [
        (3, "allow_attach random_t /dev/random;"),
    ]:
        raise ValueError("Expected the scoped path rule on the typed-random control")
    return report


def main() -> None:
    for fixture in FIXTURES:
        source = fetch(fixture)
        report = check_source(fixture, source)
        print(f"Official QNX SDP 8.0 BSP source, unmodified | {fixture.filename}")
        print(f"Source: {fixture.url}")
        print(f"SHA-256: {fixture.digest}")
        print(render_text(report))
        if fixture.filename == "rpi4.build":
            late, early = check_controls(source)
            print("Edited static control | a policy push was inserted after random at line 33")
            print(render_text(late))
            print("Edited static control | the same policy push was placed before pipe at line 23")
            print(render_text(early))
            print("Edited static control | QNX random service typed against an original test policy")
            print(render_text(check_binding_control(source)))


if __name__ == "__main__":
    main()

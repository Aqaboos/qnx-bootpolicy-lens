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


if __name__ == "__main__":
    main()

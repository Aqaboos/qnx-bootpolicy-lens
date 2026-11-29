"""JSON-friendly data structures for BootPolicy Lens scan results.

The scanner reads host-side text.  A finding describes visible evidence, not a
validated QNX image or the state of a running target.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
import json
from typing import Literal


InputKind = Literal["mkqnximage", "buildfile", "policy"]
Severity = Literal["high", "medium", "low", "info"]


@dataclass(frozen=True)
class InputFile:
    kind: InputKind
    path: str
    text: str

    def to_dict(self) -> dict:
        return asdict(self)


@dataclass(frozen=True)
class Finding:
    rule_id: str
    severity: Severity
    file: str
    line: int
    evidence: str
    explanation: str
    remediation: str
    doc_url: str

    def to_dict(self) -> dict:
        return asdict(self)


@dataclass(frozen=True)
class TimelineEvent:
    order: int
    file: str
    line: int
    event: str
    command: str
    detail: str

    def to_dict(self) -> dict:
        return asdict(self)


@dataclass(frozen=True)
class SourceEvidence:
    file: str
    line: int
    text: str


@dataclass(frozen=True)
class PolicyPathRule:
    kind: Literal["allow_attach", "allow_link"]
    source: SourceEvidence
    attribute: SourceEvidence | None = None


@dataclass(frozen=True)
class StartupPolicyBinding:
    launch: SourceEvidence
    executable: str
    type_name: str
    policy_file: str
    declarations: list[SourceEvidence]
    path_rules: list[PolicyPathRule]
    explicit_policy_path: str | None = None
    policy_association: Literal["source_review", "candidate"] = "source_review"
    attribute_only: SourceEvidence | None = None


@dataclass
class ScanResult:
    findings: list[Finding] = field(default_factory=list)
    timeline: list[TimelineEvent] = field(default_factory=list)
    inputs: list[InputFile] = field(default_factory=list)
    scope_notes: list[str] = field(default_factory=list)
    startup_policy_bindings: list[StartupPolicyBinding] = field(default_factory=list)

    def to_dict(self) -> dict:
        return asdict(self)

    def to_json(self, *, indent: int | None = 2) -> str:
        return json.dumps(self.to_dict(), indent=indent, ensure_ascii=False)

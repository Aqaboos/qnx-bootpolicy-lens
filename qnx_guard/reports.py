"""Deterministic, dependency-free output formats for BootPolicy Lens."""

from __future__ import annotations

import html
import json
import unicodedata
from pathlib import PurePosixPath, PureWindowsPath
from urllib.parse import quote

from .model import ScanResult, SourceEvidence
from .sdk import PolicyVerification


def terminal_safe(value: str) -> str:
    """Keep control and format characters from altering terminal output."""
    return "".join(
        ascii(character)[1:-1]
        if unicodedata.category(character) in {"Cc", "Cf", "Cs"}
        else character
        for character in value
    )


def render_text(result: ScanResult, *, verification: PolicyVerification | None = None) -> str:
    lines = ["BootPolicy Lens | QNX OS 8.0 deployment review", f"Findings: {len(result.findings)}"]
    if verification is not None:
        lines.extend(["", f"QNX policy verification [{terminal_safe(verification.status)}]",
                      f"  {terminal_safe(verification.message)}"])
    for finding in result.findings:
        lines.append("")
        lines.extend(
            terminal_safe(detail) for detail in [
                f"[{finding.severity.upper()}] {finding.rule_id}  {finding.file}:{finding.line}",
                f"  {finding.explanation}",
                f"  Evidence: {finding.evidence}",
                f"  Action: {finding.remediation}",
                f"  QNX reference: {finding.doc_url}",
            ]
        )
    if result.timeline:
        lines.extend(["", "Startup commands in source order:"])
        for event in result.timeline:
            lines.append(terminal_safe(
                f"  {event.order}. {event.file}:{event.line} [{event.event}] {event.command}"
            ))
    if result.startup_policy_bindings:
        lines.extend(["", "Startup policy bindings in supplied text:"])
        for binding in result.startup_policy_bindings:
            launch = binding.launch
            lines.append(terminal_safe(
                f"  {launch.file}:{launch.line} {binding.executable} "
                f"[-T {binding.type_name}] {binding.policy_file}"
            ))
            if binding.declarations:
                for source in binding.declarations:
                    lines.append(terminal_safe(f"    {source.file}:{source.line} {source.text}"))
            else:
                lines.append("    No type declaration observed in this policy file.")
            for rule in binding.path_rules:
                source = rule.source
                lines.append(terminal_safe(f"    {source.file}:{source.line} {source.text}"))
                if attribute := rule.attribute:
                    lines.append(terminal_safe(
                        f"      Via {attribute.file}:{attribute.line} {attribute.text}"
                    ))
            if not binding.path_rules:
                lines.append("    No matching path rule observed in this policy file.")
    if result.scope_notes:
        lines.extend(["", "Scope notes:"])
        lines.extend(f"  - {terminal_safe(note)}" for note in result.scope_notes)
    return "\n".join(lines)


def _artifact_uri(source: str) -> str:
    windows_path = PureWindowsPath(source)
    if windows_path.is_absolute():
        return windows_path.as_uri()
    path = PurePosixPath(source)
    if path.is_absolute():
        return path.as_uri()
    return quote(windows_path.as_posix() if "\\" in source else source, safe="/")


def _sarif_location(source: SourceEvidence) -> dict:
    return {
        "physicalLocation": {
            "artifactLocation": {"uri": _artifact_uri(source.file)},
            "region": {"startLine": max(1, source.line), "snippet": {"text": source.text}},
        },
    }


def render_sarif(result: ScanResult, *, verification: PolicyVerification | None = None) -> str:
    rules_by_id = {}
    results = []
    launches_by_rule: dict[SourceEvidence, dict[SourceEvidence, str]] = {}
    for binding in result.startup_policy_bindings:
        for rule in binding.path_rules:
            launches_by_rule.setdefault(rule.source, {})[binding.launch] = binding.type_name
    for finding in result.findings:
        rules_by_id.setdefault(
            finding.rule_id,
            {
                "id": finding.rule_id,
                "name": finding.rule_id,
                "shortDescription": {"text": finding.explanation},
                "helpUri": finding.doc_url,
            },
        )
        level = {"high": "error", "medium": "warning", "low": "note", "info": "note"}.get(
            finding.severity.lower(), "note"
        )
        source = SourceEvidence(finding.file, finding.line, finding.evidence)
        item = {
            "ruleId": finding.rule_id,
            "level": level,
            "message": {"text": f"{finding.explanation} Remediation: {finding.remediation}"},
            "locations": [_sarif_location(source)],
        }
        if launches := launches_by_rule.get(source):
            item["relatedLocations"] = [
                {
                    "id": index,
                    **_sarif_location(launch),
                    "message": {"text": f"Startup command names policy type {type_name} in supplied text."},
                }
                for index, (launch, type_name) in enumerate(launches.items(), start=1)
            ]
        results.append(item)
    document = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {"driver": {"name": "BootPolicy Lens", "informationUri": "https://qnx.devpost.com/", "rules": list(rules_by_id.values())}},
                "results": results,
                "properties": {"scopeNotes": result.scope_notes},
            }
        ],
    }
    if verification is not None:
        document["runs"][0]["properties"]["policyVerification"] = verification.summary()
    return json.dumps(document, indent=2, ensure_ascii=False)


def _html_policy_bindings(result: ScanResult) -> str:
    if not result.startup_policy_bindings:
        return ""

    def citation(source: SourceEvidence) -> str:
        return (
            f"{html.escape(source.file)}:{source.line} "
            f"<code>{html.escape(source.text)}</code>"
        )

    rows = []
    for binding in result.startup_policy_bindings:
        declarations = "<br>".join(citation(source) for source in binding.declarations)
        rules = []
        for rule in binding.path_rules:
            evidence = citation(rule.source)
            if rule.attribute is not None:
                evidence += f"<br><small>Via {citation(rule.attribute)}</small>"
            rules.append(f"<li>{evidence}</li>")
        path_rules = f"<ul>{''.join(rules)}</ul>" if rules else "No matching path rule observed"
        rows.append(
            f"<tr><td>{citation(binding.launch)}</td>"
            f"<td><code>{html.escape(binding.type_name)}</code><br>"
            f"{html.escape(binding.policy_file)}</td>"
            f"<td>{declarations or 'No declaration observed'}</td><td>{path_rules}</td></tr>"
        )
    return (
        "<section><h2>Startup policy bindings</h2>"
        "<p>Matches visible in the supplied buildfile and policy text.</p>"
        "<table><thead><tr><th>Startup command</th><th>Type and policy</th>"
        "<th>Declaration</th><th>Path rules</th></tr></thead>"
        f"<tbody>{''.join(rows)}</tbody></table></section>"
    )


def render_html(result: ScanResult, *, verification: PolicyVerification | None = None) -> str:
    esc = html.escape
    counts = {severity: sum(f.severity.lower() == severity for f in result.findings) for severity in ("high", "medium", "low", "info")}
    finding_cards = []
    for finding in result.findings:
        finding_cards.append(
            '<article class="finding">'
            f'<div class="finding-head"><span class="badge {esc(finding.severity.lower())}">{esc(finding.severity.upper())}</span>'
            f'<strong>{esc(finding.rule_id)}</strong><code>{esc(finding.file)}:{finding.line}</code></div>'
            f'<p>{esc(finding.explanation)}</p><pre>{esc(finding.evidence)}</pre>'
            f'<p><b>Action:</b> {esc(finding.remediation)}</p>'
            f'<p><a href="{esc(finding.doc_url, quote=True)}">QNX documentation</a></p></article>'
        )
    if not finding_cards:
        finding_cards.append('<div class="empty">No finding in the inspected inputs. This does not certify the built image.</div>')
    timeline_rows = "".join(
        f"<tr><td>{event.order}</td><td>{esc(event.event)}</td><td>{esc(event.file)}:{event.line}</td><td><code>{esc(event.command)}</code></td></tr>"
        for event in result.timeline
    )
    if not timeline_rows:
        timeline_rows = '<tr><td colspan="4">No direct startup commands observed.</td></tr>'
    note_items = "".join(f"<li>{esc(note)}</li>" for note in result.scope_notes)
    verification_section = ""
    if verification is not None:
        verification_section = (
            "<section><h2>QNX policy verification</h2>"
            f"<p><strong>{esc(verification.status)}</strong> · {esc(verification.message)}</p></section>"
        )
    return f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>BootPolicy Lens report</title><style>
:root {{color-scheme:dark; font-family:Segoe UI,Arial,sans-serif; background:#0b1220; color:#e8eef6}}
* {{box-sizing:border-box}} body {{margin:0; line-height:1.5}} main {{max-width:1100px; margin:auto; padding:32px 24px 64px}}
header {{padding:38px 0 24px}} .eyebrow {{color:#8bc7ff;text-transform:uppercase;letter-spacing:.18em;font-size:12px}}
h1 {{font-size:clamp(32px,5vw,54px);margin:.15em 0}} h2 {{margin-top:42px}} .sub {{color:#a5b5c8}}
.stats {{display:grid;grid-template-columns:repeat(4,1fr);gap:10px;margin:24px 0}} .stat {{background:#162337;border:1px solid #29415e;border-radius:12px;padding:16px}}
.stat strong {{display:block;font-size:30px}} .stat span {{color:#a9c0d8}} .finding,.empty {{background:#152238;border:1px solid #304965;border-radius:14px;padding:22px;margin:12px 0}}
.finding-head {{display:flex;gap:14px;align-items:center;flex-wrap:wrap}} .finding-head code {{margin-left:auto;color:#a5b5c8}}
.badge {{padding:4px 9px;border-radius:6px;font-size:12px;font-weight:700}} .high {{background:#742c31}} .medium {{background:#805421}} .low {{background:#275775}} .info {{background:#38516a}}
pre {{white-space:pre-wrap;word-break:break-word;background:#0b1727;padding:12px;border-radius:8px}} a {{color:#8ccfff}} table {{border-collapse:collapse;width:100%}} td,th {{text-align:left;border-bottom:1px solid #2c425d;padding:10px;vertical-align:top}}
code {{overflow-wrap:anywhere}} ul {{padding-left:22px}} @media(max-width:650px){{.stats{{grid-template-columns:repeat(2,1fr)}}.finding-head code{{margin-left:0}}}}
</style></head><body><main><header><div class="eyebrow">Host-side deployment review</div><h1>BootPolicy Lens</h1>
<p class="sub">QNX OS 8.0 build and security-policy inputs. Static evidence with source locations.</p></header>
<section class="stats">{''.join(f'<div class="stat"><strong>{counts[s]}</strong><span>{s.title()}</span></div>' for s in counts)}</section>
{verification_section}
<section><h2>Findings</h2>{''.join(finding_cards)}</section>
<section><h2>Startup commands in source order</h2><table><thead><tr><th>#</th><th>Event</th><th>Source</th><th>Command</th></tr></thead><tbody>{timeline_rows}</tbody></table></section>
{_html_policy_bindings(result)}
<section><h2>Review scope</h2><ul>{note_items}</ul><p class="sub">Static findings come from supplied text. Optional secpolcompile verification checks policy validity on the host.</p></section>
</main></body></html>"""

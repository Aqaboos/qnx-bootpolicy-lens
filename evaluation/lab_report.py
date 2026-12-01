"""Render local codelab evidence without scripts or external assets."""

from html import escape
from pathlib import PurePosixPath
from urllib.parse import quote


def _value(value: object, missing: str = "—") -> str:
    return escape(str(value)) if value is not None else missing


def _link(path: str | None, label: str) -> str:
    if not isinstance(path, str) or not path or "\\" in path or ":" in path:
        return ""
    relative = PurePosixPath(path)
    if relative.is_absolute() or ".." in relative.parts or not relative.name:
        return ""
    return f'<a href="{escape(quote(relative.as_posix(), safe="/"))}">{escape(label)}</a>'


def _case_file(case_dir: str, name: str | None, label: str) -> str:
    return _link(f"{case_dir}/{name}", label) if name else ""


def _build_details(summary: dict) -> str:
    articles = []
    for key, title in (("stale", "Stale release"), ("expected", "Rebuilt release")):
        case = summary.get("uefi", {}).get(key, {})
        image = case.get("image", {})
        guest = case.get("guest")
        case_dir = f"uefi/{key}"
        if guest:
            decision = (
                f'<p class="os">{_value(guest.get("qnx_uname"))}</p>'
                f'<dl><dt class="allowed">Allowed</dt><dd><code>{_value(guest.get("allowed_path"))}</code></dd>'
                f'<dt class="denied">Denied · errno {_value(guest.get("denied_errno"))}</dt>'
                f'<dd><code>{_value(guest.get("denied_path"))}</code></dd>'
                f'<dt>Policy before → after</dt><dd><code>{_value(guest.get("before_policy"))} '
                f'→ {_value(guest.get("after_policy"))}</code></dd></dl>'
            )
        elif summary.get("scope") == "host_only":
            decision = "<p>Guest replay skipped in host-only mode.</p>"
        else:
            decision = "<p>No guest result was verified.</p>"
        efi = image.get("image_sha256")
        extracted = case.get("efi_from_disk_sha256")
        identity = " · byte-for-byte match" if extracted and efi == extracted else ""
        links = [
            _case_file(case_dir, image.get("report"), "IFS report"),
            _case_file(case_dir, (guest or {}).get("serial_log"), "Serial log"),
        ]
        articles.append(
            f'<article><h3>{title}</h3>{decision}'
            f'<details><summary>Build and boot artifacts</summary><dl>'
            f'<dt>Packaged policy</dt><dd>{_value(image.get("status"), "Unavailable")}</dd>'
            f'<dt>Checked EFI SHA-256</dt><dd><code>{_value(efi)}</code></dd>'
            f'<dt>Extracted EFI SHA-256{identity}</dt><dd><code>{_value(extracted)}</code></dd>'
            f'<dt>Boot disk SHA-256</dt><dd><code>{_value(case.get("boot_disk_sha256"))}</code></dd>'
            f'<dt>Packaged probe SHA-256</dt><dd><code>{_value(case.get("packaged_probe_sha256"))}</code></dd>'
            f'</dl><div class="links">{"".join(links)}</div></details></article>'
        )
    return "".join(articles)


def _startup_controls(summary: dict) -> str:
    controls = []
    for key, title in (
        ("early", "Early typed launch"),
        ("fixed", "Policy push first"),
        ("grouped-fixed", "Grouped detached launch"),
    ):
        case = summary.get("startup", {}).get(key, {})
        if not case:
            continue
        evidence = "".join(f'<li><code>{_value(command.get("text"))}</code></li>'
                           for command in case.get("evidence", ()))
        controls.append(
            f'<article><h3>{title}</h3><p><code>{_value(case.get("startup_status"))}</code> '
            f'· exit {_value(case.get("exit_code"))}</p><ol>{evidence}</ol>'
            f'{_case_file("startup", case.get("report"), "Compiled startup report")}</article>'
        )
    if not controls:
        return ""
    return (
        '<section><h2>Compiled startup order</h2>'
        '<p>Every control image contains the approved policy. Command form and order change the release check.</p>'
        f'<div class="grid">{"".join(controls)}</div></section>'
    )


def render_lab_report(summary: dict) -> str:
    passed = summary.get("status") == "passed"
    host_only = summary.get("scope") == "host_only"
    if not passed:
        heading = "Lab checks incomplete"
    elif host_only:
        heading = "Host checks passed"
    else:
        heading = "Host and guest checks passed"
    scope = "SDK host checks"
    if not host_only:
        runtime = "native Windows QEMU" if summary.get("guest_backend") == "windows_qemu" else "QEMU under WSL"
        scope = f"SDK host checks and x86-64 replay on {runtime}"
    if revision := summary.get("recorded_revision"):
        heading = "Recorded x86-64 lab results"
        scope = f"Source revision {_value(revision)}"
    host_rows = []
    for key, title in (("stale", "Stale policy"), ("fixed", "Approved policy"), ("missing", "Missing policy")):
        case = summary.get("host", {}).get(key, {})
        host_rows.append(
            f'<tr><th scope="row">{title}</th><td><code>{_value(case.get("status"), "Unavailable")}</code></td>'
            f'<td>{_value(case.get("exit_code"))}</td><td>{_case_file("host", case.get("report"), "JSON report")}</td></tr>'
        )
    failure = ""
    if summary.get("error"):
        diagnostic = summary.get("diagnostic", {})
        details = ""
        if diagnostic:
            details = (
                f'<p>Stage <code>{_value(diagnostic.get("stage"))}</code> · '
                f'<code>{_value(diagnostic.get("code"))}</code> · '
                f'exit {_value(diagnostic.get("returncode"))}</p>'
                f'{_link(diagnostic.get("log"), "Read captured stage output")}'
            )
        failure = f'<section class="failure"><h2>Failure details</h2><p>{_value(summary["error"])}</p>{details}</section>'
    hashes = summary.get("compiled_policy_sha256", {})
    policy_details = ""
    if hashes:
        policy_details = (
            f'<details class="policies"><summary>Compiled policy digests</summary>'
            f'<dl><dt>Stale policy SHA-256</dt><dd><code>{_value(hashes.get("stale"))}</code></dd>'
            f'<dt>Approved policy SHA-256</dt><dd><code>{_value(hashes.get("expected"))}</code></dd></dl></details>'
        )
    comparison = f'<section><h2>Release comparison</h2><div class="grid">{_build_details(summary)}</div></section>'
    guest_replayed = passed and not host_only
    return f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>BootPolicy Lens · Codelab evidence</title>
<style>
:root{{color-scheme:dark;color:#edf4f9;background:#09151e;font:16px/1.55 system-ui,sans-serif}}
*{{box-sizing:border-box}}body{{margin:0}}main{{max-width:68rem;margin:auto;padding:clamp(1rem,4vw,3.5rem)}}
header{{padding:1rem 0 2rem;border-bottom:1px solid #2d4353}}header p{{margin:0;color:#b4c8d5}}
header .product{{color:#8de3ce;font-weight:650}}h1{{font-size:clamp(2rem,6vw,3.2rem);line-height:1.1;margin:.4rem 0 .7rem}}
h2{{font-size:1.4rem;margin:0 0 .75rem}}h3{{margin:0 0 .5rem}}section{{margin-top:2rem}}
a{{color:#9bdbff}}a:focus-visible,summary:focus-visible{{outline:2px solid #9bdbff;outline-offset:4px}}
table{{width:100%;border-collapse:collapse}}th,td{{text-align:left;padding:.65rem .4rem;border-bottom:1px solid #2d4353}}
.grid{{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:1rem}}
article,.failure{{border:1px solid #2d4353;border-radius:.8rem;background:#10232f;padding:1.1rem}}
.failure{{border-color:#b67c62}}.failure p{{overflow-wrap:anywhere}}.os{{font-size:.875rem;color:#b4c8d5}}
.allowed{{color:#a0ead2}}.denied{{color:#f5b7aa}}
dl{{display:grid;gap:.25rem;margin:0}}dt{{color:#b4c8d5}}dd{{margin:0 0 .55rem}}
code{{overflow-wrap:anywhere}}details{{padding-top:.7rem;border-top:1px solid #2d4353}}details dl{{padding-top:.7rem}}
.policies{{margin-top:.6rem;border-top:0}}
summary{{cursor:pointer}}.links{{display:flex;gap:1rem;flex-wrap:wrap}}footer{{margin-top:2rem}}
@media(max-width:42rem){{.grid{{grid-template-columns:1fr}}}}
</style></head><body><main>
<header><p class="product">BootPolicy Lens</p><h1>{heading}</h1><p>{scope}</p></header>
{failure}
{comparison if guest_replayed else ""}
<section><h2>Host controls</h2>
<table><thead><tr><th scope="col">Image</th><th scope="col">Result</th><th scope="col">Exit</th>
<th scope="col">Evidence</th></tr></thead><tbody>{"".join(host_rows)}</tbody></table>{policy_details}</section>
{_startup_controls(summary)}
{comparison if not guest_replayed else ""}
<footer>{_link("summary.json", "Open machine-readable summary")}</footer>
</main></body></html>"""

# BootPolicy Lens

BootPolicy Lens is a host-side review tool for QNX OS 8.0 image deployment inputs. It reads `mkqnximage` command lines, `mkifs` buildfile excerpts, and text security policies, then gives source-line findings and a startup timeline. It runs on Windows with Python 3.10+ and does not need target hardware.

This project is in active development. The included examples are original, small excerpts designed to exercise the parser. They are **not bootable images** and do not include QNX SDK files.

## Why this exists

QNX's security policy guide explains that a deployed policy is compiled into the image and applied with `secpolpush`. The same guide warns that policy generation modes can leave processes unconstrained. Buildfile and policy details are often reviewed in separate places; this tool joins the evidence into one report while preserving the limits of static analysis.

## Run on Windows

```powershell
# From the BootPolicy Lens repository root
python -m qnx_guard --buildfile examples\review.build --policy examples\review.policy --mkqnximage-cmd 'mkqnximage --secpol=open --policy=review.policy'
python -m qnx_guard --buildfile examples\review.build --policy examples\review.policy --mkqnximage-cmd 'mkqnximage --secpol=open --policy=review.policy' --format html --out reports\review.html --fail-on none
python -m qnx_guard --buildfile examples\review.build --policy examples\review.policy --mkqnximage-cmd 'mkqnximage --secpol=open --policy=review.policy' --format sarif --out reports\review.sarif --fail-on none
```

The report commands reproduce the eight findings in the [sample HTML report](docs/sample-review.html) and [sample SARIF report](docs/sample-review.sarif). Both formats link the broad path findings in `review.policy` to the `on -T logger_t` startup command in `review.build`. The HTML report also shows the startup timeline.

The first command intentionally returns exit code `1` because the sample has high findings. The HTML and SARIF commands write reports and use `--fail-on none` to return exit code `0`.

If a licensed QNX SDP 8.0 installation provides `secpolcompile` on `PATH`, you can ask the tool to check the supplied policy text with the QNX compiler:

```powershell
python -m qnx_guard --policy examples\secure.policy --verify-policy --format text
```

You can also pass the trusted executable with `--secpolcompile-exe`. The verification is optional. The report distinguishes compiler acceptance, rejection, license errors, and a missing or failed compiler; it does not claim the image builds or boots. Compiler diagnostics are not copied into reports.

On Windows, licensed QNX SDP 8.0 Stable Build 141 compiled `examples/secure.policy` into a 368-byte binary. BootPolicy Lens ran the same compiler through `--verify-policy` and reported `accepted` with return code `0`. QNX image building and target enforcement remain unverified. [Licensed SDK validation and reproduction steps](docs/sdk-validation.md).

Exit code `1` means a finding met `--fail-on` (default: high) or the QNX compiler rejected the policy. Exit code `2` means a command or file error, or that requested compiler verification could not complete. Use `--profile development` when inspecting a generation image and `--fail-on none` for a report-only scan.

JSON reports omit complete input file contents by default. Add `--include-source` only when you intend to share the full buildfile or policy text. Findings and startup policy bindings include evidence excerpts. The startup timeline includes complete recognized command lines even when no findings match. All report formats may contain file paths or command arguments, so review them for secrets before sharing.

`pip install -e .` adds the `bootpolicy-lens` console command. No runtime packages are required beyond Python's standard library.

## Trace a startup type to its policy rules

Supply a buildfile and its intended source policy together. The text, HTML, and JSON reports cite each literal `on -T` command, the matching type declaration, and single-subject `allow_attach` and `allow_link` rules. Rules can name the type directly or name a declared attribute associated with that type. SARIF adds the launch as a related location when a matched rule also generates a finding. [QNX 8.0 `on -T` reference](https://qnx.com/developers/docs/8.0/com.qnx.doc.neutrino.utilities/topic/o/on.html), [QNX 8.0 policy language](https://qnx.com/developers/docs/8.0/com.qnx.doc.security.system/topic/manual/secpol_language.html).

Each supplied policy is reviewed independently in this section. When `on -S` explicitly specifies a binary policy, the report shows its path and marks the supplied source as candidate evidence. SARIF omits that launch from the path finding. The report identifies names declared only as attributes and links their path rules through declared member types. Split policy files and type-set subjects may require manual review. Image policy selection and runtime enforcement require separate verification.

## Reproduce the local checks

```powershell
python -m unittest discover -s tests -q
python -m evaluation.run --strict
```

The current suite has 66 passing tests. The [synthetic evaluation](evaluation/README.md) has 43 scored original excerpts with 25 labeled rule occurrences. The scanner detected all 25 and emitted no unmatched rules on that corpus. Three uncertainty probes are excluded from those counts. These numbers describe results on the supplied excerpts.

The [official BSP source evaluation](evaluation/OFFICIAL_BSP.md) downloads and verifies two pinned QNX SDP 8.0 Raspberry Pi buildfiles, then runs the host analyzer on their unmodified startup text. It reports 11 recognized events and zero findings for Pi 4, and six events and zero findings for Pi 5. Two edited Pi 4 text controls show how moving a policy push changes the startup-order finding. A third control labels the existing `random` launch with `random_t` and verifies the links to a declaration and `/dev/random` attachment rule in an original test policy. Run `python -m evaluation.official_bsp` to reproduce the static check. The [codelab](docs/codelab.md) walks through the review workflow.

The [official QNX documentation replay](evaluation/OFFICIAL_DOCS.md) checks the first-boot and secure-boot tutorial examples and traces a documented startup type to its policy declaration and attachment rule. Run `python -m evaluation.official_docs` for the host-only replay.

The [verification workflow](.github/workflows/verify.yml) runs the unit suite and synthetic corpus on Windows and Linux with Python 3.10 and 3.13, plus a separate pinned official BSP source replay. The BSP replay checks QNX-specific text analysis, not a QNX image build or runtime result.

## Supported target and toolchain

- **Host platform:** Windows (also runs on Linux or macOS).
- **QNX target:** QNX OS 8.0 image buildfiles and text security policies. The host tool itself does not run in QNX or claim to build an IFS.
- **Toolchain:** Python 3.10+. For an authoritative QNX grammar/build check, use the optional QNX SDP 8.0 `secpolcompile`, `mkifs`, and `dumpifs` tools under a valid QNX license. The included excerpts are purposefully not complete IFS buildfiles.

When using `mkqnximage` in a fresh output directory, choose a supported `--type` for your actual target and pass the exact command or recorded command file to BootPolicy Lens. The one-line commands above are scanner inputs only; they are not complete image build instructions.

## Limits

The analyzer only reasons about the supplied text. It cannot prove that a boot image was built, a policy was loaded at runtime, or a path grant is exploitable. External scripts, unresolved buildfile includes, macros, and application-defined type transitions require manual review. It should not replace QNX's `secpolcompile`, `mkifs`, or runtime inspection. A policy containing only `mount_point` rules is a documented exception that does not require `secpolpush`.

## Documentation used for rules

- [QNX OS 8.0 security policy language](https://qnx.com/developers/docs/8.0/com.qnx.doc.security.system/topic/manual/secpol_language.html)
- [Implementing security policies](https://qnx.com/developers/docs/8.0/com.qnx.doc.security.system/topic/manual/using_security_policies.html)
- [mkqnximage security policy modes](https://qnx.com/developers/docs/8.0/com.qnx.doc.security.system/topic/manual/mkqnximage_secpol.html)
- [mkifs buildfile syntax](https://qnx.com/developers/docs/8.0/com.qnx.doc.neutrino.utilities/topic/m/mkifs.html)
- [secpolgenerate](https://qnx.com/developers/docs/8.0/com.qnx.doc.neutrino.utilities/topic/s/secpolgenerate.html)
- [secpolpush](https://www.qnx.com/developers/docs/8.0/com.qnx.doc.neutrino.utilities/topic/s/secpolpush.html)
- [on](https://qnx.com/developers/docs/8.0/com.qnx.doc.neutrino.utilities/topic/o/on.html)

BootPolicy Lens is independent community software and is not endorsed by QNX or BlackBerry.

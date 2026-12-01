# BootPolicy Lens

BootPolicy Lens helps release engineers verify that a QNX OS 8.0 image contains the approved policy and launches typed services after the policy push. It links services to policy source lines, checks the contents of the built image filesystem (IFS) with native QNX tools, and includes a QEMU codelab that checks the resulting device-path decisions on QNX itself.

In two QNX 8.0 guests, different policy binaries reported the same immutable active ID. BootPolicy Lens distinguished them using the SHA-256 measured inside the guest, and the original resource-manager probe observed opposite permission decisions. [Recorded evidence](docs/evidence/README.md).

| Start here | Requirements | What you can verify |
| --- | --- | --- |
| [Watch the 2:17 submission demo](https://www.youtube.com/watch?v=5x9lzK7N_dQ) and [follow the chapter guide](docs/demo.md) | Browser | Windows release gate and recorded QNX OS 8.0 guest results on x86-64 and AArch64 QEMU |
| [Replay the boot gate with the installed CLI](docs/codelab.md#replay-the-boot-gate-without-the-sdk) | Windows, PowerShell, Python 3.10+, and access to a Python package index | Two recorded QNX 8.0 boots report the same policy ID. The policy digest lets the gate accept the approved capture and reject the stale one |
| [Inspect recorded results](docs/evidence/README.md) | Browser, or Python 3.10+ to recheck the records | Eleven QNX transcripts covering two architectures, startup order, active policy ID and two application checks |
| [Source review](#run-on-windows) | Python 3.10+ | Findings, startup commands and their policy rules |
| [Host codelab](docs/codelab.md#run-the-host-checks-without-wsl) | Windows and QNX SDP 8.0 | Packaged-policy bytes, compiled startup order and EFI identity inside the lab boot disk |
| [Full x86-64 codelab](docs/codelab.md#run-the-full-lab-in-one-command) | Host prerequisites and QEMU on Windows or in WSL | The same inspected images boot and make opposite permission decisions |
| [Application cases](docs/application-validation.md) | Windows QNX SDP 8.0 and QEMU | Stale and approved images with the stock pipe manager and an independent timer |
| [AArch64 replay](docs/arm64-validation.md) | Windows QNX SDP with AArch64 targets, a local QNX Virt startup, and QEMU on Windows or in WSL | Raw IFS inspection and the same QNX permission decisions on a second emulated architecture |

## Why this exists

QNX compiles policy into the IFS and applies it during startup with `secpolpush`. A release can build cleanly and still package an older policy or start a typed service before the push. For a QNX device whose service must register a device endpoint at startup, either mistake can defeat an otherwise correct integration. Run the artifact checks after `mkifs` so a failing image can be stopped before a release job ships it. [QNX policy guide](https://www.qnx.com/developers/docs/8.0/com.qnx.doc.security.system/topic/manual/boot_securely.html).

## Verify the built image

Initialize an activated QNX SDP 8.0 in Command Prompt with `qnxsdp-env.bat`, then run the installed `bootpolicy-lens` command with your buildfile, reviewed policy, and IFS.

```bat
bootpolicy-lens --buildfile image.build --policy expected.policy --image release.ifs --format html --out image-review.html
```

The [codelab](docs/codelab.md) builds three x86-64 IFS variants with `mkifs`. The same reviewed policy produces a **mismatch** for the stale IFS, a **match** for the rebuilt IFS, and a **missing** result for the IFS without a policy. BootPolicy Lens calls `secpolcompile` in the supplied policy-file order and uses `dumpifs` to extract the exact default archive entry. It reports both SHA-256 values when available.

In a separate x86-64 UEFI exercise, the checked stale and rebuilt images booted QNX OS 8.0 in QEMU. The stale policy denied the test service's current device path and allowed its retired path. The rebuilt policy reversed those decisions. The [target validation](docs/target-validation.md) includes source, build commands, hashes, and the serial output for both runs.

An [additional x86-64 guest](docs/startup-guest-validation.md) uses the approved policy and same probe. Before the push, QNX's typed launcher reports `Not supported`. After the push, the identical command attaches the current device path.

With QNX SDP 8.0 and QEMU prepared, `python -m evaluation.ifs_lab` runs the image checks and both guest boots together. It saves the evidence for that run and succeeds only when the expected host and guest checks pass. [Full codelab setup](docs/codelab.md#run-the-full-lab-in-one-command).

Exit `1` covers mismatch, missing policy, policy rejection, a compiled order violation, or a static finding at or above `--fail-on` (default `high`). Exit `2` covers command and file errors or a requested check that could not verify its input. When checks run together, `2` takes precedence and the report records both results. `--fail-on none` suppresses the static findings gate. The image gates still apply. Use the same SDK build and default compiler flags in the packaging job when comparing against recompiled source. [Observed SDK results](docs/ifs-validation.md).

### Check against an approved build artifact

If a release job already has the compiled policy that was approved for packaging, pass it directly. This comparison uses `dumpifs` without running a compiler on the verification host.

```bat
bootpolicy-lens --image release.ifs --expected-policy-bin approved-secpol.bin --format json
```

The result records the input filename, expected SHA-256, and embedded SHA-256. Keep the approved binary with the release inputs so the comparison remains stable if the verification host's compiler version or flags change. You can still supply `--buildfile` and `--policy` to review that source alongside the byte comparison. The approved binary determines the expected bytes in this workflow.

### Verify the compiled startup order

```bat
bootpolicy-lens --image release.ifs --expected-policy-bin approved-secpol.bin --check-image-startup --format html --out release-review.html
```

The order check resolves the startup script inode selected by the IFS header, extracts the script using `dumpifs`, and reads the compiled command records. The report shows the foreground push of `/proc/boot/secpol.bin` and the positions of explicit typed launches. For an order-only check, omit `--expected-policy-bin`. In the codelab, two images package identical approved policy bytes. The early launch returns `violation`/1, and moving the launch after the push returns `verified`/0.

### Gate multiple release images

```bat
bootpolicy-lens release release-manifest.json --format json --out reports/release.json
```

Pin the independently approved binary digests in the release manifest. A single report records the policy-byte and startup-order results for each target and the SHA-256 of each inspected candidate that remained stable through the check. The command checks every listed target before returning the release decision. [Manifest and CI integration](docs/release-gate.md).

### Verify a captured QNX boot

The native observer measures the policy file visible to a QNX guest and queries the active policy ID. `bootpolicy-lens verify-boot` compares both fields with a passing release report. In the same-ID experiment, two policies report the same immutable ID. The verifier rejects the stale one by digest, and QNX makes opposite attachment decisions. [Boot verification and experiment](docs/verify-boot.md).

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

On Windows, licensed QNX SDP 8.0 Stable Build 141 compiled `examples/secure.policy` into a 368-byte binary. BootPolicy Lens ran the same compiler through `--verify-policy` and reported `accepted` with return code `0`. [Policy compiler example](docs/sdk-validation.md).

Use `--profile development` when inspecting a generation image and `--fail-on none` for a report-only source scan.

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

The unit suite covers the source scanner, reports, and SDK check decisions. The [synthetic evaluation](evaluation/README.md) has 43 scored original excerpts with 25 labeled rule occurrences. The scanner detected all 25 and emitted no unmatched rules on that corpus. Three uncertainty probes are excluded from those counts. These numbers describe results on the supplied excerpts.

The [official BSP source evaluation](evaluation/OFFICIAL_BSP.md) downloads and verifies two pinned QNX SDP 8.0 Raspberry Pi buildfiles, then runs the host analyzer on their unmodified startup text. It reports 11 recognized events and zero findings for Pi 4, and six events and zero findings for Pi 5. Two edited Pi 4 text controls show how moving a policy push changes the startup-order finding. A third control labels the existing `random` launch with `random_t` and verifies the links to a declaration and `/dev/random` attachment rule in an original test policy. Run `python -m evaluation.official_bsp` to reproduce the static check. The [codelab](docs/codelab.md) walks through the review workflow.

The [official QNX documentation replay](evaluation/OFFICIAL_DOCS.md) checks the first-boot and secure-boot tutorial examples and traces a documented startup type to its policy declaration and attachment rule. Run `python -m evaluation.official_docs` for the host-only replay.

The [verification workflow](.github/workflows/verify.yml) runs the unit suite, synthetic corpus, recorded evidence checks and installed CLI boot replay on Windows and Linux with Python 3.10 and 3.13. A separate pinned official BSP source replay checks QNX-specific text analysis. The [runtime evidence](docs/evidence/README.md) comes from SDK-built images and captured QNX guest runs.

## Supported target and toolchain

- **Host platform** Windows is the tested SDK workflow. The Python-only source scanner also runs on Linux and macOS.
- **QNX target** QNX OS 8.0 deployment inputs and IFS images. The codelab builds for x86-64 and has a separate AArch64 replay.
- **Toolchain** Python 3.10+ and an activated QNX SDP 8.0 for `secpolcompile`, `mkifs`, and `dumpifs`. Source-only review needs Python.

When using `mkqnximage` in a fresh output directory, choose a supported `--type` for your actual target and pass the exact command or recorded command file to BootPolicy Lens. The one-line commands above are scanner inputs only; they are not complete image build instructions.

## Limits

Source findings cover the supplied text. External scripts, unresolved buildfile includes, macros, and application-defined type transitions can affect startup and require manual review. A policy containing only `mount_point` rules is a documented exception to the usual `secpolpush` step.

The image check needs a trusted, `dumpifs`-readable IFS with a regular file at the exact archive path `/proc/boot/secpol.bin`. Inspect custom mount points, symlinks, outer disk images, and alternate policy paths separately. A match verifies the packaged bytes. Policy selection and enforcement on the running system require a target test.

The compiled order check covers direct typed `on -T` launches and a foreground push to the default policy path in a supported little-endian QNX 8.0 startup script. It accepts literal `-d`, `-u` and `-p` launch options, the default `-S` policy path, and documented groups where `-d` immediately precedes one of those supported value-taking options (for example, `-dTservice_t`). Other grouped or unresolved options produce an inconclusive result. Shell wrappers and commands outside that script require separate review. A pass describes the emitted sequence. Use the target lab to observe whether QNX applies the policy and how it handles a resource-manager operation.

## Documentation used for rules

- [QNX OS 8.0 security policy language](https://qnx.com/developers/docs/8.0/com.qnx.doc.security.system/topic/manual/secpol_language.html)
- [Implementing security policies](https://qnx.com/developers/docs/8.0/com.qnx.doc.security.system/topic/manual/using_security_policies.html)
- [mkqnximage security policy modes](https://qnx.com/developers/docs/8.0/com.qnx.doc.security.system/topic/manual/mkqnximage_secpol.html)
- [mkifs buildfile syntax](https://qnx.com/developers/docs/8.0/com.qnx.doc.neutrino.utilities/topic/m/mkifs.html)
- [secpolgenerate](https://qnx.com/developers/docs/8.0/com.qnx.doc.neutrino.utilities/topic/s/secpolgenerate.html)
- [secpolpush](https://www.qnx.com/developers/docs/8.0/com.qnx.doc.neutrino.utilities/topic/s/secpolpush.html)
- [on](https://qnx.com/developers/docs/8.0/com.qnx.doc.neutrino.utilities/topic/o/on.html)

BootPolicy Lens is independent community software and is not endorsed by QNX or BlackBerry.

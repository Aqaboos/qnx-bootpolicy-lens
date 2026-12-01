# Codelab · Catch a stale QNX 8.0 policy in a built image

In about 20 minutes, compile two revisions of a QNX security policy, assemble x86-64 Multiboot image filesystems with `mkifs`, and add a check that fails when packaging picks up yesterday’s policy. The experiment uses a permitted resource-manager path change. Both revisions compile. Only one is the policy approved for release.

Use Windows, Python 3.10+, and an activated QNX SDP 8.0 with the x86-64 target components. The lab uses original text fixtures and generates the binaries on your computer. The [source review exercise](#source-review-without-the-sdk) needs only Python.

For a warm-up, [download the offline prediction exercise](evidence/exercises.html) and open it in your browser. Predict the release and boot outcomes, then compare them with the recorded results.

Start with the [recorded evidence](evidence/README.md) to inspect the cases before setting up the SDK or QEMU. The evidence page includes the startup-order and same-ID controls and the raw QNX serial transcripts.

## Replay the boot gate without the SDK

Run the installed CLI against [two recorded x86-64 QNX 8.0 boots](verify-boot.md#see-the-same-id-control-on-qnx-80). The approved and stale captures both report the immutable policy ID `800006a5`. Predict which capture will pass when the verifier also checks the SHA-256 of the policy observed in the guest against the retained release approval.

From the repository root in PowerShell on Windows, create a fresh temporary environment. The install builds a wheel and may fetch `setuptools` from your Python package index.

```powershell
$evidence = Join-Path (Get-Location).Path 'docs/evidence'
$lab = Join-Path ([IO.Path]::GetTempPath()) "lens-boot-$([guid]::NewGuid())"
python -m venv $lab
if ($LASTEXITCODE -ne 0) { throw 'Could not create the lab environment.' }
& "$lab/Scripts/python.exe" -m pip install --no-deps .
if ($LASTEXITCODE -ne 0) { throw 'Could not install BootPolicy Lens.' }
$lens = Join-Path $lab 'Scripts/bootpolicy-lens.exe'
$approval = Join-Path $evidence 'receipt-approval.json'
```

Compare both captures with the same approval. The third input is a retained boot log with no policy measurement record. PowerShell 7 users who enabled `$PSNativeCommandUseErrorActionPreference` can set it to `$false` before running the expected rejection and inconclusive cases.

```powershell
& $lens verify-boot $approval --target 'x86-64 UEFI' --serial "$evidence/receipt-expected.txt" --format json --out "$lab/approved.json"
"Approved exit: $LASTEXITCODE"
& $lens verify-boot $approval --target 'x86-64 UEFI' --serial "$evidence/receipt-stale.txt" --format json --out "$lab/stale.json"
"Stale exit: $LASTEXITCODE"
& $lens verify-boot $approval --target 'x86-64 UEFI' --serial "$evidence/x86_64-expected.txt" --format json --out "$lab/inconclusive.json"
"Missing measurement exit: $LASTEXITCODE"
Get-Content "$lab/approved.json", "$lab/stale.json"
```

| Capture | Active ID check | Policy file check | Exit |
| --- | --- | --- | --- |
| Approved | `matched` | `matched` | `0` |
| Stale | `matched` | `mismatch` | `1` |
| Missing measurement | Unavailable | Unavailable | `2`, with a diagnostic and no report |

Compare `observed_active_policy_id` and `observed_policy_sha256` in the two reports. The identical IDs cannot distinguish the binaries. The replay compares retained measurements with a retained approval. A new release requires its own trusted approval and single-boot capture. The [hosted workflow](../.github/workflows/verify.yml) repeats all three decisions from outside the checkout using an installed wheel.

## Run the full lab in one command

Use this path to reproduce the host and guest checks together. Open **Command Prompt** in a fresh checkout and initialize the SDK with `call "%USERPROFILE%\qnx800\qnxsdp-env.bat"`, adjusting the path to your installation. The runner uses Python from the checkout and Python's standard library.

If you have [Windows QEMU](windows-qemu-validation.md), use the native executable path:

```bat
python -m evaluation.ifs_lab --qemu-windows-exe "C:\Path To QEMU\qemu-system-x86_64.exe"
```

For the default WSL route, install `qemu-system-x86`, `ovmf`, and `mtools` in your WSL Ubuntu distribution and run:

```bat
python -m evaluation.ifs_lab
```

Expect the Multiboot controls to return `mismatch`/`1`, `matched`/`0`, and `missing`/`1`. A second pair embeds the same approved policy in both images. The compiled order check returns `violation`/`1` for the early typed launch and `verified`/`0` when the policy push comes first. The runner also confirms each checked EFI matches the file inside its FAT disk, then boots both UEFI images in QEMU. It requires the guests' policy activation and the expected allow and deny lines before reporting success.

Open `summary.html` in the evidence directory printed by the command. It links to the policy reports, startup evidence and QEMU serial logs. For automation, use `summary.json`. Pass `--output` to specify a new directory. If WSL fails, the command exits `1` after the host stages and saves both Windows output streams. The HTML and JSON summaries report the WSL diagnostic when one is available.

Pass `--wsl-distro Ubuntu-24.04` if that is the name of your WSL distribution. The default is `Ubuntu`. A normal Ubuntu installation uses its system QEMU, OVMF, and mtools. If you use an extracted package tree as in the [target exercise](target-validation.md), pass its Linux path with `--qemu-root`. For a step-by-step explanation of the policy packaging checks, continue below.

## Run the host checks without WSL

Activate the Windows QNX SDK as above, then run this from the checkout root.

```bat
python -m evaluation.ifs_lab --host-only
```

This runs both sets of Multiboot controls, builds both UEFI candidates, and verifies each checked EFI against `EFI/BOOT/BOOTX64.EFI` in its lab disk directly on Windows. The summary labels the run host-only and leaves guest observations empty. Use this option for a Windows CI job or when working from a session without WSL access.

## 1. Prepare your host

Open **Command Prompt** in the checkout. Use your SDP path on the `call` line.

The local package install uses `setuptools>=77` from your package index or a supplied wheelhouse. For a source checkout without an index, set `PYTHONPATH` to the checkout root before changing directories and replace `"%LENS%"` with `python -m qnx_guard` in the manual commands. The full and host-only runners already use source directly.

```bat
python -m venv .venv
.venv\Scripts\python.exe -m pip install .
set "LENS=%CD%\.venv\Scripts\bootpolicy-lens.exe"
call "%USERPROFILE%\qnx800\qnxsdp-env.bat"
where secpolcompile
where mkifs
where dumpifs
mkdir reports\ifs-lab
copy /y examples\ifs\* reports\ifs-lab\
cd /d reports\ifs-lab
```

## 2. Compile both revisions and build the stale image

Read `expected.policy` and `stale.policy`. The type is the same in both files. The attachment path changed from `/dev/bootpolicy-old` to `/dev/bootpolicy-lab`.

```bat
secpolcompile -o expected.bin expected.policy
echo Expected compiler exit %ERRORLEVEL%
secpolcompile -o stale.bin stale.policy
echo Stale compiler exit %ERRORLEVEL%
copy /y boot.build image.build
>>image.build echo [uid=0 gid=0 perms=0444] /proc/boot/secpol.bin=./secpol.bin
copy /y stale.bin secpol.bin
mkifs -nn image.build stale.ifs
echo Stale image build exit %ERRORLEVEL%
dumpifs stale.ifs
```

Expect both compiles and the image build to exit `0`. The `dumpifs` listing should include `proc/boot/secpol.bin`. At this point you know the file is present. Checkpoint question. Can the listing tell you which policy revision the file contains? [QNX policy path guidance](https://www.qnx.com/developers/docs/8.0/com.qnx.doc.security.system/topic/manual/boot_securely.html), [mkifs](https://www.qnx.com/developers/docs/8.0/com.qnx.doc.neutrino.utilities/topic/m/mkifs.html), [dumpifs](https://www.qnx.com/developers/docs/8.0/com.qnx.doc.neutrino.utilities/topic/d/dumpifs.html).

## 3. Compare the packaged policy with the approved source

```bat
"%LENS%" --buildfile image.build --policy expected.policy --image stale.ifs
echo Stale check exit %ERRORLEVEL%
```

Expect `Findings: 0`, `QNX IFS policy verification [mismatch]`, two different SHA-256 values, and exit `1`. Compilation and static review can both succeed while the built IFS contains the wrong bytes. The new check uses `secpolcompile -o` to compile `expected.policy` again and `dumpifs -f` to extract just the default policy entry.

## 4. Change only the packaged binary and rebuild

```bat
copy /y expected.bin secpol.bin
mkifs -nn image.build fixed.ifs
echo Fixed image build exit %ERRORLEVEL%
"%LENS%" --buildfile image.build --policy expected.policy --image fixed.ifs
echo Fixed check exit %ERRORLEVEL%
"%LENS%" --buildfile image.build --policy expected.policy --image fixed.ifs --format html --out fixed.html
start "" fixed.html
```

Expect `matched`, equal SHA-256 values and exit `0`. The source and the buildfile are the same in both runs. You changed which compiled policy `mkifs` packaged. The HTML report shows the archive entry and digests next to the source findings.

## 5. Practice a release gate

```bat
mkifs -nn boot.build missing.ifs
"%LENS%" --policy expected.policy --image missing.ifs --format json --out missing.json
echo Missing check exit %ERRORLEVEL%
type missing.json
```

Expect `missing` and exit `1`. A successful image build can leave out the policy. In CI, run the `fixed.ifs` verification after your build against the IFS intended for release. Pass policy source files in the same order and use the same SDK build and compiler options as the packaging step. The check compiles with default options. A byte-for-byte digest check can flag different compiler builds or options even when the policy intent is equivalent.

Exit `1` also covers a source finding above the configured threshold or compiler rejection. Exit `2` means the verification could not complete, for example because an SDK tool is missing or the IFS is unreadable. JSON records the reason in `image_verification.status`. The check looks for a regular `/proc/boot/secpol.bin` entry in a trusted IFS. If you use a custom runtime mount, symlink, outer disk image, or alternate compiled policy path, inspect that configuration separately. To confirm policy application, exercise the actual target after boot.

## 6. Catch a second release fault with the correct policy

Run the full or host-only lab if you have not already done so. Open the printed `summary.html` and inspect **Compiled startup order**. All three controls use the same approved policy binary. Before opening their reports, predict which check will distinguish the early launch from the two policy-first cases. Then follow the links and read the positions of the typed launch and policy push.

Try the correction yourself. In an SDK Command Prompt at the checkout root, point `LAB_OUTPUT` at the evidence directory printed by the runner:

```bat
set "LAB_OUTPUT=C:\path\to\the\printed\evidence"
pushd "%LAB_OUTPUT%\startup"
copy startup-order-early.build corrected.build
notepad corrected.build
```

Move `secpolpush` above the existing typed launch. Keep both the policy bytes and the service command unchanged. Save, then rebuild and inspect:

```bat
mkifs -nn corrected.build corrected.ifs
popd
python -m qnx_guard --image "%LAB_OUTPUT%\startup\corrected.ifs" --expected-policy-bin "%LAB_OUTPUT%\startup\expected.bin" --check-image-startup
echo Corrected release check exit %ERRORLEVEL%
```

The corrected image reports both `matched` and `verified` with exit `0`. The earlier image reported `matched` and `violation` with exit `1`. Find the approved policy digest and the command ordinals in both reports. Which evidence tells your release job that moving the command solved the problem?

The lab also builds `grouped-fixed.ifs` from a launch written as `on -dTlab_probe_t ...`. QNX documents a no-argument option followed by another option after one dash as a supported group. Its report must retain the detached typed launch and return `verified`, providing an SDK-compiled control for that command-line form.

Use the [release manifest](release-gate.md) to keep both checks in your build pipeline, including across multiple architectures.

## Observe enforcement on QNX

Use the [QEMU target exercise](target-validation.md) to build two x86-64 UEFI images with the same policy revisions. The serial output shows the QNX policy ID change at `secpolpush` and a typed resource manager trying both paths. Compare the result to your prediction from the two policy files.

Replay the [typed startup ordering exercise](startup-guest-validation.md) to see the exact same launch fail before the push and attach successfully afterward. This guest uses the same approved policy and packaged probe as the rebuilt guest.

For an optional second architecture, use the [AArch64 QEMU Virt replay](arm64-validation.md). It checks the raw IFS passed to QEMU and exercises both attachment decisions on QNX OS 8.0 aarch64le.

Try the [same policy ID challenge](verify-boot.md) to decide whether the active ID alone can verify the policy version. It runs two policies with the same immutable ID and checks the file QNX observes against a retained release approval.

## Source review without the SDK

From the checkout root, use the included source-only excerpts to practice reviewing boot order and a typed launch. These commands use PowerShell.

```powershell
python -m qnx_guard --buildfile examples/review.build --policy examples/review.policy --mkqnximage-cmd 'mkqnximage --secpol=open --policy=review.policy' --format html --out reports/review.html
python -m qnx_guard --buildfile examples/secure.build --policy examples/secure.policy --mkqnximage-cmd 'mkqnximage --secpol=secure --policy=secure.policy'
```

The first run exits `1` and writes the HTML report. Follow the line for `on -T logger_t` to the `logger_t` declaration and broad path grant. Locate the service start before `secpolpush` in the timeline. In the second run, the push moves before the service launch, the unrestricted generator is removed from the startup, and the checked source yields zero findings. QNX recommends compiling a reviewed policy into the IFS and applying it with `secpolpush` during boot. [QNX implementation guide](https://www.qnx.com/developers/docs/8.0/com.qnx.doc.security.system/topic/manual/using_security_policies.html).

For an additional source exercise, run `python -m evaluation.official_bsp` and compare the late and early policy-push controls. The evaluator retrieves hash-pinned QNX SDP 8.0 Raspberry Pi 4 and 5 buildfiles and applies those controls to local copies. [Replay and pin details](../evaluation/OFFICIAL_BSP.md).

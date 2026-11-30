# Codelab · Catch a stale QNX 8.0 policy in a built image

In about 20 minutes, compile two revisions of a QNX security policy, assemble x86-64 Multiboot image filesystems with `mkifs`, and add a check that fails when packaging picks up yesterday’s policy. The experiment uses a permitted resource-manager path change. Both revisions compile. Only one is the policy approved for release.

Use Windows, Python 3.10+, and an activated QNX SDP 8.0 with the x86-64 target components. The lab uses original text fixtures and generates the binaries on your computer. The [source review exercise](#source-review-without-the-sdk) needs only Python.

## Run the full lab in one command

Use this path to reproduce the host and guest checks together. Set up QNX SDP 8.0 on Windows and Ubuntu under WSL with `qemu-system-x86`, `ovmf`, and `mtools`. Open **Command Prompt** in a fresh checkout and initialize the SDK with `call "%USERPROFILE%\qnx800\qnxsdp-env.bat"`, adjusting the path to your installation. The runner uses Python from the checkout and Python's standard library.

```bat
python -m evaluation.ifs_lab
```

Expect the Multiboot controls to return `mismatch`/`1`, `matched`/`0`, and `missing`/`1`. The runner then builds two UEFI images, confirms each checked EFI matches the one extracted from its boot disk, and boots both in QEMU. It requires the guests' policy activation and the expected allow and deny lines before reporting success. Find `summary.json`, the host reports, SDK logs, and QEMU serial logs in the output directory printed by the command. Use `--output` to specify a new output directory.

Pass `--wsl-distro Ubuntu-24.04` if that is the name of your WSL distribution. The default is `Ubuntu`. A normal Ubuntu installation uses its system QEMU, OVMF, and mtools. If you use an extracted package tree as in the [target exercise](target-validation.md), pass its Linux path with `--qemu-root`. For a step-by-step explanation of the host checks, continue below.

## 1. Prepare your host

Open **Command Prompt** in the checkout. Use your SDP path on the `call` line.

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

## Observe enforcement on QNX

Use the [QEMU target exercise](target-validation.md) to build two x86-64 UEFI images with the same policy revisions. The serial output shows the QNX policy ID change at `secpolpush` and a typed resource manager trying both paths. Compare the result to your prediction from the two policy files.

## Source review without the SDK

From the checkout root, use the included source-only excerpts to practice reviewing boot order and a typed launch. These commands use PowerShell.

```powershell
python -m qnx_guard --buildfile examples/review.build --policy examples/review.policy --mkqnximage-cmd 'mkqnximage --secpol=open --policy=review.policy' --format html --out reports/review.html
python -m qnx_guard --buildfile examples/secure.build --policy examples/secure.policy --mkqnximage-cmd 'mkqnximage --secpol=secure --policy=secure.policy'
```

The first run exits `1` and writes the HTML report. Follow the line for `on -T logger_t` to the `logger_t` declaration and broad path grant. Locate the service start before `secpolpush` in the timeline. In the second run, the push moves before the service launch, the unrestricted generator is removed from the startup, and the checked source yields zero findings. QNX recommends compiling a reviewed policy into the IFS and applying it with `secpolpush` during boot. [QNX implementation guide](https://www.qnx.com/developers/docs/8.0/com.qnx.doc.security.system/topic/manual/using_security_policies.html).

For an additional source exercise, run `python -m evaluation.official_bsp` and compare the late and early policy-push controls. The evaluator retrieves hash-pinned QNX SDP 8.0 Raspberry Pi 4 and 5 buildfiles and applies those controls to local copies. [Replay and pin details](../evaluation/OFFICIAL_BSP.md).

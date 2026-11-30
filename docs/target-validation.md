# QNX 8.0 guest validation

The same x86_64 UEFI images classified by BootPolicy Lens were booted under QEMU. Both policies compiled with licensed QNX SDP 8.0 Stable Build 141 on Windows. Changing the packaged policy reversed which path a QNX resource manager could attach. This exercise uses the same [expected policy](../examples/ifs/expected.policy) and [stale policy](../examples/ifs/stale.policy) as the host codelab. The [one-command runner](codelab.md#run-the-full-lab-in-one-command) automates both exercises and saves its own run log and hashes.

| Packaged policy | Host check against expected source | After `secpolpush` | Attach current path | Attach retired path |
| --- | --- | --- | --- | --- |
| Stale | `mismatch`, exit 1 | `cb360af3` (immutable) | Denied, EACCES 13 | Allowed |
| Expected | `matched`, exit 0 | `c6e87d98` (immutable) | Allowed | Denied, EACCES 13 |

## Build two images on Windows

Open **Command Prompt** in the repository root. Use the QNX SDP 8.0 environment batch file from your licensed installation. The command below sets up disposable build directories.

```bat
call "C:\path\to\qnx800\qnxsdp-env.bat"
set "REPO=%CD%"
set "LAB=%TEMP%\bootpolicy-runtime-%RANDOM%-%RANDOM%"
echo %LAB%
```

Run this block with `CASE=stale`, then repeat it with `CASE=expected`. Both builds use the same source for the probe, startup script, and UEFI disk layout. The only policy input that varies is the file copied to `source.policy`.

```bat
set "CASE=stale"
mkdir "%LAB%\%CASE%"
copy "%REPO%\examples\ifs\runtime.build" "%LAB%\%CASE%\runtime.build"
copy "%REPO%\examples\ifs\bootpolicy-probe.c" "%LAB%\%CASE%\bootpolicy-probe.c"
copy "%REPO%\examples\ifs\efi-fat.build" "%LAB%\%CASE%\efi-fat.build"
copy "%REPO%\examples\ifs\%CASE%.policy" "%LAB%\%CASE%\source.policy"
pushd "%LAB%\%CASE%"
qcc -Vgcc_ntox86_64 -Wall -Wextra -Werror -o bootpolicy-probe bootpolicy-probe.c ^
  && secpolcompile -o secpol.bin source.policy ^
  && mkifs -nn -v runtime.build target.efi ^
  && mkfatfsimg -v efi-fat.build boot.img ^
  && dumpifs target.efi
echo SDK workflow exit %ERRORLEVEL%
popd
```

The SDK chain returned 0 for both builds. Each `dumpifs` listing included `proc/boot/procnto-smp-instr`, `proc/boot/.script`, `proc/boot/bootpolicy-probe`, and `proc/boot/secpol.bin`. The compiled bundle is produced locally from the reader's SDK. QNX target binaries and boot images are outside the repository. [QNX UEFI image creation](https://qnx.com/developers/docs/8.0/com.qnx.doc.neutrino.building/topic/bsp/bsp_img_tfr_x86.html).

From the repository root in the same SDK shell, compare both EFI files with the **expected** source. After the first command, exit 1 is the expected packaging mismatch.

```bat
python -m qnx_guard --policy examples\ifs\expected.policy --image "%LAB%\stale\target.efi" --format json --fail-on none
echo Stale check exit %ERRORLEVEL%
python -m qnx_guard --policy examples\ifs\expected.policy --image "%LAB%\expected\target.efi" --format json --fail-on none
echo Expected check exit %ERRORLEVEL%
```

## Verify the EFI file on disk and boot it

The observed replay used Ubuntu 24.04 in WSL2, QEMU `8.2.2` (`1:8.2.2+ds-0ubuntu1.18`), and Ubuntu OVMF `2024.02-2ubuntu0.10`. The packages were downloaded from Ubuntu and extracted to a local directory. A normal Ubuntu install with `qemu-system-x86`, `ovmf`, and `mtools` provides the commands and firmware. On WSL, set `LAB` to the mounted form of the Windows build directory. In this run it was `/mnt/d/Codex-Prize/bootpolicy-target-probe`.

```bash
LAB=/path/to/bootpolicy-runtime
OVMF=/usr/share/OVMF

for scenario in stale expected; do
    case_dir="$LAB/$scenario"

    extracted=$(mktemp -d "$case_dir/efi-check.XXXXXX") || exit 1
    MTOOLS_SKIP_CHECK=1 mcopy -i "$case_dir/boot.img" \
        ::/EFI/BOOT/BOOTX64.EFI "$extracted/BOOTX64.EFI" || exit 1
    cmp "$extracted/BOOTX64.EFI" "$case_dir/target.efi" || exit 1
    sha256sum "$case_dir/boot.img" "$case_dir/target.efi" \
        "$extracted/BOOTX64.EFI" "$case_dir/secpol.bin"

    cp "$OVMF/OVMF_VARS_4M.fd" "$case_dir/OVMF_VARS_4M.fd"
    qemu_status=0
    timeout 15s qemu-system-x86_64 -L /usr/share/qemu \
        -machine q35,accel=tcg -cpu max -m 512 -nodefaults \
        -display none -monitor none -serial stdio -nic none -no-reboot \
        -drive if=pflash,format=raw,readonly=on,file="$OVMF/OVMF_CODE_4M.fd" \
        -drive if=pflash,format=raw,file="$case_dir/OVMF_VARS_4M.fd" \
        -drive file="$case_dir/boot.img",format=raw,if=ide,snapshot=on \
        >"$case_dir/serial.log" 2>&1 || qemu_status=$?
    [ "$qemu_status" -eq 124 ] || [ "$qemu_status" -eq 0 ] || exit "$qemu_status"
    case "$scenario" in
        stale)    approved=/dev/bootpolicy-old; denied=/dev/bootpolicy-lab ;;
        expected) approved=/dev/bootpolicy-lab; denied=/dev/bootpolicy-old ;;
    esac

    tr -d '\r' <"$case_dir/serial.log" >"$case_dir/serial-clean.log"
    console="$case_dir/serial-clean.log"
    grep -Eq '^QNX .* 8\.0\.[[:digit:]]+ .* x86_64$' "$console" || exit 1
    grep -Fqx 'policy id:0' "$console" || exit 1
    grep -Eq '^policy id:[[:xdigit:]]{8} \(immutable\)$' "$console" || exit 1
    grep -Fqx "BOOTPOLICY_PROBE attached $approved" "$console" || exit 1
    grep -Fqx "BOOTPOLICY_PROBE attach $denied failed: Permission denied (13)" "$console" || exit 1
    grep -Fqx 'BOOTPOLICY_PROBE_COMPLETE' "$console" || exit 1
    grep -E '^(QNX |BOOTPOLICY_|policy id:)' "$console"
done
```

`MTOOLS_SKIP_CHECK=1` lets mtools read QNX's standalone FAT image without requiring BIOS geometry fields. QEMU uses a disposable copy of the UEFI variables and a snapshot of the boot disk. The host timeout ends the VM after the probe prints its completion marker. An extracted Ubuntu package tree needs its `usr/lib/x86_64-linux-gnu` in `LD_LIBRARY_PATH`, its `usr/lib/x86_64-linux-gnu/qemu` in `QEMU_MODULE_DIR`, and its own QEMU binary, firmware, and `-L` paths. [QEMU system invocation](https://www.qemu.org/docs/master/system/invocation.html).

## Observed logs and artifacts

Stale case, selected lines from the guest serial console.

```text
BOOTPOLICY_QNX_BOOTED
QNX localhost 8.0.0 2026/10/30-09:10:05EDT x86pc x86_64
BOOTPOLICY_POLICY_BEFORE
policy id:0
BOOTPOLICY_POLICY_AFTER
policy id:cb360af3 (immutable)
BOOTPOLICY_PROBE attach /dev/bootpolicy-lab failed: Permission denied (13)
BOOTPOLICY_PROBE attached /dev/bootpolicy-old
BOOTPOLICY_PROBE_COMPLETE
```

Expected case, selected lines from the guest serial console.

```text
BOOTPOLICY_QNX_BOOTED
QNX localhost 8.0.0 2026/10/30-09:10:05EDT x86pc x86_64
BOOTPOLICY_POLICY_BEFORE
policy id:0
BOOTPOLICY_POLICY_AFTER
policy id:c6e87d98 (immutable)
BOOTPOLICY_PROBE attached /dev/bootpolicy-lab
BOOTPOLICY_PROBE attach /dev/bootpolicy-old failed: Permission denied (13)
BOOTPOLICY_PROBE_COMPLETE
```

The EFI file read out of each FAT image matched the respective analyzed `target.efi` byte for byte. These are the SHA-256 values from that run. Compare the extracted file and analyzed image from your own run because build paths, timestamps, and SDK versions can affect artifact hashes.

| Case | Artifact | Bytes | SHA-256 |
| --- | --- | ---: | --- |
| Stale | `secpol.bin` | 336 | `cad14e51fba053d5cb2aa599a1fa3064c971c3d5b323ce728875556eba4bcc58` |
| Expected | `secpol.bin` | 336 | `c2c7de38126b8a980e713857dd9747f17e66afd260c0fab13ee9dfef32f87335` |
| Stale | `target.efi` | 1,658,880 | `d538f0c934a58078dc53d16781e2b7a9f5a70f00c6d6980a913a4b5d6b8b7c69` |
| Expected | `target.efi` | 1,658,880 | `cca6c5dc485bc9d516aca5e17800bdde43169488b7c6944457d640bce6b61138` |
| Stale | `boot.img` | 16,777,216 | `e0fc36ee94ef0fb4a85ff6ec7ae25bfc9bbc3e4327bc115bf171cfb2843b4c28` |
| Expected | `boot.img` | 16,777,216 | `1a012e52b3c7bd8a9246e88e11bba69001d76d418090d2b96853f08412038071` |
| Both | `bootpolicy-probe` | 13,768 | `a8f4be01c44d9cbbcbd0b84f352797b02e9224795273d28f6c01772a2d3fc276` |

The guest's serial driver starts before the push to show both policy IDs. Each short-lived probe is launched as `lab_probe_t`, tries one `resmgr_attach()`, and detaches any successful registration before exiting. The runtime result covers those two path attachments on the emulated target. Physical hardware, real-time performance, and production policy completeness were outside this experiment. BootPolicy Lens reports the packaged policy comparison on the host. The policy IDs and attachment results come from the guest. [QNX security policy query](https://www.qnx.com/developers/docs/8.0/com.qnx.doc.neutrino.utilities/topic/s/secpol.html), [QNX policy language](https://qnx.com/developers/docs/8.0/com.qnx.doc.security.system/topic/manual/secpol_language.html).

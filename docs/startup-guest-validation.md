# QNX guest exercise · Start a typed service before and after the policy push

What happens if an image contains the approved policy, but the startup script tries to launch a typed service too early? This optional x86-64 exercise keeps the policy and packaged probe identical to the rebuilt guest from the [codelab](codelab.md#run-the-full-lab-in-one-command). It builds another UEFI image with the same `on -T` command on either side of the default `secpolpush`.

## Run on Windows with QNX SDP 8.0

Use the codelab's Windows, Python, QNX SDP, WSL, QEMU, OVMF, and mtools setup. In an activated SDK Command Prompt and a checkout of this revision, create a full codelab reference and run the optional replay.

```bat
call "%USERPROFILE%\qnx800\qnxsdp-env.bat"
set "REF=%TEMP%\lens-x86-%RANDOM%-%RANDOM%"
set "ORDER=%TEMP%\lens-order-%RANDOM%-%RANDOM%"
python -m evaluation.ifs_lab --output "%REF%"
python -m evaluation.startup_guest_lab --reference "%REF%" --output "%ORDER%"
```

Wait for exit `0` from the reference command before starting the replay. Use the output from your own passed full x86 run. If you already have one, point `--reference` at the directory containing its `summary.json`. Supply the same `--wsl-distro` or `--qemu-root` to both commands if your configuration uses either option. The replay gives QEMU 25 seconds by default. It boots one isolated guest with networking disabled. The observed replay took about 37 seconds with the SDK and reference files already available.

You can also use the [Windows QEMU route](windows-qemu-validation.md) with `--qemu-windows-exe`. The evidence records the emulator used for each run.

## Read the results

The new image must contain the approved compiled policy. The release check still returns exit `1` for the deliberate ordering violation. It decodes the actual `.script` and finds the first typed launch, the policy push, and the second typed launch in that order. The replay requires this host result before it starts QEMU.

QNX SDP 8.0 and QEMU 8.2.2 produced these observations for the x86-64 fixture.

| When | QNX policy ID | Serial output between the launch markers |
| --- | --- | --- |
| Before `secpolpush` | `0` | `on: Not supported (/proc/boot/bootpolicy-probe)` |
| After `secpolpush` | `c6e87d98 (immutable)` | `BOOTPOLICY_PROBE attached /dev/bootpolicy-lab` |

Both attempts run `on -T lab_probe_t /proc/boot/bootpolicy-probe /dev/bootpolicy-lab`. The early launcher message appears without a probe line. The later probe output confirms the attachment. The active policy ID and successful attachment agree with the normal rebuilt guest. These are observations of the compiled fixture and its serial output. The guest fixture does not record the early launcher's process exit code.

Open `%ORDER%\summary.json` for the final result, reference and variant hashes, QEMU command, and observed serial lines. The replay saves the compiled image report in `%ORDER%\early\image-check.json`, the guest transcript in `%ORDER%\early\serial.log`, and SDK command logs beside them. QNX `dumpifs` extracts the probe from both EFI images for a byte comparison. The Windows FAT reader and WSL `mcopy` independently extract the variant EFI from its boot disk and compare it byte for byte with the checked file. Exit `0` requires those checks and the complete ordered guest transcript, even if the outer QEMU timeout ends the session after the completion marker.

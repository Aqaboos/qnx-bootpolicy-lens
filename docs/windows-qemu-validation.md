# Reproduce the x86-64 QNX guest checks with Windows QEMU

Use Windows QEMU to run the full [codelab](codelab.md#run-the-full-lab-in-one-command) and the optional [startup-order guest replay](startup-guest-validation.md) from an activated QNX SDP 8.0 Command Prompt. This route uses Python's standard library for FAT extraction and runs `qemu-system-x86_64.exe` directly. WSL and mtools are unnecessary for this route.

## Prepare the emulator

Use the 64-bit Windows QEMU package linked from the QEMU project. Keep its executable, libraries, and `share` directory together. The runner expects `share\edk2-x86_64-code.fd` and `share\edk2-i386-vars.fd` next to the executable. It accepts an installed package or an extracted package with that layout. [QEMU downloads](https://www.qemu.org/download/#windows) · [Windows package and provider checksums](https://qemu.weilnetz.de/w64/)

The validated package was `qemu-w64-setup-20260811.exe`, which reported QEMU `11.1.0 (v11.1.0-12130-ge470268ff4)`. We compared the package SHA-512 to the provider's published checksum and extracted the files for the replay. The runner uses the package you supply. [Provider SHA-512](https://qemu.weilnetz.de/w64/qemu-w64-setup-20260811.sha512)

## Run both lab commands

From the checkout in Command Prompt, substitute your QNX SDP and Windows QEMU paths.

```bat
call "%USERPROFILE%\qnx800\qnxsdp-env.bat"
set "QEMU_EXE=C:\Path To QEMU\qemu-system-x86_64.exe"
set "FULL=%TEMP%\lens-native-x86-%RANDOM%-%RANDOM%"
set "ORDER=%TEMP%\lens-native-order-%RANDOM%-%RANDOM%"
python -m evaluation.ifs_lab --qemu-windows-exe "%QEMU_EXE%" --output "%FULL%"
python -m evaluation.startup_guest_lab --qemu-windows-exe "%QEMU_EXE%" --reference "%FULL%" --output "%ORDER%"
```

Wait for exit `0` from the full lab before running the optional replay. Choose a fresh output directory for each. The default route remains WSL when the Windows executable option is omitted. The Windows QEMU option and the WSL settings are mutually exclusive.

## Inspect the evidence

With WSL removed from the run's PATH, both variants booted QNX 8.0.0 in Windows QEMU. The stale policy allowed the retired path and denied the current path. The rebuilt policy reversed those two decisions. The separate startup-order guest printed `on: Not supported (/proc/boot/bootpolicy-probe)` before `secpolpush`, then attached `/dev/bootpolicy-lab` after policy activation. With the SDK and emulator already available, the full run took about 84 seconds and the optional replay took 31 seconds.

The result JSON identifies `windows_qemu`, records the exact invocation and version, and includes the unchanged boot-disk hashes before and after each guest run. A native FAT extraction supplies `efi-from-disk.efi` for a byte comparison with `target.efi`. The machine runs with no network interface, a snapshot of the boot disk, read-only firmware code, and a per-guest copy of the firmware variables. Each guest directory contains the raw `serial.log` and `qemu-output.log`. The root evidence directory contains `qemu-version.log` and `summary.json`. The full lab also produces `summary.html`.

Each guest has a 25-second timeout by default. When Windows ends the emulator at that limit, `qemu_timed_out` records the timeout and `qemu_exit_code` is `null`. The replay still requires the full expected serial sequence and matching boot artifacts before reporting a pass.

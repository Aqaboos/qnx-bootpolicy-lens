# Replay the QNX 8.0 checks on ARM64

This optional lab builds three raw QNX AArch64 image filesystems from the same policy and probe source as the [x86-64 codelab](codelab.md). BootPolicy Lens checks the approved policy bytes and the startup script selected by each IFS header. QEMU boots the checked stale and approved images directly and captures the actual resource manager decisions.

## Prepare the Windows SDK and QEMU

- Use Windows, Python 3.10+, and an activated, licensed QNX SDP 8.0 with the AArch64 target components. Run the Windows commands in **Command Prompt**. Activate the SDK with `call "%USERPROFILE%\qnx800\qnxsdp-env.bat"`, adjusting the path for your installation.
- The default uses Ubuntu in WSL and ARM system QEMU. On Ubuntu, install it with `sudo apt install qemu-system-arm`. Verify the selected distribution with `wsl.exe --distribution Ubuntu --exec qemu-system-aarch64 --version`. Use the distribution name shown by `wsl.exe --list --quiet` if it differs.
- For QEMU directly on Windows, use `--qemu-windows-exe` with a local `qemu-system-aarch64.exe`. Keep its DLLs and `share` directory from the same package. Verify a downloaded package's published checksum before using it. [QEMU Windows downloads](https://www.qemu.org/download/#windows)
- Supply a trusted local `startup-qemu-virt` AArch64 ELF. The emulated guest uses it as executable startup code. The official **QEMU Virtualization Drivers (Startup)** package is separate from the AArch64 target components. [QNX release notes](https://www.qnx.com/developers/docs/relnotes8.0/com.qnx.doc.release_notes/topic/8.0.1_prod_release_notes/8.0.1_device_drivers.html) · [QNX supported QEMU image types](https://www.qnx.com/developers/docs/8.0/com.qnx.doc.neutrino.utilities/topic/m/mkqnximage.html)

### Get the official QNX startup

If you have already installed QNX package `com.qnx.qnx800.target.qemuvirt`, set `ARM_STARTUP` to `%QNX_TARGET%\aarch64le\boot\sys\startup-qemu-virt`. Otherwise use QNX Software Center's **Download Only** workflow and extract the startup into a scratch directory. The example below uses the tested package version and the default Windows Software Center path. It requires access to the package under your QNX entitlement. [QNX Download Only workflow](https://www.qnx.com/developers/docs/qsc/com.qnx.doc.qsc.user_guide/topic/install_staged.html#download_only) · [QNX Software Center command line](https://www.qnx.com/developers/docs/qsc/com.qnx.doc.qsc.user_guide/topic/commandline_qsc.html)

```bat
set "QSC=C:\QNX\QNX Software Center\qnxsoftwarecenter_clt.bat"
set "ARM_SCRATCH=%TEMP%\bootpolicy-arm-startup"
mkdir "%ARM_SCRATCH%"
call "%QSC%" -unmanaged -destination "%ARM_SCRATCH%" -downloadPackage com.qnx.qnx800.target.qemuvirt/0.2.1.00087T202507241124L
set "ARM_PACKAGE=%ARM_SCRATCH%\downloads\com.qnx.qnx800.target.qemuvirt_0.2.1.00087T202507241124L.qpkg"
mkdir "%ARM_SCRATCH%\extracted"
tar.exe -xf "%ARM_PACKAGE%" -C "%ARM_SCRATCH%\extracted" target/qnx/aarch64le/boot/sys/startup-qemu-virt
set "ARM_STARTUP=%ARM_SCRATCH%\extracted\target\qnx\aarch64le\boot\sys\startup-qemu-virt"
```

The official startup used in the run below had SHA-256 `98e5c1ffc0004d9ee193991c1166e995a00ad7a6dec519e310e4a2d778dabb5c` and came from the QNX Software Center package with SHA-256 `22a3fd61e470cc339324c755259be417a11c43b3ef6fce4386973f9f9e1fe26b`.

### Optional community board build

The lab also passed using a startup built from the community board source below. This builds the board code with the Windows SDK tools and the installed SDK startup library. The repository has an MIT license at its root and includes QNX headers with Apache-2.0 notices. Use a writable directory separate from BootPolicy Lens. [Pinned community source](https://github.com/joexue/qemu-virt/tree/01437f23c75260fc2fcbb24fbc08608947c88f40)

```bat
set "BOARD_SOURCE=C:/work/qemu-virt-arm"
git clone https://github.com/joexue/qemu-virt.git "%BOARD_SOURCE%"
git -C "%BOARD_SOURCE%" checkout --detach 01437f23c75260fc2fcbb24fbc08608947c88f40
pushd "%BOARD_SOURCE%/src/hardware/startup/boards/qemu-virt/aarch64/le"
make "EXTRA_INCVPATH=%BOARD_SOURCE%/src/hardware/startup/lib/public"
popd
set "ARM_STARTUP=%BOARD_SOURCE%/src/hardware/startup/boards/qemu-virt/aarch64/le/startup-qemu-virt"
```

Use an existing parent directory and a path without spaces for the board build. The lab runner itself accepts a startup path and an output path with spaces.

## Run from the BootPolicy Lens checkout

```bat
python -m evaluation.arm_ifs_lab --startup "%ARM_STARTUP%" --startup-origin "QSC com.qnx.qnx800.target.qemuvirt 0.2.1.00087T202507241124L" --boot-timeout 8
```

For the community build, use its file path and label it `joexue/qemu-virt@01437f23c75260fc2fcbb24fbc08608947c88f40 built against local SDP 8.0`. The origin label is caller supplied. The report also records the digest of the startup actually used. Pass `--output` to choose a new results directory. `--boot-timeout` bounds each guest run and defaults to 15 seconds.

We used an extracted Ubuntu 24.04 package tree on x86-64 WSL for QEMU 8.2.2, package `1:8.2.2+ds-0ubuntu1.18`. To reproduce that layout with an existing extracted Ubuntu QEMU sysroot containing its matching shared libraries and `usr/share/qemu` data, run `apt download qemu-system-arm` in a scratch directory in WSL and extract the downloaded package with `dpkg-deb -x` into a writable copy of the sysroot. Pass the absolute Linux path of that sysroot with `--qemu-root`. The runner uses the selected `usr/bin/qemu-system-aarch64`. A normal Ubuntu installation can use the system binary.

### Run directly on Windows

```bat
python -m evaluation.arm_ifs_lab --startup "%ARM_STARTUP%" --startup-origin "QSC com.qnx.qnx800.target.qemuvirt 0.2.1.00087T202507241124L" --boot-timeout 8 --qemu-windows-exe "C:\path\to\qemu\qemu-system-aarch64.exe"
```

The tested native backend uses Win64 QEMU 11.1.0 and its `virt-8.2` machine. The default WSL backend uses `virt-4.2`. Both use GICv3, TCG, a Cortex-A57, and networking disabled. QEMU's raw `-kernel` path loads the IFS directly with its QNX startup code, so ARM64 uses no separate UEFI firmware or boot disk. [QEMU Arm virt boot](https://www.qemu.org/docs/master/system/arm/virt.html)

## Verify the output

With dependencies already available, the official-startup replay took about 33 seconds using native Windows QEMU and 30 seconds using WSL Ubuntu 24.04. Both used Windows 11 and Python 3.13.15, starting from a fresh source copy. These times include the host builds and both 8-second QEMU runs.

| Raw IFS | Policy verification / exit | Order in the packaged script | QNX 8.0.0 AArch64 outcome |
| --- | --- | --- | --- |
| Stale | `mismatch` / `1` | Push before both typed launches | Current path denied with errno 13. Retired path allowed. |
| Approved | `matched` / `0` | Push before both typed launches | Current path allowed. Retired path denied with errno 13. |
| Missing | `missing` / `1` | Push before both typed launches | Host control only |

Open `summary.json` in the printed results directory and follow the per-case report and logs. The combined gate passes the compiled approved policy to `--expected-policy-bin` and requests `--check-image-startup`. In the observed images, the selected `/proc/boot/.script` contains a foreground `secpolpush` at command 9 and typed probe launches at commands 12 and 13. The order passes even for the stale image, whose packaged bytes differ from the approved artifact.

The lab extracts the probe from each IFS with the SDK and requires the packaged probe digests to match. It checks the raw IFS digest before and after giving the same file to QEMU as `-kernel`, using the filesystem seen by the selected backend. For each of the two boots, the serial log must show QNX 8.0 on `aarch64le`, a transition from policy ID zero to a nonzero immutable ID, the two expected decisions, and the completion marker. The observed immutable IDs were `cb360af3` for stale and `c6e87d98` for approved. The runner records WSL's timeout exit `124` or a process timeout on native Windows. The lab itself exits `0` only after all checks pass.

The records include the Windows SDK tool paths, the QEMU command and version, the IFS digests and policy digests, and the guest serial output. For a QEMU or WSL launch error, open `summary.json` for the diagnostic and its captured output. For an independent policy and order check on the approved image from the same run, substitute the printed results directory.

```bat
set "EVIDENCE=C:\path\to\results"
python -m qnx_guard --image "%EVIDENCE%\expected\target.ifs" --expected-policy-bin "%EVIDENCE%\inputs\expected.bin" --check-image-startup --format json
```

The evidence covers raw QEMU boot on an emulated ARM64 system with one CPU. The x86-64 lab separately covers EFI extraction and disk boot. Physical boards, other ARM64 boot configurations, and custom loaders require their own validation. Keep the QNX startup and generated images local and follow your SDK license when sharing evidence.

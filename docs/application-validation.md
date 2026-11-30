# Apply the release gate to two QNX applications

The main codelab uses an original resource-manager probe to isolate policy packaging and startup order. These additional exercises apply the same release gate to a stock QNX service and an independently authored QNX timer application. The app and client inside each stale/approved pair are held constant. They use QNX SDP 8.0 on Windows and isolated x86-64 guests with no network interface. [Compare the retained records](evidence/applications/README.md).

## Prerequisites

Run from the checkout in an activated Windows QNX SDP Command Prompt. Set the executable path once for both cases. See the [Windows QEMU prerequisites](windows-qemu-validation.md) or the [WSL prerequisites](codelab.md#run-the-full-lab-in-one-command).

```bat
set "QEMU_EXE=C:\Path To QEMU\qemu-system-x86_64.exe"
```

## Stock pipe manager

```bat
python -m evaluation.application_lab --scenario pipe --qemu-windows-exe "%QEMU_EXE%"
```

The runner stages the stock manager directly from `%QNX_TARGET%\x86_64\sbin\pipe`. It records the staged SDK binary's SHA-256 and checks that the executable extracted from each built IFS matches the other candidate. The SDK can transform ELF files when it packages them, so the staged and packaged digests are recorded separately. Both images contain the same stock manager, original client, and compiled startup order. The policy revisions differ in the typed client's connection rule. A separate monitor checks manager availability in both guests. [QNX pipe manager](https://www.qnx.com/developers/docs/8.0/com.qnx.doc.neutrino.utilities/topic/p/pipe.html) · [QNX pipe() reference](https://www.qnx.com/developers/docs/8.0/com.qnx.doc.neutrino.lib_ref/topic/p/pipe.html)

| Check | Stale image | Approved image |
| --- | --- | --- |
| Host release decision | Policy `mismatch`, order `verified`, exit 1 | Policy `matched`, order `verified`, exit 0 |
| Monitor before the manager starts | `pipe()` fails with `ENOSYS` / 89 | `pipe()` fails with `ENOSYS` / 89 |
| Monitor after the manager starts | Writes and reads 14 identical bytes | Writes and reads 14 identical bytes |
| Typed application client | `pipe()` fails with `EPERM` / 1 | Writes and reads 14 identical bytes |

The monitor establishes that both checked candidates run an available stock manager. The changed result belongs to the client under the loaded policy.

## Independently authored timer resource manager

The second scenario builds the unchanged Apache-2.0 `src/ticks.c` from the DesignMaster Solutions QNX resource-manager codelab. Download only the pinned source to a scratch directory. BootPolicy Lens provides the image recipe, two test policies, and a small independent read client. [Pinned upstream source and license](https://github.com/DesignMaster-Solutions/qnx8-resmgr-codelab/tree/d13f0fbda9b689feb86777bce689052d914d5eaf)

```bat
set "TICKS_SOURCE=%TEMP%\bootpolicy-ticks-d13f0fb.c"
curl.exe --fail --location --output "%TICKS_SOURCE%" https://raw.githubusercontent.com/DesignMaster-Solutions/qnx8-resmgr-codelab/d13f0fbda9b689feb86777bce689052d914d5eaf/src/ticks.c
python -m evaluation.application_lab --scenario ticks --ticks-source "%TICKS_SOURCE%" --qemu-windows-exe "%QEMU_EXE%"
```

The runner checks SHA-256 `f8b22e50d8baef1ffb5fc8bd28a8ec3ee143417b1c2c95eacd75363b86ece8c2` before compiling the external file. The application and read-client bytes extracted from the two resulting IFS files must match. The stale test policy grants the synthetic path `/dev/ticks-retired`. The approved policy grants the actual `/dev/ticks` path.

| Check | Stale image | Approved image |
| --- | --- | --- |
| Host release decision | Policy `mismatch`, order `verified`, exit 1 | Policy `matched`, order `verified`, exit 0 |
| Third-party resource manager | `resmgr_attach` reports permission denied | Registers its normal device endpoint |
| Independent read client | Opening `/dev/ticks` fails | Reads two increasing counter values |

The two observations demonstrate progress from the independent native application under emulation. The exercise includes no real-time deadline measurement.

## Read the evidence

Each output directory contains a `summary.json` with host and guest decisions and serial-log SHA-256 values, both release manifests and reports, the QNX SDK commands, and the serial logs. The native or WSL emulator reopens the built disk, and the extracted EFI must match the image verified on the host. The lab exits 0 only after both expected host decisions and both expected application outcomes are observed. Pass `--output` to specify a new directory and `--boot-timeout` to change the per-guest limit.

For WSL use the same commands without `--qemu-windows-exe`. The `--wsl-distro` and `--qemu-root` options work as in the primary lab.

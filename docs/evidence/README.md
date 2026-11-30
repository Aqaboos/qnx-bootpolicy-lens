# Recorded QNX 8.0 evidence

[Download and open the standalone evidence page](preview.html) to compare the results and expand the actual serial transcripts. The page works locally in a browser.

From the source checkout, use Python 3.10+ to verify the serial log digests, reparse the observed QNX decisions and rerun the boot comparison on the retained records.

```text
python -m evaluation.replay
python -m evaluation.replay --html reports/qnx-boot-evidence.html
```

These records come from the clean source archive at `70091c8c000e5cc39bcf6e1d82f66f0eb66ef7fc`. Its SHA-256 is `32a002c444069008c8301983c1a11bf33fb2a11658436c0a3dbdca6bdce77438`. The builds used Windows QNX SDP 8.0, and these seven recorded guest boots used Windows QEMU 11.1.0 with WSL absent from the test process's PATH. The x86-64 WSL route also passed separately on the same source revision. Open the [codelab](../codelab.md) to rebuild the images and boot new guests.

| Control | Observed result | Records |
| --- | --- | --- |
| Policy packaging, x86-64 UEFI | Stale permits the retired path and denies the current path with errno 13. Approved reverses both decisions. Each EFI matches the exact file read from its boot disk. | [Stale x86-64](x86_64-stale.txt) · [Approved x86-64](x86_64-expected.txt) |
| Policy packaging, ARM64 | The same opposite decisions on the raw AArch64 IFS using the official QNX Virt startup package. | [Stale ARM64](aarch64le-stale.txt) · [Approved ARM64](aarch64le-expected.txt) |
| Typed startup order | With the approved policy already packaged, the same command reports `Not supported` before the push and attaches the current path afterward. | [Startup-order guest](x86_64-early.txt) |
| Two policies with the same immutable ID | Both guests report `800006a5`. The stale file digest differs and fails verification. The approved digest matches and passes. | [Stale measurement](receipt-stale.txt) · [Approved measurement](receipt-expected.txt) · [Release approval](receipt-approval.json) |

[Run metadata](runs.json) records each transcript's SHA-256, observed decisions and applicable artifact digests. The retained release approval uses portable lab filenames. Live logs and generated images are available in the corresponding local replay output. The missing-policy case is a host control.

For two additional applications, [compare the four x86-64 transcripts and release decisions](applications/README.md). The two stale releases were rejected before boot. The stock pipe manager and the unchanged upstream timer were used to observe what the policy changed after boot.

On this machine, after prerequisites were ready, the complete native suite took 238.51 seconds. This included 33.72 seconds for the Windows host checks, 81.64 for the x86-64 runtime lab, 31.73 for the extra startup-order guest, 47.28 for the ARM64 lab and 44.02 for the same-ID lab. These are separate stages within one measured suite. The time excludes installing and licensing the QNX SDK, obtaining the startup package, and obtaining QEMU.

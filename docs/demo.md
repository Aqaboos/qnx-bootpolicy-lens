# BootPolicy Lens demo · 2 minutes 6 seconds

The demo follows two valid QNX policies from source to the built image and then to their observed permissions in QEMU. It uses recorded Windows SDK and CLI output, local HTML reports, output from the [one-command codelab](codelab.md#run-the-full-lab-in-one-command), and the actual guest serial results. The closing card pins the tested revision. English captions accompany the AI-generated narration.

| Time | What the demo shows |
| --- | --- |
| 0:00–0:14 | Both policy revisions compile. The stale revision allows the retired device path and the approved revision allows the current path. |
| 0:14–0:27 | QNX SDP 8.0 builds both x86-64 UEFI images with the same startup code and native probe. |
| 0:27–0:53 | `--image` compares the approved policy with the file packaged at `/proc/boot/secpol.bin`. The stale image returns `mismatch` and exit `1`. The rebuilt image returns `matched` and exit `0`. |
| 0:53–1:03 | Each EFI file read from the FAT disk matches the one BootPolicy Lens checked on Windows. |
| 1:03–1:21 | Both QNX 8.0 guests activate their packaged policy. The same native probe observes opposite attachment decisions for the current and retired paths. |
| 1:21–1:49 | The separate source-review example shows a startup-order finding and traces a service type to its path grants. The HTML image report displays both compared digests. |
| 1:49–2:06 | The codelab command, host exits, guest checks, and tested source revision show how to reproduce the evidence. |

The target results describe two device-path attachments in the emulated lab. [Target setup and raw output excerpts](target-validation.md).

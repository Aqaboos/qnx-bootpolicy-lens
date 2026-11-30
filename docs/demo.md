# BootPolicy Lens demo · 2 minutes 42 seconds

Capture the Windows CLI, its local HTML report, and the actual QEMU serial output. Build from the candidate checkout using the [codelab](codelab.md) and [target validation](target-validation.md). Put the full tested revision on the closing card. Use a large terminal font and English captions.

| Time | Show | Narration |
| --- | --- | --- |
| 0:00–0:17 | Display the old and current attachment paths in the two policy files. | “The source review approved a new device path. In this lab, the older policy denies the new path.” |
| 0:17–0:46 | Run the source exercise in the codelab. Open the resulting HTML. Highlight the service before `secpolpush`, then its type and linked grant. | “BootPolicy Lens lets the release reviewer trace service startup and policy grants back to source.” |
| 0:46–1:16 | Show QNX SDP 8.0 compiling both revisions and `mkifs` building the stale UEFI IFS. Check that EFI with `--image`. Hold `mismatch`, the two digests, and exit `1`. | “Both policy revisions compile. The SDK extracts the exact packaged policy, and BootPolicy Lens compares it with a fresh build of the approved source.” |
| 1:16–1:48 | Package the approved policy in the same UEFI build and rerun the check. Show `matched` and exit `0`. | “I changed which policy the build packaged. The new IFS contains the same policy bytes that the approved source produces.” |
| 1:48–2:18 | Show matching digests for a checked EFI and its copy read back from the FAT disk. Then show the two QNX 8.0 QEMU serial captures and their policy IDs and attachment outcomes. | “QEMU boots the EFI files that the host checked. The stale policy denies the current path and allows the retired one. The rebuilt policy allows the current path and denies the retired one.” |
| 2:18–2:42 | Show the codelab, full commit, `--image` command, and recorded test count. | “The tutorial starts from a clean Windows install and builds a stale, fixed, and missing-policy image. Follow the target exercise to reproduce the two decisions in QEMU.” |

Use the [target exercise](target-validation.md) for the video’s before and after IFS files so the host check and guest output concern the same bytes. Keep the short Multiboot codelab and the UEFI target exercise labeled on screen. Check public, signed-out playback before updating the submitted video URL.

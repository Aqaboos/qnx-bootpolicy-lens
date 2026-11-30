# Official QNX 8.0 BSP evaluation

Run `python -m evaluation.official_bsp` from the BootPolicy Lens source root. This check uses the same scanner and text renderer as the CLI. It fetches the pinned upstream source files from GitHub, verifies their SHA-256 digests, and checks the findings and source-line timelines. It was run on Windows with Python 3.13.15 on 29 November 2026.

| QNX SDP 8.0 input | Recognized startup events | Findings emitted | Examples checked |
| --- | ---: | ---: | --- |
| Official Raspberry Pi 4 buildfile | 11 | 0 | `pipe` at line 23, `mqueue` at 31, and `io-sock` at 109 |
| Official Raspberry Pi 5 buildfile | 6 | 0 | `pipe` at line 23, `mqueue` at 31, and the Pi 5 UART service at 55 |
| Edited Raspberry Pi 4 late control | 12 | 1 | A policy push inserted at line 33 follows `pipe` at line 23 |
| Edited Raspberry Pi 4 early control | 12 | 0 | The same policy push at line 23 precedes `pipe` at line 24 |
| Edited Raspberry Pi 4 startup type control | 12 | 0 | `on -T random_t random` at line 33 cites a declaration at line 2 and a scoped attachment rule at line 3 of the original test policy |

The upstream inputs are Apache-2.0 licensed. The evaluator downloads them at test time. [Raspberry Pi 4 buildfile](https://github.com/qnx/bsp_raspberrypi-bcm2711-rpi4/blob/0e193945ce81c39845ebaec915d6b538bc5a8461/images/rpi4.build), [Pi 4 license](https://github.com/qnx/bsp_raspberrypi-bcm2711-rpi4/blob/0e193945ce81c39845ebaec915d6b538bc5a8461/LICENSE), [Raspberry Pi 5 buildfile](https://github.com/qnx/bsp_raspberrypi-bcm2712-rpi5/blob/573dda1a1ca387551e5413eeb84db5a4721e5ce3/images/rpi5.build), [Pi 5 license](https://github.com/qnx/bsp_raspberrypi-bcm2712-rpi5/blob/573dda1a1ca387551e5413eeb84db5a4721e5ce3/LICENSE).

Neither unmodified buildfile showed a recognized policy push or yielded a finding. The timeline covers commands recognized by the scanner, including the `mqueue` resource manager in both BSPs. The inputs provide no basis for estimating false positives or false negatives on deployed security policies. [QNX `mqueue` reference](https://qnx.com/developers/docs/8.0/com.qnx.doc.neutrino.utilities/topic/m/mqueue.html).

The late control adds one `secpolpush /proc/boot/secpol.bin` line to the host-side text. The analyzer emits one high `QNX-BOOT-PUSH-AFTER-SERVICE` finding with both source locations. The early control puts the same line before the first recognized service and clears the finding. Both controls exercise text analysis of the startup sequence. [QNX `secpolpush` reference](https://qnx.com/developers/docs/8.0/com.qnx.doc.neutrino.utilities/topic/s/secpolpush.html).

The startup type control adds the early push and edits the existing `random` command to specify `random_t`. The evaluator supplies a separate original three-line test policy and checks the exact source lines for its type declaration and `allow_attach random_t /dev/random;` rule. The edit and policy excerpt exist only in the evaluation. [QNX 8.0 startup type and path rule examples](https://qnx.com/developers/docs/8.0/com.qnx.doc.security.system/topic/manual/secpol_language.html).

## Licensed policy check

The pinned BSP checks cover source text. A separate [licensed Windows SDK run](../docs/sdk-validation.md) compiled the repository’s original `examples/secure.policy` and checked it through BootPolicy Lens. Image creation, target boot, and runtime enforcement remain unverified.

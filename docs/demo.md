# BootPolicy Lens 0.3 demo · 1 minute 57 seconds

The review cut uses recorded commands, an actual codelab report, and excerpts from seven QNX 8.0 guest transcripts. The closing card identifies the tested source revision. [Recorded evidence and exact replay](evidence/README.md).

| Time | What the demo shows |
| --- | --- |
| 0:00–0:14 | Two QNX guests report the same immutable policy ID and make opposite decisions about the current device path. |
| 0:14–0:32 | The native observer's policy file hashes and `verify-boot` exits distinguish the stale and approved policies. |
| 0:32–0:52 | One release manifest rejects early x86-64 startup and stale ARM64 packaging. The corrected candidates pass with the same approval pins. |
| 0:52–1:08 | An x86-64 guest refuses the typed service before policy activation and attaches the same path after the push. |
| 1:08–1:24 | Actual x86-64 and ARM64 permission decisions on native Windows QEMU. |
| 1:24–1:43 | One-command codelab, Windows host-only option, and offline verification of the captured records. |
| 1:43–1:57 | Source and codelab links pinned to the tested revision. |

The [2:06 public baseline demo](https://youtu.be/8AkbEBG4CqQ) covers x86-64 policy packaging and replay at revision `7b95215`.

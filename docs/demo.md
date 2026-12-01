# BootPolicy Lens 0.3 demo

The [2:17 public submission demo](https://www.youtube.com/watch?v=5x9lzK7N_dQ) uses actual Windows CLI output, timed serial excerpts from fresh QNX 8.0 boots, and four application transcripts. The video identifies the source revisions used for the main guest suite, the application tests, and the release gate capture. [Recorded evidence and replay](evidence/README.md).

| Time | What the demo shows |
| --- | --- |
| 0:00–0:14 | Two QNX guests deliberately share one immutable policy ID and make opposite decisions about the current device path. |
| 0:14–0:32 | The guest's policy file hashes and `verify-boot` exits distinguish the stale and approved policies. |
| 0:32–0:52 | The Windows release command rejects early x86-64 startup and stale ARM64 packaging. The corrected images pass with the same approval pins. |
| 0:52–1:08 | An x86-64 guest refuses the typed service before the policy push and attaches the same path afterward. |
| 1:08–1:24 | Captured x86-64 and ARM64 serial output from fresh native Windows QEMU boots. |
| 1:24–1:33 | The stock QNX pipe manager works in both guests. The typed client exchanges 14 identical bytes only under the approved policy. |
| 1:33–1:44 | The unchanged third-party timer cannot attach under the stale test policy. The same client reads increasing values after the policy is corrected. |
| 1:44–2:03 | One-command codelab, Windows host-only option, and offline verification of the initial guest records. |
| 2:03–2:17 | Source, tutorial, and both commands to verify all eleven captured guest records. |

The [earlier 2:06 demo](https://youtu.be/8AkbEBG4CqQ) covers x86-64 policy packaging and replay at revision `7b95215`.

# Recorded QNX application results

The release gate rejected both stale images with exit 1 and accepted the corresponding approved images with exit 0. The compiled startup order passed in all four images. Within each pair, the application and client extracted from both images had identical hashes. Each QEMU disk contained the exact EFI inspected by the gate.

| Application | Stale image | Approved image |
| --- | --- | --- |
| Stock QNX pipe manager | A control client completed a 14-byte round trip after the stock manager came up. The typed client was denied with `EPERM` (1). [Serial log](pipe-stale.txt) | The same control passed. The typed client wrote and read the same 14 bytes. [Serial log](pipe-expected.txt) |
| Unchanged DesignMaster Solutions timer | QNX denied the service's attachment. Its client could not open `/dev/ticks` and reported `ENOENT` (2). [Serial log](ticks-stale.txt) | The client opened `/dev/ticks` and read two increasing values, 0 and 4 in this run. [Serial log](ticks-expected.txt) |

Python 3.10+ can recheck the recorded serial logs and their correspondence with the retained release and image metadata.

```text
python -m evaluation.application_replay
```

This command reads saved records. To inspect fresh EFI and disk bytes and make new QNX observations, follow the [application codelab](../../application-validation.md).

The four captured boots used QNX SDP 8.0 Stable Build 141 on Windows and native Windows QEMU 11.1.0 (v11.1.0-12130-ge470268ff4) with no guest network interface. The native pipe and timer scenarios took 40.45 and 40.40 seconds respectively after prerequisites were ready. Both scenarios were replayed successfully from the same archive using QEMU in WSL.

The source archive came from `91ea6863337a91eee2dc6ed9db44de0754b34ae4` and had SHA-256 `19ac5b94f3414bc976e9e34b965021ab04812a0ecd2c80352144e9330f0d090b`. [Run metadata](runs.json) records the raw serial digests, QEMU disk and extracted EFI digests, and the separate staged and packaged executable digests. The staged inputs and packaged executable hashes can differ because the SDK transforms ELF files during packaging.

# Verification results · QNX SDP 8.0

On 30 November 2026, we built x86-64 Multiboot IFS images using an activated QNX SDP 8.0 Stable Build 141 on Windows. Both source policies compiled with `secpolcompile -o` and returned exit `0`. Each produced a 336-byte policy binary. `mkifs -nn` built all four variants below and returned exit `0` for each. The checker used `expected.policy` throughout.

| IFS input | Policy file packaged by `mkifs` | Static findings | `--image` status | Exit |
| --- | --- | ---: | --- | ---: |
| `stale.ifs` | Previous revision at `/proc/boot/secpol.bin` | 0 | `mismatch` | 1 |
| `fixed.ifs` | Current revision at `/proc/boot/secpol.bin` | 0 | `matched` | 0 |
| `missing.ifs` | No policy entry | 0 | `missing` | 1 |
| `misplaced.ifs` | Current revision at `/other/secpol.bin` | 0 | `missing` | 1 |

Run the commands in the [codelab](codelab.md) for the first three rows. From the same lab directory, append the misplaced path and run the fourth check.

```bat
copy /y boot.build misplaced.build
>>misplaced.build echo [uid=0 gid=0 perms=0444] /other/secpol.bin=./expected.bin
mkifs -nn misplaced.build misplaced.ifs
dumpifs misplaced.ifs
"%LENS%" --policy expected.policy --image misplaced.ifs
echo Misplaced check exit %ERRORLEVEL%
```

For the stale and fixed images, `dumpifs` listed `proc/boot/secpol.bin`. For the misplaced image, it listed `other/secpol.bin`. Extracting the exact default path from an image without it returned `0` and produced no file. BootPolicy Lens checks for the file after extraction.

| Artifact | SHA-256 on the tested SDK |
| --- | --- |
| Approved compiled policy | `c2c7de38126b8a980e713857dd9747f17e66afd260c0fab13ee9dfef32f87335` |
| Stale compiled policy | `cad14e51fba053d5cb2aa599a1fa3064c971c3d5b323ce728875556eba4bcc58` |
| `stale.ifs` | `0a2163640d1237e1745c610e6ed1b662bbb65ddb9d70a59dce6340c53331985d` |
| `fixed.ifs` | `37651568ae536bc0ddb8d420e8dd8bbfba5c6cefa595bd59aa384d93cdc98e35` |
| `missing.ifs` | `03ec3e2aa25af41a15b0a2f890c3b7da9bba35d4e793da395c3b6161554e37fa` |
| `misplaced.ifs` | `4a3e7901c581204d6d44f3d50c7d735b4032645dfd78c002fef1420efc91990c` |

The four IFS files were each 1,183,812 bytes. The host tool hashes the extracted policy file. Image and executable hashes here identify the local run. A different SDK build can produce different bytes.

| Windows executable | SHA-256 |
| --- | --- |
| `secpolcompile.exe` | `a4fd116353bfdbd33afccc752ad3f8c44ce1dc63b8cc609231c46ca70caddba1` |
| `mkifs.exe` | `19b3f821888b0bafc5497764ed16c624d71b290262405087b71b08e1559f78a5` |
| `dumpifs.exe` | `319c846f40f0320757a369557e5c052d18939da2d7463433d93e83a6b6f38d5c` |

Independent checks with the same SDK also matched regular policies in LZO- and UCL-compressed IFS images. A symlink-only entry and a custom-mount IFS with a bare `secpol.bin` archive entry both returned `missing`. Plain text passed as an IFS returned `execution_error` with exit `2`. These results describe image contents. See the [codelab scope](codelab.md#5-practice-a-release-gate) for deployment configurations that require a separate check.

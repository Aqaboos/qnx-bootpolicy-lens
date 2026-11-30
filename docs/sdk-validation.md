# QNX SDP 8.0 policy compiler validation

On 30 November 2026, we ran the official `secpolcompile` from licensed QNX SDP 8.0 Stable Build 141 on Windows against `examples/secure.policy`. The direct command exited with code `0`, wrote a 368-byte `secure.bin`, and emitted no output on either stream. BootPolicy Lens resolved the same compiler from `PATH` and returned exit code `0` with this result in its JSON report:

```json
{
  "tool": "secpolcompile",
  "status": "accepted",
  "message": "secpolcompile accepted the supplied policy text.",
  "returncode": 0
}
```

Two runs produced the same binary hash. The hashes below identify the inputs and result on the tested Windows SDK build.

| File | SHA-256 |
| --- | --- |
| `examples/secure.policy` | `e476056023eae8de6a5cded468765f5a75facc3cb8e83c761d25e3fb6cac03cf` |
| `secpolcompile.exe` | `a4fd116353bfdbd33afccc752ad3f8c44ce1dc63b8cc609231c46ca70caddba1` |
| `secure.bin` | `a45095efc5d4dcfc0d4b642b1216d83848cf7a7856e22f00ab103597c1faeb60` |

## Reproduce on Windows

Install and activate QNX SDP 8.0. Open Command Prompt in the BootPolicy Lens repository root and adjust the `qnxsdp-env.bat` path to your installation.

```bat
call "C:\path\to\qnx800\qnxsdp-env.bat"
where.exe secpolcompile.exe
if not exist reports mkdir reports
secpolcompile -o reports\secure.bin examples\secure.policy
echo Compiler exit code: %ERRORLEVEL%
python -m qnx_guard --policy examples\secure.policy --verify-policy --format json
echo Verifier exit code: %ERRORLEVEL%
```

The direct `-o` command creates a compiled policy. BootPolicy Lens calls the compiler without `-o`, which validates the supplied policy text. This check exercised licensed policy tooling on the Windows development host. Image creation, target boot, and policy enforcement remain unverified. [QNX SDP environment setup](https://www.qnx.com/developers/docs/8.0/com.qnx.doc.neutrino.prog/topic/devel_OS_version.html), [QNX compiler reference](https://www.qnx.com/developers/docs/8.0/com.qnx.doc.neutrino.utilities/topic/s/secpolcompile.html).

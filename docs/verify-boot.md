# Verify the policy a QNX guest reports at boot

The QNX policy ID is a 32-bit identifier. QNX SDP lets a release owner specify it at compilation. Two compiled policies can share that identifier and still define different permissions. Use both the file digest and the active ID when comparing captured boot evidence with an approved release. [QNX policy compiler](https://www.qnx.com/developers/docs/8.0/com.qnx.doc.neutrino.utilities/topic/s/secpolcompile.html) · [QNX active-policy API](https://www.qnx.com/developers/docs/8.0/com.qnx.doc.security.system/topic/secpol_get_policy_id.html)

## See the same-ID control on QNX 8.0

Run from a Windows SDK Command Prompt with the [x86-64 QEMU prerequisites](codelab.md#run-the-full-lab-in-one-command). This independent exercise builds two original policies with `secpolcompile -p 1701`, checks each built image, and boots both with networking disabled.

```bat
python -m evaluation.boot_receipt_lab
```

If using the extracted Ubuntu QEMU packages described in the codelab, supply `--qemu-root` with the absolute Linux path to the existing package tree. The runner creates an evidence directory and prints its location.

For [native Windows QEMU](windows-qemu-validation.md), pass `--qemu-windows-exe "C:\Path To QEMU\qemu-system-x86_64.exe"`. The SDK still builds the images on Windows. QEMU starts both guests directly without WSL.

Both guests report the active policy as `800006a5`. On QNX, the top bit marks it immutable. The native probe reads `/proc/boot/secpol.bin`, hashes the bytes with the SDP OpenSSL library, and obtains the active policy ID from `libsecpol`. The host compares the digest the guest reports with both the independently approved binary and the bytes extracted from the IFS by `dumpifs`. The QEMU serial log also records the typed resource manager's attachment decisions.

| Case | Immutable active ID | File matches independent approval | Current / retired path | Boot evidence check |
| --- | --- | --- | --- | --- |
| Stale policy | `800006a5` | No | Denied (errno 13) / allowed | Exit `1` |
| Approved policy | `800006a5` | Yes | Allowed / denied (errno 13) | Exit `0` |

Inspect the two result files and compare the file and ID checks independently. Why would using only the ID allow the stale release to pass? The lab records each raw transcript and the commands used to build and boot the images.

## Check a captured boot in a release workflow

1. Keep the approved compiled policy and its SHA-256 with the release approval. Set `expected_policy_id` on the target in the [release manifest](release-gate.md) using the independently approved immutable ID. Run the release gate and retain the passing JSON report.
2. Compile the original [native observer](../examples/ifs/boot-policy-receipt.c) for the target with QNX SDP. Invoke it after `secpolpush` during a controlled boot and capture the serial output. The program reports the fixed default policy path and the current policy ID through one `BOOT_POLICY_V1` record.
3. Compare the recording using the same approval:

```bat
bootpolicy-lens verify-boot approved-release.json --target "x86-64 UEFI" --serial serial.log --format json --out boot-result.json
```

Use exit `0` when both values match, `1` when the observed file digest or ID differs, and `2` when the evidence is missing, repeated, or inconclusive. Supply a trusted single-boot transcript and a passing release report. The comparison covers the policy file visible at the default path and the ID that `procnto` reports at the checkpoint. The lab separately establishes that QEMU booted the same checked EFI by extracting it from the disk and comparing the bytes.

For a release report without an ID pin, pass the eight-digit approved immutable ID with `--policy-id`. A report with a pin rejects a conflicting command-line ID.

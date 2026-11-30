# Gate a QNX 8.0 release in CI

Run this check after `mkifs` and before a job publishes its images. The release owner approves the compiled policy and records its SHA-256 in a version-controlled or otherwise protected manifest. The verifier reads the candidates using QNX SDP's `dumpifs`. It can run in a separate job with no compiler because it takes approved compiled policies as inputs.

## Create a release manifest

This example checks two outputs from one job. Replace the filenames and both example digests with your independently approved inputs. Target names are labels for the report.

```json
{
  "version": 1,
  "targets": [
    {
      "name": "x86-64 UEFI",
      "image": "build/x86/target.efi",
      "approved_policy": "approved/x86-secpol.bin",
      "approved_sha256": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
    },
    {
      "name": "AArch64 raw IFS",
      "image": "build/arm64/target.ifs",
      "approved_policy": "approved/arm64-secpol.bin",
      "approved_sha256": "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
    }
  ]
}
```

Relative paths start in the manifest directory. The entry expects a raw IFS or a QNX EFI file that `dumpifs` can read directly. Check a final disk image's link to the checked IFS separately, as demonstrated in the [x86-64 codelab](codelab.md).

The compiled order check is enabled by default. An entry with a different startup architecture can set `"check_startup": false` for a policy-byte check. Arrange a separate order check for those targets.

You can set `"expected_policy_id": "800006a5"` on a target when its release approval specifies an immutable ID. The host gate carries this pin into the report. Use it when you [verify a captured QNX boot](verify-boot.md).

## Run the gate

From a Windows SDK Command Prompt where the installed `bootpolicy-lens` and native `dumpifs` are available:

```bat
bootpolicy-lens release release-manifest.json --format json --out reports/release.json
```

Use the process exit code as the release decision and retain the JSON as a build artifact. The text format is useful for interactive diagnosis. The command checks each target's approved policy reference against the manifest pin, compares the embedded policy with that reference, and checks the compiled startup sequence when requested.

| Exit | Meaning | Next step |
| --- | --- | --- |
| `0` | Every requested check passed | Retain the report with the inspected release artifacts. |
| `1` | An approved reference differs from its pin, the embedded policy differs or is missing, or a typed launch is too early | Fix the artifact or the build and rerun the gate. |
| `2` | Validation could not complete, for example because an artifact is unavailable or the compiled order is inconclusive | Restore the prerequisites or review the unsupported startup sequence before releasing. |

The gate checks all listed targets even when one fails. An incomplete check takes precedence in the process exit status. Each target's result remains available in the report. Verify stable, trusted artifact files in an isolated build directory. Use the recorded image digests to identify the exact candidates, and keep release-approval permissions separate from packaging job permissions.

For a hands-on release exercise, build the [x86-64](codelab.md) and optional [AArch64](arm64-validation.md) examples. Put their approved and stale outputs into the same manifest, then replace the stale image with the rebuilt candidate and observe the overall exit code. Each lab includes a separate QEMU check for policy activation and the resource-manager decisions.

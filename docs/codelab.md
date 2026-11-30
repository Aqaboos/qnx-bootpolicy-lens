# Codelab: review a QNX OS 8.0 startup policy before deployment

- **Time:** about 20 minutes
- **Host:** Windows, Linux, or macOS with Python 3.10+
- **QNX target:** an OS 8.0 image assembled from `mkqnximage` / `mkifs` inputs

You will inspect a small image-startup excerpt and security policy, follow the order in which policy enforcement begins, and remove several documented deployment risks. This exercise uses original text fixtures and needs no QNX license. It does **not** boot an image; the final section explains how to repeat the review with a licensed SDP build.

## 1. Run the baseline review

From the repository root:

```powershell
python -m qnx_guard --buildfile examples/review.build --policy examples/review.policy --mkqnximage-cmd 'mkqnximage --secpol=open --policy=review.policy' --fail-on none
```

Find **Startup commands in source order** after the finding list. In the supplied excerpt, a typed long-lived service starts before `secpolpush`, then the script starts `secpolgenerate -u`. The tool reports the exact source lines it observed.

QNX documents that [`secpolpush` applies the compiled policy](https://qnx.com/developers/docs/8.0/com.qnx.doc.security.system/topic/manual/using_security_policies.html), while [`secpolgenerate -u` is for unrestricted generation](https://qnx.com/developers/docs/8.0/com.qnx.doc.neutrino.utilities/topic/s/secpolgenerate.html). `mkqnximage --secpol=open` is a policy-generation mode whose processes are unconstrained by default; production images should use [`--secpol=secure`](https://qnx.com/developers/docs/8.0/com.qnx.doc.security.system/topic/manual/mkqnximage_secpol.html) with a reviewed policy.

## 2. Repair the startup order

Copy `examples/review.build` to a scratch file. Put `secpolpush /proc/boot/secpol.bin` before the long-lived service. Remove `secpolgenerate -u` from the deployment startup. If the system needs monitoring, QNX describes starting `secpolgenerate` **after** the push, without `-u` or `-t`, with its own security type and policy rules.

Replace `on -T default random` with a dedicated type such as `on -T random_t -u 21:21 random`. Remove `-ad` unless disabling address-space layout randomization is a documented requirement. QNX [advises against using `default` as a process type](https://qnx.com/developers/docs/8.0/com.qnx.doc.security.system/topic/manual/secpol_language.html) and defines [`on -ad` as disabling ASLR](https://qnx.com/developers/docs/8.0/com.qnx.doc.neutrino.utilities/topic/o/on.html).

Compare your scratch file with `examples/secure.build`. Both files are excerpts, not complete `mkifs` buildfiles.

## 3. Tighten the text policy

Copy `examples/review.policy` to another scratch file. Remove `allow_attach logger_t /...;` and grant only the path the service actually needs. Remove `allow_link logger_t /usr/lib/ldqnx-64.so.2;` unless changing the dynamic-linker link is a deliberate, reviewed requirement. QNX's [policy language guide](https://qnx.com/developers/docs/8.0/com.qnx.doc.security.system/topic/manual/secpol_language.html) explains both grants: `/...` covers paths beneath the root, and its linker example permits replacement of the dynamic linker target.

Give each long-lived service a dedicated type. This is a design exercise: BootPolicy Lens cannot decide the correct capabilities for your system. Compare the shape of your result with `examples/secure.policy`.

In the baseline report, find **Startup policy bindings in supplied text**. The `slogger2` command at line 4 of `review.build` names `logger_t`. Follow it to the declaration at line 3 of `review.policy` and the two path rules at lines 4 and 5. This tells you which visible startup command names the type whose broad rules you are reviewing.

## 4. Generate an inspectable report

```powershell
python -m qnx_guard --buildfile examples/secure.build --policy examples/secure.policy --mkqnximage-cmd 'mkqnximage --secpol=secure --policy=secure.policy' --format html --out reports/secure.html --fail-on none
python -m qnx_guard --buildfile examples/secure.build --policy examples/secure.policy --format sarif --out reports/secure.sarif --fail-on none
```

Open `reports/secure.html` in your browser. The HTML, text, JSON, and SARIF formats share source lines and rule IDs. A quiet report means **no rule matched the supplied text**, not that a deployed QNX system is secure.

## 5. Check official QNX BSP startup sources

From the repository root, run the pinned-source evaluation:

```powershell
python -m evaluation.official_bsp
```

It downloads pinned public QNX SDP 8.0 Raspberry Pi 4 and Pi 5 buildfiles, checks their SHA-256 values, then runs the same scanner and text renderer as the CLI. The unmodified inputs yield 11 and 6 recognized startup events and **zero findings**. Inspect the source-linked `pipe`, `mqueue`, and device-service lines in the output. [Pinned inputs and licenses](../evaluation/OFFICIAL_BSP.md).

Compare the first two **edited text controls**. The scanner reports `QNX-BOOT-PUSH-AFTER-SERVICE` with both source lines when the inserted policy push comes after `pipe`. When the same push is placed before `pipe`, the warning clears. The third control edits the Pi 4 `random` launch to use `random_t`. Follow its source line to the test policy's declaration and `/dev/random` rule. The edits and test policy exist only in the local evaluation. [Evaluation details](../evaluation/OFFICIAL_BSP.md).

## 6. Apply it to a real QNX image project

With an installed, licensed QNX SDP 8.0, `mkqnximage` writes generated buildfiles under its `output/build` directory. Review the effective build command and pass the generated `ifs.build` plus the corresponding source text policy to BootPolicy Lens. Its output identifies lines for human review. Then run QNX's authoritative [`secpolcompile`](https://qnx.com/developers/docs/8.0/com.qnx.doc.neutrino.utilities/topic/s/secpolcompile.html), [`mkifs`](https://qnx.com/developers/docs/8.0/com.qnx.doc.neutrino.utilities/topic/m/mkifs.html), and [`dumpifs`](https://qnx.com/developers/docs/8.0/com.qnx.doc.neutrino.utilities/topic/d/dumpifs.html) as appropriate. Inspect the running target before claiming enforcement.

For the policy check, add `--verify-policy` to a BootPolicy Lens command with at least one `--policy` file. If `secpolcompile` is outside `PATH`, supply its executable with `--secpolcompile-exe`. The tool passes the policy paths to the compiler in the order given for a syntax check. See the [licensed SDK validation](sdk-validation.md) to reproduce the included example on Windows. Image creation and runtime enforcement require separate checks.

Buildfile includes, external scripts, saved `mkqnximage` settings, and dynamic control flow may change the effective boot. Treat unresolved inputs as a prompt for manual verification. QNX also documents a special case: a policy containing only `mount_point` rules can be compiled without `secpolpush`.

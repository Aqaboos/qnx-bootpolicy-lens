# Official QNX 8.0 documentation replay

Run `python -m evaluation.official_docs` from the repository root with internet access. The evaluator fetches public QNX documentation into memory and decodes the HTML as UTF-8. It collects each zero-indexed `<pre>` block with Python's HTML parser, removes surrounding line feeds, and checks the SHA-256 of the resulting UTF-8 text before using it. The evaluator stores no documentation excerpts. A digest mismatch stops the run.

| Official page | Block index | SHA-256 |
| --- | ---: | --- |
| [Booting the system for the first time](https://www.qnx.com/developers/docs/8.0/com.qnx.doc.security.system/topic/manual/boot_system.html) | 0 | `20880caf9cfe1801fb79c4202252cf7191670b5ce77129bc5fca452fdb1c6993` |
| [Booting securely](https://www.qnx.com/developers/docs/8.0/com.qnx.doc.security.system/topic/manual/boot_securely.html) | 0 | `1cc2380ff3cc30190912fb1c0678e8b685f88e2d8cf2796e6f628fd3c8b6d61d` |
| [Security policy language](https://www.qnx.com/developers/docs/8.0/com.qnx.doc.security.system/topic/manual/secpol_language.html) | 41 | `7274925a65af29f9908f7a876f93cfdd9ae59a81e973c8d008dbfb8974a458f2` |
| [Security policy language](https://www.qnx.com/developers/docs/8.0/com.qnx.doc.security.system/topic/manual/secpol_language.html) | 43 | `9d904e8ff1794618a9cf3420c1eadc1c2ddf26dbb4f0ec102be38273fcf7655c` |

The evaluator places each standalone startup excerpt inside an author-composed `mkifs` script wrapper. Reported startup lines refer to that wrapper. The policy binding case also inserts the policy push prescribed by the step immediately before the launch example in the QNX guide.

- The first-boot example intentionally permits unrestricted policy generation. The host analyzer recognizes the generator at line 2 and the push at line 5, and emits one high `QNX-BOOT-GENERATOR-IN-DEPLOYMENT` finding in the production profile. The development profile preserves the timeline and emits zero findings.
- The secure-boot example disables generation while retaining the policy push at line 5. Both profiles emit zero findings.
- The policy-language example emits zero findings and links the typed launch at startup line 3 to the declaration at policy line 2 and the attachment rule at policy line 6.

These are intentional vendor tutorial examples. The replay validates static analysis of the supplied text. It establishes no vendor defect and does not compile a policy, build an image, or verify behavior on a running target.

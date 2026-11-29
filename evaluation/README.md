# Synthetic rule evaluation

Run from the repository root:

```powershell
python -m evaluation.run
python -m evaluation.run --strict
python -m unittest discover -s tests -v
```

`cases.py` contains original, short, human-labeled source excerpts. These are
not QNX build artifacts or samples from deployed systems. Labels concern only
what is visible in each excerpt. The default profile is production; one case
checks the development profile. For each scored case, the evaluator compares
rule ID counts. True positives and false negatives count labeled rule
occurrences; false positives count unmatched emitted rules. Recall is
`TP / (TP + FN)`. A rule absent from all positive cases has no recall estimate.
No true-negative or real-world precision claim is made. Exact source lines,
explanations, and runtime behavior require separate review.

Cases with `scored=False` are printed as uncertainty probes and excluded from
all counts. This includes an unknown daemon lifetime and an optional external
script whose presence and contents are unknown. Include files and external
scripts can change effective order; the scanner does not resolve them.

The labels use these QNX OS 8.0 references:

- [mkifs buildfile attributes, inline files, script merging, includes, and optional files](https://qnx.com/developers/docs/8.0/com.qnx.doc.neutrino.utilities/topic/m/mkifs.html)
- [mkqnximage security modes and required secure policy](https://qnx.com/developers/docs/8.0/com.qnx.doc.security.system/topic/manual/mkqnximage_secpol.html)
- [Security policy language](https://qnx.com/developers/docs/8.0/com.qnx.doc.security.system/topic/manual/secpol_language.html)
- [Using security policy types](https://qnx.com/developers/docs/8.0/com.qnx.doc.security.system/topic/manual/using_security_policy_types.html)
- [secpolgenerate options](https://qnx.com/developers/docs/8.0/com.qnx.doc.neutrino.utilities/topic/s/secpolgenerate.html)
- [on options](https://qnx.com/developers/docs/8.0/com.qnx.doc.neutrino.utilities/topic/o/on.html)

The broad `allow_link` glob cases are labeled because the QNX policy language
states that `*` and `...` match paths under their locations, which includes
`/usr/lib/ldqnx-64.so.2` in those excerpts. The any-file-type prefix syntax
is kept as an unscored probe: the guide describes `*` without a colon but
doesn't show a complete example, and this corpus has not been checked by
QNX `secpolcompile`. Its emitted rule is visible in the evaluator output.

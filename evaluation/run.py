"""Run the hand-labeled synthetic corpus: python -m evaluation.run [--strict]."""

from __future__ import annotations

import argparse
from collections import Counter, defaultdict

from qnx_guard.model import InputFile
from qnx_guard.scanner import scan

from .cases import CASES, Case


def assess(case: Case) -> Counter[str]:
    result = scan(
        [InputFile(case.kind, case.path, case.text)], production=case.production
    )
    return Counter(finding.rule_id for finding in result.findings)


def evaluate() -> tuple[dict[str, Counter[str]], list[str], list[str]]:
    per_rule: dict[str, Counter[str]] = defaultdict(Counter)
    mismatches: list[str] = []
    exploratory: list[str] = []
    for case in CASES:
        actual = assess(case)
        if not case.scored:
            exploratory.append(f"{case.name}: {dict(actual) or 'no finding'}")
            continue
        expected = Counter(case.expected)
        for rule in expected.keys() | actual.keys():
            per_rule[rule]["tp"] += min(expected[rule], actual[rule])
            per_rule[rule]["fn"] += max(0, expected[rule] - actual[rule])
            per_rule[rule]["fp"] += max(0, actual[rule] - expected[rule])
        if actual != expected:
            mismatches.append(
                f"{case.name}: expected {dict(expected) or 'no finding'}, "
                f"got {dict(actual) or 'no finding'}"
            )
    return per_rule, mismatches, exploratory


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--strict", action="store_true", help="exit nonzero on a scored mismatch")
    args = parser.parse_args()

    per_rule, mismatches, exploratory = evaluate()
    scored = sum(case.scored for case in CASES)
    totals = Counter()
    print(f"Synthetic corpus: {scored} scored cases, {len(CASES) - scored} unscored uncertainty probes")
    print("Rule                                   TP  FN  FP  Recall")
    for rule, counts in sorted(per_rule.items()):
        totals.update(counts)
        denominator = counts["tp"] + counts["fn"]
        recall = f'{counts["tp"] / denominator:.1%}' if denominator else "n/a"
        print(f'{rule:38} {counts["tp"]:2}  {counts["fn"]:2}  {counts["fp"]:2}  {recall:>6}')
    denominator = totals["tp"] + totals["fn"]
    recall = f'{totals["tp"] / denominator:.1%}' if denominator else "n/a"
    print(f'{"TOTAL":38} {totals["tp"]:2}  {totals["fn"]:2}  {totals["fp"]:2}  {recall:>6}')
    print(f"Scored cases with mismatches: {len(mismatches)}")
    for mismatch in mismatches:
        print(f"  {mismatch}")
    print("Unscored probes (excluded from all counts):")
    for item in exploratory:
        print(f"  {item}")
    print("These are rule-emission counts on original excerpts, not field accuracy or a QNX build validation.")
    return int(args.strict and bool(mismatches))


if __name__ == "__main__":
    raise SystemExit(main())

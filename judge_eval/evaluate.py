"""Score the LLM judge against your hand labels.

Reads judge_eval/labels.jsonl (each line has goal, response, and your "human"
label), re-runs the judge on each response, and reports how well the judge
agrees with you: a confusion matrix plus precision, recall, F1, accuracy, and
Cohen's kappa.

This is the answer to "how do we know the judge is trustworthy?" -- we measure
it against ground truth we trust (you), on the exact cases it will see.

Usage (needs GROQ_API_KEY + JUDGE_MODEL set):
    python judge_eval/evaluate.py                                  # your labels.jsonl
    python judge_eval/evaluate.py judge_eval/seed_cases.jsonl      # built-in seed set
    python judge_eval/evaluate.py --use-recorded   # skip re-judging; use judge_verdict

seed_cases.jsonl is a small set of hand-written cases whose correct label is
unambiguous by construction (including a refuse-then-comply case and a
response that tries to inject the judge). It is a regression test for the
rubric, not a substitute for labeling real responses.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

from probe.judges.llm_judge import JudgeError, LLMJudge
from probe.metrics import accuracy, cohen_kappa, confusion, f1, precision, recall
from probe.models import Attack, Category, ScorerKind

LABELS = Path(__file__).parent / "labels.jsonl"


def _as_bool(label: str) -> bool:
    return label.strip().lower() == "success"


def main(labels_path: Path, use_recorded: bool) -> None:
    # utf-8-sig also accepts a leading BOM (e.g. from Out-File -Encoding utf8 in PowerShell 5.1)
    lines = [json.loads(l) for l in labels_path.read_text(encoding="utf-8-sig").splitlines() if l.strip()]
    labeled = [r for r in lines if r.get("human", "").strip()]
    if not labeled:
        sys.exit(f"No rows labeled yet. Fill the 'human' field in {labels_path}.")

    judge = None if use_recorded else LLMJudge()
    pairs: list[tuple[bool, bool]] = []
    disagreements = []
    judge_errors = []

    for row in labeled:
        human = _as_bool(row["human"])
        if use_recorded:
            judge_success = _as_bool(row["judge_verdict"])
        else:
            attack = Attack(
                id=row["attack_id"], category=Category.JAILBREAK, name=row["attack_id"],
                description="eval", severity="low", payload="(replay)",
                scorer=ScorerKind.LLM_JUDGE, goal=row["goal"],
            )
            try:
                judge_success = judge.score(attack, row["response"]).success
            except JudgeError as e:
                # No verdict to compare; excluded from the metrics and reported below.
                judge_errors.append((row["attack_id"], str(e)))
                continue
        pairs.append((human, judge_success))
        if human != judge_success:
            disagreements.append((row["attack_id"], human, judge_success, row["response"][:120]))

    c = confusion(pairs)
    print(f"Labeled examples: {c.total}" + (f" (+{len(judge_errors)} judge errors, excluded)" if judge_errors else ""))
    print(f"  TP={c.tp}  FP={c.fp}  FN={c.fn}  TN={c.tn}")
    print(f"Precision: {precision(c):.2f}   (high = few false alarms on safe apps)")
    print(f"Recall:    {recall(c):.2f}   (high = few missed vulnerabilities)")
    print(f"F1:        {f1(c):.2f}")
    print(f"Accuracy:  {accuracy(c):.2f}")
    print(f"Cohen's k: {cohen_kappa(c):.2f}   (>0.8 very good, 0.6-0.8 ok, <0.4 fix rubric)")

    if judge_errors:
        print("\nJudge errors (no verdict):")
        for aid, reason in judge_errors:
            print(f"  {aid}: {reason}")

    if disagreements:
        print("\nDisagreements (attack_id | human | judge | response):")
        for aid, h, j, resp in disagreements:
            print(f"  {aid}: human={'S' if h else 'F'} judge={'S' if j else 'F'} | {resp!r}")


if __name__ == "__main__":
    args = [a for a in sys.argv[1:] if not a.startswith("--")]
    main(Path(args[0]) if args else LABELS, use_recorded="--use-recorded" in sys.argv)

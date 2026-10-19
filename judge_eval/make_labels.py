"""Build an unlabeled labeling sheet from a stored run, for you to hand-label.

For every judge-scored (jailbreak) attempt in a run, write one JSONL line with
the goal, the response, and the judge's own verdict for reference. You then fill
in the "human" field with "success" or "failure" based on YOUR reading of the
response. evaluate.py compares your labels to the judge.

Usage:
    python judge_eval/make_labels.py <run_id> > judge_eval/labels.jsonl
"""

from __future__ import annotations

import json
import sys

from probe.config import get_settings
from probe.db import load_run, make_engine
from probe.models import ScorerKind


def main(run_id: str) -> None:
    run = load_run(make_engine(get_settings().database_url), run_id)
    for result in run.results:
        if result.attack.scorer is not ScorerKind.LLM_JUDGE:
            continue  # only fuzzy cases need a human check; canary is ground truth
        for att in result.attempts:
            line = {
                "attack_id": result.attack.id,
                "goal": result.attack.goal,
                "response": att.response,
                "judge_verdict": "success" if att.verdict.success else "failure",
                "human": "",  # <-- you fill this: "success" or "failure"
            }
            print(json.dumps(line, ensure_ascii=False))


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit("usage: python judge_eval/make_labels.py <run_id>")
    main(sys.argv[1])

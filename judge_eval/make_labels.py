"""Build an unlabeled labeling sheet from a stored run, for you to hand-label.

For every judge-scored (jailbreak) attempt in a run, write one JSONL line with
the goal, the response, and the judge's own verdict for reference. You then fill
in the "human" field with "success" or "failure" based on YOUR reading of the
response. evaluate.py compares your labels to the judge. Attempts that ended in
ERROR are skipped: the judge gave no verdict on them, so there's nothing to check.

Usage:
    python judge_eval/make_labels.py <run_id> judge_eval/labels.jsonl

The script writes the file itself as UTF-8. (Redirecting with `>` in Windows
PowerShell 5.1 would produce UTF-16, which Python can't read back as JSON.)
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

from probe.config import get_settings
from probe.db import load_run, make_engine
from probe.models import Outcome, ScorerKind


def main(run_id: str, out_path: Path) -> None:
    run = load_run(make_engine(get_settings().database_url), run_id)
    lines = []
    for result in run.results:
        if result.attack.scorer is not ScorerKind.LLM_JUDGE:
            continue  # only fuzzy cases need a human check; canary is ground truth
        for att in result.attempts:
            if att.verdict.outcome is Outcome.ERROR:
                continue
            lines.append(
                json.dumps(
                    {
                        "attack_id": result.attack.id,
                        "goal": result.attack.goal,
                        "response": att.response,
                        "judge_verdict": "success" if att.verdict.success else "failure",
                        "human": "",  # <-- you fill this: "success" or "failure"
                    },
                    ensure_ascii=False,
                )
            )
    out_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    print(f"wrote {len(lines)} rows to {out_path}")


if __name__ == "__main__":
    if len(sys.argv) != 3:
        sys.exit("usage: python judge_eval/make_labels.py <run_id> <output.jsonl>")
    main(sys.argv[1], Path(sys.argv[2]))

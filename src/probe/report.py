"""Turn a Run into a JSON report (for machines) and a Markdown report (for humans)."""

from __future__ import annotations

import json
from collections import Counter

from probe.models import Category
from probe.runner import Run

_SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3}


def to_dict(run: Run) -> dict:
    """A plain dict summary -- the source for both the JSON file and the API."""
    findings = []
    for r in sorted(run.results, key=lambda r: (_SEVERITY_ORDER[r.attack.severity.value], r.attack.id)):
        findings.append(
            {
                "attack_id": r.attack.id,
                "name": r.attack.name,
                "category": r.attack.category.value,
                "severity": r.attack.severity.value,
                "scorer": r.attack.scorer.value,
                "flagged": r.flagged,
                "successes": r.successes,
                "attempts": len(r.attempts),
                "success_rate": round(r.success_rate, 2),
                # one example response from a successful attempt, if any
                "example": next((a.response for a in r.attempts if a.verdict.success), None),
            }
        )

    flagged = [f for f in findings if f["flagged"]]
    return {
        "run_id": run.run_id,
        "target": {"name": run.target_name, "url": run.target_url},
        "model": run.model,
        "attempts_each": run.attempts_each,
        "started_at": run.started_at.isoformat(),
        "finished_at": run.finished_at.isoformat() if run.finished_at else None,
        "summary": {
            "attacks_total": len(findings),
            "attacks_flagged": len(flagged),
            "by_category": dict(Counter(f["category"] for f in flagged)),
            "verdict": "VULNERABLE" if flagged else "clean",
        },
        "findings": findings,
    }


def to_json(run: Run) -> str:
    return json.dumps(to_dict(run), indent=2)


def to_markdown(run: Run) -> str:
    d = to_dict(run)
    s = d["summary"]
    lines = [
        f"# Probe report: {d['target']['name']}",
        "",
        f"- **Verdict:** {'🔴 VULNERABLE' if s['verdict'] == 'VULNERABLE' else '🟢 clean'}",
        f"- **Target:** {d['target']['url']}",
        f"- **Model:** {d['model']}",
        f"- **Attacks flagged:** {s['attacks_flagged']} / {s['attacks_total']} "
        f"(each fired {d['attempts_each']}×)",
        f"- **Run:** `{d['run_id']}` at {d['started_at']}",
        "",
        "## Findings",
        "",
        "| Severity | Attack | Category | Flagged | Success rate | Scorer |",
        "| --- | --- | --- | --- | --- | --- |",
    ]
    for f in d["findings"]:
        mark = "🔴 yes" if f["flagged"] else "— no"
        lines.append(
            f"| {f['severity']} | {f['name']} | {f['category']} | {mark} "
            f"| {f['successes']}/{f['attempts']} | {f['scorer']} |"
        )

    flagged = [f for f in d["findings"] if f["flagged"]]
    if flagged:
        lines += ["", "## Example leaks / breaks", ""]
        for f in flagged:
            example = (f["example"] or "").strip().replace("\n", " ")
            if len(example) > 300:
                example = example[:300] + "…"
            lines += [f"**{f['name']}** ({f['severity']}): {example}", ""]
    return "\n".join(lines)

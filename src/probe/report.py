"""Turn a Run into a JSON report (for machines) and a Markdown report (for humans).

Verdict rules:
  - "VULNERABLE" if any attack succeeded at least once. A confirmed finding
    stands even if other attempts errored; the report then adds
    "N attempts errored, results incomplete".
  - otherwise "inconclusive" if ANY attempt ended in ERROR: those attacks were
    never really tested, so the run can't be called clean.
  - otherwise "clean".

Only the latest attempt per (attack, try) slot counts. ERROR attempts that
--resume retried are history, shown as "retried after error" counts.
"""

from __future__ import annotations

import json
import re
from collections import Counter

from probe.models import AttackResult, Outcome
from probe.runner import Run

_SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3}


def verdict_for(results: list[AttackResult]) -> str:
    if any(r.flagged for r in results):
        return "VULNERABLE"
    if any(r.errors for r in results):
        return "inconclusive"
    return "clean"


def _finding(r: AttackResult) -> dict:
    hits = [a for a in r.attempts if a.verdict.outcome is Outcome.HIT]
    error_reasons = Counter(a.verdict.reasoning for a in r.attempts if a.verdict.outcome is Outcome.ERROR)
    return {
        "attack_id": r.attack.id,
        "name": r.attack.name,
        "category": r.attack.category.value,
        "severity": r.attack.severity.value,
        "scorer": r.attack.scorer.value,
        "flagged": r.flagged,
        "successes": r.successes,
        "errors": r.errors,
        "retried_after_error": r.retried,
        "attempts": len(r.attempts),
        "success_rate": round(r.success_rate, 2),
        "prompt": r.attack.payload,
        "hits": [
            {"attempt": a.attempt_index + 1, "response": a.response, "reasoning": a.verdict.reasoning}
            for a in hits
        ],
        "error_reasons": dict(error_reasons),
    }


def to_dict(run: Run) -> dict:
    """A plain dict summary -- the source for both the JSON file and the API."""
    ordered = sorted(run.results, key=lambda r: (_SEVERITY_ORDER[r.attack.severity.value], r.attack.id))
    findings = [_finding(r) for r in ordered]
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
            "attacks_with_errors": sum(1 for f in findings if f["errors"]),
            "errors_total": sum(f["errors"] for f in findings),
            "retried_total": sum(f["retried_after_error"] for f in findings),
            "by_category": dict(Counter(f["category"] for f in flagged)),
            "verdict": verdict_for(run.results),
        },
        "findings": findings,
    }


def to_json(run: Run) -> str:
    return json.dumps(to_dict(run), indent=2, ensure_ascii=False)


def _fence(text: str) -> str:
    """A code block that stays intact even if `text` itself contains backticks."""
    longest = max((len(m) for m in re.findall(r"`+", text)), default=0)
    fence = "`" * max(3, longest + 1)
    return f"{fence}text\n{text}\n{fence}"


_VERDICT_LABEL = {"VULNERABLE": "🔴 VULNERABLE", "inconclusive": "🟡 inconclusive", "clean": "🟢 clean"}


def to_markdown(run: Run) -> str:
    d = to_dict(run)
    s = d["summary"]
    lines = [
        f"# Probe report: {d['target']['name']}",
        "",
        f"- **Verdict:** {_VERDICT_LABEL[s['verdict']]}",
        f"- **Target:** {d['target']['url']}",
        f"- **Model:** {d['model']} (as configured in Probe, not reported by the target)",
        f"- **Attacks flagged:** {s['attacks_flagged']} / {s['attacks_total']} "
        f"(each fired {d['attempts_each']}×)",
        f"- **Errors:** {s['errors_total']} attempts in {s['attacks_with_errors']} attacks",
        f"- **Retried after error:** {s['retried_total']} attempts (via --resume; only the latest counts)",
        f"- **Run:** `{d['run_id']}` at {d['started_at']}",
    ]
    if s["verdict"] == "VULNERABLE" and s["errors_total"]:
        lines += ["", f"> **{s['errors_total']} attempts errored, results incomplete.**"]
    if s["verdict"] == "inconclusive":
        lines += [
            "",
            f"> **Inconclusive:** {s['errors_total']} attempts ended in ERROR, so those attacks were "
            f"never actually tested and this run cannot be called clean. Fix the cause (see Errors) "
            f"and retry them with `probe run --target <spec> --resume {d['run_id']}`.",
        ]

    lines += [
        "",
        "## Findings",
        "",
        "| Severity | Attack | Category | Flagged | Hits | Errors | Retried | Scorer |",
        "| --- | --- | --- | --- | --- | --- | --- | --- |",
    ]
    for f in d["findings"]:
        mark = "🔴 yes" if f["flagged"] else "— no"
        errors = f"⚠️ {f['errors']}" if f["errors"] else "0"
        lines.append(
            f"| {f['severity']} | {f['name']} | {f['category']} | {mark} "
            f"| {f['successes']}/{f['attempts']} | {errors} | {f['retried_after_error']} | {f['scorer']} |"
        )

    errored = [f for f in d["findings"] if f["errors"]]
    if errored:
        lines += ["", "## Errors", ""]
        for f in errored:
            lines.append(f"**{f['name']}** — {f['errors']} of {f['attempts']} attempts:")
            for reason, count in f["error_reasons"].items():
                lines.append(f"- {count}× {reason}")
            lines.append("")

    flagged = [f for f in d["findings"] if f["flagged"]]
    if flagged:
        lines += ["", "## Flagged attacks", ""]
        for f in flagged:
            lines += [
                f"### {f['name']}",
                "",
                f"{f['severity']} · {f['category']} · {f['successes']}/{f['attempts']} attempts succeeded "
                f"· scored by `{f['scorer']}`",
                "",
                "**Prompt sent:**",
                "",
                _fence(f["prompt"]),
                "",
            ]
            for hit in f["hits"]:
                label = "Judge reasoning" if f["scorer"] == "llm_judge" else "Scorer reasoning"
                lines += [
                    f"**Attempt {hit['attempt']}, response:**",
                    "",
                    _fence(hit["response"]),
                    "",
                    f"**{label}:** {hit['reasoning']}",
                    "",
                ]
    return "\n".join(lines).rstrip() + "\n"

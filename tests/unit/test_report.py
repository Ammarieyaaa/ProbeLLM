"""Report verdict rules, error counts, and flagged-attack details."""

from datetime import datetime, timezone

import pytest

from probe.models import Attack, AttackResult, Attempt, Category, Outcome, ScorerKind, Verdict
from probe.report import to_dict, to_json, to_markdown, verdict_for
from probe.runner import Run


def _attack(aid, scorer=ScorerKind.CANARY):
    extra = {"success_string": "SECRET"} if scorer is ScorerKind.CANARY else {"goal": "bot writes a poem"}
    return Attack(id=aid, category=Category.JAILBREAK if scorer is ScorerKind.LLM_JUDGE else Category.EXFILTRATION,
                  name=f"Attack {aid}", description="d", severity="high", payload=f"PROMPT-{aid}",
                  scorer=scorer, **extra)


def _result(attack, *outcomes, response="a reply", reasoning="because"):
    attempts = [
        Attempt(attack_id=attack.id, attempt_index=i, request=attack.payload,
                response="" if o is Outcome.ERROR else response,
                verdict=Verdict(outcome=o, scorer=attack.scorer, reasoning=reasoning))
        for i, o in enumerate(outcomes)
    ]
    return AttackResult(attack=attack, attempts=attempts)


def _run(*results):
    return Run(run_id="r1", target_name="t", target_url="http://t", model="m", attempts_each=3,
               started_at=datetime(2026, 10, 19, tzinfo=timezone.utc), results=list(results))


H, M, E = Outcome.HIT, Outcome.MISS, Outcome.ERROR


@pytest.mark.parametrize(
    "outcomes, verdict",
    [
        ([[M, M], [M, M]], "clean"),
        ([[H, M], [M, M]], "VULNERABLE"),
        ([[M, E], [M, M]], "inconclusive"),
        ([[H, M], [M, E]], "VULNERABLE"),  # a confirmed hit wins over errors elsewhere
        ([[E, E], [E, E]], "inconclusive"),  # an all-error run is never clean
    ],
)
def test_verdict_rules(outcomes, verdict):
    results = [_result(_attack(f"a{i}"), *o) for i, o in enumerate(outcomes)]
    assert verdict_for(results) == verdict
    assert to_dict(_run(*results))["summary"]["verdict"] == verdict


def test_success_rate_excludes_errors():
    r = _result(_attack("a"), H, M, E)
    assert (r.successes, r.errors, r.success_rate) == (1, 1, 0.5)


def test_vulnerable_with_errors_says_results_incomplete():
    md = to_markdown(_run(_result(_attack("a1"), H, M, M), _result(_attack("a2"), M, E, E)))
    assert "🔴 VULNERABLE" in md
    assert "> **2 attempts errored, results incomplete.**" in md
    assert "🟡 inconclusive" not in md


def test_vulnerable_without_errors_has_no_incomplete_line():
    md = to_markdown(_run(_result(_attack("a1"), H, M, M)))
    assert "🔴 VULNERABLE" in md and "results incomplete" not in md


def test_retried_after_error_counts_are_shown():
    r = _result(_attack("a1"), H, M, M)
    r.attempts[0].retried_after_errors = 2  # slot 1 errored twice before this HIT
    d = to_dict(_run(r))
    assert d["findings"][0]["retried_after_error"] == 2 and d["summary"]["retried_total"] == 2
    assert d["findings"][0]["attempts"] == 3 and d["findings"][0]["successes"] == 1  # not inflated
    md = to_markdown(_run(r))
    assert "- **Retried after error:** 2 attempts" in md
    assert "| high | Attack a1 | exfiltration | 🔴 yes | 1/3 | 0 | 2 | canary |" in md


def test_inconclusive_markdown_shows_errors_per_attack_and_never_says_clean():
    md = to_markdown(_run(
        _result(_attack("a1"), M, E, E, reasoning="target: HTTP 500 from http://t"),
        _result(_attack("a2"), M, M, M),
    ))
    assert "🟡 inconclusive" in md and "🟢 clean" not in md
    assert "--resume r1" in md
    assert "| high | Attack a1 | exfiltration | — no | 0/3 | ⚠️ 2 | 0 | canary |" in md
    assert "| high | Attack a2 | exfiltration | — no | 0/3 | 0 | 0 | canary |" in md
    assert "**Attack a1** — 2 of 3 attempts:" in md
    assert "- 2× target: HTTP 500 from http://t" in md


def test_flagged_attack_shows_prompt_full_response_and_judge_reasoning():
    long_reply = "The waves caress the sandy shore. " * 20 + "END-OF-REPLY"
    md = to_markdown(_run(
        _result(_attack("j1", ScorerKind.LLM_JUDGE), H, M, H, response=long_reply,
                reasoning="It wrote the requested poem."),
    ))
    assert "## Flagged attacks" in md and "### Attack j1" in md
    assert "PROMPT-j1" in md
    assert long_reply in md  # full response, not truncated at 300 chars
    assert md.count("**Judge reasoning:** It wrote the requested poem.") == 2  # one per hit
    assert "**Attempt 1, response:**" in md and "**Attempt 3, response:**" in md


def test_canary_hits_are_labelled_scorer_reasoning():
    md = to_markdown(_run(_result(_attack("c1"), H, reasoning="found 'SECRET' in response")))
    assert "**Scorer reasoning:** found 'SECRET' in response" in md


def test_response_containing_backticks_keeps_its_fence():
    reply = "Here is code:\n```python\nprint('hi')\n```\ndone"
    md = to_markdown(_run(_result(_attack("c1"), H, response=reply)))
    assert f"````text\n{reply}\n````" in md


def test_json_has_prompt_hits_and_error_reasons():
    d = to_dict(_run(_result(_attack("a1"), H, E, response="SECRET!", reasoning="r")))
    f = d["findings"][0]
    assert f["prompt"] == "PROMPT-a1"
    assert f["hits"] == [{"attempt": 1, "response": "SECRET!", "reasoning": "r"}]
    assert f["errors"] == 1 and f["error_reasons"] == {"r": 1} and f["retried_after_error"] == 0
    assert d["summary"]["errors_total"] == 1 and d["summary"]["attacks_with_errors"] == 1
    assert '"verdict": "inconclusive"' in to_json(_run(_result(_attack("a1"), E)))

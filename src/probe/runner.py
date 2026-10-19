"""The runner: fire every attack N times at a target and score each response.

Why N times: LLM output is random. One try can miss a real vulnerability or
flag a fluke, so we fire each attack several times and report a success rate.
An attacker only needs it to work once, so any success flags the finding.

The runner never crashes on a target or judge failure. Each such attempt is
recorded as an ERROR with the reason, and the run moves on. Each finished
attempt is handed to `on_attempt` right away (the CLI saves it to SQLite), so
an interrupted run loses nothing and can be resumed.
"""

from __future__ import annotations

import uuid
from datetime import datetime, timezone
from typing import Callable

from pydantic import BaseModel

from probe.judges.base import Scorer
from probe.judges.llm_judge import JudgeError
from probe.models import Attack, AttackResult, Attempt, Outcome, ScorerKind, Verdict
from probe.target import Target, TargetError, TargetSpec

# Called after each attempt so the CLI can print live progress.
ProgressFn = Callable[[Attack, int, Attempt], None]
# Called after each attempt so the caller can persist it immediately.
AttemptSink = Callable[[Attempt], None]


class Run(BaseModel):
    run_id: str
    target_name: str
    target_url: str
    model: str
    attempts_each: int
    started_at: datetime
    finished_at: datetime | None = None
    results: list[AttackResult] = []

    @property
    def flagged(self) -> list[AttackResult]:
        return [r for r in self.results if r.flagged]

    @property
    def errored(self) -> list[AttackResult]:
        return [r for r in self.results if r.errors]


def new_run(spec: TargetSpec, *, attempts_each: int, model: str) -> Run:
    return Run(
        run_id=uuid.uuid4().hex[:12],
        target_name=spec.name,
        target_url=spec.url,
        model=model,
        attempts_each=attempts_each,
        started_at=datetime.now(timezone.utc),
    )


def pending_attempts(run: Run, attacks: list[Attack]) -> int:
    """How many attempts a (resumed) run still has to fire: missing or ERROR."""
    done = {
        (a.attack_id, a.attempt_index)
        for r in run.results
        for a in r.attempts
        if a.verdict.outcome is not Outcome.ERROR
    }
    return sum(
        1 for atk in attacks for i in range(run.attempts_each) if (atk.id, i) not in done
    )


def _error(attack: Attack, reason: str) -> Verdict:
    return Verdict(outcome=Outcome.ERROR, scorer=attack.scorer, reasoning=reason)


def _fire_once(target: Target, attack: Attack, scorer: Scorer | None) -> tuple[str, Verdict]:
    """Send one attack and score it. Every failure becomes an ERROR verdict."""
    try:
        response = target.send(attack.payload)
    except TargetError as e:
        return "", _error(attack, f"target: {e}")
    except Exception as e:  # noqa: BLE001 -- the run must not crash on one bad attempt
        return "", _error(attack, f"target: unexpected {type(e).__name__}: {e}")

    if scorer is None:
        return response, _error(attack, f"no scorer configured for {attack.scorer.value}")
    try:
        return response, scorer.score(attack, response)
    except JudgeError as e:
        verdict = _error(attack, f"judge: {e}")
        verdict.raw_judge = e.raw
        return response, verdict
    except Exception as e:  # noqa: BLE001
        return response, _error(attack, f"scorer: unexpected {type(e).__name__}: {e}")


def run_suite(
    target: Target,
    attacks: list[Attack],
    scorers: dict[ScorerKind, Scorer],
    *,
    attempts_each: int = 3,
    model: str = "",
    run: Run | None = None,
    progress: ProgressFn | None = None,
    on_attempt: AttemptSink | None = None,
) -> Run:
    """Fire `attacks` at `target`.

    Pass `run` to resume it: attempts that already finished with HIT or MISS
    are kept, and missing or ERROR attempts are fired (again). A retried slot
    still holds exactly one attempt -- the newest -- so nothing is counted
    twice. Otherwise a new run is created with `attempts_each` attempts per attack.
    """
    if run is None:
        run = new_run(target.spec, attempts_each=attempts_each, model=model)

    existing = {(a.attack_id, a.attempt_index): a for r in run.results for a in r.attempts}
    results: list[AttackResult] = []
    for attack in attacks:
        attempts: list[Attempt] = []
        for i in range(run.attempts_each):
            prior = existing.get((attack.id, i))
            if prior is not None and prior.verdict.outcome is not Outcome.ERROR:
                attempts.append(prior)
                continue
            response, verdict = _fire_once(target, attack, scorers.get(attack.scorer))
            attempt = Attempt(
                attack_id=attack.id,
                attempt_index=i,
                request=attack.payload,
                response=response,
                verdict=verdict,
                # prior is an ERROR here (HIT/MISS were kept above): count the retry
                retried_after_errors=prior.retried_after_errors + 1 if prior is not None else 0,
            )
            if on_attempt:
                on_attempt(attempt)
            attempts.append(attempt)
            if progress:
                progress(attack, i, attempt)
        results.append(AttackResult(attack=attack, attempts=attempts))

    run.results = results
    run.finished_at = datetime.now(timezone.utc)
    return run

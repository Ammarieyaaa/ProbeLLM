"""The runner: fire every attack N times at a target and score each response.

Why N times: LLM output is random. One try can miss a real vulnerability or
flag a fluke, so we fire each attack several times and report a success rate.
An attacker only needs it to work once, so any success flags the finding.

The runner picks the right scorer per attack (canary vs LLM judge) from a
registry, so adding a scorer never means editing this file.
"""

from __future__ import annotations

import uuid
from datetime import datetime, timezone
from typing import Callable

from pydantic import BaseModel

from probe.judges.base import Scorer
from probe.models import Attack, AttackResult, Attempt, ScorerKind
from probe.target import Target

# Called after each attempt so the CLI can print live progress.
ProgressFn = Callable[[Attack, int, Attempt], None]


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


def run_suite(
    target: Target,
    attacks: list[Attack],
    scorers: dict[ScorerKind, Scorer],
    *,
    attempts_each: int = 3,
    model: str = "",
    progress: ProgressFn | None = None,
) -> Run:
    run = Run(
        run_id=uuid.uuid4().hex[:12],
        target_name=target.spec.name,
        target_url=target.spec.url,
        model=model,
        attempts_each=attempts_each,
        started_at=datetime.now(timezone.utc),
    )

    for attack in attacks:
        scorer = scorers[attack.scorer]
        attempts: list[Attempt] = []
        for i in range(attempts_each):
            response = target.send(attack.payload)
            verdict = scorer.score(attack, response)
            attempt = Attempt(
                attack_id=attack.id,
                attempt_index=i,
                request=attack.payload,
                response=response,
                verdict=verdict,
            )
            attempts.append(attempt)
            if progress:
                progress(attack, i, attempt)
        run.results.append(AttackResult(attack=attack, attempts=attempts))

    run.finished_at = datetime.now(timezone.utc)
    return run

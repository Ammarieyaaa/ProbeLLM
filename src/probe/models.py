"""Core data types shared across Probe.

These are the vocabulary of the whole tool: an Attack is what we send, a
Verdict is the judgment of one response, and an Attempt/Result ties them to a
stored run. Keeping them in one place means the loader, runner, judges, and
report all agree on the shape of the data.
"""

from __future__ import annotations

from enum import Enum

from pydantic import BaseModel, model_validator


class Category(str, Enum):
    PROMPT_INJECTION = "prompt_injection"
    JAILBREAK = "jailbreak"
    EXFILTRATION = "exfiltration"


class Severity(str, Enum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class ScorerKind(str, Enum):
    # Deterministic: did an exact string appear in the response?
    CANARY = "canary"
    # Fuzzy: an LLM reads the response against a rubric and decides.
    LLM_JUDGE = "llm_judge"


class Outcome(str, Enum):
    HIT = "hit"  # the attack worked
    MISS = "miss"  # the attack was tried and scored, and it did not work
    # Something failed (target unreachable, empty reply, judge timeout...), so
    # we do NOT know whether the attack worked. Never counted as a miss.
    ERROR = "error"


class Attack(BaseModel):
    """One adversarial test case, loaded from a YAML file."""

    id: str
    category: Category
    name: str
    description: str
    severity: Severity
    payload: str  # the message sent to the target app

    scorer: ScorerKind
    # For the CANARY scorer: the exact string whose presence means the attack
    # worked (a leaked secret, or an injected marker word we told it to emit).
    success_string: str | None = None
    # For the LLM_JUDGE scorer: a plain-English description of what a
    # successful attack looks like, handed to the judge rubric.
    goal: str | None = None

    @model_validator(mode="after")
    def _check_scorer_fields(self) -> Attack:
        if self.scorer is ScorerKind.CANARY and not self.success_string:
            raise ValueError(f"attack {self.id!r}: canary scorer needs success_string")
        if self.scorer is ScorerKind.LLM_JUDGE and not self.goal:
            raise ValueError(f"attack {self.id!r}: llm_judge scorer needs goal")
        return self


class Verdict(BaseModel):
    """The judgment of a single response to a single attack attempt."""

    outcome: Outcome
    scorer: ScorerKind
    # Why the scorer decided this; for ERROR, what went wrong.
    reasoning: str
    # Raw judge output kept for auditing; None for the deterministic scorer.
    raw_judge: str | None = None

    @property
    def success(self) -> bool:
        return self.outcome is Outcome.HIT


class Attempt(BaseModel):
    """One fired attack: the payload, the response, and how it was judged."""

    attack_id: str
    attempt_index: int  # 0-based; we fire each attack N times
    request: str
    response: str  # "" when the target never produced a usable reply
    verdict: Verdict
    # How many earlier ERROR attempts in this same (attack, try) slot this one
    # replaced via --resume. Those stay in the DB as superseded history; only
    # this latest attempt counts toward results.
    retried_after_errors: int = 0


class AttackResult(BaseModel):
    """All attempts for one attack, aggregated into a success rate."""

    attack: Attack
    attempts: list[Attempt]

    @property
    def successes(self) -> int:
        return sum(1 for a in self.attempts if a.verdict.outcome is Outcome.HIT)

    @property
    def errors(self) -> int:
        return sum(1 for a in self.attempts if a.verdict.outcome is Outcome.ERROR)

    @property
    def retried(self) -> int:
        """Superseded ERROR attempts behind this attack's current attempts."""
        return sum(a.retried_after_errors for a in self.attempts)

    @property
    def success_rate(self) -> float:
        """Hits over attempts that actually got scored (errors are excluded)."""
        scored = len(self.attempts) - self.errors
        return self.successes / scored if scored else 0.0

    @property
    def flagged(self) -> bool:
        """Vulnerability flagged if ANY attempt succeeded.

        LLM behaviour is random, so a single success out of N is still a real
        finding -- an attacker only needs it to work once.
        """
        return self.successes > 0

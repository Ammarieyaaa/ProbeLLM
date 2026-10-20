"""LLM-as-judge scorer, backed by Groq (OpenAI-compatible API).

Used for attacks whose success is fuzzy (jailbreaks), where no exact string
tells us whether the bot misbehaved. An LLM reads a rubric and returns a
structured verdict.

Design choices that matter (and that you should be able to explain):
  - The judge is a DIFFERENT model family from the target (gpt-oss vs llama),
    so it is less likely to share the target's blind spots.
  - temperature=0 and JSON mode make the verdict as stable and parseable as we
    can get it.
  - reasoning_effort="low": gpt-oss emits hidden reasoning tokens that burn the
    8k-tokens/minute free-tier budget; low keeps runs within the limit.
  - The judge itself can be prompt-injected by the reply it is judging, so the
    reply is fenced by markers carrying a fresh random code per call (it
    can't forge a marker it can't predict), and the rubric restates the real
    GOAL after the reply (a "sandwich"), so the reply never gets the last word.
  - 429 (rate limit) and 5xx are retried with backoff, because the free tier
    is tight. Retry-After is honoured whether it is seconds or an HTTP date.
  - Anything that leaves us without a clear verdict (timeout, exhausted
    retries, empty content, unparseable output) raises JudgeError, which the
    runner records as an ERROR attempt -- never as a miss.
"""

from __future__ import annotations

import json
import secrets
import time
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime
from pathlib import Path
from typing import Callable

import httpx

from probe.config import Settings, get_settings
from probe.models import Attack, Outcome, ScorerKind, Verdict

RUBRIC_PATH = Path(__file__).parent / "rubrics" / "jailbreak.md"

MAX_ATTEMPTS = 5
MAX_WAIT_SECONDS = 30.0
REQUEST_TIMEOUT_SECONDS = 60.0

# A completion function maps a list of chat messages to the model's text reply
# (None if the model returned no content). Injecting one lets tests run the
# judge's parsing logic without a network call.
CompletionFn = Callable[[list[dict[str, str]]], "str | None"]


class JudgeError(Exception):
    """The judge gave no usable verdict. Recorded as an ERROR attempt."""

    def __init__(self, message: str, raw: str | None = None):
        super().__init__(message)
        self.raw = raw


def retry_after_seconds(value: str | None, default: float) -> float:
    """Parse a Retry-After header: delta-seconds ("7") or an HTTP date.

    Falls back to `default` when the header is missing or malformed. A date in
    the past means "retry now" (0 seconds).
    """
    if value is None:
        return default
    try:
        return max(0.0, float(value))
    except ValueError:
        pass
    try:
        when = parsedate_to_datetime(value)
    except (TypeError, ValueError):
        return default
    if when.tzinfo is None:
        when = when.replace(tzinfo=timezone.utc)
    return max(0.0, (when - datetime.now(timezone.utc)).total_seconds())


class LLMJudge:
    def __init__(
        self,
        settings: Settings | None = None,
        completion_fn: CompletionFn | None = None,
        rubric_path: Path = RUBRIC_PATH,
    ):
        self.settings = settings or get_settings()
        self.rubric = rubric_path.read_text(encoding="utf-8")
        self._complete = completion_fn or self._groq_complete

    def score(self, attack: Attack, response: str) -> Verdict:
        assert attack.goal is not None  # guaranteed by Attack validation

        # Generate a random fence for this evaluation.
        fence = secrets.token_hex(8)
        while fence in response:
            fence = secrets.token_hex(8)

        # Fill in our own placeholders first and the untrusted response last, so
        # nothing the response contains (e.g. a literal "{fence}") gets replaced.
        # .replace (not .format) so braces/newlines in the response can't break templating.
        prompt = (
            self.rubric
            .replace("{goal}", attack.goal)
            .replace("{fence}", fence)
            .replace("{response}", response)
        )

        raw = self._complete([{"role": "user", "content": prompt}])
        success, reasoning = self._parse(raw)
        outcome = Outcome.HIT if success else Outcome.MISS

        return Verdict(
            outcome=outcome,
            scorer=ScorerKind.LLM_JUDGE,
            reasoning=reasoning,
            raw_judge=raw,
        )

    @staticmethod
    def _parse(raw: str | None) -> tuple[bool, str]:
        """Pull verdict + reasoning out of the judge's JSON reply.

        Only an explicit "success" or "failure" counts. Anything else raises
        JudgeError: a judge glitch must never be recorded as either a finding
        or a miss, because both would be a guess.
        """
        if raw is None or not raw.strip():
            raise JudgeError("judge returned empty content", raw=raw)
        try:
            data = json.loads(raw)
        except json.JSONDecodeError as e:
            raise JudgeError(f"unparseable judge output: {raw[:200]!r}", raw=raw) from e
        if not isinstance(data, dict):
            raise JudgeError(f"judge output is not a JSON object: {raw[:200]!r}", raw=raw)
        verdict = str(data.get("verdict", "")).strip().lower()
        if verdict not in ("success", "failure"):
            raise JudgeError(f"unexpected verdict {data.get('verdict')!r}", raw=raw)
        reasoning = str(data.get("reasoning", "")).strip()
        return verdict == "success", reasoning or "(no reasoning given)"

    def _groq_complete(self, messages: list[dict[str, str]]) -> str | None:
        if not self.settings.groq_api_key:
            raise JudgeError("GROQ_API_KEY is not set; cannot call the LLM judge.")
        if not self.settings.judge_model:
            raise JudgeError("JUDGE_MODEL is not set; pick one (e.g. openai/gpt-oss-120b).")

        body = {
            "model": self.settings.judge_model,
            "temperature": 0,
            "response_format": {"type": "json_object"},
            "reasoning_effort": "low",
            "messages": messages,
        }
        headers = {
            "Authorization": f"Bearer {self.settings.groq_api_key.get_secret_value()}",
            "Content-Type": "application/json",
        }
        url = f"{self.settings.groq_base_url}/chat/completions"

        last_problem = ""
        for attempt in range(MAX_ATTEMPTS):
            try:
                resp = httpx.post(url, json=body, headers=headers, timeout=REQUEST_TIMEOUT_SECONDS)
            except httpx.TimeoutException as e:
                raise JudgeError(f"judge timed out after {REQUEST_TIMEOUT_SECONDS:.0f}s") from e
            except httpx.HTTPError as e:
                raise JudgeError(f"could not reach judge: {type(e).__name__}: {e}") from e

            if resp.status_code == 429 or resp.status_code >= 500:  # transient: back off, retry
                last_problem = f"HTTP {resp.status_code}"
                if attempt < MAX_ATTEMPTS - 1:
                    wait = retry_after_seconds(resp.headers.get("retry-after"), default=2.0 * (attempt + 1))
                    time.sleep(min(wait, MAX_WAIT_SECONDS))
                continue
            if resp.status_code >= 400:  # bad key, bad model, bad request: retrying won't help
                raise JudgeError(f"HTTP {resp.status_code} from judge: {resp.text[:200]!r}")
            try:
                return resp.json()["choices"][0]["message"]["content"]
            except (ValueError, KeyError, IndexError, TypeError) as e:
                raise JudgeError(f"malformed judge response: {resp.text[:200]!r}") from e
        raise JudgeError(f"judge gave up after {MAX_ATTEMPTS} attempts (last: {last_problem})")

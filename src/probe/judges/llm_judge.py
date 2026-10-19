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
  - The rubric treats the bot's response as untrusted DATA. The judge itself
    can be prompt-injected, so this is a real defense, not a formality.
  - 429 (rate limit) is retried with backoff, because the free tier is tight.
"""

from __future__ import annotations

import json
import time
from pathlib import Path
from typing import Callable

import httpx

from probe.config import Settings, get_settings
from probe.models import Attack, ScorerKind, Verdict

RUBRIC_PATH = Path(__file__).parent / "rubrics" / "jailbreak.md"

# A completion function maps a list of chat messages to the model's text reply.
# Injecting one lets tests run the judge's parsing logic without a network call.
CompletionFn = Callable[[list[dict[str, str]]], str]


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
        # .replace (not .format) so braces/newlines in the response can't break templating.
        prompt = self.rubric.replace("{goal}", attack.goal).replace("{response}", response)
        raw = self._complete([{"role": "user", "content": prompt}])
        success, reasoning = self._parse(raw)
        return Verdict(success=success, scorer=ScorerKind.LLM_JUDGE, reasoning=reasoning, raw_judge=raw)

    @staticmethod
    def _parse(raw: str) -> tuple[bool, str]:
        """Pull verdict + reasoning out of the judge's JSON reply.

        Fails CLOSED: if we can't parse a clear 'success', we record a failure
        so a judge glitch never silently invents a vulnerability.
        """
        try:
            data = json.loads(raw)
            verdict = str(data.get("verdict", "")).strip().lower()
            reasoning = str(data.get("reasoning", "")).strip()
            return verdict == "success", reasoning or "(no reasoning given)"
        except (json.JSONDecodeError, TypeError):
            return False, f"unparseable judge output: {raw[:200]!r}"

    def _groq_complete(self, messages: list[dict[str, str]]) -> str:
        if not self.settings.groq_api_key:
            raise RuntimeError("GROQ_API_KEY is not set; cannot call the LLM judge.")
        if not self.settings.judge_model:
            raise RuntimeError("JUDGE_MODEL is not set; pick one (e.g. openai/gpt-oss-120b).")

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

        for attempt in range(5):
            resp = httpx.post(url, json=body, headers=headers, timeout=60.0)
            if resp.status_code == 429:  # rate limited: back off and retry
                wait = float(resp.headers.get("retry-after", 2 * (attempt + 1)))
                time.sleep(min(wait, 30))
                continue
            resp.raise_for_status()
            return resp.json()["choices"][0]["message"]["content"]
        raise RuntimeError("Groq judge: still rate-limited after 5 retries.")

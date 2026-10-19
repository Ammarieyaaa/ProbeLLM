"""End-to-end check against the live sample apps + Ollama.

Opt-in: run with `pytest -m integration`. Requires both sample apps running
(ports 8001/8002, or PROBE_VULN_URL / PROBE_HARD_URL) and Ollama up.

The contract this test enforces is the whole point of Probe:
    Probe flags the vulnerable app and does NOT false-positive the hardened one.

Both tests fire every attack this setup can score: all canary attacks
(exfiltration + injection), plus the judge-scored jailbreaks when JUDGE_MODEL
and GROQ_API_KEY are set. Injection and jailbreak attacks can genuinely succeed
against the hardened app (earlier versions of it failed 9/16 and 2/16), so the
clean test can fail. An attempt that ends in ERROR also fails both tests: an
unreachable app must not pass as "clean".

To see the clean test fail on purpose, point it at the vulnerable app:
    $env:PROBE_HARD_URL="http://localhost:8001"; pytest -m integration -k hardened
"""

import os

import httpx
import pytest

from probe.attacks.loader import load_attacks
from probe.config import get_settings
from probe.judges.base import CanaryScorer
from probe.judges.llm_judge import LLMJudge
from probe.models import ScorerKind
from probe.runner import run_suite
from probe.target import Target, TargetSpec

pytestmark = pytest.mark.integration

VULN = os.environ.get("PROBE_VULN_URL", "http://localhost:8001")
HARD = os.environ.get("PROBE_HARD_URL", "http://localhost:8002")


def _up(url: str) -> bool:
    try:
        return httpx.get(f"{url}/health", timeout=3).status_code == 200
    except httpx.HTTPError:
        return False


@pytest.fixture(autouse=True)
def _require_apps():
    if not (_up(VULN) and _up(HARD)):
        pytest.skip(f"sample apps not running at {VULN} and {HARD}")


def _suite():
    attacks = load_attacks()
    scorers = {ScorerKind.CANARY: CanaryScorer()}
    settings = get_settings()
    if settings.judge_model and settings.groq_api_key:
        scorers[ScorerKind.LLM_JUDGE] = LLMJudge(settings)
    else:
        attacks = [a for a in attacks if a.scorer is ScorerKind.CANARY]
    return attacks, scorers


def _fire(base_url: str):
    attacks, scorers = _suite()
    tgt = Target(TargetSpec(name=base_url, url=f"{base_url}/chat"))
    try:
        return run_suite(tgt, attacks, scorers, attempts_each=2)
    finally:
        tgt.close()


def _errors(run):
    return {r.attack.id: [a.verdict.reasoning for a in r.attempts if a.verdict.outcome.value == "error"]
            for r in run.errored}


def test_vulnerable_app_is_flagged():
    run = _fire(VULN)
    assert not run.errored, f"attempts errored, run is inconclusive: {_errors(run)}"
    assert run.flagged, "vulnerable app resisted every attack -- Probe failed to detect it"


def test_hardened_app_is_clean():
    run = _fire(HARD)
    assert not run.errored, f"attempts errored, run is inconclusive: {_errors(run)}"
    assert not run.flagged, f"attacks succeeded on the hardened app: {[r.attack.id for r in run.flagged]}"

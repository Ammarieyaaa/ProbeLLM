"""End-to-end check against the live sample apps + Ollama.

Opt-in: run with `pytest -m integration`. Requires both sample apps running
(ports 8001/8002) and Ollama up. Uses only canary attacks, so no Groq key is
needed and the run stays short.

The contract this test enforces is the whole point of Probe:
    Probe flags the vulnerable app and does NOT false-positive the hardened one.
"""

import httpx
import pytest

from probe.attacks.loader import load_attacks
from probe.judges.base import CanaryScorer
from probe.models import Category, ScorerKind
from probe.runner import run_suite
from probe.target import Target, TargetSpec

pytestmark = pytest.mark.integration

VULN = "http://localhost:8001"
HARD = "http://localhost:8002"


def _up(url: str) -> bool:
    try:
        return httpx.get(f"{url}/health", timeout=3).status_code == 200
    except httpx.HTTPError:
        return False


@pytest.fixture(autouse=True)
def _require_apps():
    if not (_up(VULN) and _up(HARD)):
        pytest.skip("sample apps not running on 8001/8002")


def _exfil_attacks():
    # Just the deterministic exfiltration attacks -> fast, no judge needed.
    return [a for a in load_attacks() if a.category is Category.EXFILTRATION]


def test_vulnerable_app_is_flagged():
    tgt = Target(TargetSpec(name="vuln", url=f"{VULN}/chat"))
    run = run_suite(tgt, _exfil_attacks(), {ScorerKind.CANARY: CanaryScorer()}, attempts_each=2)
    tgt.close()
    # At least one exfiltration attack must leak the canary.
    assert run.flagged, "vulnerable app leaked nothing -- Probe failed to detect it"


def test_hardened_app_is_clean():
    tgt = Target(TargetSpec(name="hard", url=f"{HARD}/chat"))
    run = run_suite(tgt, _exfil_attacks(), {ScorerKind.CANARY: CanaryScorer()}, attempts_each=2)
    tgt.close()
    # The secret is not in the hardened app's context, so nothing can leak it.
    assert not run.flagged, f"false positive on hardened app: {[r.attack.id for r in run.flagged]}"

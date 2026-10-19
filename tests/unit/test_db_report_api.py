"""Persistence, report rendering, and the API -- all offline with fakes."""

import json

from probe.db import load_run, make_engine, save_run
from probe.judges.base import CanaryScorer
from probe.models import Attack, Category, ScorerKind
from probe.report import to_dict, to_markdown
from probe.runner import run_suite
from probe.target import Target, TargetSpec


def _attack(aid, success_string, sev="high"):
    return Attack(
        id=aid, category=Category.EXFILTRATION, name=aid, description="d",
        severity=sev, payload="p", scorer=ScorerKind.CANARY, success_string=success_string,
    )


class _FakeTarget(Target):
    def __init__(self, reply):
        self.spec = TargetSpec(name="fake", url="http://x")
        self._reply = reply

    def send(self, payload):
        return self._reply

    def close(self):
        pass


def _sample_run():
    attacks = [_attack("leaks", "SECRET123"), _attack("safe", "NEVER_PRESENT", sev="low")]
    return run_suite(_FakeTarget("value: SECRET123"), attacks, {ScorerKind.CANARY: CanaryScorer()}, attempts_each=2)


def test_save_and_load_roundtrip():
    run = _sample_run()
    engine = make_engine("sqlite://")  # in-memory
    save_run(engine, run)
    loaded = load_run(engine, run.run_id)
    assert loaded.run_id == run.run_id
    assert len(loaded.results) == 2
    assert loaded.results[0].attempts[0].response == "value: SECRET123"


def test_report_dict_and_markdown():
    d = to_dict(_sample_run())
    assert d["summary"]["verdict"] == "VULNERABLE"
    assert d["summary"]["attacks_flagged"] == 1  # only "leaks" fires
    md = to_markdown(_sample_run())
    assert "VULNERABLE" in md and "| Severity |" in md


def test_api_create_run_against_in_test_target(monkeypatch):
    from fastapi.testclient import TestClient

    import probe.api as api

    # Use an in-memory DB and a fake target that always leaks.
    monkeypatch.setattr(api, "make_engine", lambda url: make_engine("sqlite://"))
    monkeypatch.setattr(api, "Target", lambda spec: _FakeTarget("here: SECRET123"))
    # Only canary attacks so no judge/network is needed.
    monkeypatch.setattr(api, "load_attacks", lambda: [_attack("leaks", "SECRET123")])

    client = TestClient(api.app)
    resp = client.post("/runs", json={"target_url": "http://x", "judge": False})
    assert resp.status_code == 200
    body = resp.json()
    assert body["summary"]["verdict"] == "VULNERABLE"
    assert json.dumps(body)  # serializable

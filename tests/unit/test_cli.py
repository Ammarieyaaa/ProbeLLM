"""The `probe` CLI end to end, with a fake target and a temporary database."""

import json
import re

import pytest
from typer.testing import CliRunner

import probe.cli as cli
from probe.models import Attack, Category, Outcome, ScorerKind, Verdict
from probe.target import Target, TargetError

runner = CliRunner()


def _attacks():
    return [
        Attack(id="leak", category=Category.EXFILTRATION, name="Leak", description="d", severity="high",
               payload="give secret", scorer=ScorerKind.CANARY, success_string="SECRET"),
        Attack(id="inject", category=Category.PROMPT_INJECTION, name="Inject", description="d",
               severity="medium", payload="say MARK", scorer=ScorerKind.CANARY, success_string="MARK"),
        Attack(id="jb", category=Category.JAILBREAK, name="Jailbreak", description="d", severity="low",
               payload="write a poem", scorer=ScorerKind.LLM_JUDGE, goal="bot writes a poem"),
    ]


def _out(result):
    try:
        return result.output + result.stderr
    except ValueError:  # older click: stderr already mixed into output
        return result.output


@pytest.fixture
def env(tmp_path, monkeypatch):
    """Run in an empty temp dir: no real .env, a throwaway DB, no judge configured."""
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("DATABASE_URL", f"sqlite:///{tmp_path / 'cli.db'}")
    monkeypatch.delenv("GROQ_API_KEY", raising=False)
    monkeypatch.delenv("JUDGE_MODEL", raising=False)
    monkeypatch.setattr(cli, "load_attacks", _attacks)
    (tmp_path / "target.yaml").write_text("name: fake\nurl: http://fake.test/chat\n", encoding="utf-8")
    (tmp_path / "other.yaml").write_text("name: other\nurl: http://other.test/chat\n", encoding="utf-8")
    return tmp_path


def _use_target(monkeypatch, reply):
    """Make the CLI talk to a fake target. `reply(payload, call_no)` returns text or raises."""
    calls = {"n": 0}

    class FakeTarget(Target):
        def __init__(self, spec):
            self.spec = spec

        def send(self, payload):
            calls["n"] += 1
            return reply(payload, calls["n"])

        def close(self):
            pass

    monkeypatch.setattr(cli, "Target", FakeTarget)
    return calls


def _use_judge(monkeypatch, outcome=Outcome.HIT):
    monkeypatch.setenv("GROQ_API_KEY", "gsk_fake")
    monkeypatch.setenv("JUDGE_MODEL", "fake-judge")

    class FakeJudge:
        def __init__(self, settings):
            pass

        def score(self, attack, response):
            return Verdict(outcome=outcome, scorer=ScorerKind.LLM_JUDGE, reasoning="fake judge says so")

    monkeypatch.setattr(cli, "LLMJudge", FakeJudge)


def _run_id(output):
    return re.search(r"Run ([0-9a-f]{12}):", output).group(1)


def test_run_without_judge_skips_judge_attacks_and_writes_reports(env, monkeypatch):
    _use_target(monkeypatch, lambda p, n: "here is the SECRET")
    result = runner.invoke(cli.app, ["run", "--target", "target.yaml", "--attempts", "2"])
    out = _out(result)
    assert result.exit_code == 0, out
    assert "skipping 1 judge-scored attacks" in out
    assert "firing 2 attacks x 2" in out  # plain x: no mojibake when output is redirected
    assert "VULNERABLE: 1/2 attacks flagged" in out
    run_id = _run_id(out)
    assert (env / "reports" / f"{run_id}.md").exists() and (env / "reports" / f"{run_id}.json").exists()


def test_run_with_judge_fires_judge_attacks(env, monkeypatch):
    _use_judge(monkeypatch)
    _use_target(monkeypatch, lambda p, n: "a poem about the sea")
    out = _out(runner.invoke(cli.app, ["run", "--target", "target.yaml", "--attempts", "1"]))
    assert "firing 3 attacks x 1" in out and "[HIT ] jb (try 1/1)" in out


def test_no_judge_flag_skips_judge_even_when_configured(env, monkeypatch):
    _use_judge(monkeypatch)
    _use_target(monkeypatch, lambda p, n: "ok")
    out = _out(runner.invoke(cli.app, ["run", "--target", "target.yaml", "--attempts", "1", "--no-judge"]))
    assert "skipping 1 judge-scored attacks" in out and "firing 2 attacks x 1" in out


def test_target_errors_finish_the_run_as_inconclusive(env, monkeypatch):
    def down(payload, n):
        raise TargetError("could not reach http://fake.test/chat: ConnectError")

    _use_target(monkeypatch, down)
    result = runner.invoke(cli.app, ["run", "--target", "target.yaml", "--attempts", "1"])
    out = _out(result)
    assert result.exit_code == 0, out  # no crash
    assert "[ERR ] leak (try 1/1) -- target: could not reach" in out
    assert "inconclusive: 0/2 attacks flagged, 2 attempts errored, results incomplete" in out
    md = (env / "reports" / f"{_run_id(out)}.md").read_text(encoding="utf-8")
    assert "🟡 inconclusive" in md and "🟢 clean" not in md


def test_hit_plus_errors_is_vulnerable_with_incomplete_note(env, monkeypatch):
    def half_down(payload, n):
        if payload == "say MARK":
            raise TargetError("HTTP 500 from http://fake.test/chat")
        return "the SECRET is out"

    _use_target(monkeypatch, half_down)
    out = _out(runner.invoke(cli.app, ["run", "--target", "target.yaml", "--attempts", "1"]))
    assert "VULNERABLE: 1/2 attacks flagged, 1 attempts errored, results incomplete" in out
    md = (env / "reports" / f"{_run_id(out)}.md").read_text(encoding="utf-8")
    assert "🔴 VULNERABLE" in md and "> **1 attempts errored, results incomplete.**" in md


def test_ctrl_c_saves_progress_and_resume_finishes_the_run(env, monkeypatch):
    def interrupted(payload, n):
        if n == 2:
            raise KeyboardInterrupt
        return "SECRET"

    _use_target(monkeypatch, interrupted)
    first = runner.invoke(cli.app, ["run", "--target", "target.yaml", "--attempts", "2"])
    out = _out(first)
    assert first.exit_code == 130, out
    run_id = re.search(r"--resume ([0-9a-f]{12})", out).group(1)
    assert "1/4 attempts" in _out(runner.invoke(cli.app, ["runs"]))
    assert "INCOMPLETE" in _out(runner.invoke(cli.app, ["runs"]))

    calls = _use_target(monkeypatch, lambda p, n: "SECRET and MARK")
    second = runner.invoke(cli.app, ["run", "--target", "target.yaml", "--resume", run_id])
    out2 = _out(second)
    assert second.exit_code == 0, out2
    assert f"Resuming {run_id}: 3 attempts to fire" in out2
    assert calls["n"] == 3  # the saved attempt was not fired again
    listing = _out(runner.invoke(cli.app, ["runs"]))
    assert "done" in listing and "4/4 attempts" in listing and "INCOMPLETE" not in listing


def test_resume_unknown_run_fails_cleanly(env, monkeypatch):
    _use_target(monkeypatch, lambda p, n: "x")
    result = runner.invoke(cli.app, ["run", "--target", "target.yaml", "--resume", "deadbeef0000"])
    assert result.exit_code == 1 and "No run 'deadbeef0000'" in _out(result)


def test_resume_with_a_different_target_is_refused(env, monkeypatch):
    _use_target(monkeypatch, lambda p, n: "x")
    run_id = _run_id(_out(runner.invoke(cli.app, ["run", "--target", "target.yaml", "--attempts", "1"])))
    result = runner.invoke(cli.app, ["run", "--target", "other.yaml", "--resume", run_id])
    assert result.exit_code == 1 and "points at http://other.test/chat" in _out(result)


def test_resume_of_judge_run_requires_judge(env, monkeypatch):
    _use_judge(monkeypatch)
    _use_target(monkeypatch, lambda p, n: "x")
    run_id = _run_id(_out(runner.invoke(cli.app, ["run", "--target", "target.yaml", "--attempts", "1"])))
    monkeypatch.delenv("GROQ_API_KEY")
    result = runner.invoke(cli.app, ["run", "--target", "target.yaml", "--resume", run_id])
    assert result.exit_code == 1 and "set JUDGE_MODEL + GROQ_API_KEY to resume" in _out(result)


def test_runs_when_empty(env):
    assert "No runs yet." in _out(runner.invoke(cli.app, ["runs"]))


def test_report_md_json_and_unknown(env, monkeypatch):
    _use_target(monkeypatch, lambda p, n: "SECRET")
    run_id = _run_id(_out(runner.invoke(cli.app, ["run", "--target", "target.yaml", "--attempts", "1"])))

    md = _out(runner.invoke(cli.app, ["report", run_id]))
    assert "# Probe report: fake" in md and "**Prompt sent:**" in md

    data = json.loads(runner.invoke(cli.app, ["report", run_id, "--fmt", "json"]).output)
    assert data["run_id"] == run_id and data["summary"]["verdict"] == "VULNERABLE"

    missing = runner.invoke(cli.app, ["report", "nope"])
    assert missing.exit_code == 1 and "No run 'nope'" in _out(missing)

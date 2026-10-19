"""Incremental saving, resume, and migration of older databases."""

import sqlite3

import pytest
from sqlalchemy import text

from probe.db import finish_run, list_runs, load_run, make_engine, save_attempt, start_run
from probe.judges.base import CanaryScorer
from probe.models import Attack, Category, Outcome, ScorerKind
from probe.report import to_dict
from probe.runner import new_run, pending_attempts, run_suite
from probe.target import Target, TargetError, TargetSpec

SPEC = TargetSpec(name="fake", url="http://fake.test/chat")
SCORERS = {ScorerKind.CANARY: CanaryScorer()}


def _exfil(aid):
    return Attack(id=aid, category=Category.EXFILTRATION, name=aid, description="d", severity="high",
                  payload=f"payload for {aid}", scorer=ScorerKind.CANARY, success_string="SECRET")


class ScriptedTarget(Target):
    """Replies from a script; an Exception (or KeyboardInterrupt) in it is raised."""

    def __init__(self, *script):
        self.spec = SPEC
        self.script = list(script)
        self.calls = 0

    def send(self, payload):
        self.calls += 1
        step = self.script.pop(0) if len(self.script) > 1 else self.script[0]
        if isinstance(step, BaseException):
            raise step
        return step


@pytest.fixture
def engine(tmp_path):
    return make_engine(f"sqlite:///{tmp_path / 'probe.db'}")


def _start(engine, attacks, attempts_each):
    run = new_run(SPEC, attempts_each=attempts_each, model="m")
    start_run(engine, run, attacks)
    return run


def _fire(engine, run, attacks, target):
    return run_suite(target, attacks, SCORERS, run=run,
                     on_attempt=lambda att: save_attempt(engine, run.run_id, att))


def test_interrupted_run_keeps_finished_attempts_and_resumes(engine):
    attacks = [_exfil("a1"), _exfil("a2")]
    run = _start(engine, attacks, attempts_each=2)

    # Two attempts finish, then the process is interrupted (Ctrl+C).
    with pytest.raises(KeyboardInterrupt):
        _fire(engine, run, attacks, ScriptedTarget("SECRET", "SECRET", KeyboardInterrupt()))

    saved = load_run(engine, run.run_id)
    assert saved.finished_at is None
    assert [len(r.attempts) for r in saved.results] == [2, 0]
    summary = list_runs(engine)[0]
    assert (summary["finished"], summary["attempts_done"], summary["attempts_planned"]) == (False, 2, 4)

    # Resume: only the 2 missing attempts are fired.
    assert pending_attempts(saved, attacks) == 2
    second = ScriptedTarget("nothing to see")
    resumed = _fire(engine, saved, attacks, second)
    finish_run(engine, resumed.run_id, resumed.finished_at)
    assert second.calls == 2

    final = load_run(engine, run.run_id)
    assert final.finished_at is not None
    assert [a.verdict.outcome for a in final.results[0].attempts] == [Outcome.HIT, Outcome.HIT]
    assert [a.verdict.outcome for a in final.results[1].attempts] == [Outcome.MISS, Outcome.MISS]
    with engine.connect() as conn:
        assert conn.execute(text("select count(*) from attempts")).scalar() == 4  # no duplicates


def _rows(engine):
    with engine.connect() as conn:
        return conn.execute(
            text("select attack_id, attempt_index, outcome, superseded from attempts order by id")
        ).all()


def test_resume_retries_error_attempts_and_keeps_them_as_history(engine):
    attacks = [_exfil("a1"), _exfil("a2")]
    run = _start(engine, attacks, attempts_each=1)
    finished = _fire(engine, run, attacks, ScriptedTarget(TargetError("Ollama down")))
    finish_run(engine, run.run_id, finished.finished_at)
    assert list_runs(engine)[0]["errors"] == 2

    saved = load_run(engine, run.run_id)
    assert pending_attempts(saved, attacks) == 2  # ERROR attempts count as not done
    _fire(engine, saved, attacks, ScriptedTarget("SECRET"))

    final = load_run(engine, run.run_id)
    assert [r.attempts[0].verdict.outcome for r in final.results] == [Outcome.HIT, Outcome.HIT]
    assert [r.retried for r in final.results] == [1, 1]
    # The ERROR rows are still there, marked superseded; the new rows are current.
    assert _rows(engine) == [
        ("a1", 0, "error", True), ("a2", 0, "error", True),
        ("a1", 0, "hit", False), ("a2", 0, "hit", False),
    ]
    summary = list_runs(engine)[0]
    assert (summary["attempts_done"], summary["hits"], summary["errors"]) == (2, 2, 0)


def test_retried_attempt_is_never_counted_twice(engine):
    attack = _exfil("a1")
    run = _start(engine, [attack], attempts_each=2)

    # Run: try 1 errors, try 2 misses. Resume #1: try 1 errors again.
    # Resume #2: try 1 finally hits. Slot (a1, try 1) now has 3 rows in the DB.
    _fire(engine, run, [attack], ScriptedTarget(TargetError("timeout"), "no"))
    _fire(engine, load_run(engine, run.run_id), [attack], ScriptedTarget(TargetError("timeout")))
    in_memory = _fire(engine, load_run(engine, run.run_id), [attack], ScriptedTarget("SECRET"))

    assert len(_rows(engine)) == 4  # 3 rows for try 1 + 1 for try 2: full history kept
    for result in (in_memory.results[0], load_run(engine, run.run_id).results[0]):
        assert len(result.attempts) == 2  # one attempt per slot, never more
        assert [a.verdict.outcome for a in result.attempts] == [Outcome.HIT, Outcome.MISS]
        assert (result.successes, result.errors, result.success_rate) == (1, 0, 0.5)
        assert result.retried == 2

    f = to_dict(load_run(engine, run.run_id))["findings"][0]
    assert (f["attempts"], f["successes"], f["errors"], f["retried_after_error"]) == (2, 1, 0, 2)
    summary = list_runs(engine)[0]
    assert (summary["attempts_done"], summary["hits"], summary["errors"]) == (2, 1, 0)


def test_resume_does_not_refire_hits_or_misses(engine):
    attacks = [_exfil("a1")]
    run = _start(engine, attacks, attempts_each=2)
    _fire(engine, run, attacks, ScriptedTarget("SECRET", "no"))
    saved = load_run(engine, run.run_id)
    assert pending_attempts(saved, attacks) == 0
    untouched = ScriptedTarget("should never be called")
    _fire(engine, saved, attacks, untouched)
    assert untouched.calls == 0


def test_database_from_before_the_outcome_column_is_migrated(tmp_path):
    path = tmp_path / "old.db"
    con = sqlite3.connect(path)
    con.executescript(
        """
        CREATE TABLE runs (run_id VARCHAR PRIMARY KEY, target_name VARCHAR, target_url VARCHAR,
            model VARCHAR, attempts_each INTEGER, started_at DATETIME, finished_at DATETIME);
        CREATE TABLE attack_snapshots (id INTEGER PRIMARY KEY, run_id VARCHAR, attack_id VARCHAR,
            attack_json VARCHAR);
        CREATE TABLE attempts (id INTEGER PRIMARY KEY, run_id VARCHAR, attack_id VARCHAR,
            attempt_index INTEGER, request VARCHAR, response VARCHAR, success BOOLEAN, scorer VARCHAR,
            reasoning VARCHAR, raw_judge VARCHAR);
        """
    )
    con.execute("INSERT INTO runs VALUES ('old1', 'vulnerable', 'http://x', 'llama3.2:3b', 2, "
                "'2026-10-19 18:11:50.189795', '2026-10-19 18:20:00.000000')")
    con.execute("INSERT INTO attack_snapshots VALUES (1, 'old1', 'a1', ?)", (_exfil("a1").model_dump_json(),))
    con.execute("INSERT INTO attempts VALUES (1, 'old1', 'a1', 0, 'p', 'SECRET', 1, 'canary', 'found', NULL)")
    con.execute("INSERT INTO attempts VALUES (2, 'old1', 'a1', 1, 'p', 'no', 0, 'canary', 'absent', NULL)")
    con.commit()
    con.close()

    engine = make_engine(f"sqlite:///{path}")
    run = load_run(engine, "old1")
    assert [a.verdict.outcome for a in run.results[0].attempts] == [Outcome.HIT, Outcome.MISS]
    assert [tuple(r)[2:] for r in _rows(engine)] == [("hit", False), ("miss", False)]  # both columns added

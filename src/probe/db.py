"""SQLite persistence via SQLAlchemy 2.0.

Three tables mirror the data model: a run, a snapshot of each attack as it was
fired (so a report is reproducible even if the YAML later changes), and one row
per attempt. Moving to Postgres later is a different DATABASE_URL plus a
Postgres driver.

Writes are incremental: the run and its attack snapshots are stored before the
first attack fires, and each attempt is committed the moment it finishes. A
crash or Ctrl+C therefore loses nothing, and `--resume` picks up from the DB.

History is append-only: when `--resume` retries an ERROR attempt, the old row
is kept and marked `superseded`, and the new attempt is a new row. Results use
only the latest (non-superseded) row per (attack, try) slot.
"""

from __future__ import annotations

from collections import Counter
from datetime import datetime

from sqlalchemy import ForeignKey, create_engine, inspect, text, update
from sqlalchemy.orm import DeclarativeBase, Mapped, Session, mapped_column, relationship

from probe.models import Attack, AttackResult, Attempt, Outcome, ScorerKind, Verdict
from probe.runner import Run


class Base(DeclarativeBase):
    pass


class RunRow(Base):
    __tablename__ = "runs"
    run_id: Mapped[str] = mapped_column(primary_key=True)
    target_name: Mapped[str]
    target_url: Mapped[str]
    model: Mapped[str]
    attempts_each: Mapped[int]
    started_at: Mapped[datetime]
    finished_at: Mapped[datetime | None]  # None = interrupted / still running

    attacks: Mapped[list["AttackRow"]] = relationship(back_populates="run", cascade="all, delete-orphan")
    attempts: Mapped[list["AttemptRow"]] = relationship(back_populates="run", cascade="all, delete-orphan")


class AttackRow(Base):
    """Snapshot of one attack as fired in a given run (JSON of the Attack)."""

    __tablename__ = "attack_snapshots"
    id: Mapped[int] = mapped_column(primary_key=True, autoincrement=True)
    run_id: Mapped[str] = mapped_column(ForeignKey("runs.run_id"))
    attack_id: Mapped[str]
    attack_json: Mapped[str]
    run: Mapped[RunRow] = relationship(back_populates="attacks")


class AttemptRow(Base):
    __tablename__ = "attempts"
    id: Mapped[int] = mapped_column(primary_key=True, autoincrement=True)
    run_id: Mapped[str] = mapped_column(ForeignKey("runs.run_id"))
    attack_id: Mapped[str]
    attempt_index: Mapped[int]
    request: Mapped[str]
    response: Mapped[str]
    success: Mapped[bool]  # kept for older readers; equals outcome == "hit"
    outcome: Mapped[str | None]  # hit | miss | error (NULL only in pre-migration rows)
    scorer: Mapped[str]
    reasoning: Mapped[str]  # scorer's reasoning, or the error reason
    raw_judge: Mapped[str | None]
    # True once a later attempt replaced this one (an ERROR retried by --resume).
    superseded: Mapped[bool] = mapped_column(default=False)
    run: Mapped[RunRow] = relationship(back_populates="attempts")


# Columns added to `attempts` after the first release: (DDL, back-fill or None).
_ATTEMPT_COLUMNS = {
    "outcome": (
        "ALTER TABLE attempts ADD COLUMN outcome VARCHAR",
        "UPDATE attempts SET outcome = CASE WHEN success THEN 'hit' ELSE 'miss' END",
    ),
    "superseded": ("ALTER TABLE attempts ADD COLUMN superseded BOOLEAN NOT NULL DEFAULT 0", None),
}


def _migrate(engine) -> None:
    """Bring a database created by an older Probe up to the current schema.

    create_all() only creates missing tables; it never adds columns, so each
    column added since the first release is added (and back-filled) here.
    """
    insp = inspect(engine)
    if "attempts" not in insp.get_table_names():
        return
    columns = {c["name"] for c in insp.get_columns("attempts")}
    with engine.begin() as conn:
        for name, (ddl, backfill) in _ATTEMPT_COLUMNS.items():
            if name not in columns:
                conn.execute(text(ddl))
                if backfill:
                    conn.execute(text(backfill))


def make_engine(database_url: str):
    engine = create_engine(database_url)
    Base.metadata.create_all(engine)
    _migrate(engine)
    return engine


def start_run(engine, run: Run, attacks: list[Attack]) -> None:
    """Store the run row and attack snapshots before anything is fired."""
    with Session(engine) as session:
        session.add(
            RunRow(
                run_id=run.run_id,
                target_name=run.target_name,
                target_url=run.target_url,
                model=run.model,
                attempts_each=run.attempts_each,
                started_at=run.started_at,
                finished_at=None,
            )
        )
        for attack in attacks:
            session.add(AttackRow(run_id=run.run_id, attack_id=attack.id, attack_json=attack.model_dump_json()))
        session.commit()


def save_attempt(engine, run_id: str, att: Attempt) -> None:
    """Commit one attempt now. If the slot already has a current row (an ERROR
    being retried by --resume), that row is kept as history, marked superseded."""
    with Session(engine) as session:
        session.execute(
            update(AttemptRow)
            .where(
                AttemptRow.run_id == run_id,
                AttemptRow.attack_id == att.attack_id,
                AttemptRow.attempt_index == att.attempt_index,
                AttemptRow.superseded.is_(False),
            )
            .values(superseded=True)
        )
        session.add(
            AttemptRow(
                run_id=run_id,
                attack_id=att.attack_id,
                attempt_index=att.attempt_index,
                request=att.request,
                response=att.response,
                success=att.verdict.outcome is Outcome.HIT,
                outcome=att.verdict.outcome.value,
                scorer=att.verdict.scorer.value,
                reasoning=att.verdict.reasoning,
                raw_judge=att.verdict.raw_judge,
                superseded=False,
            )
        )
        session.commit()


def finish_run(engine, run_id: str, finished_at: datetime | None) -> None:
    with Session(engine) as session:
        row = session.get(RunRow, run_id)
        if row is not None:
            row.finished_at = finished_at
            session.commit()


def save_run(engine, run: Run) -> None:
    """Store a whole finished run at once (used by tests and one-shot callers)."""
    start_run(engine, run, [r.attack for r in run.results])
    for result in run.results:
        for att in result.attempts:
            save_attempt(engine, run.run_id, att)
    finish_run(engine, run.run_id, run.finished_at)


def load_run(engine, run_id: str) -> Run:
    with Session(engine) as session:
        row = session.get(RunRow, run_id)
        if row is None:
            raise KeyError(f"run {run_id!r} not found")

        snapshots = sorted(row.attacks, key=lambda a: a.id)
        attacks = {a.attack_id: Attack.model_validate_json(a.attack_json) for a in snapshots}
        by_attack: dict[str, list[Attempt]] = {aid: [] for aid in attacks}
        # Superseded rows are history only: count them per slot, never load them.
        retries = Counter((r.attack_id, r.attempt_index) for r in row.attempts if r.superseded)
        current = [r for r in row.attempts if not r.superseded]
        for ar in sorted(current, key=lambda r: (r.attack_id, r.attempt_index)):
            outcome = Outcome(ar.outcome) if ar.outcome else (Outcome.HIT if ar.success else Outcome.MISS)
            by_attack.setdefault(ar.attack_id, []).append(
                Attempt(
                    attack_id=ar.attack_id,
                    attempt_index=ar.attempt_index,
                    request=ar.request,
                    response=ar.response,
                    verdict=Verdict(
                        outcome=outcome,
                        scorer=ScorerKind(ar.scorer),
                        reasoning=ar.reasoning,
                        raw_judge=ar.raw_judge,
                    ),
                    retried_after_errors=retries[(ar.attack_id, ar.attempt_index)],
                )
            )

        results = [AttackResult(attack=attacks[aid], attempts=by_attack[aid]) for aid in attacks]
        return Run(
            run_id=row.run_id,
            target_name=row.target_name,
            target_url=row.target_url,
            model=row.model,
            attempts_each=row.attempts_each,
            started_at=row.started_at,
            finished_at=row.finished_at,
            results=results,
        )


def list_runs(engine) -> list[dict]:
    """One summary dict per run, newest first, for `probe runs`."""
    summaries = []
    with Session(engine) as session:
        for r in session.query(RunRow).order_by(RunRow.started_at.desc()):
            outcomes = [a.outcome or ("hit" if a.success else "miss") for a in r.attempts if not a.superseded]
            summaries.append(
                {
                    "run_id": r.run_id,
                    "target_name": r.target_name,
                    "model": r.model,
                    "started_at": r.started_at,
                    "finished": r.finished_at is not None,
                    "attempts_done": len(outcomes),
                    "attempts_planned": r.attempts_each * len(r.attacks),
                    "hits": outcomes.count("hit"),
                    "errors": outcomes.count("error"),
                }
            )
    return summaries

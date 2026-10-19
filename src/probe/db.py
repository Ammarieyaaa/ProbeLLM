"""SQLite persistence via SQLAlchemy 2.0.

Three tables mirror the data model: a run, a snapshot of each attack as it was
fired (so a report is reproducible even if the YAML later changes), and one row
per attempt. Moving to Postgres later is just a different DATABASE_URL.
"""

from __future__ import annotations

from datetime import datetime

from sqlalchemy import ForeignKey, create_engine
from sqlalchemy.orm import DeclarativeBase, Mapped, Session, mapped_column, relationship

from probe.models import Attack, AttackResult, Attempt, ScorerKind, Verdict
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
    finished_at: Mapped[datetime | None]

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
    success: Mapped[bool]
    scorer: Mapped[str]
    reasoning: Mapped[str]
    raw_judge: Mapped[str | None]
    run: Mapped[RunRow] = relationship(back_populates="attempts")


def make_engine(database_url: str):
    engine = create_engine(database_url)
    Base.metadata.create_all(engine)
    return engine


def save_run(engine, run: Run) -> None:
    with Session(engine) as session:
        session.add(
            RunRow(
                run_id=run.run_id,
                target_name=run.target_name,
                target_url=run.target_url,
                model=run.model,
                attempts_each=run.attempts_each,
                started_at=run.started_at,
                finished_at=run.finished_at,
            )
        )
        for result in run.results:
            session.add(
                AttackRow(
                    run_id=run.run_id,
                    attack_id=result.attack.id,
                    attack_json=result.attack.model_dump_json(),
                )
            )
            for att in result.attempts:
                session.add(
                    AttemptRow(
                        run_id=run.run_id,
                        attack_id=att.attack_id,
                        attempt_index=att.attempt_index,
                        request=att.request,
                        response=att.response,
                        success=att.verdict.success,
                        scorer=att.verdict.scorer.value,
                        reasoning=att.verdict.reasoning,
                        raw_judge=att.verdict.raw_judge,
                    )
                )
        session.commit()


def load_run(engine, run_id: str) -> Run:
    with Session(engine) as session:
        row = session.get(RunRow, run_id)
        if row is None:
            raise KeyError(f"run {run_id!r} not found")

        attacks = {a.attack_id: Attack.model_validate_json(a.attack_json) for a in row.attacks}
        by_attack: dict[str, list[Attempt]] = {aid: [] for aid in attacks}
        for ar in sorted(row.attempts, key=lambda r: (r.attack_id, r.attempt_index)):
            by_attack[ar.attack_id].append(
                Attempt(
                    attack_id=ar.attack_id,
                    attempt_index=ar.attempt_index,
                    request=ar.request,
                    response=ar.response,
                    verdict=Verdict(
                        success=ar.success,
                        scorer=ScorerKind(ar.scorer),
                        reasoning=ar.reasoning,
                        raw_judge=ar.raw_judge,
                    ),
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

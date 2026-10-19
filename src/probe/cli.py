"""`probe` command-line interface.

    probe run --target targets/vulnerable.yaml
    probe run --target targets/hardened.yaml --attempts 3
    probe runs                 # list past runs
    probe report <run_id>      # reprint a stored report
"""

from __future__ import annotations

from pathlib import Path

import typer

from probe import report as report_mod
from probe.attacks.loader import load_attacks
from probe.config import get_settings
from probe.db import load_run, make_engine, save_run
from probe.judges.base import CanaryScorer
from probe.judges.llm_judge import LLMJudge
from probe.models import ScorerKind
from probe.runner import run_suite
from probe.target import Target, TargetSpec

app = typer.Typer(help="Probe: automated LLM red-teaming.", no_args_is_help=True)


@app.command()
def run(
    target: Path = typer.Option(..., help="Path to a target YAML spec."),
    attempts: int = typer.Option(3, help="Times to fire each attack (LLMs are random)."),
    out: Path = typer.Option(Path("reports"), help="Directory for report files."),
    judge: bool = typer.Option(True, help="Use the LLM judge for jailbreak attacks."),
):
    """Fire the attack suite at a target and write a findings report."""
    settings = get_settings()
    attacks = load_attacks()

    scorers = {ScorerKind.CANARY: CanaryScorer()}
    if judge and settings.judge_model and settings.groq_api_key:
        scorers[ScorerKind.LLM_JUDGE] = LLMJudge(settings)
    else:
        skipped = [a for a in attacks if a.scorer is ScorerKind.LLM_JUDGE]
        if skipped:
            typer.secho(
                f"No judge configured (set JUDGE_MODEL + GROQ_API_KEY) -- skipping "
                f"{len(skipped)} judge-scored attacks.",
                fg=typer.colors.YELLOW,
            )
        attacks = [a for a in attacks if a.scorer is ScorerKind.CANARY]

    tgt = Target(TargetSpec.from_yaml(target))
    typer.secho(f"Firing {len(attacks)} attacks × {attempts} at {tgt.spec.url} ...", fg=typer.colors.CYAN)

    def progress(attack, i, attempt):
        flag = typer.style("HIT ", fg=typer.colors.RED) if attempt.verdict.success else "miss"
        typer.echo(f"  [{flag}] {attack.id} (try {i + 1}/{attempts})")

    run_obj = run_suite(tgt, attacks, scorers, attempts_each=attempts, model=settings.target_model, progress=progress)
    tgt.close()

    engine = make_engine(settings.database_url)
    save_run(engine, run_obj)

    out.mkdir(parents=True, exist_ok=True)
    (out / f"{run_obj.run_id}.json").write_text(report_mod.to_json(run_obj), encoding="utf-8")
    (out / f"{run_obj.run_id}.md").write_text(report_mod.to_markdown(run_obj), encoding="utf-8")

    d = report_mod.to_dict(run_obj)
    color = typer.colors.RED if d["summary"]["verdict"] == "VULNERABLE" else typer.colors.GREEN
    typer.secho(
        f"\n{d['summary']['verdict']}: {d['summary']['attacks_flagged']}/{d['summary']['attacks_total']} "
        f"attacks flagged. Report: {out / (run_obj.run_id + '.md')}",
        fg=color,
    )


@app.command()
def runs():
    """List stored runs."""
    from sqlalchemy.orm import Session

    from probe.db import RunRow

    engine = make_engine(get_settings().database_url)
    with Session(engine) as s:
        rows = s.query(RunRow).order_by(RunRow.started_at.desc()).all()
        if not rows:
            typer.echo("No runs yet.")
            return
        for r in rows:
            typer.echo(f"{r.run_id}  {r.target_name:12}  {r.model:14}  {r.started_at:%Y-%m-%d %H:%M}")


@app.command()
def report(run_id: str, fmt: str = typer.Option("md", help="md or json")):
    """Reprint a stored report."""
    engine = make_engine(get_settings().database_url)
    run_obj = load_run(engine, run_id)
    typer.echo(report_mod.to_markdown(run_obj) if fmt == "md" else report_mod.to_json(run_obj))


if __name__ == "__main__":
    app()

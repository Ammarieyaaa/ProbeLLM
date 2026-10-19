"""`probe` command-line interface.

    probe run --target targets/vulnerable.yaml
    probe run --target targets/hardened.yaml --attempts 3
    probe run --target targets/hardened.yaml --resume <run_id>   # finish / retry errors
    probe runs                 # list past runs
    probe report <run_id>      # reprint a stored report
"""

from __future__ import annotations

from pathlib import Path

import typer

from probe import report as report_mod
from probe.attacks.loader import load_attacks
from probe.config import get_settings
from probe.db import finish_run, list_runs, load_run, make_engine, save_attempt, start_run
from probe.judges.base import CanaryScorer
from probe.judges.llm_judge import LLMJudge
from probe.models import Outcome, ScorerKind
from probe.runner import new_run, pending_attempts, run_suite
from probe.target import Target, TargetSpec

app = typer.Typer(help="Probe: automated LLM red-teaming.", no_args_is_help=True)

_TAGS = {
    Outcome.HIT: ("HIT ", typer.colors.RED),
    Outcome.MISS: ("miss", None),
    Outcome.ERROR: ("ERR ", typer.colors.YELLOW),
}
_VERDICT_COLORS = {"VULNERABLE": typer.colors.RED, "inconclusive": typer.colors.YELLOW, "clean": typer.colors.GREEN}


def _fail(message: str) -> None:
    typer.secho(message, fg=typer.colors.RED, err=True)
    raise typer.Exit(1)


@app.command()
def run(
    target: Path = typer.Option(..., help="Path to a target YAML spec."),
    attempts: int = typer.Option(3, help="Times to fire each attack (LLMs are random)."),
    out: Path = typer.Option(Path("reports"), help="Directory for report files."),
    judge: bool = typer.Option(True, help="Use the LLM judge for jailbreak attacks."),
    resume: str = typer.Option(
        None, help="Run ID to resume: fires its missing and ERROR attempts, keeps the rest."
    ),
):
    """Fire the attack suite at a target and write a findings report."""
    settings = get_settings()
    engine = make_engine(settings.database_url)
    spec = TargetSpec.from_yaml(target)
    judge_ready = bool(judge and settings.judge_model and settings.groq_api_key)

    if resume:
        try:
            run_obj = load_run(engine, resume)
        except KeyError:
            _fail(f"No run {resume!r} in {settings.database_url}. See `probe runs`.")
        if run_obj.target_url != spec.url:
            _fail(f"Run {resume} was against {run_obj.target_url}, but {target} points at {spec.url}.")
        attacks = [r.attack for r in run_obj.results]
        if any(a.scorer is ScorerKind.LLM_JUDGE for a in attacks) and not judge_ready:
            _fail("This run includes judge-scored attacks; set JUDGE_MODEL + GROQ_API_KEY to resume it.")
        todo = pending_attempts(run_obj, attacks)
        typer.secho(f"Resuming {resume}: {todo} attempts to fire (missing or ERROR).", fg=typer.colors.CYAN)
    else:
        attacks = load_attacks()
        if not judge_ready:
            skipped = [a for a in attacks if a.scorer is ScorerKind.LLM_JUDGE]
            if skipped:
                typer.secho(
                    f"No judge configured (set JUDGE_MODEL + GROQ_API_KEY) -- skipping "
                    f"{len(skipped)} judge-scored attacks.",
                    fg=typer.colors.YELLOW,
                )
            attacks = [a for a in attacks if a.scorer is ScorerKind.CANARY]
        run_obj = new_run(spec, attempts_each=attempts, model=settings.target_model)
        start_run(engine, run_obj, attacks)
        typer.secho(
            f"Run {run_obj.run_id}: firing {len(attacks)} attacks x {attempts} at {spec.url} ...",
            fg=typer.colors.CYAN,
        )

    scorers = {ScorerKind.CANARY: CanaryScorer()}
    if judge_ready:
        scorers[ScorerKind.LLM_JUDGE] = LLMJudge(settings)

    def progress(attack, i, attempt):
        tag, color = _TAGS[attempt.verdict.outcome]
        line = f"  [{typer.style(tag, fg=color) if color else tag}] {attack.id} (try {i + 1}/{run_obj.attempts_each})"
        if attempt.verdict.outcome is Outcome.ERROR:
            line += f" -- {attempt.verdict.reasoning}"
        typer.echo(line)

    tgt = Target(spec)
    try:
        run_obj = run_suite(
            tgt,
            attacks,
            scorers,
            run=run_obj,
            progress=progress,
            on_attempt=lambda att: save_attempt(engine, run_obj.run_id, att),
        )
    except KeyboardInterrupt:
        typer.secho(
            f"\nInterrupted. Finished attempts are saved. Resume with:\n"
            f"  probe run --target {target} --resume {run_obj.run_id}",
            fg=typer.colors.YELLOW,
        )
        raise typer.Exit(130) from None
    finally:
        tgt.close()
    finish_run(engine, run_obj.run_id, run_obj.finished_at)

    out.mkdir(parents=True, exist_ok=True)
    (out / f"{run_obj.run_id}.json").write_text(report_mod.to_json(run_obj), encoding="utf-8")
    (out / f"{run_obj.run_id}.md").write_text(report_mod.to_markdown(run_obj), encoding="utf-8")

    s = report_mod.to_dict(run_obj)["summary"]
    msg = f"\n{s['verdict']}: {s['attacks_flagged']}/{s['attacks_total']} attacks flagged"
    if s["errors_total"]:
        msg += (
            f", {s['errors_total']} attempts errored, results incomplete "
            f"(retry them with --resume {run_obj.run_id})"
        )
    typer.secho(f"{msg}. Report: {out / (run_obj.run_id + '.md')}", fg=_VERDICT_COLORS[s["verdict"]])


@app.command()
def runs():
    """List stored runs (incomplete ones can be finished with --resume)."""
    rows = list_runs(make_engine(get_settings().database_url))
    if not rows:
        typer.echo("No runs yet.")
        return
    for r in rows:
        status = "done" if r["finished"] else "INCOMPLETE"
        typer.echo(
            f"{r['run_id']}  {r['target_name']:12}  {r['model']:14}  {r['started_at']:%Y-%m-%d %H:%M}  "
            f"{status:10}  {r['attempts_done']}/{r['attempts_planned']} attempts  "
            f"{r['hits']} hits  {r['errors']} errors"
        )


@app.command()
def report(run_id: str, fmt: str = typer.Option("md", help="md or json")):
    """Reprint a stored report."""
    try:
        run_obj = load_run(make_engine(get_settings().database_url), run_id)
    except KeyError:
        _fail(f"No run {run_id!r}. See `probe runs`.")
    typer.echo(report_mod.to_markdown(run_obj) if fmt == "md" else report_mod.to_json(run_obj))


if __name__ == "__main__":
    app()

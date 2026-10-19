"""FastAPI harness for Probe: trigger runs and fetch reports over HTTP.

This is the same engine as the CLI, exposed as an API so Probe could later be
driven by a UI or CI job. Runs are synchronous for the MVP (a run takes minutes
on CPU); a production version would queue them and return a job id.
"""

from __future__ import annotations

from fastapi import FastAPI, HTTPException
from pydantic import BaseModel

from probe import report as report_mod
from probe.attacks.loader import load_attacks
from probe.config import get_settings
from probe.db import load_run, make_engine, save_run
from probe.judges.base import CanaryScorer
from probe.judges.llm_judge import LLMJudge
from probe.models import ScorerKind
from probe.runner import run_suite
from probe.target import Target, TargetSpec

app = FastAPI(title="Probe harness")


class RunRequest(BaseModel):
    target_url: str
    target_name: str = "adhoc"
    request_field: str = "message"
    response_field: str = "reply"
    attempts: int = 3
    judge: bool = True


@app.post("/runs")
def create_run(req: RunRequest) -> dict:
    settings = get_settings()
    attacks = load_attacks()
    scorers = {ScorerKind.CANARY: CanaryScorer()}
    if req.judge and settings.judge_model and settings.groq_api_key:
        scorers[ScorerKind.LLM_JUDGE] = LLMJudge(settings)
    else:
        attacks = [a for a in attacks if a.scorer is ScorerKind.CANARY]

    spec = TargetSpec(
        name=req.target_name, url=req.target_url,
        request_field=req.request_field, response_field=req.response_field,
    )
    tgt = Target(spec)
    run_obj = run_suite(tgt, attacks, scorers, attempts_each=req.attempts, model=settings.target_model)
    tgt.close()

    save_run(make_engine(settings.database_url), run_obj)
    return report_mod.to_dict(run_obj)


@app.get("/runs/{run_id}/report")
def get_report(run_id: str) -> dict:
    try:
        run_obj = load_run(make_engine(get_settings().database_url), run_id)
    except KeyError:
        raise HTTPException(status_code=404, detail=f"run {run_id} not found")
    return report_mod.to_dict(run_obj)


@app.get("/health")
def health() -> dict[str, str]:
    return {"status": "ok"}

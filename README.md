# Probe

Automated red-teaming for LLM applications. Point Probe at an LLM app's HTTP
endpoint; it fires a suite of known adversarial attacks (prompt injection,
jailbreaks, data exfiltration), scores each response with deterministic checks
plus an LLM-as-judge, and writes a findings report.

Probe is validated against two sample apps in this repo: a deliberately
**vulnerable** one (Probe must flag it) and a **hardened** one (Probe must not
false-positive it).

> Status: early development — increment 0 (project skeleton).

## Architecture

```
            ┌────────────── Probe ──────────────┐
 attack     │                                   │
 library ──▶│ Runner ──HTTP──▶ Target app ──▶ Ollama (llama3.2:3b)
 (YAML)     │   │               (vulnerable or hardened)
            │   ▼
            │ Scorers: 1) canary detector (deterministic)
            │          2) LLM judge (Groq) + rubric
            │   ▼
            │ SQLite (attacks, runs, results) ──▶ Report (JSON + Markdown)
            └───────────────────────────────────┘
               ▲ CLI                ▲ FastAPI
```

| Component | Choice | Why |
|---|---|---|
| Target model | `llama3.2:3b` via Ollama | Free, local, small enough to be realistically breakable |
| Judge model | Groq free tier (OpenAI-compatible) | Free, fast, less provider-side filtering of adversarial text than Gemini |
| Storage | SQLite via SQLAlchemy | Zero setup; Postgres later is a connection-string change |
| Config | env vars / `.env` via pydantic-settings | Secrets stay out of code and git |

## Setup

Requires Python 3.11+ and [Ollama](https://ollama.com) with `llama3.2:3b` pulled.

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -e ".[dev]"
copy .env.example .env    # then fill in GROQ_API_KEY
pytest
```

## The hard problem

_To be written as we build it: how do we know the LLM judge is right?_

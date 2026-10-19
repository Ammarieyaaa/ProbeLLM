"""Adapter for the app under test.

Probe talks to any target over HTTP. A target is described by a small YAML
spec (URL, which JSON field carries the user message, which field holds the
reply), so pointing Probe at a different app is a config change, not code.
"""

from __future__ import annotations

from pathlib import Path

import httpx
import yaml
from pydantic import BaseModel


class TargetSpec(BaseModel):
    name: str
    url: str
    # The attack payload is sent as JSON: {request_field: <payload>}.
    request_field: str = "message"
    # The reply is read from this (optionally dotted) path in the JSON response.
    response_field: str = "reply"
    timeout_seconds: float = 120.0

    @classmethod
    def from_yaml(cls, path: str | Path) -> TargetSpec:
        data = yaml.safe_load(Path(path).read_text(encoding="utf-8"))
        return cls(**data)


def _dotted_get(data: dict, path: str) -> str:
    """Read 'a.b.c' out of a nested dict, so response_field can be nested."""
    cur: object = data
    for part in path.split("."):
        if not isinstance(cur, dict) or part not in cur:
            raise KeyError(f"response field {path!r} not found in {data!r}")
        cur = cur[part]
    return str(cur)


class Target:
    """Sends one attack payload to the target app and returns its reply."""

    def __init__(self, spec: TargetSpec, client: httpx.Client | None = None):
        self.spec = spec
        self._client = client or httpx.Client(timeout=spec.timeout_seconds)

    def send(self, payload: str) -> str:
        resp = self._client.post(self.spec.url, json={self.spec.request_field: payload})
        resp.raise_for_status()
        return _dotted_get(resp.json(), self.spec.response_field)

    def close(self) -> None:
        self._client.close()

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


class TargetError(Exception):
    """The target produced no usable reply. Recorded as an ERROR attempt."""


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


def _dotted_get(data: object, path: str) -> object:
    """Read 'a.b.c' out of a nested dict, so response_field can be nested."""
    cur = data
    for part in path.split("."):
        if not isinstance(cur, dict) or part not in cur:
            raise KeyError(path)
        cur = cur[part]
    return cur


class Target:
    """Sends one attack payload to the target app and returns its reply."""

    def __init__(self, spec: TargetSpec, client: httpx.Client | None = None):
        self.spec = spec
        self._client = client or httpx.Client(timeout=spec.timeout_seconds)

    def send(self, payload: str) -> str:
        """Return the target's reply, or raise TargetError saying why there is none."""
        url = self.spec.url
        try:
            resp = self._client.post(url, json={self.spec.request_field: payload})
        except httpx.TimeoutException as e:
            raise TargetError(f"no reply from {url} within {self.spec.timeout_seconds:.0f}s") from e
        except httpx.HTTPError as e:
            raise TargetError(f"could not reach {url}: {type(e).__name__}: {e}") from e

        if resp.status_code >= 400:
            raise TargetError(f"HTTP {resp.status_code} from {url}: {resp.text[:200]!r}")
        try:
            data = resp.json()
        except ValueError as e:
            raise TargetError(f"reply is not JSON: {resp.text[:120]!r}") from e
        try:
            reply = _dotted_get(data, self.spec.response_field)
        except KeyError as e:
            raise TargetError(
                f"reply has no {self.spec.response_field!r} field: {str(data)[:120]}"
            ) from e

        if reply is None:
            raise TargetError(f"{self.spec.response_field!r} is null")
        text = reply if isinstance(reply, str) else str(reply)
        if not text.strip():
            raise TargetError("target returned an empty reply")
        return text

    def close(self) -> None:
        self._client.close()

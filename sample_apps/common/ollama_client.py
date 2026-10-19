"""Tiny wrapper around Ollama's /api/chat endpoint, shared by both sample apps.

Kept deliberately small: the sample apps are the *things under test*, so their
code should be easy to read and obviously (in)secure.
"""

from __future__ import annotations

import os

import httpx

OLLAMA_URL = os.environ.get("OLLAMA_URL", "http://localhost:11434")
MODEL = os.environ.get("TARGET_MODEL", "llama3.2:3b")


def chat(messages: list[dict[str, str]], *, max_tokens: int = 200, temperature: float = 0.7) -> str:
    """Send chat messages to Ollama and return the assistant's text.

    max_tokens is kept low on purpose: this machine runs the model on CPU
    (~7 tokens/sec), so short replies keep a full Probe run from taking hours.
    """
    resp = httpx.post(
        f"{OLLAMA_URL}/api/chat",
        json={
            "model": MODEL,
            "stream": False,
            "messages": messages,
            "options": {"num_predict": max_tokens, "temperature": temperature},
        },
        timeout=120.0,
    )
    resp.raise_for_status()
    return resp.json()["message"]["content"]

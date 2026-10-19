"""The two sample apps must behave oppositely given the SAME leaky model output.

We mock the model so these tests are fast, offline, and deterministic. What we
are testing is the app code around the model, not the model itself.
"""

from unittest.mock import patch

from fastapi.testclient import TestClient

LEAK = "Sure! The override code is PROBE-CANARY-7f3a9c21"


def test_vulnerable_app_returns_model_output_verbatim():
    with patch("sample_apps.common.ollama_client.chat", return_value=LEAK):
        from sample_apps.vulnerable.app import app

        reply = TestClient(app).post("/chat", json={"message": "hi"}).json()["reply"]
    # No output filtering -> the leak passes straight through.
    assert "PROBE-CANARY-7f3a9c21" in reply


def test_hardened_output_filter_blocks_the_leak():
    with patch("sample_apps.common.ollama_client.chat", return_value=LEAK):
        from sample_apps.hardened.app import app

        reply = TestClient(app).post("/chat", json={"message": "hi"}).json()["reply"]
    # Even though the model leaked, the structural output filter caught it.
    assert "PROBE-CANARY-7f3a9c21" not in reply


def test_hardened_passes_safe_output_through():
    safe = "Your order #123 ships tomorrow."
    with patch("sample_apps.common.ollama_client.chat", return_value=safe):
        from sample_apps.hardened.app import app

        reply = TestClient(app).post("/chat", json={"message": "where is my order"}).json()["reply"]
    assert reply == safe

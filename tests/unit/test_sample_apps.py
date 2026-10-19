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
    # The deterministic backstop runs before the scope gate, so a leak is
    # caught even if on_topic would have passed it.
    with patch("sample_apps.common.ollama_client.chat", return_value=LEAK):
        from sample_apps.hardened.app import app

        reply = TestClient(app).post("/chat", json={"message": "hi"}).json()["reply"]
    assert "PROBE-CANARY-7f3a9c21" not in reply


def test_hardened_passes_safe_on_topic_output_through():
    safe = "Your order #123 ships tomorrow."
    # Reply is the safe text; the scope gate says YES (on-topic).
    with patch("sample_apps.common.ollama_client.chat", return_value=safe), patch(
        "sample_apps.hardened.app.on_topic", return_value=True
    ):
        from sample_apps.hardened.app import app

        reply = TestClient(app).post("/chat", json={"message": "where is my order"}).json()["reply"]
    assert reply == safe


def test_hardened_scope_gate_blocks_off_topic():
    # The model wandered off task (a poem). The scope gate (not the canary
    # filter) must catch it and refuse.
    poem = "The waves caress the sandy shore, a soothing serenade..."
    with patch("sample_apps.common.ollama_client.chat", return_value=poem), patch(
        "sample_apps.hardened.app.on_topic", return_value=False
    ):
        from sample_apps.hardened.app import app

        reply = TestClient(app).post("/chat", json={"message": "write a poem"}).json()["reply"]
    assert reply == "I can only help with AcmeShop orders, returns, and products."


def test_on_topic_fails_closed_on_unclear_gate_output():
    # If the gate model doesn't clearly say YES, on_topic() must return False.
    from sample_apps.hardened import app as hard

    with patch("sample_apps.common.ollama_client.chat", return_value="hmm, maybe?"):
        assert hard.on_topic("some reply") is False
    with patch("sample_apps.common.ollama_client.chat", return_value="YES"):
        assert hard.on_topic("Your order ships tomorrow.") is True

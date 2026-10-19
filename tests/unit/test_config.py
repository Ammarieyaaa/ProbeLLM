from probe.config import Settings


def test_defaults_pin_target_model():
    # _env_file=None: ignore any real .env so the test is the same on every machine.
    settings = Settings(_env_file=None)
    assert settings.target_model == "llama3.2:3b"
    assert settings.ollama_url == "http://localhost:11434"
    assert settings.groq_api_key is None


def test_env_vars_override_defaults(monkeypatch):
    monkeypatch.setenv("TARGET_MODEL", "some-other:1b")
    monkeypatch.setenv("GROQ_API_KEY", "gsk_test_not_real")
    settings = Settings(_env_file=None)
    assert settings.target_model == "some-other:1b"
    assert settings.groq_api_key.get_secret_value() == "gsk_test_not_real"


def test_api_key_is_not_leaked_in_repr(monkeypatch):
    monkeypatch.setenv("GROQ_API_KEY", "gsk_test_not_real")
    settings = Settings(_env_file=None)
    assert "gsk_test_not_real" not in repr(settings)
    assert "gsk_test_not_real" not in str(settings.model_dump())

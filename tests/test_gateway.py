import json

import pytest
from fastapi.testclient import TestClient

from privacy_guard import BlockedPromptError, Conversation, EchoProvider, PrivacyGateway
from privacy_guard import api as api_module
from privacy_guard.api import app
from privacy_guard.cli import main
from privacy_guard.providers import LLMProvider, ProviderError, get_provider


class ScriptedProvider(LLMProvider):
    """Pretends to be an LLM that refers back to placeholders."""

    name = "scripted"

    def __init__(self, reply: str):
        self.reply = reply
        self.seen: list[str] = []

    def complete(self, prompt, system=None):
        self.seen.append(prompt)
        return self.reply


def test_model_never_sees_pii_and_answer_is_restored():
    provider = ScriptedProvider("I will email <EMAIL_1> and SMS <PHONE_1>.")
    gw = PrivacyGateway(provider)
    res = gw.ask("Write to ali@example.com and +92 300 1234567 about the refund")

    assert "ali@example.com" not in provider.seen[0]
    assert "+92 300 1234567" not in provider.seen[0]
    assert res.answer == "I will email ali@example.com and SMS +92 300 1234567."
    assert res.raw_answer == provider.reply


def test_system_instruction_sent_only_when_needed():
    echo = EchoProvider()
    gw = PrivacyGateway(echo)
    gw.ask("hello there")
    assert echo.last_system is None
    gw.ask("hello a@b.com")
    assert "placeholders" in echo.last_system


def test_blocking_high_risk_prompts():
    gw = PrivacyGateway(EchoProvider(), block_at="HIGH")
    with pytest.raises(BlockedPromptError) as exc:
        gw.ask("card 4111111111111111 password=abc12345 pin is 9876")
    assert exc.value.result.risk_level == "HIGH"


def test_conversation_keeps_placeholders_stable():
    provider = ScriptedProvider("ok <EMAIL_1>")
    gw = PrivacyGateway(provider)
    convo = Conversation()
    gw.ask("my email is ali@example.com", convo)
    second = gw.ask("also cc bob@example.com and ali@example.com", convo)
    assert provider.seen[1] == "also cc <EMAIL_2> and <EMAIL_1>"
    assert second.answer == "ok ali@example.com"


def test_unknown_provider():
    with pytest.raises(ProviderError):
        get_provider("nope")


def test_missing_api_key(monkeypatch):
    monkeypatch.delenv("GEMINI_API_KEY", raising=False)
    with pytest.raises(ProviderError):
        get_provider("gemini")


@pytest.fixture
def client(monkeypatch):
    monkeypatch.setenv("PRIVACY_GUARD_API_KEYS", "test-key-1,test-key-2")
    monkeypatch.delenv("PRIVACY_GUARD_DEV_MODE", raising=False)
    monkeypatch.delenv("PRIVACY_GUARD_ALLOWED_PROVIDERS", raising=False)
    return TestClient(app, headers={"X-API-Key": "test-key-2"})


def test_api_analyze_and_chat(client):
    r = client.post("/v1/analyze", json={"text": "acct no 1234567890123 ali@example.com"})
    assert r.status_code == 200
    body = r.json()
    assert body["redacted_text"] == "acct no <ACCOUNT_NUMBER_1> <EMAIL_1>"
    assert body["mapping"] == {}
    assert r.headers["cache-control"] == "no-store"

    r = client.post("/v1/chat", json={"prompt": "hi ali@example.com", "provider": "echo"})
    assert r.status_code == 200
    assert r.json()["sent_prompt"] == "hi <EMAIL_1>"
    assert r.json()["answer"] == "[echo] I received: hi ali@example.com"

    r = client.post(
        "/v1/chat", json={"prompt": "password=abc12345 card 4111111111111111 pin is 1234", "block_at": "MEDIUM"}
    )
    assert r.status_code == 422
    assert "abc12345" not in r.text  # block report never echoes secrets


def test_api_requires_valid_key(client):
    assert client.post("/v1/analyze", json={"text": "x"}, headers={"X-API-Key": "wrong"}).status_code == 401
    bare = TestClient(app)
    assert bare.post("/v1/analyze", json={"text": "x"}).status_code == 401
    assert bare.get("/health").status_code == 200


def test_api_refuses_when_no_keys_configured(monkeypatch):
    monkeypatch.delenv("PRIVACY_GUARD_API_KEYS", raising=False)
    monkeypatch.delenv("PRIVACY_GUARD_DEV_MODE", raising=False)
    assert TestClient(app).post("/v1/analyze", json={"text": "x"}).status_code == 503
    monkeypatch.setenv("PRIVACY_GUARD_DEV_MODE", "true")
    assert TestClient(app).post("/v1/analyze", json={"text": "x"}).status_code == 200


def test_api_blocks_disallowed_provider_and_bad_input(client):
    assert client.post("/v1/chat", json={"prompt": "hi", "provider": "gemini"}).status_code == 403
    bad_model = {"prompt": "hi", "provider": "echo", "model": "../../evil?x="}
    assert client.post("/v1/chat", json=bad_model).status_code == 422
    huge = "a" * (api_module.MAX_TEXT_CHARS + 1)
    assert client.post("/v1/analyze", json={"text": huge}).status_code in (413, 422)


def test_provider_errors_do_not_leak_upstream_body(monkeypatch):
    import httpx

    monkeypatch.setenv("GEMINI_API_KEY", "dummy")

    def fake_post(*args, **kwargs):
        return httpx.Response(400, text="API key AIzaLEAKED is invalid", request=httpx.Request("POST", "https://x"))

    monkeypatch.setattr(httpx, "post", fake_post)
    with pytest.raises(ProviderError) as exc:
        get_provider("gemini").complete("hi")
    assert "LEAKED" not in str(exc.value)


def test_provider_rejects_unsafe_config(monkeypatch):
    monkeypatch.setenv("OPENAI_API_KEY", "dummy")
    with pytest.raises(ProviderError):
        get_provider("openai", base_url="http://evil.example.com/v1")
    with pytest.raises(ProviderError):
        get_provider("openai", model="gpt/../../admin")


def test_cli_scan_and_redact(capsys):
    assert main(["scan", "mail a@b.com"]) == 0
    assert json.loads(capsys.readouterr().out)["counts"] == {"EMAIL": 1}
    assert main(["redact", "mail a@b.com"]) == 0
    assert capsys.readouterr().out.strip() == "mail <EMAIL_1>"

# LLM Privacy Guard

![Python](https://img.shields.io/badge/python-3.10%2B-blue) ![License](https://img.shields.io/badge/license-MIT-green) ![Tests](https://img.shields.io/badge/tests-pytest-brightgreen)

A **privacy firewall for LLM prompts**. It scans text for **API keys, tokens, passwords, phone numbers, bank account numbers, IBANs, card numbers, CNICs, emails and IPs**, swaps them for placeholders such as `<PHONE_1>`, and only then sends the prompt to **Gemini, ChatGPT** or any OpenAI-compatible model. When the answer comes back, the placeholders are **restored** so the user still sees the real values. The model never does.

Built for fintech and support teams who want to use LLMs on tickets, logs and transaction data without leaking customer data or credentials.

---

## How It Works

```mermaid
sequenceDiagram
    participant U as User / App
    participant G as PrivacyGateway
    participant R as Redactor
    participant L as LLM (Gemini / ChatGPT)

    U->>G: "Refund ali@example.com, acct no 0123456789012"
    G->>R: scan + redact
    R-->>G: "Refund <EMAIL_1>, acct no <ACCOUNT_NUMBER_1>" + mapping + risk report
    alt risk >= block_at
        G-->>U: 422 Blocked (risk report, no data sent)
    else allowed
        G->>L: redacted prompt + "keep placeholders" instruction
        L-->>G: "Email sent to <EMAIL_1>"
        G->>G: restore placeholders from mapping
        G-->>U: "Email sent to ali@example.com"
    end
```

---

## What It Detects

| Entity | Example | How |
| :--- | :--- | :--- |
| `PRIVATE_KEY` | `-----BEGIN RSA PRIVATE KEY-----...` | PEM block |
| `JWT` | `eyJhbGci...` | 3-part base64url token |
| `API_KEY` | OpenAI `sk-...`, Google `AIza...`, AWS `AKIA...`, GitHub `ghp_...`, Slack `xox...` | Known vendor formats |
| `BEARER_TOKEN` | `Authorization: Bearer abc...` | Header context |
| `URL_CREDENTIALS` | `postgres://user:pass@host` | Password part only |
| `SECRET` | `password=...`, `DB_PASSWORD=...`, `"api_key": "..."`, `my pin is 1234` | Key/value context, value only |
| `CREDIT_CARD` | `4111 1111 1111 1111` | **Luhn** checksum |
| `IBAN` | `PK36SCBL0000001123456702` | **Mod-97** checksum |
| `ACCOUNT_NUMBER` | `Account No: 0102 3456 7890` | Context aware |
| `CNIC` | `42101-1234567-1` | Pakistan national ID format |
| `PHONE` | `+92 300 1234567`, `0300-1234567`, `+44 20 7946 0958` | Intl + local, 10–15 digits |
| `EMAIL` | `ali@example.com` | RFC-ish pattern |
| `IP_ADDRESS` | `10.20.30.40` | Validated IPv4 |

Checksums (Luhn, mod-97) keep false positives low, so ordinary numbers like `2024`, `99.9%` or order ids aren't masked. You can also add your own detectors, e.g. internal customer ids.

---

## Key Features
- **Reversible tokenization:** `<EMAIL_1>` in the prompt, real email back in the answer. The same value always gets the same placeholder, even across turns of a conversation.
- **Irreversible mask mode:** `[REDACTED_EMAIL]` when nothing should ever be restored (e.g. logs for analytics).
- **Risk analyzer:** every prompt gets a 0–100 score and a `NONE/LOW/MEDIUM/HIGH` level, and the reports never contain the raw values.
- **Policy blocking:** `block_at="HIGH"` refuses to send dangerous prompts at all.
- **Provider agnostic:** Gemini and OpenAI (or any OpenAI-compatible endpoint) over plain REST, plus an offline `echo` provider for demos and tests.
- **Zero-dependency core:** the detection engine is standard library only. HTTP and API extras are optional.
- **Three ways to use it:** Python library, CLI, or a FastAPI proxy service (Docker ready).

---

## Quick Start

```bash
python -m venv .venv
# Windows: .venv\Scripts\activate    Linux/macOS: source .venv/bin/activate
pip install -e ".[dev]"
pytest
```

### CLI
```bash
privacy-guard scan   examples/sample_prompt.txt          # JSON risk report only
privacy-guard redact examples/sample_prompt.txt          # print sanitized text
privacy-guard ask    examples/sample_prompt.txt --show-sent               # offline echo demo
privacy-guard ask "Summarise: ..." --provider gemini --block-at HIGH      # real model
```

Example (`redact`):
```text
Email: <EMAIL_1>
Mobile: <PHONE_1> (alt: <PHONE_2>)
CNIC: <CNIC_1>
Account No: <ACCOUNT_NUMBER_1>
IBAN: <IBAN_1>
Card used: <CREDIT_CARD_1>
Authorization: Bearer <JWT_1>
the staging config still contains: DB_PASSWORD=<SECRET_1>
```

### Python
```python
from privacy_guard import PrivacyGateway, Redactor, get_provider

gateway = PrivacyGateway(get_provider("gemini"), Redactor(), block_at="HIGH")
res = gateway.ask("Draft an SMS to +92 321 4567890 confirming refund to acct no 0102345678901234")

print(res.sent_prompt)  # Draft an SMS to <PHONE_1> confirming refund to acct no <ACCOUNT_NUMBER_1>
print(res.answer)  # model reply with real values restored
print(res.report)  # {'risk_level': 'HIGH', 'counts': {...}, ...}
```

### REST API
```bash
cp .env.example .env      # set PRIVACY_GUARD_API_KEYS, and GEMINI_API_KEY / OPENAI_API_KEY if needed
uvicorn privacy_guard.api:app --env-file .env
# or: docker build -t llm-privacy-guard . && docker run -p 127.0.0.1:8000:8000 --env-file .env llm-privacy-guard

curl -X POST http://localhost:8000/v1/chat \
  -H "X-API-Key: <one of PRIVACY_GUARD_API_KEYS>" -H "Content-Type: application/json" \
  -d '{"prompt": "Refund acct no 0123456789012 for ali@example.com", "provider": "gemini", "block_at": "HIGH"}'
```
Swagger UI: `http://localhost:8000/docs`

| Method | Route | Purpose |
| :--- | :--- | :--- |
| `POST` | `/v1/analyze` | Scan + redact only, returns risk report (`?include_mapping=true` to get originals back) |
| `POST` | `/v1/chat` | Redact → call provider → restore. `422` if blocked |
| `GET` | `/health` | Liveness probe (no auth) |

---

## Configuration

| Variable | Default | Purpose |
| :--- | :--- | :--- |
| `PRIVACY_GUARD_API_KEYS` | *(none → service refuses requests)* | Comma separated client keys for the `X-API-Key` header |
| `PRIVACY_GUARD_ALLOWED_PROVIDERS` | `echo` | Which providers clients may call, e.g. `echo,gemini` |
| `PRIVACY_GUARD_MAX_CHARS` | `50000` | Max prompt size |
| `PRIVACY_GUARD_DEV_MODE` | `false` | Allow unauthenticated calls (local only) |
| `GEMINI_API_KEY` / `GEMINI_MODEL` | – / `gemini-2.5-flash` | Gemini |
| `OPENAI_API_KEY` / `OPENAI_MODEL` / `OPENAI_BASE_URL` | – / `gpt-4o-mini` / `https://api.openai.com/v1` | OpenAI or compatible |

---

## Security

| Threat | Mitigation |
| :--- | :--- |
| Unauthorised use of the proxy (and your LLM budget) | `X-API-Key` required, keys compared with `hmac.compare_digest`; fails **closed** when no keys are configured; real providers must be explicitly allow-listed |
| ReDoS / resource exhaustion | All regexes are bounded and tested against adversarial 100 KB inputs; O(n log n) overlap resolution; prompt and request-body size limits (incl. chunked uploads) |
| Leaking secrets via errors or logs | Upstream error bodies are logged in short form and never returned; logs and reports contain counts and masked previews only |
| Path / URL injection via `model` | Model names validated against a strict pattern; `OPENAI_BASE_URL` must be `https://` (http only for localhost); redirects not followed |
| Caching of restored PII | `Cache-Control: no-store` and `X-Content-Type-Options: nosniff` on every response |
| Container breakout impact | Docker image runs as an unprivileged user |
| Vulnerable code / dependencies | CI runs `ruff`, `bandit` and `pip-audit` on every push |
| Secrets in the repo | `.env` is git-ignored; test fixtures build fake keys at runtime so secret scanners stay quiet |

## Project Structure
```text
src/privacy_guard/
├── detectors.py   # regex + checksum detectors (stdlib only)
├── redactor.py    # overlap resolution, placeholders, restore, risk scoring
├── providers.py   # Gemini, OpenAI, Echo adapters (REST via httpx)
├── gateway.py     # redact -> send -> restore, blocking policy, conversations
├── cli.py         # privacy-guard command
└── api.py         # FastAPI proxy
tests/             # 52 pytest cases incl. API auth, ReDoS and leak tests
```

## Limitations
Pattern-based detection doesn't catch free-text PII such as names or street addresses. For that, plug in an NER model (e.g. spaCy or Microsoft Presidio) as an extra `Detector`. Always treat this as one layer of defence, not a compliance guarantee.

## License
MIT

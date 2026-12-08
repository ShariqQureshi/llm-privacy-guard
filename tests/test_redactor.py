import pytest

from privacy_guard import Mode, Redactor, build_custom_detector
from privacy_guard.detectors import iban_valid, luhn_valid

# Fake credentials are assembled at runtime so secret scanners don't flag the repo.
FAKE_GOOGLE_KEY = "AIza" + "Sy" + "A" * 33
FAKE_OPENAI_KEY = "sk-proj-" + "abc123XYZ" * 4
FAKE_JWT = (
    "eyJhbGciOiJIUzI1NiJ9" + "." + "eyJzdWIiOiIxMjM0NTY3ODkwIn0" + "." + "dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U"
)


@pytest.fixture
def r():
    return Redactor()


@pytest.mark.parametrize(
    "text, entity, secret",
    [
        ("email me at shariq.dev@example.com today", "EMAIL", "shariq.dev@example.com"),
        ("my number is +92 300 1234567", "PHONE", "+92 300 1234567"),
        ("call 0300-1234567 after 5", "PHONE", "0300-1234567"),
        ("CNIC 42101-1234567-1 attached", "CNIC", "42101-1234567-1"),
        ("card 4111 1111 1111 1111 exp 12/29", "CREDIT_CARD", "4111 1111 1111 1111"),
        ("IBAN PK36SCBL0000001123456702 please", "IBAN", "PK36SCBL0000001123456702"),
        ("transfer to account no: 0012345678901 now", "ACCOUNT_NUMBER", "0012345678901"),
        ("server at 10.20.30.40 is down", "IP_ADDRESS", "10.20.30.40"),
        (f"key {FAKE_GOOGLE_KEY} for gemini", "API_KEY", FAKE_GOOGLE_KEY),
        (f"OPENAI={FAKE_OPENAI_KEY}", "API_KEY", FAKE_OPENAI_KEY),
        (f"token {FAKE_JWT}", "JWT", FAKE_JWT),
        ("Authorization: Bearer abcDEF1234567890ghiJKL", "BEARER_TOKEN", "abcDEF1234567890ghiJKL"),
        ("db password=Hunter2!x and user=sa", "SECRET", "Hunter2!x"),
        ("my pin is 4321", "SECRET", "4321"),
        ("DB_PASSWORD=Pr0d!Secret#2026", "SECRET", "Pr0d!Secret#2026"),
        ("Server=sql01;User Id=svc;Password=SvcP@ss99;", "SECRET", "SvcP@ss99"),
        ('{"api_key": "abcd1234efgh"}', "SECRET", "abcd1234efgh"),
        ("postgres://admin:S3cr3tPass@db.local:5432/app", "URL_CREDENTIALS", "S3cr3tPass"),
    ],
)
def test_detects_entities(r, text, entity, secret):
    result = r.redact(text)
    assert secret not in result.redacted_text, result.redacted_text
    assert entity in result.counts, result.counts
    assert result.mapping[f"<{entity}_1>"] == secret


def test_keeps_context_for_key_value_secrets(r):
    out = r.redact("password=Hunter2!x").redacted_text
    assert out == "password=<SECRET_1>"


def test_private_key_block(r):
    pem = "-----BEGIN RSA PRIVATE KEY-----\nMIIEow" + "A" * 40 + "\n-----END RSA PRIVATE KEY-----"
    out = r.redact(f"here: {pem} end").redacted_text
    assert out == "here: <PRIVATE_KEY_1> end"


def test_no_false_positives_on_plain_text(r):
    text = "In 2024 we shipped version 3.2 to 150 merchants with 99.9% uptime on port 8080."
    result = r.redact(text)
    assert result.findings == []
    assert result.redacted_text == text
    assert result.risk_level == "NONE"


def test_invalid_card_is_not_flagged(r):
    assert "CREDIT_CARD" not in r.redact("order 4111 1111 1111 1112").counts


def test_same_value_reuses_placeholder(r):
    result = r.redact("a@b.com wrote to c@d.com and a@b.com replied")
    assert result.redacted_text == "<EMAIL_1> wrote to <EMAIL_2> and <EMAIL_1> replied"


def test_restore_round_trip(r):
    text = "Email ali@example.com, phone +44 20 7946 0958"
    result = r.redact(text)
    assert Redactor.restore(result.redacted_text, result.mapping) == text


def test_restore_ignores_unknown_placeholders(r):
    assert Redactor.restore("hi <EMAIL_9>", {"<EMAIL_1>": "x@y.com"}) == "hi <EMAIL_9>"


def test_mask_mode_is_irreversible():
    result = Redactor(mode=Mode.MASK).redact("mail ali@example.com")
    assert result.redacted_text == "mail [REDACTED_EMAIL]"
    assert result.mapping == {}


def test_enable_disable_and_allow_list():
    text = "ali@example.com +92 300 1234567"
    assert Redactor(enabled=["EMAIL"]).redact(text).counts == {"EMAIL": 1}
    assert Redactor(disabled=["EMAIL"]).redact(text).counts == {"PHONE": 1}
    assert "EMAIL" not in Redactor(allow_list=["ali@example.com"]).redact(text).counts


def test_custom_detector():
    det = build_custom_detector("CUSTOMER_ID", r"\bCUST-\d{6}\b")
    result = Redactor(detectors=[det]).redact("refund CUST-004512 today")
    assert result.redacted_text == "refund <CUSTOMER_ID_1> today"


def test_risk_report_levels(r):
    low = r.redact("contact a@b.com")
    high = r.redact(f"key {FAKE_OPENAI_KEY} card 4111111111111111 password=abcd1234")
    assert low.risk_level == "LOW"
    assert high.risk_level == "HIGH"
    report = high.report()
    assert report["total_findings"] == 3
    assert all("value" not in f for f in report["findings"])  # never leaks raw values


def test_validators():
    assert luhn_valid("4111111111111111")
    assert not luhn_valid("1234567812345678")
    assert iban_valid("GB82 WEST 1234 5698 7654 32")
    assert not iban_valid("GB00WEST12345698765432")


@pytest.mark.parametrize(
    "payload",
    [
        "x@" + "a." * 50000,
        "1." * 50000,
        "-----BEGIN RSA PRIVATE KEY-----" * 3000,
        "a" * 50000 + "@" + "b" * 50000,
        "http://" + "a:" * 50000,
        "account no " + "1 " * 50000,
        "+9" + " 12" * 30000,
    ],
)
def test_no_catastrophic_backtracking(r, payload):
    import time

    start = time.perf_counter()
    r.redact(payload)
    assert time.perf_counter() - start < 3, "possible ReDoS"


def test_input_size_limit():
    from privacy_guard import InputTooLargeError

    with pytest.raises(InputTooLargeError):
        Redactor(max_chars=10).redact("x" * 11)

"""Detectors for sensitive data (PII, secrets, financial identifiers).

Each detector is a compiled regex plus an optional validator. Regexes may
expose a named group ``value``; when present only that group is masked, so
``password=hunter2`` becomes ``password=<SECRET_1>`` and keeps its context.

Detectors are standard-library only, so the core engine has zero dependencies.
"""

from __future__ import annotations

import ipaddress
import re
from collections.abc import Callable, Iterable
from dataclasses import dataclass


@dataclass(frozen=True)
class Finding:
    entity: str
    start: int
    end: int
    value: str
    priority: int


@dataclass
class Detector:
    entity: str
    pattern: re.Pattern[str]
    priority: int = 50
    validator: Callable[[str], bool] | None = None
    description: str = ""

    def find(self, text: str) -> Iterable[Finding]:
        for match in self.pattern.finditer(text):
            group = "value" if "value" in match.re.groupindex else 0
            value = match.group(group)
            if not value:
                continue
            if self.validator and not self.validator(value):
                continue
            yield Finding(self.entity, match.start(group), match.end(group), value, self.priority)


# --------------------------------------------------------------------------- #
# Validators
# --------------------------------------------------------------------------- #
def _digits(value: str) -> str:
    return re.sub(r"\D", "", value)


def luhn_valid(value: str) -> bool:
    """Payment card checksum (ISO/IEC 7812)."""
    digits = _digits(value)
    if not 13 <= len(digits) <= 19:
        return False
    total = 0
    for i, ch in enumerate(reversed(digits)):
        n = int(ch)
        if i % 2 == 1:
            n *= 2
            if n > 9:
                n -= 9
        total += n
    return total % 10 == 0


def iban_valid(value: str) -> bool:
    """IBAN mod-97 checksum (ISO 13616)."""
    iban = re.sub(r"\s", "", value).upper()
    if not 15 <= len(iban) <= 34:
        return False
    rearranged = iban[4:] + iban[:4]
    numeric = "".join(str(int(ch, 36)) for ch in rearranged)
    return int(numeric) % 97 == 1


def phone_valid(value: str) -> bool:
    return 10 <= len(_digits(value)) <= 15


def ip_valid(value: str) -> bool:
    try:
        ip = ipaddress.ip_address(value)
    except ValueError:
        return False
    return not ip.is_loopback and not ip.is_unspecified


# --------------------------------------------------------------------------- #
# Built-in detectors (higher priority wins when matches overlap)
# --------------------------------------------------------------------------- #
# Detection pattern of secret key names, not a credential.
_SECRET_KEYS = (  # nosec B105
    r"password|passwd|pwd|pass|secret|api[_-]?key|apikey|access[_-]?token|"
    r"auth[_-]?token|refresh[_-]?token|client[_-]?secret|private[_-]?key|token|pin|otp"
)

DEFAULT_DETECTORS: list[Detector] = [
    Detector(
        "PRIVATE_KEY",
        re.compile(
            r"-----BEGIN [A-Z ]{0,20}PRIVATE KEY-----[A-Za-z0-9+/=\s:,.\-]{20,8192}?-----END [A-Z ]{0,20}PRIVATE KEY-----"
        ),
        100,
        description="PEM private key blocks",
    ),
    Detector(
        "JWT",
        re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b"),
        95,
        description="JSON Web Tokens",
    ),
    Detector(
        "API_KEY",
        re.compile(
            r"\b(?:sk-(?:proj-|live-|test-)?[A-Za-z0-9_-]{20,}"  # OpenAI / Stripe style
            r"|AIza[0-9A-Za-z_-]{35}"  # Google / Gemini
            r"|AKIA[0-9A-Z]{16}"  # AWS access key id
            r"|gh[pousr]_[A-Za-z0-9]{36,}"  # GitHub
            r"|xox[abprs]-[A-Za-z0-9-]{10,}"  # Slack
            r"|sk-ant-[A-Za-z0-9_-]{20,})"  # LLM provider keys (sk-ant-...)
        ),
        90,
        description="Well-known cloud / SaaS API key formats",
    ),
    Detector(
        "URL_CREDENTIALS",
        re.compile(
            r"(?<![a-z0-9+.-])[a-z][a-z0-9+.-]{0,30}://[^\s:/@]{1,256}:(?P<value>[^\s@/]{1,256})@", re.IGNORECASE
        ),
        88,
        description="Passwords embedded in URLs / connection strings",
    ),
    Detector(
        "BEARER_TOKEN",
        re.compile(r"(?i)\bbearer\s+(?P<value>[A-Za-z0-9\-._~+/]{16,}=*)"),
        85,
        description="Authorization: Bearer <token>",
    ),
    Detector(
        "SECRET",
        re.compile(
            rf"(?i)(?<![A-Za-z0-9])(?:{_SECRET_KEYS})(?![A-Za-z0-9])[\"']?\s*(?:[:=]|\bis\b)\s*[\"']?(?P<value>[^\s\"',;]{{4,}})"
        ),
        80,
        description="key=value / key: value secrets (password, token, api_key, pin ...)",
    ),
    Detector(
        "CNIC",
        re.compile(r"\b\d{5}-\d{7}-\d\b"),
        72,
        description="Pakistan national identity card (CNIC)",
    ),
    Detector(
        "IBAN",
        re.compile(r"\b[A-Z]{2}\d{2}(?:\s?[A-Z0-9]{4}){2,7}(?:\s?[A-Z0-9]{1,4})?\b"),
        71,
        validator=iban_valid,
        description="IBAN with mod-97 checksum",
    ),
    Detector(
        "CREDIT_CARD",
        re.compile(r"\b(?:\d[ -]?){12,18}\d\b"),
        70,
        validator=luhn_valid,
        description="Payment card numbers (Luhn validated)",
    ),
    Detector(
        "ACCOUNT_NUMBER",
        re.compile(
            r"(?i)\b(?:account|acct|a/c|acc)\.?\s*(?:no\.?|number|num|#)?\s*[:#-]?\s*"
            r"(?P<value>\d(?:[\d -]{4,22})\d)\b"
        ),
        65,
        description="Bank account numbers (context aware)",
    ),
    Detector(
        "EMAIL",
        re.compile(r"(?<![A-Za-z0-9._%+-])[A-Za-z0-9._%+-]{1,64}@(?:[A-Za-z0-9-]{1,63}\.){1,8}[A-Za-z]{2,24}\b"),
        60,
        description="Email addresses",
    ),
    Detector(
        "PHONE",
        re.compile(
            r"(?<![\w+])(?:\+\d{1,3}[\s.-]?\(?\d{1,4}\)?(?:[\s.-]?\d{2,4}){2,4}"  # international
            r"|\b0\d{2,4}[\s-]?\d{6,8})\b"  # local, e.g. 0300-1234567
        ),
        50,
        validator=phone_valid,
        description="Phone numbers (international and local)",
    ),
    Detector(
        "IP_ADDRESS",
        re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b"),
        40,
        validator=ip_valid,
        description="IPv4 addresses",
    ),
]


def build_custom_detector(entity: str, pattern: str, priority: int = 75) -> Detector:
    """Create a detector from a user supplied regex (e.g. internal customer ids)."""
    return Detector(entity.upper(), re.compile(pattern), priority, description="custom")


__all__ = [
    "DEFAULT_DETECTORS",
    "Detector",
    "Finding",
    "build_custom_detector",
    "iban_valid",
    "luhn_valid",
]

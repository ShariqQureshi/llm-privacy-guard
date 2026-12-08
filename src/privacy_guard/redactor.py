"""Redaction engine: find sensitive values, swap them for placeholders, restore later."""

from __future__ import annotations

import bisect
import re
from collections import Counter
from collections.abc import Iterable
from dataclasses import dataclass, field
from enum import Enum

from .detectors import DEFAULT_DETECTORS, Detector, Finding

# Weighting used for the risk score in the analysis report.
# Entity weights (bandit mistakes "SECRET": 8 for a password).
RISK_WEIGHTS: dict[str, int] = {  # nosec B105
    "PRIVATE_KEY": 10,
    "API_KEY": 9,
    "JWT": 8,
    "BEARER_TOKEN": 8,
    "URL_CREDENTIALS": 8,
    "SECRET": 8,
    "CREDIT_CARD": 9,
    "IBAN": 7,
    "ACCOUNT_NUMBER": 7,
    "CNIC": 7,
    "PHONE": 4,
    "EMAIL": 3,
    "IP_ADDRESS": 2,
}

PLACEHOLDER_RE = re.compile(r"<([A-Z_]{1,40})_(\d{1,6})>")

DEFAULT_MAX_CHARS = 200_000


class InputTooLargeError(ValueError):
    """Raised for inputs above ``max_chars`` (protects against resource exhaustion)."""


class Mode(str, Enum):
    TOKENIZE = "tokenize"  # reversible: <EMAIL_1>, restored in the model's answer
    MASK = "mask"  # irreversible: [REDACTED_EMAIL]


@dataclass
class RedactionResult:
    original_length: int
    redacted_text: str
    findings: list[Finding]
    mapping: dict[str, str] = field(default_factory=dict)  # placeholder -> original

    @property
    def counts(self) -> dict[str, int]:
        return dict(Counter(f.entity for f in self.findings))

    @property
    def risk_score(self) -> int:
        """0-100 score: how much damage leaking the original text could cause."""
        raw = sum(RISK_WEIGHTS.get(f.entity, 5) for f in self.findings)
        return min(100, raw * 5)

    @property
    def risk_level(self) -> str:
        score = self.risk_score
        if score == 0:
            return "NONE"
        if score < 25:
            return "LOW"
        if score < 60:
            return "MEDIUM"
        return "HIGH"

    def report(self, include_values: bool = False) -> dict:
        items = []
        for f in self.findings:
            item = {"entity": f.entity, "start": f.start, "end": f.end}
            if include_values:
                item["value"] = f.value
            else:
                item["preview"] = _preview(f.value)
            items.append(item)
        return {
            "risk_score": self.risk_score,
            "risk_level": self.risk_level,
            "total_findings": len(self.findings),
            "counts": self.counts,
            "findings": items,
        }


def _preview(value: str) -> str:
    """Safe preview for logs: keep a hint of the shape, never the value."""
    if len(value) <= 4:
        return "*" * len(value)
    return f"{value[:2]}{'*' * min(len(value) - 4, 12)}{value[-2:]}"


class Redactor:
    """Detects and replaces sensitive data.

    >>> r = Redactor()
    >>> res = r.redact("mail me at ali@example.com")
    >>> res.redacted_text
    'mail me at <EMAIL_1>'
    >>> r.restore("Sent to <EMAIL_1>", res.mapping)
    'Sent to ali@example.com'
    """

    def __init__(
        self,
        detectors: Iterable[Detector] | None = None,
        enabled: Iterable[str] | None = None,
        disabled: Iterable[str] | None = None,
        allow_list: Iterable[str] | None = None,
        mode: Mode = Mode.TOKENIZE,
        max_chars: int = DEFAULT_MAX_CHARS,
    ) -> None:
        detectors = list(detectors if detectors is not None else DEFAULT_DETECTORS)
        if enabled:
            wanted = {e.upper() for e in enabled}
            detectors = [d for d in detectors if d.entity in wanted]
        if disabled:
            blocked = {e.upper() for e in disabled}
            detectors = [d for d in detectors if d.entity not in blocked]
        self.detectors = detectors
        self.allow_list = {a.lower() for a in (allow_list or [])}
        self.mode = Mode(mode)
        self.max_chars = max_chars

    # ------------------------------------------------------------------ #
    def scan(self, text: str) -> list[Finding]:
        """Return non-overlapping findings ordered by position."""
        if len(text) > self.max_chars:
            raise InputTooLargeError(f"Input is {len(text)} chars; limit is {self.max_chars}")
        candidates = [f for d in self.detectors for f in d.find(text) if f.value.lower() not in self.allow_list]
        # Highest priority first, then longest match.
        candidates.sort(key=lambda f: (-f.priority, -(f.end - f.start), f.start))
        # Accepted spans never overlap, so keeping them sorted by start lets us check
        # a candidate against its two neighbours only: O(n log n) instead of O(n^2).
        starts: list[int] = []
        accepted: list[Finding] = []
        for f in candidates:
            i = bisect.bisect_left(starts, f.start)
            if i > 0 and accepted[i - 1].end > f.start:
                continue
            if i < len(accepted) and accepted[i].start < f.end:
                continue
            starts.insert(i, f.start)
            accepted.insert(i, f)
        return accepted

    def redact(self, text: str, mapping: dict[str, str] | None = None) -> RedactionResult:
        """Replace findings. Pass an existing ``mapping`` to keep placeholders stable
        across the turns of one conversation."""
        findings = self.scan(text)
        mapping = dict(mapping or {})
        reverse = {v: k for k, v in mapping.items()}
        counters: Counter[str] = Counter()
        for placeholder in mapping:
            m = PLACEHOLDER_RE.fullmatch(placeholder)
            if m:
                counters[m.group(1)] = max(counters[m.group(1)], int(m.group(2)))

        parts: list[str] = []
        cursor = 0
        for f in findings:
            parts.append(text[cursor : f.start])
            if self.mode is Mode.MASK:
                parts.append(f"[REDACTED_{f.entity}]")
            else:
                placeholder = reverse.get(f.value)
                if placeholder is None:
                    counters[f.entity] += 1
                    placeholder = f"<{f.entity}_{counters[f.entity]}>"
                    mapping[placeholder] = f.value
                    reverse[f.value] = placeholder
                parts.append(placeholder)
            cursor = f.end
        parts.append(text[cursor:])

        return RedactionResult(
            original_length=len(text),
            redacted_text="".join(parts),
            findings=findings,
            mapping=mapping if self.mode is Mode.TOKENIZE else {},
        )

    @staticmethod
    def restore(text: str, mapping: dict[str, str]) -> str:
        """Put original values back into a model response."""
        return PLACEHOLDER_RE.sub(lambda m: mapping.get(m.group(0), m.group(0)), text)

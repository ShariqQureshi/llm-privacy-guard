"""PrivacyGateway: redact -> call LLM -> restore, with an audit trail."""

from __future__ import annotations

import logging
from dataclasses import dataclass, field
from typing import ClassVar

from .providers import LLMProvider
from .redactor import Mode, RedactionResult, Redactor

log = logging.getLogger("privacy_guard")

PLACEHOLDER_INSTRUCTION = (
    "Some values in the user's message were replaced with placeholders such as "
    "<EMAIL_1> or <ACCOUNT_NUMBER_2> for privacy. Treat them as opaque values, "
    "keep them exactly as written if you need to refer to them, and never try to guess the originals."
)


class BlockedPromptError(RuntimeError):
    """Raised when a prompt's risk level is above the configured threshold."""

    def __init__(self, result: RedactionResult) -> None:
        super().__init__(f"Prompt blocked: risk level {result.risk_level} ({result.risk_score}/100)")
        self.result = result


@dataclass
class GatewayResponse:
    answer: str  # with original values restored
    raw_answer: str  # exactly what the model returned
    sent_prompt: str  # exactly what left your network
    report: dict
    provider: str


@dataclass
class Conversation:
    """Keeps placeholders stable across multiple turns (<EMAIL_1> stays the same person)."""

    mapping: dict[str, str] = field(default_factory=dict)


class PrivacyGateway:
    _LEVELS: ClassVar[list[str]] = ["NONE", "LOW", "MEDIUM", "HIGH"]

    def __init__(
        self,
        provider: LLMProvider,
        redactor: Redactor | None = None,
        block_at: str | None = None,
        restore_response: bool = True,
        system_prompt: str | None = None,
    ) -> None:
        self.provider = provider
        self.redactor = redactor or Redactor()
        self.block_at = block_at.upper() if block_at else None
        self.restore_response = restore_response and self.redactor.mode is Mode.TOKENIZE
        self.system_prompt = system_prompt

    def ask(self, prompt: str, conversation: Conversation | None = None) -> GatewayResponse:
        result = self.redactor.redact(prompt, conversation.mapping if conversation else None)
        if conversation is not None:
            conversation.mapping.update(result.mapping)

        if self.block_at and self._LEVELS.index(result.risk_level) >= self._LEVELS.index(self.block_at):
            log.warning("blocked prompt risk=%s counts=%s", result.risk_level, result.counts)
            raise BlockedPromptError(result)

        log.info("sending prompt provider=%s risk=%s counts=%s", self.provider.name, result.risk_level, result.counts)
        system = PLACEHOLDER_INSTRUCTION if result.findings else None
        if self.system_prompt:
            system = f"{self.system_prompt}\n\n{system}" if system else self.system_prompt

        raw = self.provider.complete(result.redacted_text, system=system)
        answer = Redactor.restore(raw, result.mapping) if self.restore_response else raw
        return GatewayResponse(
            answer=answer,
            raw_answer=raw,
            sent_prompt=result.redacted_text,
            report=result.report(),
            provider=self.provider.name,
        )

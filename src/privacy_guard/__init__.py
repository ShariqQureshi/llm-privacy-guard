"""LLM Privacy Guard - strip secrets and PII before prompts reach an LLM."""

from .detectors import DEFAULT_DETECTORS, Detector, Finding, build_custom_detector
from .gateway import BlockedPromptError, Conversation, GatewayResponse, PrivacyGateway
from .providers import EchoProvider, GeminiProvider, LLMProvider, OpenAIProvider, ProviderError, get_provider
from .redactor import InputTooLargeError, Mode, RedactionResult, Redactor

__version__ = "1.0.0"

__all__ = [
    "DEFAULT_DETECTORS",
    "BlockedPromptError",
    "Conversation",
    "Detector",
    "EchoProvider",
    "Finding",
    "GatewayResponse",
    "GeminiProvider",
    "InputTooLargeError",
    "LLMProvider",
    "Mode",
    "OpenAIProvider",
    "PrivacyGateway",
    "ProviderError",
    "RedactionResult",
    "Redactor",
    "build_custom_detector",
    "get_provider",
]

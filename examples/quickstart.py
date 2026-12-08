"""Run: python examples/quickstart.py  (set GEMINI_API_KEY or OPENAI_API_KEY to use a real model)."""

import os

from privacy_guard import Conversation, PrivacyGateway, Redactor, get_provider

provider_name = "gemini" if os.getenv("GEMINI_API_KEY") else "openai" if os.getenv("OPENAI_API_KEY") else "echo"
gateway = PrivacyGateway(get_provider(provider_name), Redactor(), block_at=None)
chat = Conversation()

prompt = (
    "Draft a polite SMS to customer ahmed.raza@example.com (+92 321 4567890) "
    "saying the refund to account no 0102345678901234 was processed."
)
response = gateway.ask(prompt, chat)

print(f"Provider      : {response.provider}")
print(f"Risk          : {response.report['risk_level']} {response.report['counts']}")
print(f"Sent to model : {response.sent_prompt}")
print(f"Answer        : {response.answer}")

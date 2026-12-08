"""FastAPI service: run as a privacy proxy in front of any LLM.

    uvicorn privacy_guard.api:app --reload

Security model
--------------
* Every ``/v1`` route needs an ``X-API-Key`` header that matches one of the comma
  separated keys in ``PRIVACY_GUARD_API_KEYS`` (constant-time comparison).
  If no keys are configured the service refuses requests, unless
  ``PRIVACY_GUARD_DEV_MODE=true`` is set for local development.
* Real providers (Gemini / OpenAI) are only reachable when listed in
  ``PRIVACY_GUARD_ALLOWED_PROVIDERS`` (default: ``echo`` only), so a leaked client
  key can't silently spend your LLM budget.
* Request bodies are size-limited, upstream error bodies are never echoed back,
  and logs contain counts only, never the detected values.
"""

from __future__ import annotations

import hmac
import logging
import os
from typing import Annotated, Literal

from fastapi import Depends, FastAPI, Header, HTTPException, Request, status
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field

from .gateway import BlockedPromptError, PrivacyGateway
from .providers import ProviderError, get_provider
from .redactor import InputTooLargeError, Mode, Redactor

log = logging.getLogger("privacy_guard.api")

MAX_TEXT_CHARS = int(os.getenv("PRIVACY_GUARD_MAX_CHARS", "50000"))
MAX_BODY_BYTES = MAX_TEXT_CHARS * 4 + 4096  # worst case UTF-8 + JSON overhead

app = FastAPI(
    title="LLM Privacy Guard",
    version="1.0.0",
    description="Detects and masks tokens, passwords, phone numbers, account numbers and other PII "
    "before a prompt is sent to Gemini, ChatGPT or any other LLM.",
)


# --------------------------------------------------------------------------- #
# Security helpers
# --------------------------------------------------------------------------- #
def _configured_keys() -> list[str]:
    return [k.strip() for k in os.getenv("PRIVACY_GUARD_API_KEYS", "").split(",") if k.strip()]


def _dev_mode() -> bool:
    return os.getenv("PRIVACY_GUARD_DEV_MODE", "").lower() in {"1", "true", "yes"}


def _allowed_providers() -> set[str]:
    raw = os.getenv("PRIVACY_GUARD_ALLOWED_PROVIDERS", "echo")
    return {p.strip().lower() for p in raw.split(",") if p.strip()}


def require_api_key(x_api_key: Annotated[str | None, Header()] = None) -> None:
    keys = _configured_keys()
    if not keys:
        if _dev_mode():
            return
        raise HTTPException(status.HTTP_503_SERVICE_UNAVAILABLE, "Server has no API keys configured")
    supplied = (x_api_key or "").encode()
    # Compare against every key so timing doesn't reveal which (or how many) keys match.
    match = False
    for key in keys:
        match |= hmac.compare_digest(supplied, key.encode())
    if not match:
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Invalid or missing API key")


@app.middleware("http")
async def limit_body_size(request: Request, call_next):
    length = request.headers.get("content-length")
    if length is not None:
        try:
            too_big = int(length) > MAX_BODY_BYTES
        except ValueError:
            return JSONResponse({"detail": "Invalid Content-Length"}, status_code=400)
        if too_big:
            return JSONResponse({"detail": "Request body too large"}, status_code=413)
    elif request.method in {"POST", "PUT", "PATCH"}:
        # No Content-Length (chunked upload): read up to the limit ourselves.
        body = b""
        async for chunk in request.stream():
            body += chunk
            if len(body) > MAX_BODY_BYTES:
                return JSONResponse({"detail": "Request body too large"}, status_code=413)
        request._body = body  # let FastAPI reuse what we already read
    response = await call_next(request)
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["Cache-Control"] = "no-store"  # responses can contain restored PII
    return response


# --------------------------------------------------------------------------- #
# Schemas
# --------------------------------------------------------------------------- #
EntityName = Annotated[str, Field(pattern=r"^[A-Za-z_]{1,40}$")]


class AnalyzeRequest(BaseModel):
    text: str = Field(..., max_length=MAX_TEXT_CHARS, examples=["Call me on +92 300 1234567"])
    mode: Mode = Mode.TOKENIZE
    skip: list[EntityName] = Field(default_factory=list, max_length=20)


class AnalyzeResponse(BaseModel):
    redacted_text: str
    report: dict
    mapping: dict[str, str] = Field(default_factory=dict)


class ChatRequest(BaseModel):
    prompt: str = Field(..., max_length=MAX_TEXT_CHARS)
    provider: str = Field(default="echo", pattern=r"^[a-z]{1,20}$", examples=["gemini", "openai", "echo"])
    model: str | None = Field(default=None, pattern=r"^[A-Za-z0-9][A-Za-z0-9._:-]{0,99}$")
    block_at: Literal["LOW", "MEDIUM", "HIGH"] | None = None
    skip: list[EntityName] = Field(default_factory=list, max_length=20)


class ChatResponse(BaseModel):
    answer: str
    sent_prompt: str
    provider: str
    report: dict


# --------------------------------------------------------------------------- #
# Routes
# --------------------------------------------------------------------------- #
@app.get("/health")
def health() -> dict:
    return {"status": "ok"}


@app.post("/v1/analyze", response_model=AnalyzeResponse, dependencies=[Depends(require_api_key)])
def analyze(req: AnalyzeRequest, include_mapping: bool = False) -> AnalyzeResponse:
    """Scan & redact without calling any model. The mapping (original values) is only
    returned when explicitly requested."""
    try:
        result = Redactor(disabled=req.skip, mode=req.mode, max_chars=MAX_TEXT_CHARS).redact(req.text)
    except InputTooLargeError as exc:
        raise HTTPException(413, str(exc)) from exc
    return AnalyzeResponse(
        redacted_text=result.redacted_text,
        report=result.report(),
        mapping=result.mapping if include_mapping else {},
    )


@app.post("/v1/chat", response_model=ChatResponse, dependencies=[Depends(require_api_key)])
def chat(req: ChatRequest) -> ChatResponse:
    if req.provider not in _allowed_providers():
        raise HTTPException(status.HTTP_403_FORBIDDEN, f"Provider '{req.provider}' is not enabled on this server")
    try:
        kwargs = {"model": req.model} if req.model and req.provider != "echo" else {}
        redactor = Redactor(disabled=req.skip, max_chars=MAX_TEXT_CHARS)
        res = PrivacyGateway(get_provider(req.provider, **kwargs), redactor, block_at=req.block_at).ask(req.prompt)
    except BlockedPromptError as exc:
        raise HTTPException(422, {"error": str(exc), "report": exc.result.report()}) from exc
    except InputTooLargeError as exc:
        raise HTTPException(413, str(exc)) from exc
    except ProviderError as exc:
        raise HTTPException(status.HTTP_502_BAD_GATEWAY, str(exc)) from exc
    return ChatResponse(answer=res.answer, sent_prompt=res.sent_prompt, provider=res.provider, report=res.report)

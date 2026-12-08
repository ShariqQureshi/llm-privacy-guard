"""Command line interface.

privacy-guard scan   prompt.txt            # analyze only, print risk report
privacy-guard redact prompt.txt            # print the sanitized prompt
privacy-guard ask "..." --provider gemini  # redact, call the model, restore
"""

from __future__ import annotations

import argparse
import json
import sys

from .gateway import BlockedPromptError, PrivacyGateway
from .providers import ProviderError, get_provider
from .redactor import InputTooLargeError, Mode, Redactor


def _read_input(value: str | None) -> str:
    if value is None or value == "-":
        return sys.stdin.read()
    try:
        with open(value, encoding="utf-8") as fh:
            return fh.read()
    except (FileNotFoundError, IsADirectoryError, OSError):
        return value  # treat as literal text


def _redactor(args: argparse.Namespace) -> Redactor:
    return Redactor(
        enabled=args.only.split(",") if args.only else None,
        disabled=args.skip.split(",") if args.skip else None,
        mode=Mode(args.mode),
    )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="privacy-guard", description="Strip secrets & PII before prompts reach an LLM."
    )
    sub = parser.add_subparsers(dest="command", required=True)

    def common(p: argparse.ArgumentParser) -> None:
        p.add_argument("input", nargs="?", help="text, a file path, or '-' for stdin")
        p.add_argument("--mode", choices=[m.value for m in Mode], default=Mode.TOKENIZE.value)
        p.add_argument("--only", help="comma separated entity types to detect (e.g. EMAIL,PHONE)")
        p.add_argument("--skip", help="comma separated entity types to ignore")

    common(sub.add_parser("scan", help="analyze text and print a JSON risk report"))
    common(sub.add_parser("redact", help="print the sanitized text"))
    ask = sub.add_parser("ask", help="redact, send to an LLM, restore placeholders in the answer")
    common(ask)
    ask.add_argument("--provider", default="echo", help="echo | openai | chatgpt | gemini")
    ask.add_argument("--model", help="override model name")
    ask.add_argument("--block-at", choices=["LOW", "MEDIUM", "HIGH"], help="refuse to send at/above this risk")
    ask.add_argument("--show-sent", action="store_true", help="also print the exact prompt that was sent")

    args = parser.parse_args(argv)
    text = _read_input(args.input)
    redactor = _redactor(args)

    try:
        return _run(args, text, redactor)
    except InputTooLargeError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1


def _run(args: argparse.Namespace, text: str, redactor: Redactor) -> int:
    if args.command == "scan":
        print(json.dumps(redactor.redact(text).report(), indent=2))
        return 0
    if args.command == "redact":
        print(redactor.redact(text).redacted_text)
        return 0

    try:
        kwargs = {"model": args.model} if args.model and args.provider != "echo" else {}
        gateway = PrivacyGateway(get_provider(args.provider, **kwargs), redactor, block_at=args.block_at)
        response = gateway.ask(text)
    except BlockedPromptError as exc:
        print(f"BLOCKED: {exc}", file=sys.stderr)
        print(json.dumps(exc.result.report(), indent=2), file=sys.stderr)
        return 2
    except ProviderError as exc:
        print(f"Provider error: {exc}", file=sys.stderr)
        return 1

    if args.show_sent:
        print("----- sent to model -----")
        print(response.sent_prompt)
        print("----- model answer (restored) -----")
    print(response.answer)
    print(f"\n[risk={response.report['risk_level']} findings={response.report['counts']}]", file=sys.stderr)
    return 0


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())

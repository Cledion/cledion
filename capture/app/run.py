"""The test app: a few chat completions through the OpenAI SDK, as a company's code makes them.

It holds no OpenTelemetry code: ``opentelemetry-instrument`` and the environment the guide
names instrument it (``capture/guides/python-openai.md``). The SDK reads ``OPENAI_BASE_URL``
and ``OPENAI_API_KEY``; the fake server ignores the key. Prints counts only.

    opentelemetry-instrument python -m capture.app.run invoice-reader
"""

from __future__ import annotations

import argparse
import json
import sys
from collections.abc import Sequence
from dataclasses import dataclass
from typing import Any, Final

import openai  # type: ignore[import-not-found, unused-ignore]  # in the app's environment only

from capture.app.fake_server import ECHO, FAIL, TOOL
from capture.app.planted import planted

MODEL: Final = "gpt-4o-mini"
PROCESSES: Final = ("invoice-reader", "ticket-router")
INVOICE_SYSTEM: Final = "Read the invoice and answer in JSON with its label and page count."
ROUTER_SYSTEM: Final = "Route the support ticket to one queue: billing, delivery or account."
TICKETS: Final = (
    "My parcel has not arrived after ten days.",
    "I was charged twice for the same order.",
    "I cannot sign in since the last update.",
)
TOOLS: Final = [
    {
        "type": "function",
        "function": {
            "name": "lookup_vendor",
            "description": "Look a vendor up by its VAT id.",
            "parameters": {
                "type": "object",
                "properties": {"vat_id": {"type": "string"}},
                "required": ["vat_id"],
            },
        },
    }
]


@dataclass
class Tally:
    calls: int = 0
    errors: int = 0


def _chat(client: Any, tally: Tally, messages: list[dict[str, Any]], **extra: Any) -> Any:
    tally.calls += 1
    return client.chat.completions.create(
        model=MODEL, messages=messages, temperature=0.0, max_tokens=256, **extra
    )


def invoice_reader(client: Any, tally: Tally) -> None:
    """Plain calls, two with planted secrets, a tool round trip, a failure and a stream."""
    system = {"role": "system", "content": INVOICE_SYSTEM}
    user = {"role": "user", "content": "Invoice 2026-118, one page, 1,240 EUR."}
    _chat(client, tally, [system, user])
    for language in ("en", "de"):
        text = " ".join(p.sentence for p in planted(language))
        _chat(client, tally, [system, {"role": "user", "content": f"{ECHO} {text}"}])
    ask = {"role": "user", "content": f"{TOOL} Which vendor issued invoice 2026-119?"}
    first = _chat(client, tally, [system, ask], tools=TOOLS)
    call = first.choices[0].message.tool_calls[0]
    assistant = {
        "role": "assistant",
        "content": None,
        "tool_calls": [
            {
                "id": call.id,
                "type": "function",
                "function": {"name": call.function.name, "arguments": call.function.arguments},
            }
        ],
    }
    result = {"role": "tool", "tool_call_id": call.id, "content": json.dumps({"vendor": "V-17"})}
    _chat(client, tally, [system, ask, assistant, result], tools=TOOLS)
    try:
        _chat(client, tally, [system, {"role": "user", "content": f"{FAIL} invoice 2026-120"}])
    except openai.InternalServerError:
        tally.errors += 1
    stream = _chat(
        client,
        tally,
        [system, {"role": "user", "content": "Invoice 2026-121, two pages."}],
        stream=True,
        stream_options={"include_usage": True},
    )
    for _ in stream:
        pass


def ticket_router(client: Any, tally: Tally) -> None:
    """One call per ticket."""
    system = {"role": "system", "content": ROUTER_SYSTEM}
    for ticket in TICKETS:
        _chat(client, tally, [system, {"role": "user", "content": ticket}])


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m capture.app.run")
    parser.add_argument("process", choices=PROCESSES)
    args = parser.parse_args(argv)
    client = openai.OpenAI(max_retries=0, timeout=30.0)
    run = invoice_reader if args.process == "invoice-reader" else ticket_router
    tally = Tally()
    run(client, tally)
    print(f"calls {tally.calls} errors {tally.errors}")
    return 0


if __name__ == "__main__":
    sys.exit(main())

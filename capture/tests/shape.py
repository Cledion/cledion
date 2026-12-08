"""What the kit's OpenTelemetry reader needs of a file, checked in Python.

The reader is ``kit/crates/cledion-traces/src/otel.rs``. It reads OTLP JSON lines, one
``ExportTraceServiceRequest`` a line, as the collector's file exporter writes them; a span is a
model call when ``gen_ai.operation.name`` is ``chat``, ``text_completion`` or
``generate_content``. :func:`problems` checks the shape of each line and of each call: hex ids,
times as decimal strings, the GenAI attributes the reader maps, and the content attributes as
JSON strings of ``[{role, parts}]``. :func:`leftovers` finds what the kit's redaction would
still call a secret.
"""

from __future__ import annotations

import json
import re
from collections.abc import Iterator
from dataclasses import dataclass
from functools import cached_property
from pathlib import Path
from typing import Any, Final

from example.traces.secrets import PLACEHOLDERS as KINDS
from example.traces.secrets import scan

CALLS: Final = ("chat", "text_completion", "generate_content")
HEX32: Final = re.compile(r"^[0-9a-f]{32}$")
HEX16: Final = re.compile(r"^[0-9a-f]{16}$")
DECIMAL: Final = re.compile(r"^[0-9]+$")
BEARER: Final = re.compile(r"(?i)\bbearer\s+[A-Za-z0-9._~+/-]{8,}")
PLACEHOLDERS: Final = tuple(KINDS.values())
REQUIRED: Final = ("gen_ai.operation.name", "gen_ai.provider.name", "gen_ai.request.model")
ANSWERED: Final = (
    "gen_ai.response.model",
    "gen_ai.usage.input_tokens",
    "gen_ai.usage.output_tokens",
    "gen_ai.output.messages",
)
CONTENT: Final = ("gen_ai.system_instructions", "gen_ai.input.messages")
VOLATILE: Final = frozenset(
    {"server.port", "service.instance.id", "gen_ai.response.time_to_first_chunk"}
)
STRUCTURE: Final = frozenset(
    {
        "traceId",
        "spanId",
        "parentSpanId",
        "timeUnixNano",
        "observedTimeUnixNano",
        "startTimeUnixNano",
        "endTimeUnixNano",
    }
)


def lines(path: Path) -> list[dict[str, Any]]:
    """The JSON documents of a file, one a line."""
    text = path.read_text(encoding="utf-8")
    return [json.loads(line) for line in text.splitlines() if line.strip()]


def any_value(value: dict[str, Any]) -> Any:
    """An OTLP ``AnyValue`` as plain JSON, as the reader's ``any_value`` reads it."""
    if "stringValue" in value:
        return value["stringValue"]
    if "boolValue" in value:
        return value["boolValue"]
    if "intValue" in value:
        return int(value["intValue"])
    if "doubleValue" in value:
        return value["doubleValue"]
    if "arrayValue" in value:
        return [any_value(v) for v in value["arrayValue"].get("values", [])]
    if "kvlistValue" in value:
        return attributes(value["kvlistValue"].get("values", []))
    return None


def attributes(items: list[dict[str, Any]]) -> dict[str, Any]:
    return {kv["key"]: any_value(kv.get("value", {})) for kv in items}


@dataclass(frozen=True)
class Span:
    resource: dict[str, Any]
    raw: dict[str, Any]

    @cached_property
    def attributes(self) -> dict[str, Any]:
        return attributes(self.raw.get("attributes", []))

    @property
    def is_call(self) -> bool:
        return self.attributes.get("gen_ai.operation.name") in CALLS

    @property
    def is_error(self) -> bool:
        code = self.raw.get("status", {}).get("code")
        return code in (2, "STATUS_CODE_ERROR") or "error.type" in self.attributes


def spans(docs: list[dict[str, Any]]) -> list[Span]:
    out: list[Span] = []
    for doc in docs:
        for rs in doc.get("resourceSpans", []):
            resource = attributes(rs.get("resource", {}).get("attributes", []))
            for ss in rs.get("scopeSpans", []):
                out.extend(Span(resource, span) for span in ss.get("spans", []))
    return out


def calls(docs: list[dict[str, Any]]) -> list[Span]:
    return [s for s in spans(docs) if s.is_call]


def _messages_problem(name: str, text: object) -> str | None:
    if not isinstance(text, str):
        return f"{name}_not_a_json_string"
    try:
        value = json.loads(text)
    except json.JSONDecodeError:
        return f"{name}_not_json"
    if not isinstance(value, list) or not value:
        return f"{name}_not_a_list"
    for item in value:
        if name == "gen_ai.system_instructions":
            if not isinstance(item, dict) or "type" not in item:
                return f"{name}_part_without_type"
        elif not isinstance(item, dict) or "role" not in item or "parts" not in item:
            return f"{name}_message_without_role_or_parts"
    return None


def _raw_value(span: dict[str, Any], key: str) -> dict[str, Any]:
    for kv in span.get("attributes", []):
        if kv.get("key") == key:
            value: dict[str, Any] = kv.get("value", {})
            return value
    return {}


def span_problems(span: Span) -> list[str]:
    """What the reader would miss or misread in one model call."""
    raw, attrs = span.raw, span.attributes
    found = []
    if not HEX32.match(str(raw.get("traceId", ""))):
        found.append("trace_id_not_hex32")
    if not HEX16.match(str(raw.get("spanId", ""))):
        found.append("span_id_not_hex16")
    for key in ("startTimeUnixNano", "endTimeUnixNano"):
        if not DECIMAL.match(str(raw.get(key, ""))):
            found.append(f"{key}_not_a_decimal_string")
    if not isinstance(raw.get("kind"), int):
        found.append("kind_not_an_integer")
    if not span.resource.get("service.name"):
        found.append("service_name_missing")
    needed = REQUIRED + (() if span.is_error else ANSWERED)
    found += [f"{key}_missing" for key in needed if key not in attrs]
    for key in ("gen_ai.usage.input_tokens", "gen_ai.usage.output_tokens"):
        if key in attrs and not DECIMAL.match(str(_raw_value(raw, key).get("intValue", ""))):
            found.append(f"{key}_not_an_int_value")
    for key in (*CONTENT, "gen_ai.output.messages"):
        if key in attrs:
            problem = _messages_problem(key, attrs[key])
            if problem:
                found.append(problem)
    return found


def secrets_left(docs: list[dict[str, Any]]) -> list[str]:
    """The kinds of secret left in the data of the documents."""
    return [kind for text in strings(docs) for kind in leftovers(text)]


def problems(docs: list[dict[str, Any]]) -> list[str]:
    """Every shape problem of the documents, as ``<line>:<span>:<code>``; empty when none."""
    found = []
    for n, doc in enumerate(docs, start=1):
        if not isinstance(doc.get("resourceSpans"), list):
            found.append(f"{n}::no_resource_spans")
            continue
        for span in calls([doc]):
            found += [f"{n}:{span.raw.get('spanId')}:{p}" for p in span_problems(span)]
    return found


def strings(value: object) -> Iterator[str]:
    """Every string a document carries as data (not its ids and times, whose digits can pass
    for a card), and every string inside a string that is JSON itself."""
    if isinstance(value, str):
        yield value
        if value[:1] in "[{":
            try:
                yield from strings(json.loads(value))
            except json.JSONDecodeError:
                pass
    elif isinstance(value, list):
        for item in value:
            yield from strings(item)
    elif isinstance(value, dict):
        for key, item in value.items():
            if key not in STRUCTURE:
                yield from strings(item)


def leftovers(text: str) -> list[str]:
    """The kinds of secret the kit's detectors still find in ``text`` (valid hits only), and
    any bearer token."""
    kinds = [hit.kind for hit in scan(text) if hit.valid]
    return kinds + ["BEARER"] * len(BEARER.findall(text))


def projection(docs: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """The calls of a run without what changes from run to run (ids, times, the fake's port),
    in the order each process made them."""
    out: list[dict[str, Any]] = []
    for span in sorted(
        calls(docs),
        key=lambda s: (str(s.resource.get("service.name")), int(s.raw["startTimeUnixNano"])),
    ):
        out.append(
            {
                "resource": {k: v for k, v in span.resource.items() if k not in VOLATILE},
                "name": span.raw.get("name"),
                "kind": span.raw.get("kind"),
                "status": span.raw.get("status", {}).get("code", 0),
                "attributes": {k: v for k, v in span.attributes.items() if k not in VOLATILE},
            }
        )
    return out

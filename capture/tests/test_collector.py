"""The collector's redaction, on OTLP requests with planted fake secrets in every place a value
can sit: resource, scope, span and span event attributes, arrays and maps, span names and status
messages, credential headers on spans with and without events, and log records' bodies and
attributes. Needs Docker (``CLEDION_CAPTURE_DOCKER=1``)."""

from __future__ import annotations

import json
import stat
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest

from capture.app.planted import API_KEY, PASSWORD, Planted, planted
from capture.tests.harness import (
    WAIT_SECONDS,
    Collector,
    collector,
    docker_enabled,
    read_lines,
    wait_until,
)
from capture.tests.shape import (
    PLACEHOLDERS,
    any_value,
    attributes,
    problems,
    secrets_left,
    spans,
    strings,
)
from example.hard.generate import Rng
from example.traces.secrets import DIGITS, LOWER, chars, grouped, iban, luhn

pytestmark = pytest.mark.skipif(
    not docker_enabled(), reason="needs Docker: CLEDION_CAPTURE_DOCKER=1"
)

HEADER_NAMES = (
    "authorization",
    "proxy-authorization",
    "x-api-key",
    "api-key",
    "cookie",
    "set-cookie",
    "x-goog-api-key",
    "ocp-apim-subscription-key",
    "x-amz-security-token",
)
HEADERS = tuple(
    key
    for name in HEADER_NAMES
    for key in (name, f"http.request.header.{name}", f"http.response.header.{name}")
)
Json = dict[str, Any]
TRACE_ID = "0af7651916cd43dd8448eb211c80319c"
WITH_EVENT = "b7ad6b7169203331"
WITHOUT_EVENT = "b7ad6b7169203332"


def _tree(value: object) -> dict[str, Any]:
    """An OTLP ``AnyValue``: strings, booleans, integers as decimal strings, doubles, and arrays
    and maps of these."""
    if isinstance(value, list):
        return {"arrayValue": {"values": [_tree(v) for v in value]}}
    if isinstance(value, dict):
        return _kvlist({k: _tree(v) for k, v in value.items()})
    if isinstance(value, bool):
        return {"boolValue": value}
    if isinstance(value, int):
        return {"intValue": str(value)}
    if isinstance(value, float):
        return {"doubleValue": value}
    return {"stringValue": str(value)}


def kv(key: str, value: object) -> dict[str, Any]:
    return {"key": key, "value": _tree(value)}


def _kvlist(items: dict[str, Any]) -> dict[str, Any]:
    return {"kvlistValue": {"values": [{"key": k, "value": v} for k, v in items.items()]}}


def _secrets() -> list[Planted]:
    return planted("en") + planted("de")


def _first(secrets: list[Planted], kind: str) -> Planted:
    return next(p for p in secrets if p.kind == kind)


def _headers(secrets: list[Planted]) -> list[dict[str, Any]]:
    # Split, as in planted.py, so that no scanner reads a whole header value here.
    return [kv(h, ["Bea" + "rer " + _first(secrets, "BEARER").value]) for h in HEADERS]


def _span(span_id: str, attrs: list[dict[str, Any]], **extra: Any) -> dict[str, Any]:
    return {
        "traceId": TRACE_ID,
        "spanId": span_id,
        "name": "chat gpt-4o-mini",
        "kind": 3,
        "startTimeUnixNano": "1764500000000000000",
        "endTimeUnixNano": "1764500001000000000",
        "attributes": [
            kv("gen_ai.operation.name", "chat"),
            kv("gen_ai.provider.name", "openai"),
            kv("gen_ai.request.model", "gpt-4o-mini"),
            kv("gen_ai.response.model", "gpt-4o-mini"),
            kv("gen_ai.usage.input_tokens", 120),
            kv("gen_ai.usage.output_tokens", 8),
            *attrs,
        ],
        "status": {},
        **extra,
    }


def _traces(resource: Json, *spans_: Json, scope_note: str = "") -> Json:
    scope = {"name": "t", "attributes": [kv("scope.note", scope_note)]}
    return {
        "resourceSpans": [
            {"resource": resource, "scopeSpans": [{"scope": scope, "spans": list(spans_)}]}
        ]
    }


def _payloads(output: list[Json] | None = None) -> tuple[list[Json], Json, list[str]]:
    """Two traces requests (no span of the second has an event) and a logs request."""
    secrets = _secrets()
    text = " ".join(p.sentence for p in secrets)
    messages = [
        {"role": "user", "parts": [{"type": "text", "content": p.sentence}]} for p in secrets
    ]
    headers = _headers(secrets)
    url = next(w for p in secrets for w in p.sentence.split() if w.startswith("https://maps."))
    content = [
        kv("gen_ai.system_instructions", json.dumps([{"type": "text", "content": text}])),
        kv("gen_ai.input.messages", json.dumps(messages)),
        kv("gen_ai.output.messages", json.dumps(output or messages[:1])),
        kv("note", text),
        {"key": "list", "value": _tree([p.sentence for p in secrets])},
        {"key": "tree", "value": _kvlist({"inner": _kvlist({"text": _tree(text)})})},
    ]
    event = {
        "timeUnixNano": "1764500000500000000",
        "name": "gen_ai.user.message",
        "attributes": [kv("content", text), *headers],
    }
    with_event = _span(WITH_EVENT, [*content, *headers], events=[event])
    card, api_key = _first(secrets, "CARD").value, _first(secrets, "API_KEY").sentence
    status = f"failed for card {card}: {api_key}"
    without_event = _span(
        WITHOUT_EVENT,
        [*headers, kv("url.full", url)],
        name=f"chat {_first(secrets, 'PASSWORD').value}",
        status={"code": 2, "message": status},
    )
    resource = {
        "attributes": [kv("service.name", "capture-test"), kv("deployment.note", text), *headers]
    }
    resource_only = {"attributes": [kv("service.name", "capture-test"), *headers]}
    traces = [
        _traces(resource, with_event, without_event, scope_note=text),
        _traces(resource_only, _span("b7ad6b7169203333", headers)),
    ]
    record = {
        "timeUnixNano": "1764500000500000000",
        "eventName": "gen_ai.client.inference.operation.details",
        "body": _kvlist({"content": _tree(text), "nested": _kvlist({"text": _tree(text)})}),
        "attributes": [kv("note", text), *headers],
    }
    plain = {"timeUnixNano": "1764500000600000000", "body": _tree(text)}
    logs = {
        "resourceLogs": [
            {
                "resource": resource,
                "scopeLogs": [{"scope": {"name": "t"}, "logRecords": [record, plain]}],
            }
        ]
    }
    return traces, logs, [p.value for p in secrets]


def _keys(value: object) -> Iterator[str]:
    if isinstance(value, list):
        for item in value:
            yield from _keys(item)
    elif isinstance(value, dict):
        if isinstance(value.get("key"), str):
            yield value["key"]
        for item in value.values():
            yield from _keys(item)


def _post_traces(c: Collector, requests: list[dict[str, Any]]) -> list[dict[str, Any]]:
    for request in requests:
        assert c.post("traces", request) == 200
    wait_until(lambda: len(read_lines(c.traces)) >= len(requests), WAIT_SECONDS, "traces_file")
    return read_lines(c.traces)


def test_secrets_and_credential_headers_never_reach_the_files(tmp_path: Path) -> None:
    traces, logs, values = _payloads()
    with collector(tmp_path / "data") as c:
        written = _post_traces(c, traces)
        assert c.post("logs", logs) == 200
        wait_until(lambda: len(read_lines(c.logs)) >= 1, WAIT_SECONDS, "logs_file")
        written += read_lines(c.logs)
    text = "\n".join(strings(written))
    assert [v for v in values if v in text] == []
    assert secrets_left(written) == []
    assert [k for k in _keys(written) if k in HEADERS] == []
    for placeholder in PLACEHOLDERS:
        assert placeholder in text, placeholder
    found = {s.raw["spanId"]: s for s in spans(written)}
    assert len(found) == 3
    assert found[WITH_EVENT].raw["name"] == "chat gpt-4o-mini"
    assert found[WITHOUT_EVENT].raw["name"] == "chat [PASSWORD]"
    assert found[WITHOUT_EVENT].raw["status"] == {"code": 2}
    assert not [s for s in found.values() if "capture.span_name" in s.attributes]


def test_masked_content_stays_json_the_reader_reads(tmp_path: Path) -> None:
    secrets = _secrets()
    cut_key = "key -----BEGIN RSA PRIVATE " + "KEY-----\nMIIE" + chars(Rng(1, "k"), DIGITS, 30)
    arguments = {PASSWORD: secrets[0].value, "api_key": secrets[1].value, "pages": 2}
    reply = {
        "role": "assistant",
        "parts": [
            {"type": "tool_call", "name": "login", "arguments": arguments},
            {"type": "text", "content": cut_key},
        ],
    }
    traces, _, _ = _payloads(output=[reply])
    with collector(tmp_path / "data") as c:
        written = _post_traces(c, traces[:1])
    assert problems(written) == []
    attrs = next(s for s in spans(written) if s.raw["spanId"] == WITH_EVENT).attributes
    assert len(json.loads(attrs["gen_ai.input.messages"])) == len(secrets)
    assert attrs["gen_ai.usage.input_tokens"] == 120
    (out,) = json.loads(attrs["gen_ai.output.messages"])
    tool, cut = out["parts"]
    assert tool["arguments"] == {"password": "[PASSWORD]", "api_key": "[API_KEY]", "pages": 2}
    assert cut["content"] == "key [PRIVATE_KEY]"
    assert isinstance(attrs["tree"], str), "a map with a secret comes out as a JSON string"
    cards = sum(p.kind == "CARD" for p in secrets)
    assert json.loads(attrs["tree"])["inner"]["text"].count("[CARD]") == cards
    resource = written[0]["resourceSpans"][0]["resource"]["attributes"]
    assert attributes(resource)["service.name"] == "capture-test"


def test_card_numbers_in_tool_arguments_leave_valid_json(tmp_path: Path) -> None:
    rng = Rng(4, "cards")
    number = int(luhn("4" + chars(rng, DIGITS, 14)))
    quoted = grouped(luhn("5" + chars(rng, "12345", 1) + chars(rng, DIGITS, 13)))
    arguments = {"pan": number, "card": quoted, "sent_ms": 1764500000123, "ratio": 0.83}
    reply = {
        "role": "assistant",
        "parts": [
            {"type": "tool_call", "name": "charge", "arguments": arguments},
            # Arguments as a JSON string inside the JSON string: the escaped form.
            {"type": "tool_call", "name": "refund", "arguments": json.dumps({"pan": number})},
        ],
    }
    traces, _, _ = _payloads(output=[reply])
    with collector(tmp_path / "data") as c:
        written = _post_traces(c, traces[:1])
    attrs = next(s for s in spans(written) if s.raw["spanId"] == WITH_EVENT).attributes
    (out,) = json.loads(attrs["gen_ai.output.messages"])
    charge, refund = out["parts"]
    assert charge["arguments"] == {
        "pan": "[CARD]",
        "card": "[CARD]",
        "sent_ms": 1764500000123,
        "ratio": 0.83,
    }
    assert json.loads(refund["arguments"]) == {"pan": "[CARD]"}
    assert str(number) not in attrs["gen_ai.output.messages"]


def test_look_alikes_and_numbers_are_left_alone(tmp_path: Path) -> None:
    rng = Rng(3, "look-alikes")
    account = grouped(iban("DE", chars(rng, DIGITS, 18)))
    kept = {
        "bearer": "The bearer instrument is payable to whoever holds it.",
        "basic": "It needs a basic understanding of the ledger.",
        "time": "Sent at 1764500000123 ms.",
    }
    numbers = {"millis": 1764500000123, "id": 7234567890123456, "ratio": 0.7234567890123456}
    attrs = [kv(k, v) for k, v in {**kept, **numbers}.items()]
    attrs.append(kv("iban", f"Pay to {account} ASAP OK THEN go"))
    request = _traces({"attributes": [kv("service.name", "t")]}, _span("b7ad6b7169203334", attrs))
    with collector(tmp_path / "data") as c:
        written = _post_traces(c, [request])
    (span,) = spans(written)
    assert {k: span.attributes[k] for k in kept} == kept
    assert {k: span.attributes[k] for k in numbers} == numbers
    assert span.attributes["iban"] == "Pay to [IBAN] ASAP OK THEN go"


def _fields(rng: Rng) -> dict[str, tuple[str, object]]:
    """Fields named as credentials, as the kit's list names them: each with the placeholder its
    value must become and a fake value built here."""
    names = {
        "[PASSWORD]": (PASSWORD, "db.passwd", "user_passphrase", "PWD", "pass"),
        "[API_KEY]": (
            API_KEY,
            "DD-APPLICATION-KEY",
            "oauth.client_secret",
            "aws.secret_key",
            "private_key",
        ),
        "[TOKEN]": (
            "access_token",
            "refresh-token",
            "auth_token",
            "id_token",
            "sessionToken",
            "upstream.authorization",
        ),
    }
    fields: dict[str, tuple[str, object]] = {
        name: (placeholder, chars(rng, LOWER, 8) + chars(rng, DIGITS, 3))
        for placeholder, group in names.items()
        for name in group
    }
    fields["pin." + PASSWORD] = ("[PASSWORD]", int(chars(rng, "123456789", 6)))
    return fields


# Names that only look like a credential's, and a grader's verdict and score under pass.
KEPT: dict[str, object] = {
    "pass": True,
    "password_policy": "at least twelve characters",
    "passage": "The second passage.",
    "keyboard": "qwerty",
    "token_count": 12,
    "gen_ai.request.max_tokens": 256,
    "score": 0.83,
}


def test_fields_named_as_credentials_lose_their_value(tmp_path: Path) -> None:
    fields = _fields(Rng(5, "fields"))
    values = {k: v for k, (_, v) in fields.items()}
    expected = {k: placeholder for k, (placeholder, _) in fields.items()}
    nested = {k: v for k, v in values.items() if k != "pass"}
    masked = [kv(k, v) for k, v in values.items()]
    event = {"timeUnixNano": "1764500000500000000", "name": "e", "attributes": masked}
    kept_event = {**event, "attributes": [kv("pass", 0.83)]}
    traces = {
        "resourceSpans": [
            {
                "resource": {"attributes": [kv("service.name", "t"), *masked]},
                "scopeSpans": [
                    {
                        "scope": {"name": "t", "attributes": masked},
                        "spans": [
                            _span(WITH_EVENT, masked, events=[event]),
                            _span(
                                WITHOUT_EVENT,
                                [kv(k, v) for k, v in KEPT.items()],
                                events=[kept_event],
                            ),
                        ],
                    }
                ],
            }
        ]
    }
    login = {"pass": values["pass"], "login": nested, "grader": {"pass": True, "score": 0.83}}
    records = [
        {"timeUnixNano": "1764500000500000000", "body": _tree(login), "attributes": masked},
        {
            "timeUnixNano": "1764500000600000000",
            "body": _tree({"pass": False, "score": 0.83}),
            "attributes": [kv(k, v) for k, v in KEPT.items()],
        },
    ]
    logs = {
        "resourceLogs": [
            {
                "resource": {"attributes": [kv("service.name", "t"), *masked]},
                "scopeLogs": [
                    {"scope": {"name": "t", "attributes": masked}, "logRecords": records}
                ],
            }
        ]
    }
    with collector(tmp_path / "data") as c:
        written = _post_traces(c, [traces])
        assert c.post("logs", logs) == 200
        wait_until(lambda: len(read_lines(c.logs)) >= 1, WAIT_SECONDS, "logs_file")
        (log_doc,) = read_lines(c.logs)
    text = "\n".join(strings([written, log_doc]))
    assert [k for k, v in values.items() if isinstance(v, str) and v in text] == []

    def masked_of(attrs: list[dict[str, Any]]) -> dict[str, Any]:
        found = attributes(attrs)
        return {k: found.get(k) for k in fields}

    (rs,) = written[0]["resourceSpans"]
    (ss,) = rs["scopeSpans"]
    found = {s["spanId"]: s for s in ss["spans"]}
    assert masked_of(rs["resource"]["attributes"]) == expected
    assert masked_of(ss["scope"]["attributes"]) == expected
    assert masked_of(found[WITH_EVENT]["attributes"]) == expected
    assert masked_of(found[WITH_EVENT]["events"][0]["attributes"]) == expected
    kept_span = attributes(found[WITHOUT_EVENT]["attributes"])
    assert {k: kept_span[k] for k in KEPT} == KEPT
    assert attributes(found[WITHOUT_EVENT]["events"][0]["attributes"]) == {"pass": 0.83}

    (rl,) = log_doc["resourceLogs"]
    (sl,) = rl["scopeLogs"]
    first, second = sl["logRecords"]
    assert masked_of(rl["resource"]["attributes"]) == expected
    assert masked_of(sl["scope"]["attributes"]) == expected
    assert masked_of(first["attributes"]) == expected
    body = any_value(first["body"])
    assert body["pass"] == "[PASSWORD]"
    assert body["login"] == {k: expected[k] for k in nested}
    assert body["grader"] == {"pass": True, "score": 0.83}
    kept_log = attributes(second["attributes"])
    assert {k: kept_log[k] for k in KEPT} == KEPT
    assert any_value(second["body"]) == {"pass": False, "score": 0.83}


def test_credential_headers_on_instrumentation_scopes_are_deleted(tmp_path: Path) -> None:
    cookie = "session=" + chars(Rng(6, "cookie"), LOWER + DIGITS, 24)
    scope = {
        "name": "t",
        "attributes": [kv("scope.note", "kept"), *(kv(h, cookie) for h in HEADERS)],
    }
    resource = {"attributes": [kv("service.name", "t")]}
    traces = {
        "resourceSpans": [
            {
                "resource": resource,
                "scopeSpans": [{"scope": scope, "spans": [_span(WITH_EVENT, [])]}],
            }
        ]
    }
    record = {"timeUnixNano": "1764500000500000000", "body": _tree("plain")}
    logs = {
        "resourceLogs": [
            {"resource": resource, "scopeLogs": [{"scope": scope, "logRecords": [record]}]}
        ]
    }
    with collector(tmp_path / "data") as c:
        (trace_doc,) = _post_traces(c, [traces])
        assert c.post("logs", logs) == 200
        wait_until(lambda: len(read_lines(c.logs)) >= 1, WAIT_SECONDS, "logs_file")
        (log_doc,) = read_lines(c.logs)
    trace_scope = trace_doc["resourceSpans"][0]["scopeSpans"][0]["scope"]
    log_scope = log_doc["resourceLogs"][0]["scopeLogs"][0]["scope"]
    assert attributes(trace_scope["attributes"]) == {"scope.note": "kept"}
    assert attributes(log_scope["attributes"]) == {"scope.note": "kept"}
    assert cookie not in json.dumps([trace_doc, log_doc])


def test_the_folder_is_owner_only(tmp_path: Path) -> None:
    traces, _, _ = _payloads()
    data = tmp_path / "data"
    with collector(data) as c:
        _post_traces(c, traces[:1])
    assert stat.S_IMODE(data.stat().st_mode) == 0o700
    # The exporter creates its files 0644 and has no setting for it: the folder keeps them private.
    assert stat.S_IMODE((data / "traces.jsonl").stat().st_mode) == 0o644

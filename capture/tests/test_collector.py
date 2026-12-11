"""The collector's redaction, on OTLP requests with planted fake secrets in every place a value
can sit: resource, scope, span and span event attributes, arrays and maps, span names and status
messages, credential headers on spans with and without events, and log records' bodies and
attributes. Needs Docker (``CLEDION_CAPTURE_DOCKER=1``) or the collector binary
(``CLEDION_CAPTURE_COLLECTOR``)."""

from __future__ import annotations

import json
import stat
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest

from capture.app.planted import API_KEY, PASSWORD, Planted, planted
from capture.tests.harness import (
    CONFIG,
    SKIPPED,
    WAIT_SECONDS,
    Collector,
    collector,
    collector_enabled,
    collector_log,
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
from example.traces.secrets import ALNUM, DIGITS, LOWER, UPPER, chars, grouped, iban, luhn

pytestmark = pytest.mark.skipif(not collector_enabled(), reason=SKIPPED)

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


def _campaign_shapes() -> list[tuple[str, str]]:
    """The shapes a test campaign found the collector writing in clear, each with the value that
    must go: thirteen kinds of provider key (labelled, assigned and bare), a URL's ``?token=``, a
    Redis URL's password with no user, and a whole ``Passwort:`` line. Every value is made up
    here; each prefix is split so that no scanner reads a whole key in this file."""
    rng = Rng(13, "campaign")
    hexa = DIGITS + "abcdef"
    keys = {
        "stripe_key": "sk_" + "live_" + chars(rng, ALNUM, 24),
        "stripe_rk_live": "rk_" + "live_" + chars(rng, ALNUM, 24),
        "stripe_sk_test": "sk_" + "test_" + chars(rng, ALNUM, 24),
        "stripe_whsec": "wh" + "sec_" + chars(rng, ALNUM, 32),
        "hf_token": "hf" + "_" + chars(rng, UPPER + LOWER, 34),
        "langsmith_key": "lsv2" + "_pt_" + chars(rng, hexa, 32) + "_" + chars(rng, hexa, 10),
        "groq_key": "gs" + "k_" + chars(rng, ALNUM, 52),
        "xai_key": "xa" + "i-" + chars(rng, ALNUM, 80),
        "replicate_key": "r8" + "_" + chars(rng, ALNUM, 37),
        "gitlab_token": "gl" + "pat-" + chars(rng, ALNUM, 20),
        "npm_token": "np" + "m_" + chars(rng, ALNUM, 36),
        "sendgrid_key": "S" + "G." + chars(rng, ALNUM, 22) + "." + chars(rng, ALNUM, 43),
    }
    azure = chars(rng, ALNUM + "+/", 86) + "=="
    url_token = chars(rng, ALNUM, 32)
    redis = "Rd" + chars(rng, ALNUM, 14)
    passwort = "Hx" + chars(rng, ALNUM, 12)
    shapes: list[tuple[str, str]] = []
    for name, key in keys.items():
        shapes += [(f"{name}: {key}", key), (f"{name} = {key}", key)]
        shapes.append((f"Please check item 3: {key} and tell me if it looks right.", key))
    account = "DefaultEndpointsProtocol=https;AccountName=acmestore01;Account" + "Key="
    report = "https://files.example.net/export/report.csv?to" + "ken="
    shapes += [
        (f"azure_storage_conn: {account}{azure};EndpointSuffix=core.windows.net", azure),
        (f"azure_storage_key: {azure}", azure),
        (f"url_with_token: {report}{url_token}", url_token),
        (f"url_token: {url_token}", url_token),
        (f"redis_conn: redis://:{redis}@cache.example:6379/0", redis),
        ("passwort_line: Pass" + f"wort: {passwort}", passwort),
        (f"passwort_de: {passwort}", passwort),
    ]
    return shapes


def test_the_keys_a_campaign_found_in_clear_never_reach_the_files(tmp_path: Path) -> None:
    shapes = _campaign_shapes()
    text = "\n".join(s for s, _ in shapes)
    messages = [{"role": "user", "parts": [{"type": "text", "content": s}]} for s, _ in shapes]
    attrs = [
        kv("note", text),
        kv("gen_ai.input.messages", json.dumps(messages)),
        kv("gen_ai.output.messages", json.dumps(messages[:1])),
    ]
    request = _traces({"attributes": [kv("service.name", "t")]}, _span("b7ad6b7169203335", attrs))
    record = {"timeUnixNano": "1764500000500000000", "body": _tree(text)}
    logs = {
        "resourceLogs": [
            {
                "resource": {"attributes": [kv("service.name", "t")]},
                "scopeLogs": [{"scope": {"name": "t"}, "logRecords": [record]}],
            }
        ]
    }
    with collector(tmp_path / "data") as c:
        traces = _post_traces(c, [request])
        assert c.post("logs", logs) == 200
        wait_until(lambda: len(read_lines(c.logs)) >= 1, WAIT_SECONDS, "logs_file")
        (log_doc,) = read_lines(c.logs)
    written = [*traces, log_doc]
    found = "\n".join(strings(written)) + json.dumps(written)
    assert [shape for shape, value in shapes if value in found] == []
    # The traces file's lines are read as spans; the logs file's line holds the one log record.
    assert problems(traces) == []
    (rl,) = log_doc["resourceLogs"]
    (sl,) = rl["scopeLogs"]
    (record,) = sl["logRecords"]
    assert isinstance(any_value(record["body"]), str)


def _long_keys() -> list[tuple[str, str]]:
    """Made-up keys in the shapes a test campaign found the collector cutting in two, a shorter
    rule taking their start, at the lengths it found: each under a name, assigned to an
    environment variable and bare in a sentence. Each prefix is split so that no scanner reads a
    whole key in this file."""
    rng = Rng(17, "long-keys")
    hexa = DIGITS + "abcdef"
    keys = [("groq_key", "gs" + "k_" + chars(rng, ALNUM, n)) for n in (40, 52, 60)]
    routable = "gl" + "pat-" + chars(rng, ALNUM, 13) + "-" + chars(rng, ALNUM, 13) + ".01"
    keys += [
        ("langsmith_key", "lsv2" + "_sk_" + chars(rng, hexa, 32) + "_" + chars(rng, hexa, 10)),
        ("langsmith_key", "lsv2" + "_sk_" + chars(rng, ALNUM, 40)),
        ("pinecone_key", "pc" + "sk_" + chars(rng, ALNUM, 30) + "_" + chars(rng, ALNUM, 39)),
        ("pinecone_key", "pc" + "sk_" + chars(rng, ALNUM, 5) + "_" + chars(rng, ALNUM, 64)),
        ("gitlab_token", routable + chars(rng, LOWER + DIGITS, 7)),
        ("gitlab_token", "gl" + "pat-" + chars(rng, ALNUM, 40)),
        ("stripe_key", "sk_" + "live_" + chars(rng, ALNUM, 120)),
        ("stripe_key", "rk_" + "live_" + chars(rng, ALNUM, 120)),
    ]
    shapes: list[tuple[str, str]] = []
    for name, key in keys:
        shapes += [(f"{name}: {key}", key), (f"{name.upper()}={key}", key)]
        shapes.append((f"Please check item 3: {key} and tell me if it looks right.", key))
    return shapes


def _piece_left(value: str, text: str) -> str | None:
    """A run of eight characters of ``value`` that ``text`` still holds, if any."""
    return next((value[i : i + 8] for i in range(len(value) - 7) if value[i : i + 8] in text), None)


def test_no_part_of_a_key_reaches_the_files(tmp_path: Path) -> None:
    shapes = _long_keys()
    text = "\n".join(s for s, _ in shapes)
    messages = [{"role": "user", "parts": [{"type": "text", "content": s}]} for s, _ in shapes]
    attrs = [
        kv("note", text),
        kv("gen_ai.input.messages", json.dumps(messages)),
        kv("gen_ai.output.messages", json.dumps(messages[:1])),
    ]
    request = _traces({"attributes": [kv("service.name", "t")]}, _span("b7ad6b7169203336", attrs))
    records = [
        {"timeUnixNano": "1764500000500000000", "body": _tree(text)},
        {"timeUnixNano": "1764500000600000000", "body": _tree({"content": text})},
    ]
    logs = {
        "resourceLogs": [
            {
                "resource": {"attributes": [kv("service.name", "t")]},
                "scopeLogs": [{"scope": {"name": "t"}, "logRecords": records}],
            }
        ]
    }
    with collector(tmp_path / "data") as c:
        traces = _post_traces(c, [request])
        assert c.post("logs", logs) == 200
        wait_until(lambda: len(read_lines(c.logs)) >= 1, WAIT_SECONDS, "logs_file")
        (log_doc,) = read_lines(c.logs)
    written = [*traces, log_doc]
    found = "\n".join(strings(written)) + json.dumps(written)
    left = [(shape, piece) for shape, value in shapes if (piece := _piece_left(value, found))]
    assert left == []
    assert problems(traces) == []


# Ordinary text that holds a key's prefix inside a word, or a word the rules key on near a number
# or another word: a test campaign found the collector cutting the first four. Then look-alikes of
# a prefix its rule reads in lower case only, and a password word before a value with no capital,
# which a flag one joined pattern set for itself made the collector read in either case.
ORDINARY = (
    "Call ask_the_customer_for_the_invoice_number(order_id) first.",
    "TASK_SCHEDULER_ENDPOINT=https://scheduler.internal/api/v2/jobs",
    "Read /mnt/disk_usage_reports/2026/november/summary.csv please.",
    "The field risk_assessment_score_for_the_supplier is empty.",
    "max_tokens: 1024",
    "List the key points of the contract in 5 bullets.",
    "le mot de passe a3 lettres",
    "mot de passe abc1def",
    "SK_PROD_DEPLOYMENTWINDOW2026",
    "RK_LIVE_ENDPOINTCONFIG01",
    "HF_HUBCACHEDIRECTORYFORMODELS2026",
    "<S.DashboardHeaderContainerWrapper>",
    "U.S.DepartmentOfLaborStatistics2026",
    "Eyewitness2026ReportForTheBoard.eyeTrackingStudyResults2026.v2",
)


def test_ordinary_words_holding_a_key_prefix_reach_the_files_whole(tmp_path: Path) -> None:
    messages = [{"role": "user", "parts": [{"type": "text", "content": t}]} for t in ORDINARY]
    lines = {f"line.{n}": t for n, t in enumerate(ORDINARY)}
    attrs = [kv(k, t) for k, t in lines.items()]
    attrs.append(kv("gen_ai.input.messages", json.dumps(messages)))
    request = _traces({"attributes": [kv("service.name", "t")]}, _span("b7ad6b7169203337", attrs))
    records = [
        {"timeUnixNano": "1764500000500000000", "body": _tree(t), "attributes": [kv("n", n)]}
        for n, t in enumerate(ORDINARY)
    ]
    records.append({"timeUnixNano": "1764500000600000000", "body": _tree(lines)})
    logs = {
        "resourceLogs": [
            {
                "resource": {"attributes": [kv("service.name", "t")]},
                "scopeLogs": [{"scope": {"name": "t"}, "logRecords": records}],
            }
        ]
    }
    with collector(tmp_path / "data") as c:
        (span,) = spans(_post_traces(c, [request]))
        assert c.post("logs", logs) == 200
        wait_until(lambda: len(read_lines(c.logs)) >= 1, WAIT_SECONDS, "logs_file")
        (log_doc,) = read_lines(c.logs)
    assert {k: span.attributes[k] for k in lines} == lines
    written = json.loads(span.attributes["gen_ai.input.messages"])
    assert [m["parts"][0]["content"] for m in written] == list(ORDINARY)
    (rl,) = log_doc["resourceLogs"]
    (sl,) = rl["scopeLogs"]
    assert [any_value(r["body"]) for r in sl["logRecords"]] == [*ORDINARY, lines]


def _escape_kinds() -> dict[str, tuple[str, str]]:
    """Each kind of secret, written as an app's prompt holds it, with the value that must go.
    Every value is made up here; each prefix is split so that no scanner reads a whole key in this
    file."""
    rng = Rng(18, "escapes")
    hexa = DIGITS + "abcdef"

    def mixed(n: int, alphabet: str = ALNUM) -> str:
        return chars(rng, LOWER, 1) + chars(rng, DIGITS, 1) + chars(rng, alphabet, n - 2)

    kinds = {
        "card": "4111 1111 1111 1111",
        "iban": "DE89 3704 0044 0532 0130 00",
        "openai": "sk-" + "proj-" + mixed(48),
        "anthropic": "sk-" + "ant-api03-" + mixed(60),
        "stripe": "sk_" + "live_" + mixed(30),
        "stripe-rk": "rk_" + "live_" + mixed(30),
        "stripe-test": "sk_" + "test_" + mixed(30),
        "whsec": "wh" + "sec_" + mixed(32),
        "huggingface": "hf" + "_" + chars(rng, UPPER + LOWER, 34),
        "replicate": "r8" + "_" + mixed(37),
        "sendgrid": "SG" + "." + mixed(22) + "." + mixed(43),
        "groq": "gs" + "k_" + mixed(52),
        "xai": "xa" + "i-" + mixed(80),
        "npm": "np" + "m_" + mixed(36),
        "github": "gh" + "p_" + mixed(36),
        "aws": "AK" + "IA" + chars(rng, UPPER + DIGITS, 16),
        "google": "AI" + "za" + mixed(35),
        "slack": "xo" + "xb-" + "1234567890-" + mixed(24),
        "gitlab": "gl" + "pat-" + mixed(20),
        "jwt": "ey" + "J" + mixed(20) + ".ey" + "J" + mixed(30) + "." + mixed(40),
        "pplx": "pp" + "lx-" + mixed(48),
        "langsmith": "ls" + "v2_pt_" + chars(rng, hexa, 32) + "_" + chars(rng, hexa, 10),
        "pinecone": "pc" + "sk_" + mixed(5) + "_" + mixed(64),
        "doppler": "dp" + ".pt." + mixed(43),
        "stripe-access-token-longest": "sk_" + "live_" + mixed(99),
    }
    out = {k: (v, v) for k, v in kinds.items()}
    out["iban"] = (kinds["iban"], "3704 0044 0532 0130")
    password, bearer, pg, named, labelled = mixed(12), mixed(40), mixed(16), mixed(32), mixed(24)
    mot_de_passe = mixed(60)
    out["mot-de-passe"] = ("mot_de" + f"_passe = '{mot_de_passe}'", mot_de_passe)
    out["password"] = ("pass" + f"word: Pw{password}", password)
    out["bearer"] = ("Bea" + f"rer {bearer}", bearer)
    out["postgres"] = (f"postgres://app:{pg}@db.internal:5432/app", pg)
    out["api-key-name"] = ("api" + f"_key={named}", named)
    out["labelled"] = (f"credential {labelled}", labelled)
    return out


# What a JSON writer puts before a value after a line break, a tab, a backspace, a form feed, a
# line separator or another character outside ASCII: Python's json.dumps writes each as an escape
# ending in a letter or digit.
ESCAPE_PREFIXES = {
    "\\n": "Here:\n",
    "\\r\\n": "Here:\r\n",
    "\\t": "Here:\t",
    "\\b": "Here:\b",
    "\\f": "Here:\f",
    "\\u2028": "Here:\u2028",
    "\\u201c": "Here: \u201c",
    "\\u00a0": "Here: \u00a0",
    "\\uff1a": "\u5bc6\u94a5\uff1a",
}
MARK = "\ufdd0"


def _marks_in(path: Path) -> bool:
    text = path.read_text(encoding="utf-8")
    return MARK in text or "\\ufdd0" in text.lower()


def _escape_cases() -> list[tuple[str, str, str, str]]:
    """Each kind after each escape: a name, the message's text, the text before the value, and the
    value that must go."""
    return [
        (f"{kind} after {name}", prefix + text + "\nthanks", prefix, secret)
        for kind, (text, secret) in _escape_kinds().items()
        for name, prefix in ESCAPE_PREFIXES.items()
    ]


def _message(content: str) -> str:
    return json.dumps([{"role": "user", "parts": [{"type": "text", "content": content}]}])


def test_a_key_after_a_json_escape_reaches_the_files_masked_with_the_escape_kept(
    tmp_path: Path,
) -> None:
    cases = _escape_cases()
    messages = [_message(content) for _, content, _, _ in cases]
    every = json.dumps(
        [{"role": "user", "parts": [{"type": "text", "content": c}]} for _, c, _, _ in cases]
    )
    attrs = [kv("gen_ai.input.messages", every)]
    attrs += [kv(f"note.{n}", m) for n, m in enumerate(messages)]
    request = _traces({"attributes": [kv("service.name", "t")]}, _span("b7ad6b7169203338", attrs))
    records = [{"timeUnixNano": "1764500000500000000", "body": _tree(m)} for m in messages]
    records.append(
        {
            "timeUnixNano": "1764500000600000000",
            "body": _tree({f"m{n}": m for n, m in enumerate(messages)}),
        }
    )
    logs = {
        "resourceLogs": [
            {
                "resource": {"attributes": [kv("service.name", "t")]},
                "scopeLogs": [{"scope": {"name": "t"}, "logRecords": records}],
            }
        ]
    }
    with collector(tmp_path / "data") as c:
        (span,) = spans(_post_traces(c, [request]))
        assert c.post("logs", logs) == 200
        wait_until(lambda: len(read_lines(c.logs)) >= 1, WAIT_SECONDS, "logs_file")
        (log_doc,) = read_lines(c.logs)
        written = [*read_lines(c.traces), log_doc]
        assert not _marks_in(c.traces)
        assert not _marks_in(c.logs)
    found = "\n".join(strings(written)) + json.dumps(written)
    assert [name for name, _, _, value in cases if _piece_left(value, found)] == []
    (rl,) = log_doc["resourceLogs"]
    (sl,) = rl["scopeLogs"]
    *bodies, mapped = [any_value(r["body"]) for r in sl["logRecords"]]
    places = {
        "messages": [
            m["parts"][0]["content"] for m in json.loads(span.attributes["gen_ai.input.messages"])
        ],
        "attribute": [
            json.loads(span.attributes[f"note.{n}"])[0]["parts"][0]["content"]
            for n in range(len(cases))
        ],
        "log body": [json.loads(b)[0]["parts"][0]["content"] for b in bodies],
        "log map": [
            json.loads(mapped[f"m{n}"])[0]["parts"][0]["content"] for n in range(len(cases))
        ],
    }
    lost = [
        f"{place}: {name}"
        for place, contents in places.items()
        for (name, _, prefix, _), content in zip(cases, contents, strict=True)
        if not content.startswith(prefix)
    ]
    assert lost == []


def test_a_noncharacter_in_the_input_is_deleted_from_every_place(tmp_path: Path) -> None:
    text = f"an ordinary line{MARK} with the noncharacter in it"
    message = json.dumps(
        [{"role": "user", "parts": [{"type": "text", "content": f"line{MARK} one\nline two"}]}],
        ensure_ascii=False,
    )
    attrs = [kv("note", text), kv("gen_ai.input.messages", message)]
    request = _traces(
        {"attributes": [kv("service.name", "t")]},
        _span("b7ad6b7169203339", attrs, name=f"chat{MARK} gpt-4o-mini"),
    )
    records = [
        {"timeUnixNano": "1764500000500000000", "body": _tree(text)},
        {"timeUnixNano": "1764500000600000000", "body": _tree({"content": text})},
    ]
    logs = {
        "resourceLogs": [
            {
                "resource": {"attributes": [kv("service.name", "t")]},
                "scopeLogs": [{"scope": {"name": "t"}, "logRecords": records}],
            }
        ]
    }
    with collector(tmp_path / "data") as c:
        (span,) = spans(_post_traces(c, [request]))
        assert c.post("logs", logs) == 200
        wait_until(lambda: len(read_lines(c.logs)) >= 1, WAIT_SECONDS, "logs_file")
        (log_doc,) = read_lines(c.logs)
        assert not _marks_in(c.traces)
        assert not _marks_in(c.logs)
    assert span.raw["name"] == "chat gpt-4o-mini"
    assert span.attributes["note"] == text.replace(MARK, "")
    assert span.attributes["gen_ai.input.messages"] == message.replace(MARK, "")
    (rl,) = log_doc["resourceLogs"]
    (sl,) = rl["scopeLogs"]
    plain, mapped = [any_value(r["body"]) for r in sl["logRecords"]]
    assert plain == text.replace(MARK, "")
    assert mapped == {"content": text.replace(MARK, "")}


# A transform whose statements fail on every span and log record, as a statement that meets a value
# it cannot read does; with error_mode ignore, the collector logs it and goes on.
FAILING = """  transform/fails-on-purpose:
    error_mode: ignore
    trace_statements:
      - context: span
        statements:
          - 'set(span.attributes["probe"], ParseJSON("{"))'
    log_statements:
      - context: log
        statements:
          - 'set(log.attributes["probe"], ParseJSON("{"))'
"""


def test_no_mark_reaches_the_files_when_a_statement_between_fails(tmp_path: Path) -> None:
    text = CONFIG.read_text(encoding="utf-8")
    mark = "        - transform/escape-mark\n"
    assert mark in text, "the pipeline marks escapes first"
    variant = tmp_path / "config.yaml"
    variant.write_text(
        text.replace("\nprocessors:\n", "\nprocessors:\n" + FAILING, 1).replace(
            mark, mark + "        - transform/fails-on-purpose\n", 1
        ),
        encoding="utf-8",
    )
    cases = _escape_cases()[:: len(ESCAPE_PREFIXES) - 1]
    attrs = [kv(f"note.{n}", _message(content)) for n, (_, content, _, _) in enumerate(cases)]
    attrs.append(kv("plain", f"a line{MARK} with the noncharacter"))
    request = _traces({"attributes": [kv("service.name", "t")]}, _span("b7ad6b716920333a", attrs))
    records = [{"timeUnixNano": "1764500000500000000", "body": _tree(_message(cases[0][1]))}]
    logs = {
        "resourceLogs": [
            {
                "resource": {"attributes": [kv("service.name", "t")]},
                "scopeLogs": [{"scope": {"name": "t"}, "logRecords": records}],
            }
        ]
    }
    with collector(tmp_path / "data", config=variant) as c:
        (span,) = spans(_post_traces(c, [request]))
        assert c.post("logs", logs) == 200
        wait_until(lambda: len(read_lines(c.logs)) >= 1, WAIT_SECONDS, "logs_file")
        (log_doc,) = read_lines(c.logs)
        log = collector_log(c)
        assert not _marks_in(c.traces)
        assert not _marks_in(c.logs)
    assert "ParseJSON" in log, "the statement put in between failed"
    assert "probe" not in span.attributes
    found = "\n".join(strings([span.raw, log_doc]))
    assert [name for name, _, _, value in cases if _piece_left(value, found)] == []


def test_an_escaped_backslash_before_a_letter_reaches_the_files_byte_for_byte(
    tmp_path: Path,
) -> None:
    rng = Rng(19, "backslash")
    contents = [
        "Open C:\\new\\temp\\report.txt",
        "the text \\nkey " + chars(rng, ALNUM, 20) + " is a sample",
        "literal \\tsk-" + "proj-" + chars(rng, ALNUM, 48) + " in a string",
        "literal \\bsk_" + "live_" + chars(rng, ALNUM, 24) + " in a string",
    ]
    values = {f"note.{n}": _message(c) for n, c in enumerate(contents)}
    request = _traces(
        {"attributes": [kv("service.name", "t")]},
        _span("b7ad6b716920333b", [kv(k, v) for k, v in values.items()]),
    )
    with collector(tmp_path / "data") as c:
        (span,) = spans(_post_traces(c, [request]))
    assert {k: span.attributes[k] for k in values} == values


def test_the_folder_is_owner_only(tmp_path: Path) -> None:
    traces, _, _ = _payloads()
    data = tmp_path / "data"
    with collector(data) as c:
        _post_traces(c, traces[:1])
    assert stat.S_IMODE(data.stat().st_mode) == 0o700
    # The exporter creates its files 0644 and has no setting for it: the folder keeps them private.
    assert stat.S_IMODE((data / "traces.jsonl").stat().st_mode) == 0o644

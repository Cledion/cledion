"""The committed golden file, the collector's output from the test app (written by
``test_app.py`` on a machine with Docker), checked against what the kit's OpenTelemetry reader
needs. Runs everywhere: no Docker, no network."""

from __future__ import annotations

import copy
import json
import re
from collections import Counter

from capture.app.planted import planted
from capture.tests.harness import CAPTURE, CONFIG, EXPECTED_CALLS, EXPECTED_ERRORS, GOLDEN, IMAGE
from capture.tests.shape import (
    PLACEHOLDERS,
    calls,
    leftovers,
    lines,
    problems,
    projection,
    secrets_left,
    spans,
)


def test_every_line_is_an_export_request_with_calls_the_reader_reads() -> None:
    docs = lines(GOLDEN)
    assert docs
    assert problems(docs) == []
    found = calls(docs)
    assert Counter(s.resource["service.name"] for s in found) == EXPECTED_CALLS
    assert len(found) == len(spans(docs)), "the app makes model calls only"


def test_the_calls_carry_content_counts_errors_and_a_tool_call() -> None:
    found = calls(lines(GOLDEN))
    assert {s.attributes["gen_ai.operation.name"] for s in found} == {"chat"}
    assert {s.attributes["gen_ai.provider.name"] for s in found} == {"openai"}
    assert all("gen_ai.input.messages" in s.attributes for s in found)
    errors = [s for s in found if s.is_error]
    answered = [s for s in found if not s.is_error]
    assert all(s.attributes["gen_ai.usage.input_tokens"] > 0 for s in answered)
    assert all(s.attributes["gen_ai.usage.output_tokens"] > 0 for s in answered)
    assert len(errors) == sum(EXPECTED_ERRORS.values())
    assert "gen_ai.output.messages" not in errors[0].attributes
    outputs = [json.loads(s.attributes["gen_ai.output.messages"]) for s in answered]
    parts = [p["type"] for out in outputs for m in out for p in m["parts"]]
    assert "tool_call" in parts


def test_no_secret_is_left_and_every_kind_was_masked() -> None:
    text = GOLDEN.read_text(encoding="utf-8")
    assert secrets_left(lines(GOLDEN)) == []
    assert [p.kind for p in planted("en") + planted("de") if p.value in text] == []
    for placeholder in PLACEHOLDERS:
        assert placeholder in text, placeholder


def test_the_checks_catch_a_broken_file() -> None:
    docs = lines(GOLDEN)
    broken = copy.deepcopy(docs)
    span = broken[0]["resourceSpans"][0]["scopeSpans"][0]["spans"][0]
    span["traceId"] = "not-hex"
    span["attributes"] = [a for a in span["attributes"] if a["key"] != "gen_ai.request.model"]
    found = problems(broken)
    assert any(p.endswith(":trace_id_not_hex32") for p in found)
    assert any(p.endswith(":gen_ai.request.model_missing") for p in found)
    assert projection(broken) != projection(docs)
    secret = planted("en")[0]
    assert leftovers(f"note {secret.value} end") == [secret.kind]


def test_every_mention_of_the_collector_image_is_the_one_the_tests_run() -> None:
    version, digest = IMAGE.split(":", 1)[1].split("@")
    readme = (CAPTURE / "README.md").read_text(encoding="utf-8")
    assert IMAGE in readme
    for path in (CAPTURE / "README.md", CONFIG):
        text = path.read_text(encoding="utf-8")
        assert set(re.findall(r"contrib[: ]([0-9]+\.[0-9]+\.[0-9]+)", text)) == {version}, path
        assert set(re.findall(r"sha256:[0-9a-f]{64}", text)) == {digest}, path

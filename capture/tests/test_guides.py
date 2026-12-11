"""The guides' request bodies and required sentences. Runs everywhere: no Docker, no network."""

from __future__ import annotations

import json
import re
import textwrap
from pathlib import Path
from typing import Any, Final

import pytest

from capture.tests.harness import CAPTURE

CLOUDS: Final = CAPTURE / "guides" / "clouds.md"
INSTRUMENTED: Final = [
    CAPTURE / "guides" / name
    for name in (
        "anthropic.md",
        "bedrock.md",
        "google-genai.md",
        "litellm.md",
        "node.md",
        "openllmetry.md",
        "python-openai.md",
    )
]

# How an app sets the prompt's name and version (`cledion-traces/src/otel.rs` reads both).
PROMPT_NAME: Final = (
    "Nothing this guide sets up writes the prompt's name and version: an app that has them sets "
    "`gen_ai.prompt.name` and `gen_ai.prompt.version` on the call's span itself, for example from "
    "a span processor."
)
# What the providers' logs hold, and where the kit keeps their text (`cledion-traces/src/bedrock.rs`
# and `vertex.rs` read it, `cledion-db` stores it under SQLCipher, `cledion-kit/src/commands/
# close.rs` deletes the store, `KEPT` in `cledion-kit/src/folder.rs` keeps `testsets/`, and
# `cledion-engine/src/testsets.rs` pseudonymises and writes the test sets). Under `content =
# "none"` (`Content` in `cledion-kit/src/config.rs`), `insert_rows` in `cledion-db/src/traces.rs`
# leaves the four text columns null, and `needs_content` in `cledion-kit/src/commands/mod.rs`
# refuses `freeze` and the commands after it.
CLOUD_LOGS: Final = {
    "hold": "Bedrock's invocation logs with text delivery on, and Vertex's request-response logs, "
    "hold the prompt and reply of every call they record.",
    "store": "When they are given to the kit, it keeps that text, redacted as below, in its store, "
    "which is encrypted with SQLCipher, until `close` deletes the store, and the key with it "
    "unless the key came from `CLEDION_AUDIT_KEY`.",
    "testsets": "`freeze` writes a test set's cases as plain JSONL under `testsets/`, with email "
    "addresses, phone numbers and the names its rules find replaced by fakes, and the rest of the "
    "text kept as stored.",
    "kept": "`close` keeps `testsets/`, and those files are what leaves for the measuring job.",
    "none": 'Under `content = "none"` in `audit.toml`, the kit stores no prompt or reply text: a '
    "call's instructions, input, tools and output are left out, and its counts, model, cost, time "
    "and status are kept, with a keyed fingerprint of its input to count repeats.",
    "freeze": 'The test sets need that text, so under `"none"` `freeze` refuses and writes '
    "nothing, as do `outbox`, `answers import`, `settle queue`, `settle import`, and `verdict` "
    "unless it imports a verdict file.",
}


def _json_blocks(text: str) -> list[Any]:
    blocks = re.findall(r"```json\n(.*?)```", text, flags=re.DOTALL)
    return [json.loads(textwrap.dedent(block)) for block in blocks]


def _flat(text: str) -> str:
    """The text with every run of whitespace as one space, so a wrapped sentence still matches."""
    return " ".join(text.split())


def _says_once(text: str, sentence: str) -> bool:
    return _flat(text).count(_flat(sentence)) == 1


def test_the_vertex_request_changes_only_the_logging_config() -> None:
    (request,) = [
        b for b in _json_blocks(CLOUDS.read_text(encoding="utf-8")) if "publisherModelConfig" in b
    ]
    assert isinstance(request, dict)
    # Without the mask, setPublisherModelConfig replaces the whole config and clears its siblings.
    assert request["updateMask"] == "loggingConfig"
    assert set(request["publisherModelConfig"]) == {"loggingConfig"}
    assert request["publisherModelConfig"]["loggingConfig"]["enabled"] is True


def _wrapped(body: str) -> str:
    return textwrap.fill(body, width=60, initial_indent="   - ")


def _guide(body: str) -> str:
    return "# A guide\n\nBefore it.\n\n" + body + "\n\nAfter it.\n"


@pytest.mark.parametrize(
    "sentence", [PROMPT_NAME, *CLOUD_LOGS.values()], ids=["prompt-name", *CLOUD_LOGS]
)
def test_the_check_matches_a_wrapped_sentence_and_fails_on_a_missing_changed_or_doubled_one(
    sentence: str,
) -> None:
    words = sentence.split()
    half = len(words) // 2
    changed = " ".join([*words[:half], "never", *words[half:]])
    assert "\n" in _wrapped(sentence)
    assert _says_once(_guide(_wrapped(sentence)), sentence)
    assert not _says_once(_guide(""), sentence)
    assert not _says_once(_guide(_wrapped(changed)), sentence)
    assert not _says_once(_guide(_wrapped(sentence) + "\n\n" + _wrapped(sentence)), sentence)


@pytest.mark.parametrize("guide", INSTRUMENTED, ids=lambda p: p.name)
def test_each_instrumentation_guide_says_once_how_an_app_sets_the_prompt_s_name(
    guide: Path,
) -> None:
    assert _says_once(guide.read_text(encoding="utf-8"), PROMPT_NAME)


@pytest.mark.parametrize("sentence", CLOUD_LOGS.values(), ids=list(CLOUD_LOGS))
def test_the_cloud_guide_says_once_what_the_logs_hold_and_where_the_kit_keeps_their_text(
    sentence: str,
) -> None:
    assert _says_once(CLOUDS.read_text(encoding="utf-8"), sentence)

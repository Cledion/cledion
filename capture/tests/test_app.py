"""The whole recipe: the test app, instrumented as the Python guide says, calls the fake server;
the collector writes the file; the file has the shape the kit's reader needs, no secret, and the
same calls as the committed golden file.

Needs Docker (``CLEDION_CAPTURE_DOCKER=1``) or the collector binary (``CLEDION_CAPTURE_COLLECTOR``),
else skipped, and then fails without the app's own environment, installed from
``capture/app/requirements.txt`` with ``--require-hashes``:
``CLEDION_CAPTURE_PYTHON`` names its Python. ``CLEDION_CAPTURE_WRITE_GOLDEN=1`` writes the
run's file over the golden one, once the run has passed every other check.
"""

from __future__ import annotations

import os
import shutil
import subprocess
from collections import Counter
from pathlib import Path
from typing import Final

import pytest

from capture.app.fake_server import FakeServer
from capture.app.planted import planted
from capture.tests.harness import (
    EXPECTED_CALLS,
    EXPECTED_ERRORS,
    GOLDEN,
    REPO,
    SKIPPED,
    WAIT_SECONDS,
    collector,
    collector_enabled,
    read_lines,
    wait_until,
)
from capture.tests.shape import calls, lines, problems, projection, secrets_left

PYTHON_ENV: Final = "CLEDION_CAPTURE_PYTHON"
APP_SECONDS: Final = 120

pytestmark = pytest.mark.skipif(not collector_enabled(), reason=SKIPPED)


def app_environment(process: str, otlp_http: str, base_url: str) -> dict[str, str]:
    """Every variable the instrumented app runs with: the Python guide's, and nothing inherited
    but the path."""
    return {
        "PATH": os.environ.get("PATH", ""),
        "OTEL_SERVICE_NAME": process,
        "OTEL_TRACES_EXPORTER": "otlp",
        "OTEL_METRICS_EXPORTER": "none",
        "OTEL_LOGS_EXPORTER": "none",
        "OTEL_EXPORTER_OTLP_PROTOCOL": "http/protobuf",
        "OTEL_EXPORTER_OTLP_ENDPOINT": otlp_http,
        "OTEL_TRACES_SAMPLER": "parentbased_always_on",
        "OTEL_INSTRUMENTATION_GENAI_CAPTURE_MESSAGE_CONTENT": "span_only",
        "OTEL_INSTRUMENTATION_GENAI_EMIT_EVENT": "false",
        "OPENAI_BASE_URL": base_url,
        "OPENAI_API_KEY": "unused-by-the-fake-server",
    }


def _run_app(process: str, otlp_http: str, base_url: str) -> str:
    assert os.environ.get(PYTHON_ENV), f"{PYTHON_ENV} must name the app's Python"
    python = Path(os.environ[PYTHON_ENV])
    done = subprocess.run(
        [str(python.parent / "opentelemetry-instrument"), str(python), "-m", "capture.app.run"]
        + [process],
        cwd=REPO,
        env=app_environment(process, otlp_http, base_url),
        capture_output=True,
        text=True,
        timeout=APP_SECONDS,
        check=False,
    )
    assert done.returncode == 0, done.stderr[-2000:]
    return done.stdout.strip()


def test_the_app_through_the_collector_gives_the_reader_every_call(tmp_path: Path) -> None:
    server = FakeServer().start()
    try:
        with collector(tmp_path / "data") as c:
            printed = {p: _run_app(p, c.otlp_http, server.base_url) for p in EXPECTED_CALLS}
            total = sum(EXPECTED_CALLS.values())
            wait_until(lambda: len(calls(read_lines(c.traces))) >= total, WAIT_SECONDS, "calls")
            written = read_lines(c.traces)
    finally:
        server.stop()
    assert printed == {
        p: f"calls {n} errors {EXPECTED_ERRORS[p]}" for p, n in EXPECTED_CALLS.items()
    }
    assert problems(written) == []
    found = calls(written)
    assert Counter(s.resource["service.name"] for s in found) == Counter(EXPECTED_CALLS)
    assert sum(s.is_error for s in found) == sum(EXPECTED_ERRORS.values())
    text = c.traces.read_text(encoding="utf-8")
    assert secrets_left(written) == []
    assert [p.kind for p in planted("en") + planted("de") if p.value in text] == []
    if os.environ.get("CLEDION_CAPTURE_WRITE_GOLDEN") == "1":
        shutil.copyfile(c.traces, GOLDEN)
    assert projection(written) == projection(lines(GOLDEN))

"""The collector in Docker for a test: started on loopback ports, waited for with a bound, and
always stopped and removed.

Docker runs on the test machine and in CI, never on a laptop: the tests that use it run only
when ``CLEDION_CAPTURE_DOCKER=1`` is set, and are skipped (and counted) otherwise.
"""

from __future__ import annotations

import json
import os
import subprocess
import time
import urllib.error
import urllib.request
import uuid
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Final

HERE: Final = Path(__file__).resolve().parent
CAPTURE: Final = HERE.parent
REPO: Final = CAPTURE.parent
CONFIG: Final = CAPTURE / "collector" / "config.yaml"
GOLDEN: Final = HERE / "fixtures" / "collector-traces.jsonl"
# The calls and errors per process of one run of the test app, the run the golden file holds.
EXPECTED_CALLS: Final = {"invoice-reader": 7, "ticket-router": 3}
EXPECTED_ERRORS: Final = {"invoice-reader": 1, "ticket-router": 0}
IMAGE: Final = (
    "otel/opentelemetry-collector-contrib:0.166.0"
    "@sha256:3e18fe04181de50bdd72e23ad4a4d6214b54351e63d496f1c58127cc4541ad7f"
)
DOCKER_ENV: Final = "CLEDION_CAPTURE_DOCKER"
START_SECONDS: Final = 60.0
STOP_SECONDS: Final = 20
REMOVE_SECONDS: Final = 15.0
WAIT_SECONDS: Final = 30.0


def docker_enabled() -> bool:
    return os.environ.get(DOCKER_ENV) == "1"


def _docker(*args: str, timeout: float = 60.0) -> str:
    done = subprocess.run(
        ["docker", *args], capture_output=True, text=True, timeout=timeout, check=True
    )
    return done.stdout.strip()


def _host_port(name: str, port: int) -> int:
    line = _docker("port", name, f"{port}/tcp").splitlines()[0]
    return int(line.rsplit(":", 1)[1])


def wait_until(ready: Callable[[], bool], seconds: float, what: str) -> None:
    """Return once ``ready()`` holds; fail after ``seconds``."""
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        if ready():
            return
        time.sleep(0.25)
    raise TimeoutError(f"{what}_not_ready_after_{seconds:g}s")


def _healthy(url: str) -> bool:
    try:
        with urllib.request.urlopen(url, timeout=2) as response:
            return bool(response.status == 200)
    except (urllib.error.URLError, ConnectionError, TimeoutError):
        return False


@dataclass(frozen=True)
class Collector:
    name: str
    otlp_http: str
    data: Path

    @property
    def traces(self) -> Path:
        return self.data / "traces.jsonl"

    @property
    def logs(self) -> Path:
        return self.data / "logs.jsonl"

    def post(self, signal: str, payload: dict[str, Any]) -> int:
        """Send an OTLP JSON request (``signal`` is ``traces`` or ``logs``); its HTTP status."""
        request = urllib.request.Request(
            f"{self.otlp_http}/v1/{signal}",
            data=json.dumps(payload).encode(),
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with urllib.request.urlopen(request, timeout=10) as response:
            return int(response.status)


@contextmanager
def collector(data: Path) -> Iterator[Collector]:
    """The collector with the recipe's configuration, writing into ``data`` (made owner-only, as
    the README makes the company's folder)."""
    data.mkdir(parents=True, exist_ok=True)
    data.chmod(0o700)
    owner = data.stat()
    name = f"cledion-capture-test-{uuid.uuid4().hex[:12]}"
    try:
        _docker(
            "run",
            "--detach",
            "--rm",
            "--name",
            name,
            "--user",
            f"{owner.st_uid}:{owner.st_gid}",
            "--publish",
            "127.0.0.1::4318",
            "--publish",
            "127.0.0.1::13133",
            "--volume",
            f"{CONFIG}:/etc/otelcol-contrib/config.yaml:ro",
            "--volume",
            f"{data}:/data",
            IMAGE,
            timeout=300.0,
        )
        health = f"http://127.0.0.1:{_host_port(name, 13133)}/"
        wait_until(lambda: _healthy(health), START_SECONDS, "collector")
        yield Collector(name, f"http://127.0.0.1:{_host_port(name, 4318)}", data)
    finally:
        subprocess.run(
            ["docker", "stop", "--time", str(STOP_SECONDS), name],
            capture_output=True,
            timeout=STOP_SECONDS + 30,
            check=False,
        )
        # Docker removes a --rm container asynchronously after it stops.
        try:
            wait_until(
                lambda: not _docker("ps", "--all", "--quiet", "--filter", f"name={name}"),
                REMOVE_SECONDS,
                "collector_removal",
            )
        except TimeoutError as late:
            raise RuntimeError("collector_container_left_behind") from late


def read_lines(path: Path) -> list[dict[str, Any]]:
    """The complete JSON lines of a file the collector may still be writing."""
    if not path.exists():
        return []
    out = []
    for line in path.read_text(encoding="utf-8").splitlines():
        try:
            out.append(json.loads(line))
        except json.JSONDecodeError:
            break
    return out

"""The collector for a test: started on loopback ports, waited for with a bound, and always
stopped (and its container removed).

Docker belongs on a machine kept for tests, never on a laptop that holds other work: the tests
that use the collector run only when ``CLEDION_CAPTURE_DOCKER=1`` is set, or when
``CLEDION_CAPTURE_COLLECTOR`` names the official ``otelcol-contrib`` binary of the pinned version
(on a test machine without Docker), and are skipped (and counted) otherwise. A binary that does
not say it is the pinned version is refused. The binary is run as the image is: the recipe's
configuration file as it is, the receivers and the health check on loopback only, and a data
folder of the test's own.
"""

from __future__ import annotations

import json
import os
import socket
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
VERSION: Final = "0.166.0"
IMAGE: Final = (
    f"otel/opentelemetry-collector-contrib:{VERSION}"
    "@sha256:3e18fe04181de50bdd72e23ad4a4d6214b54351e63d496f1c58127cc4541ad7f"
)
DOCKER_ENV: Final = "CLEDION_CAPTURE_DOCKER"
BINARY_ENV: Final = "CLEDION_CAPTURE_COLLECTOR"
SKIPPED: Final = (
    "needs Docker (CLEDION_CAPTURE_DOCKER=1) or the collector binary (CLEDION_CAPTURE_COLLECTOR)"
)
START_SECONDS: Final = 60.0
STOP_SECONDS: Final = 20
REMOVE_SECONDS: Final = 15.0
WAIT_SECONDS: Final = 30.0


def docker_enabled() -> bool:
    return os.environ.get(DOCKER_ENV) == "1"


def collector_binary() -> Path | None:
    """The official ``otelcol-contrib`` binary of the pinned version, when
    ``CLEDION_CAPTURE_COLLECTOR`` names one: the tests run it in place of the Docker image."""
    named = os.environ.get(BINARY_ENV)
    return Path(named) if named else None


def collector_enabled() -> bool:
    return docker_enabled() or collector_binary() is not None


def _check_version(binary: Path) -> None:
    """Refuse a binary that does not say it is the pinned version: the tests check the
    configuration as the image's collector reads it."""
    done = subprocess.run(
        [str(binary), "--version"], capture_output=True, text=True, timeout=60, check=False
    )
    said = done.stdout.strip()
    if said != f"otelcol-contrib version {VERSION}":
        raise RuntimeError(f"collector_binary_is_not_{VERSION}: {said!r}")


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
    # the binary's own log file; a container's log is read with `docker logs`
    log_file: Path | None = None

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


def _free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def collector_log(c: Collector) -> str:
    """What the running collector has logged so far."""
    if c.log_file is not None:
        return c.log_file.read_text(encoding="utf-8")
    done = subprocess.run(
        ["docker", "logs", c.name], capture_output=True, text=True, timeout=60, check=False
    )
    return done.stdout + done.stderr


@contextmanager
def _binary(binary: Path, data: Path, config: Path) -> Iterator[Collector]:
    """The collector run as the binary, as the image is run: the configuration file as it is,
    read and never written, with the collector's own ``--set`` flags putting the receivers and
    the health check on loopback ports and the two files in ``data``."""
    http, grpc, health = _free_port(), _free_port(), _free_port()
    sets = {
        "receivers::otlp::protocols::http::endpoint": f"127.0.0.1:{http}",
        "receivers::otlp::protocols::grpc::endpoint": f"127.0.0.1:{grpc}",
        "extensions::health_check::endpoint": f"127.0.0.1:{health}",
        "exporters::file/traces::path": str(data / "traces.jsonl"),
        "exporters::file/logs::path": str(data / "logs.jsonl"),
    }
    log = data.parent / f"{data.name}.collector.log"
    with log.open("w", encoding="utf-8") as out:
        process = subprocess.Popen(
            [str(binary), f"--config=file:{config}", *(f"--set={k}={v}" for k, v in sets.items())],
            stdout=out,
            stderr=subprocess.STDOUT,
            stdin=subprocess.DEVNULL,
        )
    try:
        health_url = f"http://127.0.0.1:{health}/"
        wait_until(
            lambda: process.poll() is not None or _healthy(health_url), START_SECONDS, "collector"
        )
        if process.poll() is not None:
            tail = log.read_text(encoding="utf-8")[-2000:]
            raise RuntimeError(f"collector_exited: {tail}")
        yield Collector(f"otelcol-{process.pid}", f"http://127.0.0.1:{http}", data, log)
    finally:
        process.terminate()
        try:
            process.wait(timeout=STOP_SECONDS)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait(timeout=REMOVE_SECONDS)


@contextmanager
def collector(data: Path, config: Path = CONFIG) -> Iterator[Collector]:
    """The collector with the recipe's configuration (or another, for a test that changes it),
    writing into ``data`` (made owner-only, as the README makes the company's folder)."""
    data.mkdir(parents=True, exist_ok=True)
    data.chmod(0o700)
    binary = collector_binary()
    if binary is not None:
        _check_version(binary)
        with _binary(binary, data, config) as running:
            yield running
        return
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
            f"{config}:/etc/otelcol-contrib/config.yaml:ro",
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

"""The test harness cleans up after a ``docker run`` that fails, with Docker replaced by fakes.
Runs everywhere: no Docker."""

from __future__ import annotations

import subprocess
from pathlib import Path
from typing import Any

import pytest

from capture.tests import harness


def test_a_docker_run_that_times_out_is_still_stopped(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    calls: list[str] = []
    stopped: list[list[str]] = []

    def docker(*args: str, timeout: float = 60.0) -> str:
        calls.append(args[0])
        if args[0] == "run":
            raise subprocess.TimeoutExpired("docker", timeout)
        return ""

    def run(command: list[str], **_: Any) -> None:
        stopped.append(command[:2])

    monkeypatch.setattr(harness, "_docker", docker)
    monkeypatch.setattr(subprocess, "run", run)
    with pytest.raises(subprocess.TimeoutExpired), harness.collector(tmp_path / "data"):
        pass
    assert calls == ["run", "ps"]
    assert stopped == [["docker", "stop"]]

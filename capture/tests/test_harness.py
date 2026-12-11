"""The test harness cleans up after a ``docker run`` that fails, with Docker replaced by fakes,
and runs only the collector binary of the pinned version, with a shell script in its place.
Runs everywhere: no Docker, and no collector binary (the scripts run on POSIX only)."""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest

from capture.tests import harness

POSIX_ONLY = pytest.mark.skipif(sys.platform == "win32", reason="a shell script stands in")


def _fake_binary(folder: Path, version: str) -> tuple[Path, Path]:
    """A script in the binary's place that says it is ``version`` and stops at once otherwise,
    and the file where it notes the arguments of each run."""
    calls = folder / "calls.txt"
    fake = folder / "otelcol-contrib"
    fake.write_text(
        "#!/bin/sh\n"
        f'echo "$*" >> "{calls}"\n'
        f'if [ "$1" = "--version" ]; then echo "otelcol-contrib version {version}"; exit 0; fi\n'
        "exit 1\n",
        encoding="utf-8",
    )
    fake.chmod(0o755)
    return fake, calls


@POSIX_ONLY
@pytest.mark.parametrize("version", ["0.165.0", "0.166.1", "0.166.0-dev"])
def test_a_binary_of_another_version_is_refused_before_it_runs(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, version: str
) -> None:
    fake, calls = _fake_binary(tmp_path, version)
    monkeypatch.setenv(harness.BINARY_ENV, str(fake))
    with (
        pytest.raises(RuntimeError, match="collector_binary_is_not_0.166.0"),
        harness.collector(tmp_path / "data"),
    ):
        pass
    assert calls.read_text(encoding="utf-8").splitlines() == ["--version"]


@POSIX_ONLY
def test_the_binary_of_the_pinned_version_is_run(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    fake, calls = _fake_binary(tmp_path, "0.166.0")
    monkeypatch.setenv(harness.BINARY_ENV, str(fake))
    with (
        pytest.raises(RuntimeError, match="collector_exited"),
        harness.collector(tmp_path / "data"),
    ):
        pass
    first, then = calls.read_text(encoding="utf-8").splitlines()
    assert first == "--version"
    assert then.startswith(f"--config=file:{harness.CONFIG}")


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

    monkeypatch.delenv(harness.BINARY_ENV, raising=False)
    monkeypatch.setattr(harness, "_docker", docker)
    monkeypatch.setattr(subprocess, "run", run)
    with pytest.raises(subprocess.TimeoutExpired), harness.collector(tmp_path / "data"):
        pass
    assert calls == ["run", "ps"]
    assert stopped == [["docker", "stop"]]

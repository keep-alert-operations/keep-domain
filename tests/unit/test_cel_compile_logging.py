"""Compiler availability diagnostics never include source or child error text."""

import logging
import os
import subprocess
import sys

import pytest

from keep.cel import compiler
from keep.correlation import repository
from keep.shared.errors import AppError


@pytest.mark.parametrize("reason", ["deadline", "worker_crashed", "child_unavailable"])
def test_unavailable_logging_is_sanitized_and_preserves_public_error(monkeypatch, caplog, reason):
    private_source = 'message == "synthetic-private-source"'
    private_error = "synthetic-private-native-detail\nforged-log-event"

    class Process:
        returncode = None if reason == "deadline" else 1

        def __init__(self, command, **kwargs):
            # The child imports only the compiler, never the caller's entrypoint.
            assert command[1:] == [
                "-c",
                "from keep.cel.compiler import _compile_child; _compile_child()",
            ]
            assert kwargs["stderr"] is compiler.subprocess.DEVNULL

        def communicate(self, request=None, timeout=None):
            if request is None:
                return b"", b""
            assert timeout == compiler.COMPILE_TIMEOUT_SECONDS
            if reason == "deadline":
                raise compiler.subprocess.TimeoutExpired("compile", timeout)
            if reason == "worker_crashed":
                return b"", b""
            return compiler.pickle.dumps(("unavailable", private_error)), b""

        def poll(self):
            return self.returncode

        def kill(self):
            pass

    monkeypatch.setattr(compiler.subprocess, "Popen", Process)
    monkeypatch.setattr(compiler, "_checked_cache", compiler._CompileCache())
    with caplog.at_level(logging.WARNING, logger=compiler.__name__):
        with pytest.raises(AppError) as error:
            repository.compile_conditions(
                {"conditions": [{"id": "fixture", "cel": private_source}]}
            )
    assert error.value.code == "cel_compilation_unavailable"
    assert error.value.status == 503
    records = [record for record in caplog.records if record.name == compiler.__name__]
    assert len(records) == 1
    text = records[0].getMessage()
    assert f"reason={reason}" in text
    assert "elapsed_ms=" in text and "rule=True" in text and "child_exit_code=" in text
    assert private_source not in caplog.text
    assert "synthetic-private" not in caplog.text
    assert "forged-log-event" not in caplog.text
    assert records[0].exc_info is None


@pytest.mark.parametrize(("value", "expected"), [(None, 1.0), ("0.5", 0.5), ("10", 10.0)])
def test_compile_timeout_default_and_override(monkeypatch, value, expected):
    """Requirements: REV-89; alert history technical 5."""
    if value is None:
        monkeypatch.delenv("KEEP_CEL_COMPILE_TIMEOUT_SECONDS", raising=False)
    else:
        monkeypatch.setenv("KEEP_CEL_COMPILE_TIMEOUT_SECONDS", value)
    assert compiler._compile_timeout_seconds(1.0) == expected


@pytest.mark.parametrize("value", ["0.4", "10.1", "-1", "nan", "inf", "slow", ""])
def test_compile_timeout_rejects_unusable_values(monkeypatch, value):
    """Requirements: REV-89; alert history technical 5."""
    monkeypatch.setenv("KEEP_CEL_COMPILE_TIMEOUT_SECONDS", value)
    with pytest.raises(ValueError, match="KEEP_CEL_COMPILE_TIMEOUT_SECONDS"):
        compiler._compile_timeout_seconds(1.0)


def test_an_unusable_compile_timeout_stops_a_worker_at_startup():
    """Requirements: REV-89. Workers first compile inside a transaction, whose failures retry."""
    result = subprocess.run(
        [sys.executable, "-c", "import keep.pipeline_runtime"],
        env={**os.environ, "KEEP_CEL_COMPILE_TIMEOUT_SECONDS": "15"},
        capture_output=True,
        text=True,
    )
    assert result.returncode != 0
    assert "KEEP_CEL_COMPILE_TIMEOUT_SECONDS must be a number from 0.5 to 10" in result.stderr

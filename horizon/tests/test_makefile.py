"""Tests for the Makefile targets that start the PDP on this machine.

The tools a target calls are replaced by stubs that record their arguments and environment, so
the tests see the command make would run without starting docker or cargo.
"""

import os
import shutil
import subprocess
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[2]
API_KEY = "make-test-api-key"

STUB = """#!/bin/sh
printf '%s\\n' "$@" > "$RECORD_DIR/{name}.argv"
env > "$RECORD_DIR/{name}.env"
"""


def _make_binary() -> str:
    """Return the absolute path of make, which the test host must provide."""
    found = shutil.which("make")
    assert found is not None, "make must be on PATH to run these tests"
    return found


def _stub_tools(tmp_path: Path, *names: str) -> Path:
    """Write one recording stub per tool name into a bin directory and return it."""
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    for name in names:
        stub = bin_dir / name
        stub.write_text(STUB.format(name=name), encoding="utf-8")
        stub.chmod(0o755)
    return bin_dir


def _make(tmp_path: Path, target: str, *args: str, tool: str) -> tuple[list[str], dict[str, str]]:
    """Run make on a target with stubbed tools, and return the stub's argv and environment."""
    bin_dir = _stub_tools(tmp_path, tool)
    env = dict(os.environ, PATH=f"{bin_dir}{os.pathsep}{os.environ['PATH']}")
    env["RECORD_DIR"] = str(tmp_path)
    result = subprocess.run(
        [_make_binary(), "-C", str(REPO_ROOT), target, *args],
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert result.returncode == 0, result.stdout + result.stderr
    argv = (tmp_path / f"{tool}.argv").read_text(encoding="utf-8").splitlines()
    env_lines = (tmp_path / f"{tool}.env").read_text(encoding="utf-8").splitlines()
    return argv, dict(line.split("=", 1) for line in env_lines if "=" in line)


@pytest.mark.parametrize("target", ["run", "run-on-background"])
def test_run_targets_pass_the_api_key_through_the_environment(tmp_path: Path, target: str) -> None:
    """The key must not appear in argv, where `ps` lists it, but must reach docker's environment."""
    argv, env = _make(tmp_path, target, f"API_KEY={API_KEY}", tool="docker")
    assert API_KEY not in argv
    assert "PDP_API_KEY" in argv
    assert env["PDP_API_KEY"] == API_KEY


@pytest.mark.parametrize("target", ["run", "run-on-background"])
def test_run_targets_do_not_print_the_api_key(target: str) -> None:
    """`make -n` echoes each command, so the key must not be in what it prints."""
    result = subprocess.run(
        [_make_binary(), "-C", str(REPO_ROOT), "-n", target, f"API_KEY={API_KEY}"],
        capture_output=True,
        text=True,
        check=False,
    )
    assert result.returncode == 0, result.stderr
    assert "docker run" in result.stdout
    assert API_KEY not in result.stdout


def test_cargo_run_sets_the_port_through_the_environment(tmp_path: Path) -> None:
    """pdp-server reads PDP_PORT and takes no command-line arguments, so no --port flag."""
    argv, env = _make(tmp_path, "cargo-run", tool="cargo")
    assert "--port" not in argv
    assert env["PDP_PORT"] == "7766"

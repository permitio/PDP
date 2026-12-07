"""Tests for .github/scripts/build_slack_payload.py, the payload notify-slack.yml posts.

The script runs as the workflow step runs it: a child process with the step's environment, writing
the payload file. The escaping functions are also tested directly, loaded by path because the
scripts are not a package.
"""

import importlib.util
import json
import subprocess
import sys
from pathlib import Path
from types import ModuleType

import pytest

SCRIPT = Path(__file__).resolve().parents[2] / ".github" / "scripts" / "build_slack_payload.py"
RUN_URL = "https://github.com/permitio/PDP/actions/runs/42"
BAR = "│"


def _load() -> ModuleType:
    spec = importlib.util.spec_from_file_location("ci_scripts_build_slack_payload", SCRIPT)
    assert spec is not None, f"cannot load {SCRIPT}"
    assert spec.loader is not None, f"cannot load {SCRIPT}"
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


payload = _load()


def _step_env(**overrides: str) -> dict[str, str]:
    """The variables the workflow step sets, with a clean notice by default."""
    env = {
        "SUBJECT": "weekly security digest",
        "STATUS": "ok",
        "SUMMARY": "Nothing to report",
        "DETAILS_URL": "",
        "MESSAGE": "",
        "RUN_URL": RUN_URL,
    }
    env.update(overrides)
    return env


def _run(tmp_path: Path, env: dict[str, str]) -> tuple[subprocess.CompletedProcess[str], Path]:
    out = tmp_path / "slack-payload.json"
    result = subprocess.run(
        [sys.executable, str(SCRIPT), "--out", str(out)],
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    return result, out


def _posted(out: Path) -> str:
    document = json.loads(out.read_text(encoding="utf-8"))
    assert list(document) == ["text"]
    text = document["text"]
    assert isinstance(text, str)
    return text


@pytest.mark.parametrize(
    ("text", "escaped"),
    [
        pytest.param("a & b", "a &amp; b", id="ampersand"),
        pytest.param("<!channel> now", "&lt;!channel&gt; now", id="mention-token"),
        pytest.param("&lt;", "&amp;lt;", id="ampersand-first"),
        pytest.param("<https://evil|click>", f"&lt;https://evil{BAR}click&gt;", id="link"),
        pytest.param("plain text", "plain text", id="plain"),
    ],
)
def test_slack_escape_neutralises_markup(text: str, escaped: str) -> None:
    """Entities for &, < and >, & first, and a lookalike for the link separator."""
    assert payload.slack_escape(text) == escaped


def test_escape_url_percent_encodes_what_would_end_the_link() -> None:
    """<, > and | are percent-encoded before & becomes an entity, so no %-escape is re-escaped."""
    url = "https://example.com/r?a=1&b=<x>|y"
    assert payload.escape_url(url) == "https://example.com/r?a=1&amp;b=%3Cx%3E%7Cy"


@pytest.mark.parametrize(
    ("status", "label"),
    [("ok", "clean"), ("warn", "needs attention"), ("fail", "failed")],
)
def test_notice_is_one_line_with_the_status_label(tmp_path: Path, status: str, label: str) -> None:
    """With no MESSAGE the payload is the one-line notice, linking to the run by default."""
    result, out = _run(tmp_path, _step_env(STATUS=status))
    assert result.returncode == 0, result.stderr
    assert _posted(out) == (
        f"permitio/PDP weekly security digest: {label}. Nothing to report. {RUN_URL}"
    )


def test_notice_escapes_hostile_caller_text(tmp_path: Path) -> None:
    """Subject and summary can carry scanner text; neither can mention, link or forge markup."""
    env = _step_env(
        SUBJECT="scan <!here>",
        STATUS="warn",
        SUMMARY="CVE title <!channel> & <https://evil.example|click me>",
    )
    result, out = _run(tmp_path, env)
    assert result.returncode == 0, result.stderr
    text = _posted(out)
    assert text == (
        "permitio/PDP scan &lt;!here&gt;: needs attention. CVE title &lt;!channel&gt; &amp; "
        f"&lt;https://evil.example{BAR}click me&gt;. {RUN_URL}"
    )
    assert "<" not in text
    assert ">" not in text


@pytest.mark.parametrize(
    "summary",
    [
        pytest.param("Two findings.", id="full-stop"),
        pytest.param("Two findings.\n\n", id="full-stop-then-newlines"),
        pytest.param("Two findings", id="no-full-stop"),
    ],
)
def test_summary_never_ends_in_two_full_stops(tmp_path: Path, summary: str) -> None:
    """The notice adds its own full stop after the summary, once."""
    result, out = _run(tmp_path, _step_env(SUMMARY=summary))
    assert result.returncode == 0, result.stderr
    assert _posted(out) == f"permitio/PDP weekly security digest: clean. Two findings. {RUN_URL}"


def test_details_url_replaces_the_run_link_and_is_escaped(tmp_path: Path) -> None:
    """A caller's link wins over the run URL, with its query escaped for Slack."""
    details = "https://github.com/permitio/PDP/security?a=1&b=2"
    result, out = _run(tmp_path, _step_env(DETAILS_URL=details))
    assert result.returncode == 0, result.stderr
    assert _posted(out).endswith(" https://github.com/permitio/PDP/security?a=1&amp;b=2")


def test_message_is_sent_verbatim(tmp_path: Path) -> None:
    """A caller's MESSAGE is already escaped: escaping it again would show `&amp;gt;` in Slack."""
    message = "*Scan* &gt; 2 findings\n<https://github.com/permitio/PDP/actions/runs/1|run>"
    result, out = _run(tmp_path, _step_env(MESSAGE=message, STATUS="not-checked"))
    assert result.returncode == 0, result.stderr
    assert _posted(out) == message


@pytest.mark.parametrize(
    ("overrides", "needle"),
    [
        pytest.param(
            {"STATUS": "critical"},
            "status must be one of ok|warn|fail, got 'critical'",
            id="unknown-status",
        ),
        pytest.param({"STATUS": ""}, "status must be one of ok|warn|fail, got ''", id="no-status"),
        pytest.param(
            {"DETAILS_URL": "javascript:alert(1)"},
            "details_url must be an http(s) URL, got 'javascript:alert(1)'",
            id="script-url",
        ),
        pytest.param(
            {"RUN_URL": "ftp://example.com/run"},
            "details_url must be an http(s) URL, got 'ftp://example.com/run'",
            id="non-http-run-url",
        ),
    ],
)
def test_bad_input_fails_with_an_annotation_and_writes_nothing(
    tmp_path: Path, overrides: dict[str, str], needle: str
) -> None:
    """The send step then has no payload and is skipped; the failed job says why."""
    result, out = _run(tmp_path, _step_env(**overrides))
    assert result.returncode == 1
    assert f"::error::notify-slack: {needle}." in result.stderr
    assert not out.exists()


def test_a_missing_step_variable_fails_with_an_annotation(tmp_path: Path) -> None:
    """Every variable but DETAILS_URL is always set by the step; a missing one is a wiring bug."""
    env = _step_env()
    del env["RUN_URL"]
    del env["SUMMARY"]
    result, out = _run(tmp_path, env)
    assert result.returncode == 1
    assert "::error::notify-slack: SUMMARY, RUN_URL not set" in result.stderr
    assert not out.exists()


def test_payload_keeps_non_ascii_text_readable(tmp_path: Path) -> None:
    """The payload is UTF-8 JSON, so non-ASCII text reaches Slack as written."""
    result, out = _run(tmp_path, _step_env(SUMMARY="naïve café"))
    assert result.returncode == 0, result.stderr
    assert "naïve café" in out.read_text(encoding="utf-8")
    assert "naïve café. " in _posted(out)

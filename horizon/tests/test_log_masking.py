"""The user and resource keys in the PDP's log lines, next to values that OPAL masks (PER-22039).

A child interpreter starts a real PermitPDP with the log settings that the image and the chart's
log forwarder have, and logs one decision the way Horizon and OPA do. The tests read what the
console and the log file got.
"""

import ast
import hashlib
import importlib.util
import inspect
import json
import os
import re
import subprocess
import sys
from collections.abc import Callable
from dataclasses import dataclass
from importlib.metadata import version
from pathlib import Path
from typing import Any

import pytest
from opal_common import http_utils

from horizon.log_masking import show_object_keys_in_logs

REPO_ROOT = Path(__file__).resolve().parents[2]
FORWARDER = REPO_ROOT / "charts/pdp/templates/logs-forwarder-cm.yaml"
FAKE = "fake-secret"

# What horizon/log_masking.py replaces in opal_common.http_utils, and the hash of OPAL's own code.
REPLACED = ("_QUOTED_PAIR_RE", "_QUOTED_AUTH_HEADER_RE", "_mask_sensitive_pair")
REPLACED_SHA256 = "2c089c2f9eb0bc508526f9eeccb678ab0d1d38b7d5aad7ae76b8727ecd59f7b5"
OPAL_CHANGED = (
    "opal-common changed. If OPAL now shows the values named key itself, remove "
    "horizon/log_masking.py, its call in horizon/pdp.py and the tests here that import it."
)


def _decision(masked: Callable[[str], str]) -> dict[str, Any]:
    """The input of a decision, with ``masked`` applied to each value that OPAL masks."""
    return {
        "user": {
            "key": "alice@example.com",
            "attributes": {"api_key": masked(FAKE), "note": 'a "quoted" word'},
        },
        "action": "read",
        "resource": {
            "type": "document",
            "key": 'the "2026" budget, Bob\'s',
            "tenant": "default",
            "attributes": {
                "token": masked(f'a"{FAKE}'),
                "password": masked(f'it\'s "{FAKE}"\\'),
                "json": json.dumps({"key": "budget-2026", "client_secret": masked(FAKE)}),
            },
        },
        "context": {
            "authorization": masked(f'Digest nonce="{FAKE}"'),
            "url": f"https://files.example.com/?key={masked(FAKE)}",
        },
    }


SENT = _decision(lambda value: value)
LOGGED = _decision(lambda _value: "***")

CHILD = """
import asyncio
import json
import sys
from uuid import uuid4

from fastapi import Response
from opal_client.config import opal_client_config
from opal_client.engine.logger import log_engine_output_opa

from horizon.enforcer.api import log_query_result
from horizon.enforcer.schemas import AuthorizationQuery
from horizon.pdp import PermitPDP
from horizon.startup import remote_config
from horizon.startup.schemas import RemoteConfig

decision = json.loads(sys.argv[1])
remote_config._remote_config = RemoteConfig(
    context={name: str(uuid4()) for name in ("org_id", "project_id", "env_id", "client_id")}
)
PermitPDP()
result = {"result": {"allow": True, "debug": {"input": decision}}}
log_query_result(AuthorizationQuery(**decision), Response(json.dumps(result)))
line = {"decision_id": "d-1", "input": decision, "level": "info", "msg": "Decision Log"}
log_format = opal_client_config.INLINE_OPA_LOG_FORMAT
asyncio.run(log_engine_output_opa(json.dumps(line).encode(), log_format))
"""


@dataclass
class Logs:
    """The lines that one PDP wrote."""

    console: list[str]
    file: list[str]


@pytest.fixture(scope="module")
def logs(tmp_path_factory: pytest.TempPathFactory) -> Logs:
    """What a PDP logs for one decision. In a child, because OPAL's logging is process-wide."""
    folder = tmp_path_factory.mktemp("logs")
    settings = {
        # The image's.
        "OPAL_LOG_DIAGNOSE": "false",
        "OPAL_LOG_TRACEBACK": "false",
        "OPAL_LOG_MODULE_EXCLUDE_LIST": "[]",
        "OPAL_INLINE_OPA_LOG_FORMAT": "http",
        # The chart's, with logs_forwarder.enabled.
        "PDP_OPA_DECISION_LOG_CONSOLE": "true",
        "OPAL_LOG_TO_FILE": "true",
        "OPAL_LOG_FILE_PATH": str(folder / "pdp.log"),
        # The test's own: nothing is written outside its folder, and no name is looked up.
        "PDP_OPA_CONFIG_FILE_PATH": str(folder / "opa.yaml"),
        "PDP_OPA_AUTH_POLICY_FILE_PATH": str(folder / "authz.rego"),
        "PDP_API_KEY": "log-masking-test-token",
        "PDP_CONTROL_PLANE": "http://localhost:9",
    }
    result = subprocess.run(
        [sys.executable, "-c", CHILD, json.dumps(SENT)],
        cwd=REPO_ROOT,
        env={**os.environ, **settings},
        capture_output=True,
        text=True,
        check=False,  # asserted below, with stderr
        timeout=60,
    )
    assert result.returncode == 0, result.stderr
    console = re.sub(r"\x1b\[[0-9;]*m", "", result.stdout + result.stderr)
    file = (folder / "pdp.log").read_text()
    return Logs(console=console.splitlines(), file=file.splitlines())


def _only_line_with(text: str, lines: list[str]) -> str:
    (line,) = [line for line in lines if text in line]
    return line


def test_no_credential_is_logged(logs: Logs) -> None:
    """Nor a part of one, on the console or in the log file."""
    assert not [line for line in logs.console + logs.file if FAKE in line]


def test_opas_decision_log_on_the_console(logs: Logs) -> None:
    """PDP_OPA_DECISION_LOG_CONSOLE prints the decision as JSON."""
    line = _only_line_with("Decision Log", logs.console)

    assert json.loads(line[line.index("{") :])["input"] == LOGGED


def test_the_pdps_own_decision_line(logs: Logs) -> None:
    """With default settings Horizon logs the reprs of the query and of OPA's debug."""
    line = _only_line_with("is allowed = True", logs.console)
    reprs = re.search(r"full_input=(\{.*\}) +\| debug=(\{.*\})", line)
    assert reprs is not None, line
    query, debug = (ast.literal_eval(text) for text in reprs.groups())

    assert debug == {"input": LOGGED}
    assert {name: query["user"][name] for name in LOGGED["user"]} == LOGGED["user"]
    assert {name: query["resource"][name] for name in LOGGED["resource"]} == LOGGED["resource"]
    assert query["context"] == LOGGED["context"]


def test_the_log_file(logs: Logs) -> None:
    """Each line is JSON, and so is the decision that OPA's line holds as a string."""
    records = [json.loads(line)["record"] for line in logs.file]
    extras = {record["function"]: record["extra"] for record in records}

    assert json.loads(extras["log_entire_dict"]["log_line"])["input"] == LOGGED
    assert extras["log_query_result"]["debug"] == {"input": LOGGED}


def test_what_the_chart_forwards(logs: Logs) -> None:
    """The chart's filter.lua takes OPA's decision out of the line in the log file."""
    script = FORWARDER.read_text()
    line = _only_line_with("Decision Log", logs.file)
    replacements = re.findall(r"gsub\('(.+)', '(.+)'\)", script)
    assert len(replacements) == 3
    for replacement in replacements:
        old, new = (lua_string.replace("\\\\", "\\") for lua_string in replacement)
        line = line.replace(old, new)
    pattern = re.search(r"string\.match\(log_message, '(.+)'\)", script)
    assert pattern is not None
    forwarded = re.search(pattern[1], line)
    assert forwarded is not None, line

    # The rest of the file's line comes after the decision.
    decision, _end = json.JSONDecoder().raw_decode(forwarded[0])
    assert decision["input"] == LOGGED


@pytest.fixture
def mask(monkeypatch: pytest.MonkeyPatch) -> Callable[[str], str]:
    """OPAL's masking of a log line, changed as in a PDP, for one test."""
    for name in REPLACED:
        monkeypatch.setattr(http_utils, name, getattr(http_utils, name))
    show_object_keys_in_logs()
    return http_utils.redact_sensitive_text


@pytest.mark.parametrize(
    "name",
    [
        *sorted(http_utils.SENSITIVE_QUERY_PARAMS - {"key"}),
        *(f"my_{ending}" for ending in http_utils.SENSITIVE_NAME_SUFFIXES),
        *("X-Api-Key", "Authorization", "Proxy-Authorization", "Cookie", "Set-Cookie", "Key"),
    ],
)
def test_every_other_name_stays_masked(mask: Callable[[str], str], name: str) -> None:
    """In JSON, in the repr of a dict and in JSON in a JSON string, also with quotes in it."""
    for value in (FAKE, f'"{FAKE}"', f"it's {FAKE}", f'\\"{FAKE}\\', f"'{FAKE}' \"{FAKE}\""):
        pair = {name: value, "key": "alice"}
        shown = {name: "***", "key": "alice"}

        assert json.loads(mask(json.dumps(pair))) == shown
        assert ast.literal_eval(mask(repr(pair))) == shown
        assert json.loads(json.loads(mask(json.dumps(json.dumps(pair))))) == shown


def test_a_credential_in_a_value_named_key_stays_masked(mask: Callable[[str], str]) -> None:
    """A key can be JSON too."""
    line = json.dumps({"key": json.dumps({"id": "alice", "token": FAKE})})

    assert json.loads(json.loads(mask(line))["key"]) == {"id": "alice", "token": "***"}


def test_a_value_without_an_end_is_masked_to_its_first_quote(mask: Callable[[str], str]) -> None:
    """As OPAL does it: text that is cut off can end in the middle of a value."""
    assert mask(f'"token": "{FAKE}\\" is cut') == '"token": "***" is cut'


def test_opal_still_needs_the_change() -> None:
    """Fails when the opal-common pin moves, or OPAL's code that log_masking.py replaces changes."""
    # A copy of the module, because a PermitPDP that another test started has changed OPAL's own.
    spec = importlib.util.spec_from_file_location("opal_http_utils", http_utils.__file__)
    assert spec is not None
    assert spec.loader is not None
    opal = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(opal)
    parts = [getattr(opal, name) for name in REPLACED]
    code = "\n".join(
        part.pattern if isinstance(part, re.Pattern) else inspect.getsource(part) for part in parts
    )

    assert version("opal-common") == "0.10.0", OPAL_CHANGED
    assert opal.redact_sensitive_text('{"key": "alice"}') == '{"key": "***"}', OPAL_CHANGED
    assert hashlib.sha256(code.encode()).hexdigest() == REPLACED_SHA256, OPAL_CHANGED

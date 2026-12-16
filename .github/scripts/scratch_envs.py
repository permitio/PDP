#!/usr/bin/env python3
"""Delete the scratch Permit environments CI creates, and sweep up the ones it left behind.

The pdp-tester and helm_test jobs of .github/workflows/tests.yml each create a scratch
environment in the CI project, run this script's ``project`` command first to find that
project, and run its ``delete`` command in their last step.
.github/workflows/scratch-env-sweep.yml runs its ``sweep`` command once a day.

``delete`` deletes one environment by its id, or by its key when the id finds none, and
then checks that it is gone: a GET by its id and by its key must both answer 404. A
request that gets no answer, or an answer of 408, 429, 500, 502, 503 or 504, is sent
again after the time the answer's Retry-After header asks for (at most a minute), and never
sooner than a backoff that starts at 2 seconds and doubles up to 30, until the three minutes
each environment gets are up. An environment that still answers 200 after its delete is deleted
again. Each failed try is logged with its HTTP status or error. An environment the API
cannot show gone is a leak: the script prints a warning annotation, adds it to the job
summary and exits 1. ``delete`` refuses a ``--key`` that does not have the form tests.yml
gives its scratch environments (see ``sweep``), and then sends nothing; with no key, it
deletes by the id alone.

``sweep`` lists the CI project's environments and picks those whose key has the form
tests.yml gives its scratch environments, ``pdp-ci-<run id>-<run attempt>-<suffix>``, and
that are older than ``--older-than-hours``. Without ``--delete`` it lists them and deletes
nothing. With it, it deletes each one as ``delete`` does. It touches no other environment,
so one made in the project by hand stays.

``project`` writes the CI project's id to ``--github-output`` as ``id``, for the steps of
tests.yml that create a scratch environment and read its API key.

Each command asks the API which project the key belongs to (GET /v2/api-key/scope), and
refuses any key but a project's: an organization's key reaches every project, and an
environment's key finds no other environment, so a sweep with it would find nothing and
pass. The API writes an id as 32 hex digits; an id with the dashes of a UUID is taken too.
The run log is public, so the script masks the ids of the project and its organization, in
both forms, for the rest of the job (``::add-mask::``). No project or organization id is
written in this repository.

The commands read the CI project's API key, the PDP_TESTER_PROJECT_API_KEY secret, a key
of a project in the Permit organization "PDP Repository Tests", from the PROJECT_API_KEY
environment variable, so it is on no command line. They send it only in the Authorization
header of requests to the API, follow no redirect, and never print it. The script needs only
the standard library. tests.yml runs it with ``python3 -I -S``: -I ignores PYTHON* variables,
such as one a step wrote to $GITHUB_ENV, and leaves the user's site-packages and the script's
own directory off the import path, and -S leaves out site-packages and the .pth files in them.
Neither keeps out code that runs before the script or beside it, such as a python3 that a step
put first on PATH, or a process a step left running: anything a job runs can read every secret
the job references.

Exit codes:

* 0: ``delete``: the environment is gone, none was recorded, or PROJECT_API_KEY is empty
  (the job could create none). ``sweep``: every leftover it deleted is gone, or it only
  listed them. ``project``: it wrote the id.
* 1: ``delete``: the environment may still exist, the project unknown included. ``sweep``:
  a leftover may still exist.
* 2: ``sweep`` could not run: no API key, a key that is not a project's, a bad
  ``--older-than-hours``, or the environments could not be listed. ``project``: no API key,
  or a key that is not a project's or that the API did not answer for. ``delete``: a
  ``--key`` that is not a scratch environment's; nothing was sent.

Usage::

    python3 -I -S .github/scripts/scratch_envs.py project --github-output PATH
    python3 -I -S .github/scripts/scratch_envs.py delete [--id ID] [--key KEY] [--summary PATH]
    python3 -I .github/scripts/scratch_envs.py sweep --older-than-hours N [--delete]
        [--summary PATH] [--github-output PATH]
"""

from __future__ import annotations

import argparse
import email.utils
import json
import os
import re
import sys
import time
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from http.client import HTTPException
from pathlib import Path
from typing import IO, TYPE_CHECKING, Any, override
from urllib.parse import quote

if TYPE_CHECKING:
    from collections.abc import Callable
    from email.message import Message

API_URL = "https://api.permit.io"
# tests.yml's SCRATCH_ENV_PREFIX. Its keys add the run id, the run attempt and the job's
# suffix: pdp-ci-123-1-tester, pdp-ci-123-1-helm.
ENV_PREFIX = "pdp-ci"
CI_KEY = re.compile(rf"{re.escape(ENV_PREFIX)}-[0-9]+(?:-[a-z0-9]+)+")
# A job that creates an environment stops after 30 minutes, its delete step included. A
# sweep that may delete younger environments could delete a live run's.
MIN_AGE_HOURS = 1.0
TRANSIENT_STATUSES = frozenset({408, 429, 500, 502, 503, 504})
REQUEST_TIMEOUT = 30.0
ENVIRONMENT_SECONDS = 180.0
LIST_SECONDS = 180.0
FIRST_BACKOFF = 2.0
MAX_BACKOFF = 30.0
MAX_RETRY_AFTER = 60.0
PER_PAGE = 100
MAX_PAGES = 50
BODY_EXCERPT = 200
NOT_FOUND = 404
# What the create step records as the id when it got none.
NO_REF = ("", "null")
LEAKED = "::warning title=Scratch env leaked::"
# The name of the secret the workflows hand the script as PROJECT_API_KEY.
PROJECT_KEY_NAME = "PDP_TESTER_PROJECT_API_KEY"
SCOPE_PATH = "/v2/api-key/scope"
SCOPE_SECONDS = 30.0
# 32 hex digits, with or without the dashes of a UUID.
UUID = re.compile(r"[0-9a-f]{8}(?:-?[0-9a-f]{4}){3}-?[0-9a-f]{12}", re.IGNORECASE)


class UnusableInputError(Exception):
    """The command cannot run: no usable key, project or listing."""


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """Turns a redirect into an answer, so the key is sent to the API alone."""

    @override
    def redirect_request(
        self,
        req: urllib.request.Request,
        fp: IO[bytes],
        code: int,
        msg: str,
        headers: Message,
        newurl: str,
    ) -> urllib.request.Request | None:
        del req, fp, code, msg, headers, newurl
        return None


@dataclass(frozen=True)
class Answer:
    """What one request got: an HTTP status and body, or no answer and why."""

    status: int | None
    body: bytes = b""
    retry_after: float | None = None
    error: str = ""

    @property
    def ok(self) -> bool:
        """Whether the status is 2xx."""
        return self.status is not None and 200 <= self.status < 300  # noqa: PLR2004

    @property
    def transient(self) -> bool:
        """Whether sending the request again may get another answer."""
        return self.status is None or self.status in TRANSIENT_STATUSES

    def describe(self) -> str:
        """The status, with the start of the body when it is an error, or the error."""
        if self.status is None:
            return f"no answer ({self.error})"
        if self.ok:
            return f"HTTP {self.status}"
        excerpt = " ".join(self.body.decode("utf-8", "replace").split())[:BODY_EXCERPT]
        return f"HTTP {self.status}: {excerpt}" if excerpt else f"HTTP {self.status}"


def parse_retry_after(value: str | None, now: datetime) -> float | None:
    """Seconds a Retry-After header asks to wait, from 0 to MAX_RETRY_AFTER, or None.

    Args:
        value: The header's value: a number of seconds or an HTTP date.
        now: The current time, which a date is counted from.

    Returns:
        The seconds to wait, or None when there is no header or it cannot be read.
    """
    if value is None:
        return None
    value = value.strip()
    if value.isdigit():
        seconds = float(value)
    else:
        try:
            when = email.utils.parsedate_to_datetime(value)
        except (TypeError, ValueError):
            return None
        if when.tzinfo is None:
            when = when.replace(tzinfo=UTC)
        seconds = (when - now).total_seconds()
    return min(max(seconds, 0.0), MAX_RETRY_AFTER)


class Api:
    """The Permit API, as the CI project's key reaches it."""

    def __init__(
        self,
        base_url: str,
        key: str,
        *,
        sleep: Callable[[float], None] = time.sleep,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        """Keeps the key for the Authorization header; sends nothing yet."""
        self._base_url = base_url.rstrip("/")
        self._key = key
        self._opener = urllib.request.build_opener(_NoRedirect)
        self.sleep = sleep
        self.clock = clock

    def send(self, method: str, path: str) -> Answer:
        """Sends one request and returns its answer, or why there was none."""
        request = urllib.request.Request(self._base_url + path, method=method)  # noqa: S310 - the API's https URL, or a test's
        request.add_unredirected_header("Authorization", f"Bearer {self._key}")
        request.add_header("Accept", "application/json")
        try:
            with self._opener.open(request, timeout=REQUEST_TIMEOUT) as response:
                return Answer(response.status, response.read())
        except urllib.error.HTTPError as error:
            with error:
                try:
                    body = error.read()
                except (OSError, HTTPException):
                    body = b""
                retry_after = parse_retry_after(error.headers.get("Retry-After"), now_utc())
                return Answer(error.code, body, retry_after)
        except (OSError, HTTPException) as error:
            cause: BaseException = error
            if isinstance(error, urllib.error.URLError) and isinstance(error.reason, Exception):
                cause = error.reason
            return Answer(None, error=f"{type(cause).__name__}: {cause}")

    def call(self, method: str, path: str, deadline: float) -> Answer:
        """Sends a request until it gets an answer that is not transient, or time is up.

        Args:
            method: The HTTP method.
            path: The URL path, from /v2.
            deadline: The `clock` time after which no try starts.

        Returns:
            The last answer.
        """
        backoff = FIRST_BACKOFF
        while True:
            answer = self.send(method, path)
            if not answer.transient:
                return answer
            wait = max(answer.retry_after or 0.0, backoff)
            if self.clock() + wait > deadline:
                return answer
            print(f"{method} {path}: {answer.describe()}; trying again in {wait:g}s.", flush=True)
            self.sleep(wait)
            backoff = min(backoff * 2, MAX_BACKOFF)


def now_utc() -> datetime:
    """The current time, in UTC."""
    return datetime.now(UTC)


def is_uuid(value: object) -> bool:
    """Whether `value` is an id as the API writes one, with or without dashes."""
    return isinstance(value, str) and UUID.fullmatch(value) is not None


def uuid_forms(value: str) -> list[str]:
    """An id without dashes and with them, the two forms the log may show it in."""
    digits = value.replace("-", "")
    parts = (digits[:8], digits[8:12], digits[12:16], digits[16:20], digits[20:])
    return [digits, "-".join(parts)]


def project_of_scope(scope: object) -> tuple[str, str]:
    """The organization and the project of a key, from the scope the API gives it.

    Raises:
        UnusableInputError: The key is an environment's or an organization's, or the scope
            names no valid organization and project.
    """
    fields: dict[str, Any] = scope if isinstance(scope, dict) else {}
    organization = fields.get("organization_id")
    project = fields.get("project_id")
    environment = fields.get("environment_id")
    if environment or (is_uuid(organization) and not project):
        owner = "an environment" if environment else "an organization"
        message = f"{PROJECT_KEY_NAME} holds {owner}'s key; set it to the CI project's key."
        raise UnusableInputError(message)
    if not is_uuid(organization) or not is_uuid(project):
        message = f"The API gave no valid scope for {PROJECT_KEY_NAME}."
        raise UnusableInputError(message)
    return str(organization), str(project)


def find_project(api: Api) -> str:
    """Asks the API which project the key belongs to, and masks its ids in the job's log.

    Raises:
        UnusableInputError: The API gave no scope, or the key is not a project's.
    """
    answer = api.call("GET", SCOPE_PATH, api.clock() + SCOPE_SECONDS)
    if not answer.ok:
        message = f"Asking the API for the project of {PROJECT_KEY_NAME} got {answer.describe()}."
        raise UnusableInputError(message)
    try:
        scope = json.loads(answer.body)
    except ValueError as error:
        message = f"The API gave no valid scope for {PROJECT_KEY_NAME}: {error}"
        raise UnusableInputError(message) from error
    organization, project = project_of_scope(scope)
    for value in (*uuid_forms(organization), *uuid_forms(project)):
        print(f"::add-mask::{value}", flush=True)
    return project


def env_path(project: str, ref: str) -> str:
    """The URL path of one environment of `project`, by id or key."""
    return f"/v2/projects/{quote(project, safe='')}/envs/{quote(ref, safe='')}"


@dataclass(frozen=True)
class Outcome:
    """How deleting one environment ended."""

    gone: bool
    message: str


def _delete_by_id_or_key(
    api: Api, project: str, refs: list[tuple[str, str]], deadline: float
) -> tuple[bool, str]:
    """Sends a DELETE by each ref in turn until one finds the environment.

    Returns:
        Whether a DELETE answered 2xx, and why it failed when one answered neither 2xx nor
        404, or "".
    """
    for kind, ref in refs:
        answer = api.call("DELETE", env_path(project, ref), deadline)
        if answer.ok:
            return True, ""
        if answer.status != NOT_FOUND:
            return False, f"by {kind} got {answer.describe()}"
    return False, ""


def _still_found_by(
    api: Api, project: str, refs: list[tuple[str, str]], deadline: float
) -> tuple[list[str], str]:
    """GETs by each ref.

    Returns:
        The kinds of ref ("id", "key") that still find the environment, and why the check
        failed when a GET answered neither 2xx nor 404, or "".
    """
    found = []
    for kind, ref in refs:
        answer = api.call("GET", env_path(project, ref), deadline)
        if answer.ok:
            found.append(kind)
        elif answer.status != NOT_FOUND:
            return found, f"a GET by {kind} got {answer.describe()}"
    return found, ""


def delete_environment(api: Api, project: str, env_id: str, env_key: str) -> Outcome:
    """Deletes an environment by id, or by key when the id finds none, and checks it is gone.

    Args:
        api: The API to call.
        project: The id of the environment's project.
        env_id: The environment's id, or "" or "null" when none was recorded.
        env_key: The environment's key, or "" when none was recorded. At least one of the
            two is recorded.

    Returns:
        Whether GETs by the id and by the key answered 404, and what happened.
    """
    refs = [(kind, ref) for kind, ref in (("id", env_id), ("key", env_key)) if ref not in NO_REF]
    name = env_key or env_id
    deadline = api.clock() + ENVIRONMENT_SECONDS
    deleted = False
    wait = FIRST_BACKOFF
    while True:
        answered_2xx, failure = _delete_by_id_or_key(api, project, refs, deadline)
        if failure:
            return Outcome(gone=False, message=f"Deleting {name} {failure}.")
        deleted = deleted or answered_2xx
        found_by, failure = _still_found_by(api, project, refs, deadline)
        if failure:
            return Outcome(gone=False, message=f"Checking that {name} is gone, {failure}.")
        if not found_by:
            if deleted:
                return Outcome(gone=True, message=f"Deleted scratch environment {name}.")
            message = f"Scratch environment {name} does not exist (never created, or deleted)."
            return Outcome(gone=True, message=message)
        if api.clock() + wait > deadline:
            message = f"{name} still exists after its delete: a GET by {found_by[0]} answered 2xx."
            return Outcome(gone=False, message=message)
        print(f"{name} still exists; deleting it again in {wait:g}s.", flush=True)
        api.sleep(wait)
        wait = min(wait * 2, MAX_BACKOFF)


def list_environments(api: Api, project: str) -> list[dict[str, Any]]:
    """Every environment of `project`, page by page.

    Raises:
        UnusableInputError: A page cannot be read, is not a JSON list of objects, or there
            are more than MAX_PAGES pages.
    """
    deadline = api.clock() + LIST_SECONDS
    found: dict[str, dict[str, Any]] = {}
    for page in range(1, MAX_PAGES + 1):
        path = f"/v2/projects/{quote(project, safe='')}/envs?page={page}&per_page={PER_PAGE}"
        answer = api.call("GET", path, deadline)
        if not answer.ok:
            message = f"Listing the environments got {answer.describe()}."
            raise UnusableInputError(message)
        try:
            batch = json.loads(answer.body)
        except ValueError as error:
            message = f"Page {page} of the environments is not JSON: {error}"
            raise UnusableInputError(message) from error
        if not isinstance(batch, list) or not all(isinstance(env, dict) for env in batch):
            message = f"Page {page} of the environments is not a list of objects."
            raise UnusableInputError(message)
        new = {str(env.get("id")): env for env in batch if str(env.get("id")) not in found}
        found.update(new)
        # A short page is the last; so is one that repeats what came before, which is what
        # an API that ignores the page parameter sends.
        if len(batch) < PER_PAGE or not new:
            return list(found.values())
    message = f"The environments fill more than {MAX_PAGES} pages."
    raise UnusableInputError(message)


def is_ci_key(key: str) -> bool:
    """Whether `key` has the form tests.yml gives its scratch environments."""
    return CI_KEY.fullmatch(key) is not None


def created_at(env: dict[str, Any]) -> datetime | None:
    """When the environment was created, or None when its created_at cannot be read."""
    value = env.get("created_at")
    if not isinstance(value, str):
        return None
    try:
        when = datetime.fromisoformat(value)
    except ValueError:
        return None
    return when if when.tzinfo is not None else when.replace(tzinfo=UTC)


@dataclass(frozen=True)
class Leftover:
    """A CI environment old enough that no live run can be using it."""

    key: str
    id: str
    created: datetime
    age: timedelta


@dataclass
class Selection:
    """The CI environments of a listing, sorted by what the sweep does with them."""

    leftovers: list[Leftover] = field(default_factory=list)
    young: list[str] = field(default_factory=list)
    undated: list[str] = field(default_factory=list)


def select_leftovers(envs: list[dict[str, Any]], now: datetime, max_age: timedelta) -> Selection:
    """Sorts the environments with a CI key into leftovers, young ones and undated ones.

    Args:
        envs: The project's environments, as the API lists them.
        now: The current time.
        max_age: The age a CI environment must pass to be a leftover.

    Returns:
        The selection. Environments whose key is not a CI key are in none of its lists.
    """
    selection = Selection()
    for env in envs:
        key = env.get("key")
        if not isinstance(key, str) or not is_ci_key(key):
            continue
        created = created_at(env)
        if created is None:
            selection.undated.append(key)
        elif now - created > max_age:
            env_id = env.get("id")
            selection.leftovers.append(
                Leftover(key, env_id if isinstance(env_id, str) else "", created, now - created)
            )
        else:
            selection.young.append(key)
    return selection


def append(path: str | None, text: str) -> None:
    """Appends `text` to the file at `path`, when there is one."""
    if path is None or not path:
        return
    with Path(path).open("a", encoding="utf-8") as file:
        file.write(text)


def run_project(api: Api, args: argparse.Namespace) -> int:
    """The ``project`` command."""
    if not os.environ.get("PROJECT_API_KEY", ""):
        print(f"::error title=No CI project::{PROJECT_KEY_NAME} is not set.", flush=True)
        return 2
    try:
        project = find_project(api)
    except UnusableInputError as error:
        print(f"::error title=No CI project::{error}", flush=True)
        return 2
    append(args.github_output, f"id={project}\n")
    print("Found the CI project.")
    return 0


def run_delete(api: Api, args: argparse.Namespace) -> int:
    """The ``delete`` command."""
    if not os.environ.get("PROJECT_API_KEY", ""):
        nothing = "so this job created no environment; nothing to delete."
        print(f"{PROJECT_KEY_NAME} is empty, {nothing}")
        return 0
    if args.id in NO_REF and args.key in NO_REF:
        print("No scratch environment key or id recorded; nothing to delete.")
        return 0
    if args.key not in NO_REF and not is_ci_key(args.key):
        refused = f"{args.key!r} is not a key tests.yml gives a scratch environment"
        print(f"::error title=Not a scratch environment::{refused}; nothing was deleted.")
        return 2
    try:
        project = find_project(api)
    except UnusableInputError as error:
        name = args.key or args.id
        outcome = Outcome(gone=False, message=f"{name} was not deleted: {error}")
    else:
        outcome = delete_environment(api, project, args.id, args.key)
    if outcome.gone:
        print(outcome.message)
        return 0
    hint = "Delete it by hand; scratch-env-sweep.yml lists it, and deletes it once asked."
    print(f"{LEAKED}{outcome.message} {hint}", flush=True)
    append(args.summary, f"### Scratch environment leaked\n\n{outcome.message} {hint}\n\n")
    return 1


def sweep_summary(
    selection: Selection, results: list[str], max_age_hours: float, *, delete: bool
) -> str:
    """The job summary of a sweep: each leftover and what became of it, then what was kept.

    Args:
        selection: The CI environments the sweep found.
        results: What became of each leftover, in the order of ``selection.leftovers``.
        max_age_hours: The age a CI environment must pass to be a leftover.
        delete: Whether the sweep deleted the leftovers, or only listed them.

    Returns:
        Markdown, ending with a newline.
    """
    mode = "delete" if delete else "dry run, which lists leftovers and deletes none"
    lines = [
        "### Scratch environment sweep",
        "",
        (
            f"Mode: {mode}. A leftover is a `{ENV_PREFIX}-<run id>-...` environment of the CI "
            f"project older than {max_age_hours:g} hours."
        ),
        "",
    ]
    if selection.leftovers:
        lines += ["| Environment | Id | Created | Age | Result |", "|---|---|---|---|---|"]
        for leftover, result in zip(selection.leftovers, results, strict=True):
            created = leftover.created.strftime("%Y-%m-%d %H:%M UTC")
            hours = leftover.age.total_seconds() / 3600
            cell = result.replace("|", "\\|")
            lines.append(
                f"| `{leftover.key}` | `{leftover.id}` | {created} | {hours:.1f} h | {cell} |"
            )
        lines.append("")
    else:
        lines += ["No leftover.", ""]
    lines.append(f"Kept {len(selection.young)} younger CI environment(s): a run may be using them.")
    if selection.undated:
        undated = ", ".join(f"`{key}`" for key in selection.undated)
        lines.append(f"Kept {len(selection.undated)} with no readable created_at: {undated}.")
    return "\n".join(lines) + "\n"


def run_sweep(api: Api, args: argparse.Namespace) -> int:
    """The ``sweep`` command."""
    if args.older_than_hours < MIN_AGE_HOURS:
        print(f"--older-than-hours must be at least {MIN_AGE_HOURS:g}.", file=sys.stderr)
        return 2
    if not os.environ.get("PROJECT_API_KEY", ""):
        message = f"{PROJECT_KEY_NAME} is empty, so the environments cannot be listed."
        print(message, file=sys.stderr)
        return 2
    try:
        project = find_project(api)
        envs = list_environments(api, project)
    except UnusableInputError as error:
        print(f"::error title=Scratch env sweep failed::{error}", flush=True)
        return 2
    selection = select_leftovers(envs, now_utc(), timedelta(hours=args.older_than_hours))
    results = []
    failed = 0
    for leftover in selection.leftovers:
        if not args.delete:
            result = "not deleted (dry run)"
        else:
            outcome = delete_environment(api, project, leftover.id, leftover.key)
            result = "deleted" if outcome.gone else f"still exists: {outcome.message}"
            if not outcome.gone:
                failed += 1
                print(f"{LEAKED}{outcome.message}", flush=True)
        created = f"{leftover.created:%Y-%m-%d %H:%M} UTC"
        print(f"{leftover.key} (id {leftover.id}, created {created}): {result}")
        results.append(result)
    found = len(selection.leftovers)
    deleted = found - failed if args.delete else 0
    if found and not args.delete:
        warning = f"{found} found; this dry run deleted none. The job summary lists them."
        print(f"::warning title=Leftover scratch environments::{warning}", flush=True)
    print(f"Leftovers: {found} found, {deleted} deleted, {failed} failed.")
    summary = sweep_summary(selection, results, args.older_than_hours, delete=args.delete)
    append(args.summary, summary)
    append(args.github_output, f"found={found}\ndeleted={deleted}\nfailed={failed}\n")
    return 1 if failed else 0


def build_parser() -> argparse.ArgumentParser:
    """The command line."""
    parser = argparse.ArgumentParser(
        description="Delete CI scratch environments, and sweep up the ones runs left behind."
    )
    parser.add_argument("--api-url", default=API_URL, help="the API's base URL (for tests)")
    commands = parser.add_subparsers(dest="command", required=True)
    find = commands.add_parser("project", help="write the id of the key's project")
    find.add_argument("--github-output", required=True, help="a file to append id= to")
    delete = commands.add_parser("delete", help="delete one environment and check it is gone")
    delete.add_argument("--id", default="", help="the environment's id")
    delete.add_argument("--key", default="", help="the environment's key")
    delete.add_argument("--summary", help="a file to append a leak to ($GITHUB_STEP_SUMMARY)")
    sweep = commands.add_parser("sweep", help="delete CI environments a run left behind")
    sweep.add_argument("--older-than-hours", type=float, required=True)
    sweep.add_argument("--delete", action="store_true", help="delete them; without it, list them")
    sweep.add_argument("--summary", help="a file to append the report to ($GITHUB_STEP_SUMMARY)")
    sweep.add_argument("--github-output", help="a file to append the counts to ($GITHUB_OUTPUT)")
    return parser


def main(
    argv: list[str] | None = None,
    *,
    sleep: Callable[[float], None] = time.sleep,
    clock: Callable[[], float] = time.monotonic,
) -> int:
    """Runs a command; returns its exit code."""
    args = build_parser().parse_args(argv)
    api = Api(args.api_url, os.environ.get("PROJECT_API_KEY", ""), sleep=sleep, clock=clock)
    if args.command == "project":
        return run_project(api, args)
    if args.command == "delete":
        return run_delete(api, args)
    return run_sweep(api, args)


if __name__ == "__main__":
    sys.exit(main())

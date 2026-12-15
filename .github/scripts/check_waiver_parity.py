#!/usr/bin/env python3
"""Hold every waiver surface to a reason and an expiry, and keep the linked ones in step.

Four places can waive an advisory, and each scanner reads only its own:

- `.trivyignore.yaml` (Trivy, on the image and on uv.lock) and
  `.docker/scout/pdp-v2.vex.json` (Docker Scout) waive the same CVEs. A waiver added to one and
  forgotten in the other fails nothing - one scanner just keeps reporting a CVE the team already
  triaged, until a release gate goes red for a finding answered months ago.
- The dependency-review step's `allow-ghsas` in `.github/workflows/tests.yml` reads neither
  file, so a Python package waived there fails every pull request that touches it unless its
  GHSA id is allowed too. Each allowed GHSA must belong to a `.trivyignore.yaml` entry - its
  `id`, or the `ghsa:` key Trivy ignores and this script reads - and every entry that names a
  GHSA must be allowed.
- `.cargo/audit.toml`'s `[advisories] ignore` (cargo audit). TOML keeps no per-entry metadata,
  so each ignored advisory sits on its own line, ending in `# <reason>; expires YYYY-MM-DD`.

Every waiver needs a reason (a `.trivyignore.yaml` `statement`, the cargo comment's reason) and
an expiry date; a missing or past one is an error, so no waiver becomes permanent by accident.
`--warn-days` names the waivers that expire within that many days, on every surface. The
scheduled security scan runs it with `--json`, so its Slack message lists each waiver, whether
the check accepts it, and those to fix or renew.
"""

import argparse
import json
import re
import tomllib
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from datetime import UTC, date, datetime, timedelta
from pathlib import Path

try:
    import yaml
except ModuleNotFoundError as exc:  # pragma: no cover - environment problem, not logic
    msg = (
        "check_waiver_parity.py needs PyYAML to read .trivyignore.yaml. Run it in the project "
        "environment, `uv run python .github/scripts/check_waiver_parity.py` (PyYAML is in the "
        "dev group), or through prek, which installs the hook's additional_dependencies."
    )
    raise SystemExit(msg) from exc

TRIVYIGNORE = Path(".trivyignore.yaml")
VEX = Path(".docker/scout/pdp-v2.vex.json")
WORKFLOW = Path(".github/workflows/tests.yml")
CARGO_AUDIT = Path(".cargo/audit.toml")
DEPENDENCY_REVIEW = "actions/dependency-review-action"

_GHSA = re.compile(r"^GHSA(?:-[0-9a-z]{4}){3}$")
# The comment that ends an ignored advisory's line in .cargo/audit.toml, after its `#`. The
# reason runs to the last `; expires`, so it may contain a `;` of its own.
_CARGO_COMMENT = re.compile(r"^\s*(?P<reason>\S.*?)\s*;\s*expires\s+(?P<expires>\S+)\s*$")
_QUOTED = re.compile(r"""(["'])[^"']*\1""")

# How to give a waiver what it lacks, by the file it lives in.
_HOW_TO_FIX = {
    TRIVYIGNORE: (
        "Give it a `statement:` saying why the CVE does not affect the PDP and an "
        "`expired_at: YYYY-MM-DD`."
    ),
    CARGO_AUDIT: "Put it on its own line in `ignore`, ending in `# <reason>; expires YYYY-MM-DD`.",
}


@dataclass(frozen=True)
class Waiver:
    """One waived advisory: where it is waived, why, until when, and its GHSA ids."""

    id: str
    where: Path
    reason: str
    expires: date | None
    ghsas: frozenset[str] = frozenset()

    @property
    def key(self) -> tuple[str, Path]:
        """The waiver's id and the file it is in, which together tell it from every other."""
        return (self.id, self.where)


@dataclass(frozen=True)
class Problem:
    """One problem the check reports, and the keys of the waivers it is about.

    A waiver a problem is about is not accepted. A problem can be about no waiver in
    `.trivyignore.yaml` or `.cargo/audit.toml`: an id only the VEX doc waives, or a GHSA only
    `allow-ghsas` allows.
    """

    message: str
    waivers: frozenset[tuple[str, Path]] = frozenset()


def repo_root() -> Path:
    """Return the repository root, derived from this script's location."""
    return Path(__file__).resolve().parents[2]


def _as_date(value: object, path: Path, waived: str) -> date | None:
    """Coerce an expiry to a date, failing loudly on junk."""
    if value is None:
        return None
    if isinstance(value, datetime):
        return value.date()
    if isinstance(value, date):
        return value
    try:
        return date.fromisoformat(str(value))
    except ValueError as exc:
        msg = f"{path}: the expiry {value!r} on {waived} is not a YYYY-MM-DD date."
        raise SystemExit(msg) from exc


def _ghsas(value: object, path: Path, cve: str) -> frozenset[str]:
    """Read a `.trivyignore.yaml` entry's `ghsa:`, a GHSA id or a list of them."""
    if value is None:
        return frozenset()
    ids = value if isinstance(value, list) else [value]
    if not all(isinstance(ghsa, str) and _GHSA.match(ghsa) for ghsa in ids):
        msg = f"{path}: `ghsa: {value!r}` on {cve} is not a GHSA id or a list of them."
        raise SystemExit(msg)
    return frozenset(ids)


def load_trivyignore(path: Path) -> dict[str, Waiver]:
    """Read `.trivyignore.yaml` into {waived id: waiver}.

    An entry whose `id` is itself a GHSA id counts as naming that GHSA.

    Args:
        path: Path to the Trivy ignore file.

    Returns:
        One waiver per entry. A missing `statement` reads as an empty reason and a missing
        `expired_at` as no expiry, which the caller reports.

    Raises:
        SystemExit: The file is missing, is not YAML, has the wrong shape, or lists an id twice.
    """
    if not path.is_file():
        msg = f"{path} does not exist - the Trivy waiver list is required."
        raise SystemExit(msg)
    try:
        data = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
    except yaml.YAMLError as exc:
        msg = f"{path} is not valid YAML: {exc}"
        raise SystemExit(msg) from exc
    entries = data.get("vulnerabilities")
    if not isinstance(entries, list):
        msg = f"{path} has no `vulnerabilities:` list - expected a list of waivers."
        raise SystemExit(msg)
    waivers: dict[str, Waiver] = {}
    for entry in entries:
        if not isinstance(entry, dict) or not entry.get("id"):
            msg = f"{path} has a waiver entry without an `id:` - fix it: {entry!r}"
            raise SystemExit(msg)
        cve = str(entry["id"])
        if cve in waivers:
            msg = (
                f"{path} lists {cve} more than once. Keep one entry per id: Trivy honours each "
                "one, so a second entry without a `statement` or an `expired_at` would waive it "
                "for good while this check read only the last."
            )
            raise SystemExit(msg)
        ghsas = _ghsas(entry.get("ghsa"), path, cve)
        if _GHSA.match(cve):
            ghsas |= {cve}
        waivers[cve] = Waiver(
            id=cve,
            where=TRIVYIGNORE,
            reason=str(entry.get("statement") or "").strip(),
            expires=_as_date(entry.get("expired_at"), path, cve),
            ghsas=ghsas,
        )
    return waivers


def load_vex(path: Path) -> set[str]:
    """Read the OpenVEX document into the set of ids it carries a statement for.

    Args:
        path: Path to the OpenVEX JSON document.

    Returns:
        Every `statements[].vulnerability.name`.

    Raises:
        SystemExit: The file is missing, is not JSON, or has the wrong shape.
    """
    if not path.is_file():
        msg = f"{path} does not exist - the Docker Scout waiver doc is required."
        raise SystemExit(msg)
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        msg = f"{path} is not valid JSON: {exc}"
        raise SystemExit(msg) from exc
    statements = data.get("statements")
    if not isinstance(statements, list):
        msg = f"{path} has no `statements` list - expected an OpenVEX document."
        raise SystemExit(msg)
    ids: set[str] = set()
    for statement in statements:
        name = ((statement or {}).get("vulnerability") or {}).get("name")
        if not name:
            msg = f"{path} has a statement without `vulnerability.name`: {statement!r}"
            raise SystemExit(msg)
        ids.add(str(name))
    return ids


def load_allow_ghsas(path: Path) -> list[str]:
    """Read the GHSA ids the dependency-review step in the workflow allows.

    Args:
        path: Path to the workflow that runs actions/dependency-review-action.

    Returns:
        The step's `allow-ghsas`, split on commas as the action splits it.

    Raises:
        SystemExit: The workflow is missing or not YAML; it has no step, or more than one,
            that uses the action; the step reads a `config-file`, whose `allow-ghsas` this script
            does not see; or an entry is not a GHSA id.
    """
    if not path.is_file():
        msg = f"{path} does not exist - it holds the dependency-review step."
        raise SystemExit(msg)
    try:
        data = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
    except yaml.YAMLError as exc:
        msg = f"{path} is not valid YAML: {exc}"
        raise SystemExit(msg) from exc
    jobs = data.get("jobs") if isinstance(data, dict) else None
    steps = [
        step
        for job in (jobs.values() if isinstance(jobs, dict) else [])
        if isinstance(job, dict)
        for step in job.get("steps") or []
        if isinstance(step, dict)
        and str(step.get("uses") or "").startswith(f"{DEPENDENCY_REVIEW}@")
    ]
    if len(steps) != 1:
        msg = (
            f"{path} has {len(steps)} steps that use {DEPENDENCY_REVIEW}, and this check reads "
            "the `allow-ghsas` of exactly one. If the step moved, update WORKFLOW in "
            ".github/scripts/check_waiver_parity.py."
        )
        raise SystemExit(msg)
    inputs = steps[0].get("with") or {}
    if not isinstance(inputs, dict):
        msg = f"{path}: the dependency-review step's `with:` is not a mapping."
        raise SystemExit(msg)
    if "config-file" in inputs:
        msg = (
            f"{path}: the dependency-review step reads a `config-file`, whose `allow-ghsas` this "
            "check cannot see. Keep the waivers in the step's own `allow-ghsas:`."
        )
        raise SystemExit(msg)
    raw = inputs.get("allow-ghsas")
    if raw is None:
        return []
    ids = [part.strip() for part in str(raw).split(",") if part.strip()]
    bad = [ghsa for ghsa in ids if not _GHSA.match(ghsa)]
    if bad:
        msg = (
            f"{path}: the dependency-review step's `allow-ghsas` holds "
            f"{', '.join(map(repr, bad))}, which is not a GHSA id. List GHSA ids separated by "
            "commas."
        )
        raise SystemExit(msg)
    return ids


def _cargo_comment(text: str, advisory: str) -> tuple[str, str]:
    """The reason and the expiry from the comment that ends `advisory`'s line, or empty strings.

    Only the code before a line's `#` is searched, so the advisory named in a comment does not
    count. The line must hold no other quoted string, so its comment belongs to `advisory` alone.
    """
    quoted = re.compile(rf"""(["']){re.escape(advisory)}\1""")
    lines = [line for line in text.splitlines() if quoted.search(line.partition("#")[0])]
    if len(lines) != 1:
        return "", ""
    code, _, comment = lines[0].partition("#")
    match = _CARGO_COMMENT.match(comment)
    if len(_QUOTED.findall(code)) != 1 or match is None:
        return "", ""
    return str(match["reason"]), str(match["expires"])


def load_cargo_ignores(path: Path) -> dict[str, Waiver]:
    """Read the advisories `.cargo/audit.toml` ignores, with each one's comment.

    Args:
        path: Path to cargo audit's configuration file.

    Returns:
        {advisory id: waiver}, empty when the file does not exist. An advisory whose line does
        not end in `# <reason>; expires YYYY-MM-DD` has an empty reason and no expiry, which the
        caller reports.

    Raises:
        SystemExit: The file is not TOML, `ignore` is not a list of strings or lists an
            advisory twice, or a comment's expiry is not a YYYY-MM-DD date.
    """
    if not path.is_file():
        return {}
    text = path.read_text(encoding="utf-8")
    try:
        data = tomllib.loads(text)
    except tomllib.TOMLDecodeError as exc:
        msg = f"{path} is not valid TOML: {exc}"
        raise SystemExit(msg) from exc
    advisories = data.get("advisories", {})
    ignore = advisories.get("ignore", []) if isinstance(advisories, dict) else None
    if not isinstance(ignore, list) or not all(isinstance(item, str) for item in ignore):
        msg = f"{path}: `[advisories] ignore` must be a list of advisory ids."
        raise SystemExit(msg)
    repeated = sorted({advisory for advisory in ignore if ignore.count(advisory) > 1})
    if repeated:
        msg = (
            f"{path}: `[advisories] ignore` lists {', '.join(repeated)} more than once. Keep one "
            "line per advisory, so its reason and expiry are not ambiguous."
        )
        raise SystemExit(msg)
    waivers: dict[str, Waiver] = {}
    for advisory in ignore:
        reason, expires = _cargo_comment(text, advisory)
        waivers[advisory] = Waiver(
            id=advisory,
            where=CARGO_AUDIT,
            reason=reason,
            expires=_as_date(expires or None, path, advisory),
        )
    return waivers


def parity_errors(trivy_ids: Iterable[str], vex_ids: set[str]) -> list[Problem]:
    """Name every id that only one of the two image waiver files knows about.

    Args:
        trivy_ids: The ids `.trivyignore.yaml` waives.
        vex_ids: The ids the VEX doc carries a statement for, from :func:`load_vex`.

    Returns:
        One problem per id in one file only; one in `.trivyignore.yaml` alone is about that
        waiver.
    """
    trivy = set(trivy_ids)
    problems = [
        Problem(
            f"{cve} is waived in {VEX} but missing from {TRIVYIGNORE}. Add it under "
            f"`vulnerabilities:` with a short `statement:` and an `expired_at:`."
        )
        for cve in sorted(vex_ids - trivy)
    ]
    problems += [
        Problem(
            f"{cve} is waived in {TRIVYIGNORE} but missing from {VEX}. Add a matching "
            f"statement with its `status`, `justification` and `impact_statement`.",
            frozenset({(cve, TRIVYIGNORE)}),
        )
        for cve in sorted(trivy - vex_ids)
    ]
    return problems


def ghsa_errors(trivy: Mapping[str, Waiver], allowed: Iterable[str]) -> list[Problem]:
    """Name every GHSA that dependency-review allows or a Trivy waiver names, but not both.

    Args:
        trivy: The `.trivyignore.yaml` waivers, from :func:`load_trivyignore`.
        allowed: The dependency-review step's `allow-ghsas`, from :func:`load_allow_ghsas`.

    Returns:
        One problem per GHSA in only one of the two places, about the waiver that names it, or
        named by two Trivy waivers, about both.
    """
    problems: list[Problem] = []
    owner: dict[str, str] = {}
    for cve, waiver in sorted(trivy.items()):
        for ghsa in sorted(waiver.ghsas):
            if ghsa in owner:
                problems.append(
                    Problem(
                        f"{ghsa} is named by both {owner[ghsa]} and {cve} in {TRIVYIGNORE}. "
                        f"Keep it on the one entry it belongs to.",
                        frozenset({trivy[owner[ghsa]].key, waiver.key}),
                    )
                )
            owner.setdefault(ghsa, cve)
    allowed_ids = set(allowed)
    problems += [
        Problem(
            f"{ghsa} is allowed by the dependency-review step's `allow-ghsas` in {WORKFLOW}, but "
            f"no {TRIVYIGNORE} entry waives it. Add one with the CVE as `id:` and `ghsa: {ghsa}` "
            f"(or the GHSA as `id:`), a `statement:` and an `expired_at:`, and the matching "
            f"statement in {VEX}; or drop it from `allow-ghsas`."
        )
        for ghsa in sorted(allowed_ids - set(owner))
    ]
    problems += [
        Problem(
            f"{owner[ghsa]} in {TRIVYIGNORE} names {ghsa}, but the dependency-review step in "
            f"{WORKFLOW} does not allow it. Add {ghsa} to its `allow-ghsas:`, or a pull request "
            f"that touches the package fails there on a CVE every other gate treats as waived.",
            frozenset({trivy[owner[ghsa]].key}),
        )
        for ghsa in sorted(set(owner) - allowed_ids)
    ]
    return problems


def waiver_errors(waivers: Iterable[Waiver], today: date) -> list[Problem]:
    """Name every waiver with no reason, with no expiry date, or past its expiry date."""
    problems = []
    for waiver in sorted(waivers, key=lambda w: (str(w.where), w.id)):
        missing = [
            what
            for what, absent in (
                ("reason", not waiver.reason),
                ("expiry date", waiver.expires is None),
            )
            if absent
        ]
        if missing:
            problems.append(
                Problem(
                    f"{waiver.id} in {waiver.where} has no {' and no '.join(missing)}: a waiver "
                    f"without them never gets re-checked. {_HOW_TO_FIX[waiver.where]}",
                    frozenset({waiver.key}),
                )
            )
        if waiver.expires is not None and waiver.expires < today:
            problems.append(
                Problem(
                    f"{waiver.id} in {waiver.where} expired on {waiver.expires.isoformat()}. "
                    f"Re-check whether the fix is reachable now, then push the date out or "
                    f"delete the waiver.",
                    frozenset({waiver.key}),
                )
            )
    return problems


def expiring_soon(waivers: Iterable[Waiver], today: date, warn_days: int) -> list[str]:
    """Return `ID in FILE (YYYY-MM-DD)` for each waiver expiring within `warn_days` days."""
    return [
        f"{waiver.id} in {waiver.where} ({waiver.expires.isoformat()})"
        for waiver in sorted(waivers, key=lambda w: (w.expires or date.max, w.id))
        if waiver.expires is not None
        and today <= waiver.expires <= today + timedelta(days=warn_days)
    ]


def summary(
    waivers: Iterable[Waiver], problems: list[Problem], today: date, warn_days: int
) -> dict[str, object]:
    """The waivers, their problems and those expiring within `warn_days`, as JSON values.

    Each waiver carries its reason, and whether the check accepts it: it does when no problem
    is about it, so it has a reason and an expiry date that has not passed, and the other
    files agree with it.
    """
    unaccepted = {key for problem in problems for key in problem.waivers}
    ordered = sorted(waivers, key=lambda w: (w.expires or date.max, w.id, str(w.where)))
    expiring = [
        {
            "id": waiver.id,
            "where": str(waiver.where),
            "expires": waiver.expires.isoformat(),
            "days": (waiver.expires - today).days,
        }
        for waiver in ordered
        if waiver.expires is not None
        and today <= waiver.expires <= today + timedelta(days=warn_days)
    ]
    return {
        "waivers": [
            {
                "id": waiver.id,
                "where": str(waiver.where),
                "expires": waiver.expires.isoformat() if waiver.expires else None,
                "accepted": waiver.key not in unaccepted,
                "reason": waiver.reason,
            }
            for waiver in ordered
        ],
        "errors": [problem.message for problem in problems],
        "expiring": expiring,
        "warn_days": warn_days,
    }


def parse_args() -> argparse.Namespace:
    """Parse the command line."""
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument(
        "--warn-days",
        type=int,
        default=0,
        help="Print a one-line warning for waivers expiring within N days (exit stays 0).",
    )
    ap.add_argument(
        "--json",
        type=Path,
        help=(
            "Write every waiver, with its reason and whether it is accepted, every problem and "
            "the waivers expiring within --warn-days to this file, for the security scan's Slack "
            "message, and exit 0 whatever they say."
        ),
    )
    # For tests: point at a temp tree and pin "today", so the unit tests never depend on
    # the real waiver files or on the calendar date.
    ap.add_argument("--root", type=Path, help=argparse.SUPPRESS)
    ap.add_argument("--today", type=date.fromisoformat, help=argparse.SUPPRESS)
    return ap.parse_args()


def main() -> int:
    """Check every waiver surface, and print the result or write it to `--json`'s file.

    Returns:
        0 once `--json`'s file is written, whatever it says. Without `--json`, 1 when the
        surfaces disagree or a waiver lacks a reason or an expiry, or has expired, else 0.
    """
    args = parse_args()
    root = args.root or repo_root()
    trivy = load_trivyignore(root / TRIVYIGNORE)
    vex_ids = load_vex(root / VEX)
    allowed = load_allow_ghsas(root / WORKFLOW)
    cargo = load_cargo_ignores(root / CARGO_AUDIT)
    today = args.today or datetime.now(UTC).date()
    waivers = [*trivy.values(), *cargo.values()]

    problems = (
        parity_errors(trivy, vex_ids) + ghsa_errors(trivy, allowed) + waiver_errors(waivers, today)
    )
    if args.json is not None:
        report = summary(waivers, problems, today, args.warn_days)
        args.json.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
        print(f"Wrote {len(waivers)} waiver(s) and {len(problems)} problem(s) to {args.json}.")
        return 0
    if problems:
        print(f"Waiver check failed ({len(problems)} problem(s)):")
        for problem in problems:
            print(f"  - {problem.message}")
        return 1

    if args.warn_days > 0:
        soon = expiring_soon(waivers, today, args.warn_days)
        detail = f": {', '.join(soon)}" if soon else "."
        print(f"{len(soon)} waiver(s) expire within {args.warn_days} days{detail}")
    else:
        print(
            f"Waivers OK: {len(trivy)} CVE(s) in both {TRIVYIGNORE} and {VEX}, "
            f"{len(allowed)} GHSA(s) allowed in {WORKFLOW}, {len(cargo)} advisory(ies) "
            f"ignored in {CARGO_AUDIT}; each has a reason and an unexpired date."
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

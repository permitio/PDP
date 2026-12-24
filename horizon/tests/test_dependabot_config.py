"""Rules of .github/dependabot.yml that GitHub does not check.

GitHub refuses a Dependabot pull request that changes a file under `.github/`, unless it comes
from the github-actions ecosystem: the update job fails, and no pull request opens.
"""

from fnmatch import fnmatch
from pathlib import Path
from typing import Any

import yaml

REPO_ROOT = Path(__file__).resolve().parents[2]


def _updates() -> list[dict[str, Any]]:
    config = yaml.safe_load((REPO_ROOT / ".github" / "dependabot.yml").read_text(encoding="utf-8"))
    updates: list[dict[str, Any]] = config["updates"]
    return updates


def _entries() -> list[tuple[str, str]]:
    """Each entry's ecosystem with a directory it reads, once per directory it lists."""
    return [
        (str(update["package-ecosystem"]), str(directory))
        for update in _updates()
        for directory in update.get("directories") or [update["directory"]]
    ]


def test_only_github_actions_updates_files_under_dot_github() -> None:
    """Any other entry pointing there finds updates and can never open a pull request."""
    refused = [
        (ecosystem, directory)
        for ecosystem, directory in _entries()
        if ecosystem != "github-actions" and directory.strip("/").split("/")[0] == ".github"
    ]
    assert refused == []


def test_every_update_waits_except_for_permits_own_actions() -> None:
    """The cooldown guards against a malicious release, which one of Permit's own is not."""
    assert {update["cooldown"]["default-days"] for update in _updates()} == {7}
    [(ecosystem, own)] = [
        (update["package-ecosystem"], pattern)
        for update in _updates()
        for pattern in update["cooldown"].get("exclude", [])
    ]
    assert ecosystem == "github-actions"
    assert fnmatch("permitio/actions/slack-notify", own)
    assert not fnmatch("actions/checkout", own)

"""Rules of .github/dependabot.yml that GitHub does not check.

GitHub refuses a Dependabot pull request that changes a file under `.github/`, unless it comes
from the github-actions ecosystem: the update job fails, and no pull request opens.
"""

from pathlib import Path

import yaml

REPO_ROOT = Path(__file__).resolve().parents[2]


def _entries() -> list[tuple[str, str]]:
    """Each entry's ecosystem with a directory it reads, once per directory it lists."""
    config = yaml.safe_load((REPO_ROOT / ".github" / "dependabot.yml").read_text(encoding="utf-8"))
    return [
        (str(update["package-ecosystem"]), str(directory))
        for update in config["updates"]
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

"""Where the npm project of the Slack scripts lives, so Dependabot can update it.

GitHub refuses a Dependabot pull request that changes a file under `.github/`, unless it comes
from the github-actions ecosystem: the update job fails, and no pull request opens. The npm
project is therefore at the repository root, which is also the image's build context.
"""

from pathlib import Path

import yaml

REPO_ROOT = Path(__file__).resolve().parents[2]
NPM_PROJECT = ("package.json", "pnpm-lock.yaml", "pnpm-workspace.yaml")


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


def test_the_npm_entry_points_at_the_slack_scripts_project() -> None:
    """Dependabot reads the manifest and the lock file from the directory the entry names."""
    (directory,) = [directory for ecosystem, directory in _entries() if ecosystem == "npm"]
    project = REPO_ROOT / directory.strip("/")
    assert [name for name in NPM_PROJECT if not (project / name).is_file()] == []


def test_the_npm_project_stays_out_of_the_image_build_context() -> None:
    """The Dockerfile's Rust stages `COPY . .`: a TypeScript bump must not rebuild them."""
    ignored = (REPO_ROOT / ".dockerignore").read_text(encoding="utf-8").splitlines()
    assert [name for name in (*NPM_PROJECT, "node_modules/") if name not in ignored] == []

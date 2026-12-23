"""The offline-mode test image builds from its own directory, so its .dockerignore is checked here.

Its Dockerfile copies checker.py and bind-mounts requirements.txt from the build context. The
credential patterns must keep env files, keys and state files out without excluding either.
"""

import fnmatch
from pathlib import Path

import yaml

REPO_ROOT = Path(__file__).resolve().parents[2]
CONTEXT = REPO_ROOT / "test_offline_mode"
REQUIRED_EXCLUSIONS = {
    "**/.env*",
    "**/*.pem",
    "**/*.key",
    "**/*.p12",
    "**/*.pfx",
    "**/credentials*",
    "**/*.tfstate*",
}
# The Dockerfile's COPY source and its bind-mount source.
NEEDED_FILES = ("checker.py", "requirements.txt")


def _patterns() -> list[str]:
    lines = (CONTEXT / ".dockerignore").read_text(encoding="utf-8").splitlines()
    return [line.strip() for line in lines if line.strip() and not line.startswith("#")]


def test_offline_mode_context_excludes_credentials() -> None:
    """Every credential pattern from the root .dockerignore is present here too."""
    assert set(_patterns()) >= REQUIRED_EXCLUSIONS


def test_offline_mode_context_keeps_the_example_env_file() -> None:
    """An exception only applies after the pattern it re-includes, so it must come later."""
    patterns = _patterns()
    assert "!.env.example" in patterns
    assert patterns.index("!.env.example") > patterns.index("**/.env*")


def test_offline_mode_context_keeps_what_the_dockerfile_reads() -> None:
    """No excluding pattern matches the files the Dockerfile copies or bind-mounts."""
    excluded = [
        pattern.removeprefix("**/") for pattern in _patterns() if not pattern.startswith("!")
    ]
    for name in NEEDED_FILES:
        assert (CONTEXT / name).is_file(), name
        assert [p for p in excluded if fnmatch.fnmatch(name, p)] == [], name


def test_dependabot_updates_the_offline_mode_requirements() -> None:
    """Dependabot reads a pip entry for the directory holding the hash-pinned requirements."""
    config = yaml.safe_load((REPO_ROOT / ".github" / "dependabot.yml").read_text(encoding="utf-8"))
    pip_directories = {
        update["directory"] for update in config["updates"] if update["package-ecosystem"] == "pip"
    }
    assert "/test_offline_mode" in pip_directories
    assert (CONTEXT / "requirements.txt").is_file()


def test_the_root_uv_entry_leaves_the_compiled_requirements_alone() -> None:
    """The uv entry for / skips the offline-mode and pdp-tester requirements (PER-21377)."""
    config = yaml.safe_load((REPO_ROOT / ".github" / "dependabot.yml").read_text(encoding="utf-8"))
    (root_uv,) = [
        update
        for update in config["updates"]
        if update["package-ecosystem"] == "uv" and update["directory"] == "/"
    ]
    excluded = root_uv.get("exclude-paths", [])
    compiled = ("test_offline_mode/requirements.txt", ".github/pdp-tester/requirements.txt")
    for requirements in compiled:
        assert (REPO_ROOT / requirements).is_file(), requirements
        assert [p for p in excluded if fnmatch.fnmatch(requirements, p)], requirements

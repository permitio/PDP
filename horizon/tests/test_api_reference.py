"""Tests for the API reference publishing scripts (.github/scripts/, used by api_reference.yml).

generate_openapi.py must produce what a running PDP serves at /openapi.json.
stage_api_reference.sh must add the API reference to a gh-pages checkout without changing anything
else on it: the Helm chart repo's index.yaml and README.md live there too, and so does the CNAME
file GitHub writes for a Pages custom domain. push_api_reference.sh must push that one commit
without overwriting a chart release pushed in the meantime.
"""

import importlib.util
import json
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path
from types import ModuleType
from typing import Any

import pytest

REPO_ROOT = Path(__file__).resolve().parents[2]
SCRIPTS = REPO_ROOT / ".github" / "scripts"
STAGE = SCRIPTS / "stage_api_reference.sh"
PUSH = SCRIPTS / "push_api_reference.sh"
REDOC_PAGE = REPO_ROOT / "docs" / "api-reference" / "redoc" / "index.html"
HELM_INDEX = b"apiVersion: v1\nentries:\n  pdp:\n  - version: 0.0.1\n"
HELM_INDEX_NEXT = b"apiVersion: v1\nentries:\n  pdp:\n  - version: 0.0.2\n  - version: 0.0.1\n"
HELM_README = b"# Helm repo\n"
CNAME = b"docs.example.invalid\n"
SPEC = '{"openapi":"3.1.0","paths":{"/allowed":{}}}'
API_PATHS = {
    "openapi.json",
    "redoc/index.html",
    "api/v0.9.17/openapi.json",
    "api/v0.9.17/redoc/index.html",
}


def _load_generator() -> ModuleType:
    path = SCRIPTS / "generate_openapi.py"
    spec = importlib.util.spec_from_file_location("ci_scripts_generate_openapi", path)
    assert spec is not None, f"cannot load {path}"
    assert spec.loader is not None, f"cannot load {path}"
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


generator = _load_generator()


@pytest.fixture(scope="module")
def openapi_spec() -> dict[str, Any]:
    """The spec of this checkout's app, built once for the module."""
    return generator.build_openapi(REPO_ROOT)


@pytest.mark.parametrize(
    "path", ["/allowed", "/allowed/bulk", "/user-permissions", "/authorized_users"]
)
def test_spec_documents_the_authorization_endpoints(
    openapi_spec: dict[str, Any], path: str
) -> None:
    """The endpoints SDKs and the CLI generate clients for are in the published spec."""
    assert path in openapi_spec["paths"]


def test_spec_leaves_out_routes_hidden_from_the_schema(openapi_spec: dict[str, Any]) -> None:
    """Routes PermitPDP._configure_api_routes mounts with include_in_schema=False stay out."""
    assert "/scalar" not in openapi_spec["paths"]
    assert not any(p.startswith("/v2/facts/") for p in openapi_spec["paths"])


def test_serialize_matches_pdp_server_form() -> None:
    """pdp-server re-serializes horizon's spec with serde_json: sorted keys, compact, raw UTF-8."""
    text = generator.serialize({"b": {"z": 1, "a": "é"}, "a": [2, 1]})
    assert text == '{"a":[2,1],"b":{"a":"é","z":1}}'


def test_build_openapi_rejects_a_root_without_horizon(tmp_path: Path) -> None:
    """A --repo-root that is not a PDP checkout fails with the path it was given."""
    with pytest.raises(FileNotFoundError, match=r"horizon/pdp\.py"):
        generator.build_openapi(tmp_path)


def test_main_writes_the_spec_in_pdp_server_form(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, openapi_spec: dict[str, Any]
) -> None:
    """The CLI writes the serialized spec to --output, creating its directory."""
    output = tmp_path / "out" / "openapi.json"
    monkeypatch.setattr(generator, "build_openapi", lambda _root: openapi_spec)
    monkeypatch.setattr("sys.argv", ["generate_openapi.py", "--output", str(output)])

    assert generator.main() == 0
    assert output.read_text(encoding="utf-8") == generator.serialize(openapi_spec)


def test_main_refuses_a_spec_without_paths(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """An empty spec fails the build and writes nothing, so it is never published."""
    output = tmp_path / "openapi.json"
    monkeypatch.setattr(generator, "build_openapi", lambda _root: {"openapi": "3.1.0", "paths": {}})
    monkeypatch.setattr("sys.argv", ["generate_openapi.py", "--output", str(output)])

    assert generator.main() == 1
    assert "has no paths" in capsys.readouterr().out
    assert not output.exists()


def test_the_script_needs_no_opal_setting(tmp_path: Path) -> None:
    """api_reference.yml sets none, and OPAL by itself builds no client without a public key.

    In a child process, because conftest.py turns OPAL's authentication off in this one.
    """
    output = tmp_path / "openapi.json"
    env = {name: value for name, value in os.environ.items() if not name.startswith("OPAL_")}

    result = subprocess.run(
        [sys.executable, str(SCRIPTS / "generate_openapi.py"), "--output", str(output)],
        cwd=REPO_ROOT,
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )

    assert result.returncode == 0, result.stderr
    assert "/allowed" in json.loads(output.read_text(encoding="utf-8"))["paths"]


def _tool(name: str) -> str:
    """Return the absolute path of a tool the test host must provide."""
    found = shutil.which(name)
    assert found is not None, f"{name} must be on PATH to run these tests"
    return found


@pytest.fixture
def git_env(tmp_path: Path) -> dict[str, str]:
    """An environment with no git identity or user config, as on a fresh runner."""
    return {
        "PATH": os.environ["PATH"],
        "HOME": str(tmp_path),
        "GIT_CONFIG_GLOBAL": os.devnull,
        "GIT_CONFIG_NOSYSTEM": "1",
    }


def _git(cwd: Path, *args: str, env: dict[str, str]) -> str:
    """Run git in cwd and return its stdout."""
    return subprocess.run(
        [_tool("git"), "-C", str(cwd), *args], env=env, check=True, capture_output=True, text=True
    ).stdout


def _commit(repo: Path, message: str, env: dict[str, str]) -> None:
    """Commit everything in repo as someone other than the publish job."""
    _git(repo, "add", "--all", env=env)
    identity = ["-c", "user.name=helm", "-c", "user.email=helm@example.invalid"]
    _git(repo, *identity, "commit", "--quiet", "-m", message, env=env)


def _write_helm_repo(repo: Path) -> None:
    """Write what gh-pages holds besides the API reference."""
    (repo / "index.yaml").write_bytes(HELM_INDEX)
    (repo / "README.md").write_bytes(HELM_README)
    (repo / "CNAME").write_bytes(CNAME)


@pytest.fixture
def pages(tmp_path: Path, git_env: dict[str, str]) -> Path:
    """A gh-pages checkout holding the Helm chart repo and a Pages CNAME file."""
    repo = tmp_path / "pages"
    repo.mkdir()
    _git(repo, "init", "--quiet", "--initial-branch=gh-pages", env=git_env)
    _write_helm_repo(repo)
    _commit(repo, "helm", git_env)
    return repo


@pytest.fixture
def spec_file(tmp_path: Path) -> Path:
    """A small spec to publish."""
    path = tmp_path / "openapi.json"
    path.write_text(SPEC, encoding="utf-8")
    return path


def _stage(
    pages: Path, spec_file: Path, tag: str, update_latest: str, env: dict[str, str]
) -> subprocess.CompletedProcess[str]:
    """Run stage_api_reference.sh on a gh-pages checkout."""
    args = [_tool("bash"), str(STAGE), str(pages), str(spec_file), str(REDOC_PAGE), tag]
    return subprocess.run(
        [*args, update_latest], env=env, capture_output=True, text=True, check=False
    )


def _staged(pages: Path, env: dict[str, str]) -> set[str]:
    """Return the paths staged in a checkout."""
    return set(_git(pages, "diff", "--cached", "--name-only", env=env).split())


def test_release_stages_latest_and_versioned_copies_only(
    pages: Path, spec_file: Path, git_env: dict[str, str]
) -> None:
    """A stable release writes the root and versioned copies and leaves the Helm repo alone."""
    result = _stage(pages, spec_file, "0.9.17", "true", git_env)

    assert result.returncode == 0, result.stderr
    assert _staged(pages, git_env) == API_PATHS
    assert (pages / "index.yaml").read_bytes() == HELM_INDEX
    assert (pages / "README.md").read_bytes() == HELM_README
    assert (pages / "CNAME").read_bytes() == CNAME
    assert (pages / "api/v0.9.17/openapi.json").read_bytes() == spec_file.read_bytes()
    assert (pages / "redoc/index.html").read_bytes() == REDOC_PAGE.read_bytes()


def test_prerelease_does_not_touch_the_latest_copy(
    pages: Path, spec_file: Path, git_env: dict[str, str]
) -> None:
    """A pre-release gets its versioned copy only; the root stays on the last release."""
    result = _stage(pages, spec_file, "v0.10.0-rc1", "false", git_env)

    assert result.returncode == 0, result.stderr
    assert _staged(pages, git_env) == {
        "api/v0.10.0-rc1/openapi.json",
        "api/v0.10.0-rc1/redoc/index.html",
    }


def test_republishing_the_same_files_stages_nothing(
    pages: Path, spec_file: Path, git_env: dict[str, str]
) -> None:
    """Publishing a release twice is a no-op the second time."""
    assert _stage(pages, spec_file, "0.9.17", "true", git_env).returncode == 0
    _commit(pages, "api", git_env)

    result = _stage(pages, spec_file, "0.9.17", "true", git_env)

    assert result.returncode == 0, result.stderr
    assert "already published" in result.stdout
    assert _staged(pages, git_env) == set()


@pytest.mark.parametrize(
    "tag", ["main", "../0.9.17", "0.9.17/../../x", "0.9", "1.2.3 ", "1.2.3-", "$(id)"]
)
def test_rejects_tags_that_are_not_release_tags(
    pages: Path, spec_file: Path, git_env: dict[str, str], tag: str
) -> None:
    """The tag becomes a path on gh-pages, so anything but a release tag is refused."""
    result = _stage(pages, spec_file, tag, "true", git_env)

    assert result.returncode == 1
    assert "not a PDP release tag" in result.stderr
    assert _staged(pages, git_env) == set()


def test_rejects_an_invalid_update_latest(
    pages: Path, spec_file: Path, git_env: dict[str, str]
) -> None:
    """update-latest is 'true' or 'false', nothing else."""
    result = _stage(pages, spec_file, "0.9.17", "yes", git_env)

    assert result.returncode == 1
    assert "update-latest" in result.stderr


def test_refuses_a_dirty_checkout(pages: Path, spec_file: Path, git_env: dict[str, str]) -> None:
    """A change already in the checkout would be published with the reference: refuse it."""
    (pages / "index.yaml").write_bytes(b"changed\n")

    result = _stage(pages, spec_file, "0.9.17", "true", git_env)

    assert result.returncode == 1
    assert "uncommitted changes" in result.stderr
    assert _staged(pages, git_env) == set()


def test_refuses_an_empty_spec(pages: Path, tmp_path: Path, git_env: dict[str, str]) -> None:
    """An empty spec file is never staged."""
    empty = tmp_path / "empty.json"
    empty.write_text("", encoding="utf-8")

    result = _stage(pages, empty, "0.9.17", "true", git_env)

    assert result.returncode == 1
    assert "missing or empty" in result.stderr


@pytest.fixture
def origin(tmp_path: Path, git_env: dict[str, str]) -> Path:
    """A bare remote whose gh-pages branch holds the Helm chart repo and a CNAME file."""
    seed = tmp_path / "seed"
    seed.mkdir()
    _git(seed, "init", "--quiet", "--initial-branch=gh-pages", env=git_env)
    _write_helm_repo(seed)
    _commit(seed, "helm", git_env)
    remote = tmp_path / "origin.git"
    _git(tmp_path, "clone", "--quiet", "--bare", str(seed), str(remote), env=git_env)
    return remote


def _clone(origin: Path, name: str, env: dict[str, str]) -> Path:
    """Clone gh-pages shallowly, as actions/checkout does by default."""
    dest = origin.parent / name
    args = ["clone", "--quiet", "--depth=1", "--branch=gh-pages", origin.as_uri(), str(dest)]
    _git(origin.parent, *args, env=env)
    return dest


def _push(pages: Path, env: dict[str, str]) -> subprocess.CompletedProcess[str]:
    """Run push_api_reference.sh on a gh-pages checkout."""
    return subprocess.run(
        [_tool("bash"), str(PUSH), str(pages), "0.9.17"],
        env={**env, "GH_TOKEN": "test-token"},
        capture_output=True,
        text=True,
        check=False,
    )


def _remote_file(origin: Path, path: str, env: dict[str, str]) -> str:
    """Return a file's content on the remote's gh-pages."""
    return _git(origin, "show", f"gh-pages:{path}", env=env)


def _remote_files(origin: Path, env: dict[str, str]) -> set[str]:
    """Return every path on the remote's gh-pages."""
    return set(_git(origin, "ls-tree", "-r", "--name-only", "gh-pages", env=env).split())


def _publish_a_chart_meanwhile(origin: Path, env: dict[str, str]) -> None:
    """Push an index.yaml update to gh-pages from another clone, as chart-releaser does."""
    helm = _clone(origin, "helm", env)
    (helm / "index.yaml").write_bytes(HELM_INDEX_NEXT)
    _commit(helm, "Update index.yaml", env)
    _git(helm, "push", "--quiet", "origin", "HEAD:refs/heads/gh-pages", env=env)


def test_push_publishes_the_staged_reference_as_the_bot(
    origin: Path, spec_file: Path, git_env: dict[str, str]
) -> None:
    """The commit holds the API reference only, under the bot's name, with no identity given."""
    pages = _clone(origin, "pages", git_env)
    assert _stage(pages, spec_file, "0.9.17", "true", git_env).returncode == 0

    result = _push(pages, git_env)

    assert result.returncode == 0, result.stderr
    assert _remote_files(origin, git_env) == API_PATHS | {"index.yaml", "README.md", "CNAME"}
    assert _remote_file(origin, "CNAME", git_env).encode() == CNAME
    log = _git(origin, "log", "-1", "--format=%an <%ae>%n%s", "gh-pages", env=git_env)
    assert log.splitlines() == [
        "github-actions[bot] <41898282+github-actions[bot]@users.noreply.github.com>",
        "Publish the PDP API reference for 0.9.17",
    ]


def test_push_rebases_over_a_chart_release_pushed_meanwhile(
    origin: Path, spec_file: Path, git_env: dict[str, str]
) -> None:
    """A chart release between checkout and push is kept, and the reference lands on top of it."""
    pages = _clone(origin, "pages", git_env)
    assert _stage(pages, spec_file, "0.9.17", "true", git_env).returncode == 0
    _publish_a_chart_meanwhile(origin, git_env)

    result = _push(pages, git_env)

    assert result.returncode == 0, result.stderr
    assert "Push attempt 1 was rejected" in result.stdout
    assert _remote_file(origin, "index.yaml", git_env).encode() == HELM_INDEX_NEXT
    assert _remote_files(origin, git_env) >= API_PATHS
    subjects = _git(origin, "log", "--format=%s", "gh-pages", env=git_env).splitlines()
    assert subjects == ["Publish the PDP API reference for 0.9.17", "Update index.yaml", "helm"]


def test_push_stops_when_gh_pages_changed_the_same_paths(
    origin: Path, spec_file: Path, git_env: dict[str, str]
) -> None:
    """A conflicting change on gh-pages is left as it is, and the rebase is undone."""
    pages = _clone(origin, "pages", git_env)
    assert _stage(pages, spec_file, "0.9.17", "true", git_env).returncode == 0
    other = _clone(origin, "other", git_env)
    (other / "openapi.json").write_text('{"by":"hand"}', encoding="utf-8")
    _commit(other, "hand-made", git_env)
    _git(other, "push", "--quiet", "origin", "HEAD:refs/heads/gh-pages", env=git_env)

    result = _push(pages, git_env)

    assert result.returncode == 1
    assert "changed the API reference paths" in result.stderr
    assert _remote_file(origin, "openapi.json", git_env) == '{"by":"hand"}'
    assert not (pages / ".git" / "rebase-merge").exists()
    assert not (pages / ".git" / "rebase-apply").exists()


def test_push_with_nothing_staged_pushes_nothing(origin: Path, git_env: dict[str, str]) -> None:
    """A re-publish that staged nothing makes no commit."""
    pages = _clone(origin, "pages", git_env)
    before = _git(origin, "rev-parse", "gh-pages", env=git_env)

    result = _push(pages, git_env)

    assert result.returncode == 0, result.stderr
    assert "Nothing to publish." in result.stdout
    assert _git(origin, "rev-parse", "gh-pages", env=git_env) == before


def test_push_requires_a_token(origin: Path, spec_file: Path, git_env: dict[str, str]) -> None:
    """Without GH_TOKEN nothing is committed or pushed."""
    pages = _clone(origin, "pages", git_env)
    assert _stage(pages, spec_file, "0.9.17", "true", git_env).returncode == 0
    before = _git(origin, "rev-parse", "gh-pages", env=git_env)

    result = subprocess.run(
        [_tool("bash"), str(PUSH), str(pages), "0.9.17"],
        env=git_env,
        capture_output=True,
        text=True,
        check=False,
    )

    assert result.returncode != 0
    assert "GH_TOKEN" in result.stderr
    assert _git(origin, "rev-parse", "gh-pages", env=git_env) == before


def test_redoc_page_loads_the_spec_relatively_and_pins_its_script() -> None:
    """The page works under /redoc/ and /api/<version>/redoc/, and its one script is SRI-pinned."""
    page = REDOC_PAGE.read_text(encoding="utf-8")
    assert 'spec-url="../openapi.json"' in page
    scripts = re.findall(r"<script\b[^>]*>", page, flags=re.IGNORECASE)
    assert len(scripts) == 1
    bundle = r"https://cdn\.jsdelivr\.net/npm/redoc@\d+\.\d+\.\d+/bundles/redoc\.standalone\.js"
    assert re.search(f'src="{bundle}"', scripts[0])
    assert re.search(r'integrity="sha384-[A-Za-z0-9+/]{64}"', scripts[0])
    assert 'crossorigin="anonymous"' in scripts[0]

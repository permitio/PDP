"""Tests for the API reference publishing scripts (.github/scripts/, used by api_reference.yml).

generate_openapi.py must produce what a running PDP serves at /openapi.json, and
stage_api_reference.sh must add the API reference to a gh-pages checkout without changing anything
else on it (the Helm chart repo's index.yaml and README.md live there too).
"""

import importlib.util
import re
import shutil
import subprocess
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[2]
SCRIPTS = REPO_ROOT / ".github" / "scripts"
STAGE = SCRIPTS / "stage_api_reference.sh"
REDOC_PAGE = REPO_ROOT / "docs" / "api-reference" / "redoc" / "index.html"
HELM_INDEX = b"apiVersion: v1\nentries:\n  pdp:\n  - version: 0.0.1\n"
HELM_README = b"# Helm repo\n"


def _load_generator():
    path = SCRIPTS / "generate_openapi.py"
    spec = importlib.util.spec_from_file_location("ci_scripts_generate_openapi", path)
    assert spec is not None, f"cannot load {path}"
    assert spec.loader is not None, f"cannot load {path}"
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


generator = _load_generator()


@pytest.fixture(scope="module")
def openapi_spec() -> dict:
    return generator.build_openapi(REPO_ROOT)


@pytest.mark.parametrize("path", ["/allowed", "/allowed/bulk", "/user-permissions", "/authorized_users"])
def test_spec_documents_the_authorization_endpoints(openapi_spec: dict, path: str):
    assert path in openapi_spec["paths"]


def test_spec_leaves_out_routes_hidden_from_the_schema(openapi_spec: dict):
    # include_in_schema=False in PermitPDP._configure_api_routes.
    assert "/scalar" not in openapi_spec["paths"]
    assert not any(p.startswith("/v2/facts/") for p in openapi_spec["paths"])


def test_serialize_matches_pdp_server_form():
    # pdp-server re-serializes horizon's spec with serde_json: sorted keys, compact, raw UTF-8.
    text = generator.serialize({"b": {"z": 1, "a": "é"}, "a": [2, 1]})
    assert text == '{"a":[2,1],"b":{"a":"é","z":1}}'


def test_build_openapi_rejects_a_root_without_horizon(tmp_path: Path):
    with pytest.raises(FileNotFoundError, match=r"horizon/pdp\.py"):
        generator.build_openapi(tmp_path)


def _git(repo: Path, *args: str) -> str:
    git = shutil.which("git")
    assert git is not None, "git is required for these tests"
    return subprocess.run([git, "-C", str(repo), *args], check=True, capture_output=True, text=True).stdout


@pytest.fixture
def pages(tmp_path: Path) -> Path:
    """A gh-pages checkout holding what the Helm chart repo keeps there."""
    repo = tmp_path / "pages"
    repo.mkdir()
    _git(repo, "init", "--quiet")
    (repo / "index.yaml").write_bytes(HELM_INDEX)
    (repo / "README.md").write_bytes(HELM_README)
    _git(repo, "add", ".")
    _git(repo, "-c", "user.name=t", "-c", "user.email=t@example.com", "commit", "--quiet", "-m", "helm")
    return repo


@pytest.fixture
def spec_file(tmp_path: Path) -> Path:
    path = tmp_path / "openapi.json"
    path.write_text('{"openapi":"3.1.0","paths":{"/allowed":{}}}')
    return path


def _stage(pages: Path, spec_file: Path, tag: str, update_latest: str) -> subprocess.CompletedProcess:
    bash = shutil.which("bash")
    assert bash is not None
    args = [bash, str(STAGE), str(pages), str(spec_file), str(REDOC_PAGE), tag, update_latest]
    return subprocess.run(args, capture_output=True, text=True, check=False)


def _staged(pages: Path) -> set[str]:
    return set(_git(pages, "diff", "--cached", "--name-only").split())


def test_release_stages_latest_and_versioned_copies_only(pages: Path, spec_file: Path):
    result = _stage(pages, spec_file, "0.9.17", "true")

    assert result.returncode == 0, result.stderr
    assert _staged(pages) == {
        "openapi.json",
        "redoc/index.html",
        "api/v0.9.17/openapi.json",
        "api/v0.9.17/redoc/index.html",
    }
    assert (pages / "index.yaml").read_bytes() == HELM_INDEX
    assert (pages / "README.md").read_bytes() == HELM_README
    assert (pages / "api/v0.9.17/openapi.json").read_bytes() == spec_file.read_bytes()
    assert (pages / "redoc/index.html").read_bytes() == REDOC_PAGE.read_bytes()


def test_prerelease_does_not_touch_the_latest_copy(pages: Path, spec_file: Path):
    result = _stage(pages, spec_file, "v0.10.0-rc1", "false")

    assert result.returncode == 0, result.stderr
    assert _staged(pages) == {"api/v0.10.0-rc1/openapi.json", "api/v0.10.0-rc1/redoc/index.html"}


def test_republishing_the_same_files_stages_nothing(pages: Path, spec_file: Path):
    assert _stage(pages, spec_file, "0.9.17", "true").returncode == 0
    _git(pages, "-c", "user.name=t", "-c", "user.email=t@example.com", "commit", "--quiet", "-m", "api")

    result = _stage(pages, spec_file, "0.9.17", "true")

    assert result.returncode == 0, result.stderr
    assert "already published" in result.stdout
    assert _staged(pages) == set()


@pytest.mark.parametrize("tag", ["main", "../0.9.17", "0.9.17/../../x", "0.9", "1.2.3 ", "1.2.3-", "$(id)"])
def test_rejects_tags_that_are_not_release_tags(pages: Path, spec_file: Path, tag: str):
    result = _stage(pages, spec_file, tag, "true")

    assert result.returncode == 1
    assert "not a PDP release tag" in result.stderr
    assert _staged(pages) == set()


def test_rejects_an_invalid_update_latest(pages: Path, spec_file: Path):
    result = _stage(pages, spec_file, "0.9.17", "yes")

    assert result.returncode == 1
    assert "update-latest" in result.stderr


def test_refuses_a_dirty_checkout(pages: Path, spec_file: Path):
    (pages / "index.yaml").write_bytes(b"changed\n")

    result = _stage(pages, spec_file, "0.9.17", "true")

    assert result.returncode == 1
    assert "uncommitted changes" in result.stderr
    assert _staged(pages) == set()


def test_refuses_an_empty_spec(pages: Path, tmp_path: Path):
    empty = tmp_path / "empty.json"
    empty.write_text("")

    result = _stage(pages, empty, "0.9.17", "true")

    assert result.returncode == 1
    assert "missing or empty" in result.stderr


def test_redoc_page_loads_the_spec_relatively_and_pins_its_script():
    page = REDOC_PAGE.read_text()
    # Relative, so /redoc/ and /api/<version>/redoc/ each load the spec next to them.
    assert 'spec-url="../openapi.json"' in page
    scripts = re.findall(r"<script\b[^>]*>", page, flags=re.IGNORECASE)
    assert len(scripts) == 1
    assert re.search(
        r'src="https://cdn\.jsdelivr\.net/npm/redoc@\d+\.\d+\.\d+/bundles/redoc\.standalone\.js"', scripts[0]
    )
    assert re.search(r'integrity="sha384-[A-Za-z0-9+/]{64}"', scripts[0])
    assert 'crossorigin="anonymous"' in scripts[0]

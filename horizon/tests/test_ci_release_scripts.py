"""Behaviour tests for the shell scripts the release workflow calls from .github/scripts/.

The release path publishes to a registry and runs skopeo; these tests replace skopeo with a
fake that serves fixture OCI indexes and records every call, so a test can assert both the
outcome and that nothing was copied when a check refuses. Each test runs the script as a child
process with an explicit environment.
"""

import hashlib
import json
import os
import shutil
import subprocess
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[2]
SCRIPTS = REPO_ROOT / ".github" / "scripts"
AMD64 = "sha256:" + "a" * 64
ARM64 = "sha256:" + "b" * 64
ATTESTATION = "sha256:" + "c" * 64
SBOM_LIMIT = 16 * 1024 * 1024
SKOPEO_FAKE = """\
echo "$*" >> "$FAKE_SKOPEO_LOG"
case "$1" in
  --version) exit "${FAKE_SKOPEO_VERSION_EXIT:-0}" ;;
  login) exit "${FAKE_LOGIN_EXIT:-0}" ;;
  inspect)
    case "$*" in
      *docker://*) cat "${FAKE_REGISTRY_INDEX:-$FAKE_INDEX}" ;;
      *) cat "$FAKE_INDEX" ;;
    esac
    ;;
esac
exit 0
"""


def _tool(name: str) -> str:
    """Return the absolute path of a tool the test host must provide."""
    found = shutil.which(name)
    assert found is not None, f"{name} must be on PATH to run these tests"
    return found


def _index(*manifests: dict[str, object]) -> str:
    """Return an OCI index document listing the given manifests."""
    return json.dumps({"schemaVersion": 2, "manifests": list(manifests)})


def _image(digest: str, arch: str) -> dict[str, object]:
    """Return an index entry for a linux image of the given architecture."""
    return {"digest": digest, "platform": {"os": "linux", "architecture": arch}}


def _attestation(digest: str, arch: str) -> dict[str, object]:
    """Return an index entry for a buildx attestation manifest."""
    return {
        "digest": digest,
        "platform": {"os": "linux", "architecture": arch},
        "annotations": {"vnd.docker.reference.type": "attestation-manifest"},
    }


def _env(tmp_path: Path, **extra: str) -> dict[str, str]:
    """Return the release step environment, with a fake skopeo first on PATH."""
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir(exist_ok=True)
    (tmp_path / "runner-temp").mkdir(exist_ok=True)
    skopeo = bin_dir / "skopeo"
    skopeo.write_text(f"#!/usr/bin/env bash\n{SKOPEO_FAKE}", encoding="utf-8")
    skopeo.chmod(0o755)
    env = {
        "PATH": f"{bin_dir}{os.pathsep}{os.environ['PATH']}",
        "HOME": str(tmp_path),
        "FAKE_SKOPEO_LOG": str(tmp_path / "skopeo.log"),
        "GITHUB_OUTPUT": str(tmp_path / "github-output"),
        "GITHUB_STEP_SUMMARY": str(tmp_path / "step-summary"),
        "GITHUB_RUN_ID": "42",
        "RUNNER_TEMP": str(tmp_path / "runner-temp"),
        "GIT_CONFIG_GLOBAL": os.devnull,
        "GIT_AUTHOR_NAME": "ci",
        "GIT_AUTHOR_EMAIL": "ci@example.invalid",
        "GIT_COMMITTER_NAME": "ci",
        "GIT_COMMITTER_EMAIL": "ci@example.invalid",
        "IMAGE": "permitio/pdp-v2",
        "REGISTRY": "docker.io",
    }
    env.update(extra)
    return env


def _run(script: str, cwd: Path, env: dict[str, str]) -> subprocess.CompletedProcess[str]:
    """Run one script from .github/scripts/ and capture its output."""
    return subprocess.run(
        [_tool("bash"), str(SCRIPTS / script)],
        cwd=cwd,
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )


def _outputs(env: dict[str, str]) -> dict[str, str]:
    """Return the key=value pairs a script wrote to GITHUB_OUTPUT."""
    path = Path(env["GITHUB_OUTPUT"])
    if not path.exists():
        return {}
    return dict(line.split("=", 1) for line in path.read_text(encoding="utf-8").splitlines())


def _skopeo_calls(env: dict[str, str]) -> list[str]:
    """Return every skopeo invocation the fake recorded, one per line."""
    path = Path(env["FAKE_SKOPEO_LOG"])
    return path.read_text(encoding="utf-8").splitlines() if path.exists() else []


def _copies(env: dict[str, str]) -> list[str]:
    """Return the skopeo copy invocations the fake recorded."""
    return [call for call in _skopeo_calls(env) if call.startswith("copy")]


def _with_index(tmp_path: Path, env: dict[str, str], index: str) -> dict[str, str]:
    """Write index to tmp_path and point the fake skopeo at it."""
    index_file = tmp_path / "index.json"
    index_file.write_text(index, encoding="utf-8")
    env["FAKE_INDEX"] = str(index_file)
    return env


def _git(repo: Path, *args: str, env: dict[str, str]) -> str:
    """Run git in repo and return its trimmed stdout."""
    result = subprocess.run(
        [_tool("git"), "-C", str(repo), *args],
        env=env,
        capture_output=True,
        text=True,
        check=True,
    )
    return result.stdout.strip()


# ------------------------------ check_release_tag.sh


@pytest.mark.parametrize("tag", ["1.2", "v1.2", "1.2.3-alpha", "latest", "1.2.3-rc"])
def test_release_tag_must_be_semver(tmp_path: Path, tag: str) -> None:
    """A tag that is not semver stops the release before anything is built."""
    env = _env(tmp_path, RELEASE_TAG=tag, GITHUB_SHA="0" * 40)
    result = _run("check_release_tag.sh", tmp_path, env)
    assert result.returncode == 1
    assert f"Release tag '{tag}' is not semver" in result.stdout


def _release_repo(tmp_path: Path) -> tuple[Path, str, str, dict[str, str]]:
    """Create a repo with origin/main at one commit and a side commit off main."""
    env = _env(tmp_path)
    repo = tmp_path / "repo"
    repo.mkdir()
    _git(repo, "-c", "init.defaultBranch=main", "init", "-q", env=env)
    (repo / "f.txt").write_text("one\n", encoding="utf-8")
    _git(repo, "add", "f.txt", env=env)
    _git(repo, "commit", "-q", "-m", "main", env=env)
    on_main = _git(repo, "rev-parse", "HEAD", env=env)
    _git(repo, "update-ref", "refs/remotes/origin/main", on_main, env=env)
    _git(repo, "checkout", "-q", "-b", "side", env=env)
    (repo / "g.txt").write_text("two\n", encoding="utf-8")
    _git(repo, "add", "g.txt", env=env)
    _git(repo, "commit", "-q", "-m", "side", env=env)
    off_main = _git(repo, "rev-parse", "HEAD", env=env)
    return repo, on_main, off_main, env


def test_release_tag_on_main_is_accepted(tmp_path: Path) -> None:
    """A semver tag on a commit that origin/main contains passes the gate."""
    repo, on_main, _, _ = _release_repo(tmp_path)
    env = _env(tmp_path, RELEASE_TAG="1.2.3", PRERELEASE="false", GITHUB_SHA=on_main)
    result = _run("check_release_tag.sh", repo, env)
    assert result.returncode == 0, result.stdout + result.stderr


def test_release_tag_off_main_is_refused(tmp_path: Path) -> None:
    """A semver tag on a commit that is not on main is refused."""
    repo, _, off_main, _ = _release_repo(tmp_path)
    env = _env(tmp_path, RELEASE_TAG="1.2.3-rc.1", PRERELEASE="true", GITHUB_SHA=off_main)
    result = _run("check_release_tag.sh", repo, env)
    assert result.returncode == 1
    assert "which is not on main; nothing was built or published" in result.stdout


@pytest.mark.parametrize("tag", ["1.2.3-rc.1", "1.2.3-beta2"])
def test_prerelease_tag_on_a_stable_release_is_refused(tmp_path: Path, tag: str) -> None:
    """An -rc or -beta tag without the prerelease flag would move `latest` and redeploy ECS."""
    repo, on_main, _, _ = _release_repo(tmp_path)
    env = _env(tmp_path, RELEASE_TAG=tag, PRERELEASE="false", GITHUB_SHA=on_main)
    result = _run("check_release_tag.sh", repo, env)
    assert result.returncode == 1
    assert f"Release tag '{tag}' is a prerelease tag" in result.stdout


def test_stable_tag_marked_as_prerelease_is_refused(tmp_path: Path) -> None:
    """A stable tag on a GitHub prerelease is refused: the flag and the tag suffix must agree."""
    repo, on_main, _, _ = _release_repo(tmp_path)
    env = _env(tmp_path, RELEASE_TAG="1.2.3", PRERELEASE="true", GITHUB_SHA=on_main)
    result = _run("check_release_tag.sh", repo, env)
    assert result.returncode == 1
    assert "Release tag '1.2.3' is not a prerelease tag" in result.stdout


def test_prerelease_tag_with_the_prerelease_flag_is_accepted(tmp_path: Path) -> None:
    """An -rc tag on a prerelease, on main, passes the gate."""
    repo, on_main, _, _ = _release_repo(tmp_path)
    env = _env(tmp_path, RELEASE_TAG="1.2.3-rc.1", PRERELEASE="true", GITHUB_SHA=on_main)
    result = _run("check_release_tag.sh", repo, env)
    assert result.returncode == 0, result.stdout + result.stderr


# ------------------------------ extract_release_image.sh


def test_extract_selects_the_one_linux_image_and_ignores_attestations(tmp_path: Path) -> None:
    """The linux image for the architecture is extracted; attestation manifests are ignored."""
    index = _index(
        _image(AMD64, "amd64"),
        _attestation(ATTESTATION, "amd64"),
        _image(ARM64, "arm64"),
    )
    env = _with_index(tmp_path, _env(tmp_path), index)
    env["ARCH"] = "amd64"
    result = _run("extract_release_image.sh", tmp_path, env)
    assert result.returncode == 0, result.stderr
    assert _outputs(env)["digest"] == AMD64
    assert _outputs(env)["input"].endswith("pdp-amd64.docker.tar")
    assert any("--override-arch amd64" in call for call in _skopeo_calls(env))


def test_extract_refuses_an_archive_with_two_images_for_the_platform(tmp_path: Path) -> None:
    """Two images for one platform stop the extract before any copy."""
    index = _index(_image(AMD64, "amd64"), _image(ATTESTATION, "amd64"))
    env = _with_index(tmp_path, _env(tmp_path), index)
    env["ARCH"] = "amd64"
    result = _run("extract_release_image.sh", tmp_path, env)
    assert result.returncode == 1
    assert "found 2" in result.stdout
    assert _copies(env) == []


# ------------------------------ render_release_scan_report.sh


@pytest.fixture
def scan_dir(tmp_path: Path) -> Path:
    """Working directory that exposes the real .github/scripts to the formatter."""
    work = tmp_path / "scan"
    work.mkdir()
    (work / ".github").mkdir()
    (work / ".github" / "scripts").symlink_to(SCRIPTS)
    return work


def test_render_refuses_to_report_a_scan_that_extracted_no_image(
    scan_dir: Path, tmp_path: Path
) -> None:
    """A release with no extracted image is never reported as scanned."""
    env = _env(tmp_path, ARCH="amd64", DIGEST="", RELEASE_TAG="1.2.3")
    result = _run("render_release_scan_report.sh", scan_dir, env)
    assert result.returncode == 1
    assert "nothing was scanned" in result.stdout


def test_render_writes_an_empty_sarif_after_a_scout_pass(scan_dir: Path, tmp_path: Path) -> None:
    """A passing Scout scan with no SARIF is zero findings; an unreadable Trivy report is not."""
    (scan_dir / "trivy.json").write_text("{}", encoding="utf-8")
    env = _env(
        tmp_path,
        ARCH="amd64",
        DIGEST=AMD64,
        RELEASE_TAG="1.2.3",
        SCOUT_OUTCOME="success",
        SCOUT_SARIF=str(scan_dir / "scout.sarif"),
        REPORT_JSON=str(scan_dir / "trivy.json"),
    )
    result = _run("render_release_scan_report.sh", scan_dir, env)
    assert result.returncode == 0, result.stderr
    sarif = json.loads((scan_dir / "scout.sarif").read_text(encoding="utf-8"))
    assert sarif == {"version": "2.1.0", "runs": []}
    assert _outputs(env)["parse_ok"] == "false"
    assert (tmp_path / "step-summary").read_text(encoding="utf-8").strip() != ""


# ------------------------------ fail_on_release_findings.sh


@pytest.mark.parametrize(
    ("extra", "code", "message"),
    [
        pytest.param({}, 1, "no scan report was produced", id="no-report"),
        pytest.param(
            {"PARSE_OK": "false"},
            1,
            "could not be parsed, or shows Trivy read no OS packages",
            id="unparseable",
        ),
        pytest.param(
            {"PARSE_OK": "true", "CRITICAL": "0", "HIGH": "1"},
            1,
            "NOTHING was published",
            id="high-finding",
        ),
        pytest.param(
            {"PARSE_OK": "true", "CRITICAL": "0", "HIGH": "0"},
            0,
            "has no unwaived CRITICAL/HIGH findings",
            id="clean",
        ),
    ],
)
def test_release_findings_gate(
    tmp_path: Path, extra: dict[str, str], code: int, message: str
) -> None:
    """The release gate fails closed on a missing report and on CRITICAL or HIGH findings."""
    env = _env(tmp_path, ARCH="amd64", DIGEST=AMD64, **extra)
    result = _run("fail_on_release_findings.sh", tmp_path, env)
    assert result.returncode == code, result.stdout + result.stderr
    assert message in result.stdout


# ------------------------------ check_publish_tooling.sh


def _sbom(path: Path, text: str | None = None) -> None:
    """Write an SBOM file; by default a minimal CycloneDX document."""
    path.parent.mkdir(parents=True, exist_ok=True)
    document = {"bomFormat": "CycloneDX", "serialNumber": "urn:uuid:x", "specVersion": "1.6"}
    path.write_text(text if text is not None else json.dumps(document), encoding="utf-8")


def _sbom_of_size(size: int) -> str:
    """Return a CycloneDX document of exactly size bytes."""
    base = {"bomFormat": "CycloneDX", "serialNumber": "urn:uuid:x", "specVersion": "1.6"}
    padding = size - len(json.dumps({**base, "pad": ""}))
    return json.dumps({**base, "pad": "a" * padding})


def test_publishing_tooling_passes_with_both_cyclonedx_sboms(tmp_path: Path) -> None:
    """Both per-platform SBOMs present and CycloneDX let the publish proceed."""
    env = _env(tmp_path)
    for arch in ("amd64", "arm64"):
        _sbom(tmp_path / "runner-temp" / "sbom" / f"pdp-sbom-{arch}.cdx.json")
    result = _run("check_publish_tooling.sh", tmp_path, env)
    assert result.returncode == 0, result.stdout + result.stderr


def test_publishing_tooling_refuses_when_skopeo_is_missing(tmp_path: Path) -> None:
    """A runner without a working skopeo refuses before anything is published."""
    env = _env(tmp_path, FAKE_SKOPEO_VERSION_EXIT="127")
    result = _run("check_publish_tooling.sh", tmp_path, env)
    assert result.returncode == 1
    assert "skopeo is not available on this runner" in result.stdout


def test_publishing_tooling_refuses_a_missing_sbom(tmp_path: Path) -> None:
    """A missing per-platform SBOM refuses before anything is published."""
    env = _env(tmp_path)
    _sbom(tmp_path / "runner-temp" / "sbom" / "pdp-sbom-amd64.cdx.json")
    result = _run("check_publish_tooling.sh", tmp_path, env)
    assert result.returncode == 1
    assert "The linux/arm64 SBOM is missing" in result.stdout


def test_publishing_tooling_refuses_a_document_that_is_not_cyclonedx(tmp_path: Path) -> None:
    """An SBOM in another format refuses before anything is published."""
    env = _env(tmp_path)
    _sbom(tmp_path / "runner-temp" / "sbom" / "pdp-sbom-amd64.cdx.json")
    _sbom(
        tmp_path / "runner-temp" / "sbom" / "pdp-sbom-arm64.cdx.json",
        json.dumps({"spdxVersion": "SPDX-2.3"}),
    )
    result = _run("check_publish_tooling.sh", tmp_path, env)
    assert result.returncode == 1
    assert "not a CycloneDX document" in result.stdout


def test_publishing_tooling_accepts_an_sbom_at_the_16_mib_limit(tmp_path: Path) -> None:
    """An SBOM of exactly 16 MiB is within the attest step's limit."""
    env = _env(tmp_path)
    _sbom(
        tmp_path / "runner-temp" / "sbom" / "pdp-sbom-amd64.cdx.json",
        _sbom_of_size(SBOM_LIMIT),
    )
    _sbom(tmp_path / "runner-temp" / "sbom" / "pdp-sbom-arm64.cdx.json")
    result = _run("check_publish_tooling.sh", tmp_path, env)
    assert result.returncode == 0, result.stdout + result.stderr


def test_publishing_tooling_refuses_an_sbom_over_16_mib(tmp_path: Path) -> None:
    """An SBOM one byte over 16 MiB refuses before anything is published."""
    env = _env(tmp_path)
    _sbom(
        tmp_path / "runner-temp" / "sbom" / "pdp-sbom-amd64.cdx.json",
        _sbom_of_size(SBOM_LIMIT + 1),
    )
    _sbom(tmp_path / "runner-temp" / "sbom" / "pdp-sbom-arm64.cdx.json")
    result = _run("check_publish_tooling.sh", tmp_path, env)
    assert result.returncode == 1
    assert "The linux/amd64 SBOM is missing, larger than 16 MiB" in result.stdout


# ------------------------------ publish_to_docker_hub.sh


def _publish_env(tmp_path: Path, *, prerelease: str = "false", **extra: str) -> dict[str, str]:
    """Return the publish environment with a two-platform index in the archive."""
    index = _index(_image(AMD64, "amd64"), _image(ARM64, "arm64"))
    env = _with_index(tmp_path, _env(tmp_path), index)
    env |= {"RELEASE_TAG": "1.2.3", "PRERELEASE": prerelease}
    env.update(extra)
    return env


def _index_digest(tmp_path: Path) -> str:
    """Return the sha256 hex digest of the archive index the fake serves."""
    return hashlib.sha256((tmp_path / "index.json").read_bytes()).hexdigest()


def test_publish_copies_the_tag_and_latest_for_an_official_release(tmp_path: Path) -> None:
    """An official release publishes the tag and moves latest to the same index."""
    env = _publish_env(tmp_path)
    result = _run("publish_to_docker_hub.sh", tmp_path, env)
    assert result.returncode == 0, result.stdout + result.stderr
    copies = _copies(env)
    assert len(copies) == 2
    assert copies[0].endswith("docker://docker.io/permitio/pdp-v2:1.2.3")
    assert copies[1].endswith("docker://docker.io/permitio/pdp-v2:latest")
    assert _outputs(env)["index_digest"] == f"sha256:{_index_digest(tmp_path)}"
    assert _outputs(env)["amd64_digest"] == AMD64
    summary = (tmp_path / "step-summary").read_text(encoding="utf-8")
    assert "`latest` moved to the same index." in summary


def test_publish_gives_a_prerelease_its_own_tag_only(tmp_path: Path) -> None:
    """A pre-release publishes its tag and leaves latest alone."""
    env = _publish_env(tmp_path, prerelease="true")
    result = _run("publish_to_docker_hub.sh", tmp_path, env)
    assert result.returncode == 0, result.stderr
    copies = _copies(env)
    assert len(copies) == 1
    assert copies[0].endswith(":1.2.3")


def test_publish_fails_when_the_registry_serves_a_different_index(tmp_path: Path) -> None:
    """A registry that serves other bytes than the scanned index fails the publish."""
    other = tmp_path / "other.json"
    other.write_text(_index(_image(ARM64, "arm64")), encoding="utf-8")
    env = _publish_env(tmp_path, FAKE_REGISTRY_INDEX=str(other))
    result = _run("publish_to_docker_hub.sh", tmp_path, env)
    assert result.returncode == 1
    assert "resolves to sha256:" in result.stdout
    # An official release: latest stays where it was rather than moving to an unverified index.
    copies = _copies(env)
    assert len(copies) == 1
    assert copies[0].endswith(":1.2.3")


def test_publish_copies_nothing_when_the_archive_lacks_a_digest_for_a_platform(
    tmp_path: Path,
) -> None:
    """An archive missing one platform stops before any copy."""
    env = _publish_env(tmp_path)
    (tmp_path / "index.json").write_text(_index(_image(AMD64, "amd64")), encoding="utf-8")
    result = _run("publish_to_docker_hub.sh", tmp_path, env)
    assert result.returncode == 1
    assert "nothing was published" in result.stdout
    assert _copies(env) == []


def test_publish_copies_nothing_when_the_registry_login_is_empty(tmp_path: Path) -> None:
    """A Docker Hub login skopeo cannot read stops before any copy."""
    env = _publish_env(tmp_path, FAKE_LOGIN_EXIT="1")
    result = _run("publish_to_docker_hub.sh", tmp_path, env)
    assert result.returncode == 1
    assert "produced no credentials skopeo can read" in result.stdout
    assert _copies(env) == []

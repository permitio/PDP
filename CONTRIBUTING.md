# Contributing to the PDP

Thanks for helping. This repository is public: read [SECURITY.md](SECURITY.md) before reporting a
vulnerability (do not open a public issue for one), and follow the
[code of conduct](CODE_OF_CONDUCT.md).

One image ships a Rust API server (`pdp-server/`), a Python service (`horizon/`) and OPA.
[AGENTS.md](AGENTS.md) has the layout, and the rules below in a form agents read.

## Prerequisites

- [uv](https://docs.astral.sh/uv/getting-started/installation/) 0.12.19 or later. uv installs
  Python 3.13, the only Python version the project supports.
- [rustup](https://rustup.rs/). `rust-toolchain.toml` selects the Rust version, with rustfmt and
  clippy, and rustup installs it the first time you run `cargo` here.
- Optional: [Helm](https://helm.sh/docs/intro/install/), for the chart tests in
  `horizon/tests/test_helm_chart.py` (they skip without it), and Docker, to build the image.

## Set up

```bash
git clone https://github.com/permitio/PDP.git
cd PDP
uv sync --locked
uv run --locked prek install
```

`uv sync --locked` installs exactly what `uv.lock` pins, the dev group included, into `.venv`, and
fails when `uv.lock` and `pyproject.toml` disagree. `prek install` adds the git hook that runs the
checks below before each commit.

## Run the tests

```bash
uv run --locked pytest horizon/tests/
cargo test --all --locked
```

- pytest runs in strict mode: a warning fails the test that raised it, and a test that runs longer
  than 60 seconds fails.
- The Rust tests start local mock servers, so they need to bind local ports.
- Two Redis tests in `pdp-server` are ignored by default. CI runs them with `redis-server` on the
  path, as `cargo test --all --locked -- --include-ignored`. CI also fails when fewer Rust tests
  pass than `MIN_RUST_TESTS` in `.github/workflows/tests.yml`; a change that removes tests on
  purpose lowers that number.
- The `pdp-tester` job runs end-to-end cases against the image built on a push to `main` and on a
  release. It writes to a shared staging environment, so it does not run on pull requests, where
  its check reports as skipped.
- Add tests with every change in behavior.

## Lint and type-check

```bash
uv run --locked prek run --all-files
```

This is the `pre-commit` check in CI. It runs file hygiene hooks, shfmt, shellcheck, typos,
actionlint, zizmor, ruff (check and format), rustfmt, cargo check, clippy, the waiver and lock
checks, the ty type check and gitleaks. In CI, actionlint and zizmor run only in the `Workflow
Hardening` check. gitleaks reads only staged changes, so a CI job scans each pull request's commits
as well. You can run the parts on their own:

```bash
uv run --locked ty check
cargo fmt --all -- --check
cargo clippy --all-targets --all-features --locked -- -D warnings
```

The bar is zero warnings from every tool. ruff runs with every rule on, a 100-character line limit
and Google-style docstrings; clippy runs with `pedantic` and denies `unwrap_used`. Fix a violation
instead of silencing it. The ruff per-file ignores and Rust lint exemptions marked PER-20489 are
a burn-down list: remove entries when you can, and never add a rule to one.

## Dependencies

Python dependencies are managed with uv only. They live in `pyproject.toml` and are locked in
`uv.lock`, which the image and CI install as they are. After editing `pyproject.toml`, run
`uv lock` and commit both files; the `uv.lock matches pyproject.toml` hook fails otherwise.

`uv lock` only picks releases that are at least 7 days old (`exclude-newer` in `pyproject.toml`).
Rust dependencies are locked in `Cargo.lock`, and every `cargo` command here that resolves
dependencies (`build`, `test`, `clippy`) passes `--locked`. `cargo fmt` does not.

A few pins are bumped by hand, and each has a comment saying why. Read it before you change one:
`websockets`, the OPAL packages (`opal-common`, `opal-client`) and the two pub/sub packages beside
them, the `aiofiles` override, the Rust toolchain (it moves together with the `Dockerfile`) and the
OPA source commit, which must be the same in `tests.yml` and `release.yml`.

## Waivers

A vulnerability waiver needs a reason and an expiry date. `.trivyignore.yaml` and
`.docker/scout/pdp-v2.vex.json` must waive the same CVEs, and a GHSA waived there must also be in
the `allow-ghsas` of the dependency-review step in `tests.yml`. Rust advisories are waived in
`.cargo/audit.toml` (cargo audit) and `deny.toml` (cargo deny). The `waiver-parity` hook
(`uv run --locked prek run waiver-parity --all-files`) checks the parity and the reason and expiry
of each `.trivyignore.yaml` and `.cargo/audit.toml` entry; cargo deny enforces the expiry of each
advisory waiver in `deny.toml` itself. It cannot expire a yanked-crate waiver (`crate = ...`),
which holds until `Cargo.lock` moves off that version.
[docs/image-vulnerability-management.md](docs/image-vulnerability-management.md) explains how
CVEs are found, triaged and cleared.

## Build and run the image

`make` lists the targets. `VERSION=<tag> make build` builds the image, and
`PDP_VANILLA=true VERSION=<tag> make build` builds it with upstream OPA, without access to Permit's
OPA source; the [README](README.md#building-a-custom-pdp-docker-image) has the details.

`make cargo-run` starts the Rust server alone on port 7766. Outside the image it cannot start
Horizon and OPA, so its `/health` answers 503; for a complete PDP, use the image. Horizon runs on
its own too, and starts OPA itself, so an `opa` binary must be on your `PATH`:

```bash
PDP_API_KEY=<key> uv run --locked uvicorn horizon.main:app --reload --port=7000
```

Set `PDP_CONTROL_PLANE` (for example `https://api.permit.io`) to point it at a control plane.

## Commits and pull requests

- Branch from `main` and open a pull request against it. Do not push to `main`.
- Write the commit subject in the imperative, at most 72 characters, with a type prefix (`fix:`,
  `feat:`, `refactor:`, `test:`, `ci:`, `build:`, `docs:`, `chore:`). Add the ticket ID (for
  example `PER-1234`) when there is one. One logical change per commit.
- Describe in the pull request what the code does now. Use plain, factual language.
- This repository is public. Do not put secrets, internal hostnames, names of private
  repositories or customer names in code, comments, tests, commit messages or pull request text.
  Refer to internal work by its ticket ID.
- Run `uv run --locked prek run --all-files` and the tests for what you changed before you push.
- The `CI` check collects every gate: pre-commit, gitleaks, pytests, Rust CI, cargo audit, cargo
  deny, Python audit, dependency review, the Docker Scout image gate, pdp-tester (on `main` only)
  and, for changes under `charts/pdp`, helm_test. `Workflow Hardening` lints the workflows. All of
  them must pass before a merge. `.github/CODEOWNERS` names the reviewers.
- Workflow files are pinned and linted: actions are pinned to full commit SHAs with a version
  comment, and the job names that are required checks must not change.
- A pull request from a fork has no access to the repository secrets that the image build and
  helm_test read, so those jobs cannot pass on it; a maintainer has to run them from a branch in
  this repository.

## Releases

Maintainers cut releases. Publishing a GitHub release starts `release.yml`, which tests, builds,
scans and publishes `permitio/pdp-v2` to Docker Hub and, for a stable release, redeploys Permit's
PDP fleet. A push to `main` that changes `charts/pdp/Chart.yaml` starts `helm_release.yml`, which
publishes the Helm chart when its `version` is new. After each stable release, bump the chart's
`appVersion` in a pull request, image first and chart second. [docs/releasing.md](docs/releasing.md)
has the steps, the approvals and what to do when a job fails.

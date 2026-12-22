# AGENTS.md

Guidance for coding agents working in this repository, and a quick orientation for people.
`CLAUDE.md` imports this file. [CONTRIBUTING.md](CONTRIBUTING.md) has the same setup and rules
written for contributors.

## What this repository is

The Permit.io Policy Decision Point (PDP), shipped as the Docker image `permitio/pdp-v2`. It syncs
policy and data from Permit's control plane and answers authorization queries locally with OPA. One
container runs three processes:

- `pdp-server`, a Rust (axum) API server. Port 7000 in the image (7766 when run on its own). It
  starts Horizon and restarts it when it exits or fails its health check, through the `watchdog`
  library crate.
- Horizon, a Python (FastAPI) service that hosts the OPAL client and the endpoints not yet in
  Rust. Port 7001. The Rust server proxies to it.
- OPA, started by Horizon through OPAL's inline OPA. Port 8181.

## Layout

| Path | What is there |
| --- | --- |
| `horizon/` | The Python package. `main.py` exposes `horizon.main:app`; `pdp.py` builds the app; one subpackage per area (`enforcer`, `facts`, `startup`, `system`, `proxy`, `local`, `connectivity`) |
| `horizon/tests/` | The pytest suite. It also tests the CI scripts, the workflows and the Helm chart |
| `pdp-server/src/` | Rust: `api/` (authz, authzen, trino, health, `horizon_fallback.rs`), `cache/`, `config/`, `opa_client/` |
| `watchdog/` | Rust library crate |
| `charts/pdp/` | The Helm chart |
| `Dockerfile`, `Makefile`, `build_opal_bundle.sh` | The image build and the local run targets |
| `.github/workflows/` | `tests.yml` (CI, also called by the release), `release.yml`, `helm_release.yml`, `api_reference.yml` (the API reference on `gh-pages`), `workflow-hardening.yml`, the scheduled security scan and the daily sweep of leftover scratch environments (`scratch-env-sweep.yml`) |
| `.github/scripts/` | The scripts the workflows call, tested from `horizon/tests/`. The Slack messages are TypeScript (`slack.ts`, `*-slack.ts`), which Node 24 runs as they are, with their tests and golden previews beside them |
| `docs/` | `releasing.md`, `image-vulnerability-management.md` and the API reference's Redoc page (`api-reference/redoc/index.html`) |
| `test_offline_mode/` | A docker-compose end-to-end test of offline mode |
| `.cursor/rules/` | Cursor rules: `overview.mdc` (architecture), `authzen.mdc` (the AuthZEN spec) and style rules for Python, Horizon and Rust |
| `.trivyignore.yaml`, `.docker/scout/pdp-v2.vex.json`, `.cargo/audit.toml`, `deny.toml` | Vulnerability waivers |
| `package.json`, `pnpm-lock.yaml`, `pnpm-workspace.yaml` | The packages of the Slack scripts' type check. They stay out of `.github/`, where GitHub refuses npm pull requests from Dependabot |

## Commands

Run everything from the repository root.

```bash
# Set up: install the locked dependencies (dev group included) and the git hooks
uv sync --locked
uv run --locked prek install

# Test
uv run --locked pytest horizon/tests/
cargo test --all --locked
pnpm install --frozen-lockfile    # the Slack scripts' type check and tests
pnpm exec tsc -p .github/scripts
node --test .github/scripts/*.test.ts

# Lint and types: every hook, as the `pre-commit` check runs them
uv run --locked prek run --all-files
uv run --locked ty check
cargo clippy --all-targets --all-features --locked -- -D warnings
cargo fmt --all -- --check

# Build and run the image
make                                         # list the targets
VERSION=<tag> make build                     # needs access to Permit's OPA source
PDP_VANILLA=true VERSION=<tag> make build    # upstream OPA, without that access
VERSION=<tag> API_KEY=<key> make run

# Run a part on its own
make cargo-run                               # the Rust server, on port 7766
PDP_API_KEY=<key> uv run --locked uvicorn horizon.main:app --reload --port=7000
```

- ruff is not in the uv environment. It runs as a prek hook: `uv run --locked prek run ruff-check
  --all-files` and `uv run --locked prek run ruff-format --all-files`.
- The Rust tests start local mock servers, so they need permission to bind local ports.
- Two Redis tests in `pdp-server` are `#[ignore]`d. They need `redis-server` on the path and run
  with `cargo test --all --locked -- --include-ignored`, as CI runs them.
- The Helm chart tests in `horizon/tests/test_helm_chart.py` need `helm` on the path and skip
  without it.
- The image build, `pdp-tester`, `pdp-tester-key-modes`, `helm_test` and the scans run only in
  CI. Their Permit keys are two repository secrets of the production Permit organization
  "PDP Repository Tests" ([CONTRIBUTING.md](CONTRIBUTING.md#permit-keys-for-ci)). `pdp-tester`
  and `helm_test` each create a scratch Permit environment with `PDP_TESTER_PROJECT_API_KEY` and
  delete it when they end, and `pdp-tester-key-modes` has the end-to-end tester do the same, once
  with the PDP on a project key and once on an organization key (`PDP_TESTER_ORG_API_KEY`);
  `scratch-env-sweep.yml` lists, and once asked deletes, what a killed run leaves behind
  ([CONTRIBUTING.md](CONTRIBUTING.md#leftover-scratch-environments)).

## Rules

- **uv only.** No pip, poetry or hand-written requirements files. Python 3.13 only
  (`requires-python`, `.python-version` and the image's interpreter agree). The one requirements
  file, `test_offline_mode/requirements.txt`, is generated with hashes by `uv pip compile` from
  `test_offline_mode/requirements.in` for the offline-mode checker image; its header holds the
  command that regenerates it. Change a version in the `.in` file, never in the `.txt`.
- **`uv lock` after editing `pyproject.toml`**, and commit both files. CI and the image install
  `uv.lock` as it is, and the `uv.lock matches pyproject.toml` hook fails on a stale lock.
- **Every cargo command that resolves dependencies takes `--locked`** (`build`, `test`,
  `clippy`; `cargo fmt` has no such flag). Rust is pinned in `rust-toolchain.toml`; the
  `Dockerfile`'s Rust image moves with it.
- **Pins that are bumped by hand**, each with a comment saying why and what to check: `websockets`
  (pdp-tester checks a bump only on `main`: watch that run after the merge), `opal-common` and
  `opal-client` with `fastapi-websocket-pubsub` and `fastapi-websocket-rpc`, the `aiofiles`
  override (the image build fails if the OPAL pin changes without re-checking it), the `fastapi`
  upper bound, the OPA source commit (identical in `tests.yml` and `release.yml`), the commit the
  `pdp-tester` job checks out, and the tool versions (uv, the prek hooks' frozen SHAs). Read the
  comment beside a pin before you change it.
- **Waiver parity.** `.trivyignore.yaml` and `.docker/scout/pdp-v2.vex.json` waive the same CVEs,
  and the GHSA ids allowed in `tests.yml`'s dependency-review step match them. Every waiver,
  including the Rust ones in `.cargo/audit.toml` and `deny.toml`, carries a reason and an
  unexpired date, except a yanked-crate waiver in `deny.toml` (`crate = ...`), which cargo deny
  cannot expire. Change them together; the `waiver-parity` hook checks all but `deny.toml`, whose
  advisory expiry dates cargo deny enforces.
- **Zero warnings.** ruff runs with every rule on, 100 columns, Google docstrings and absolute
  imports only. clippy runs with `pedantic` and denies `unwrap_used`. ty reports every rule as an
  error. Fix a finding rather than ignore it. The ruff per-file ignores and Rust exemptions marked
  PER-20489 are a burn-down list: never add a rule to one.
- **Workflows** pin every action to a full commit SHA with a `# vX.Y.Z` comment, check out with
  `persist-credentials: false`, grant the least permissions, and set `timeout-minutes` and strict
  bash. Longer logic goes to `.github/scripts/` with a test, as the existing steps do. A new
  workflow, trigger, write permission or required check must be reflected in
  `horizon/tests/test_workflows.py`. Never rename a job that is a required check (`Rust CI`,
  `helm_test`, `pdp-tester`, `pytests`, `pre-commit`, `Workflow Hardening`, `cargo audit`, `CI`).
- **Tests** go in `horizon/tests/` (Python, strict pytest: warnings are errors and a test over 60
  seconds fails) or with the Rust code (`#[cfg(test)]` modules, `watchdog/tests/`). A Slack
  script's tests are the `*.test.ts` beside it. Test behavior, and cover the error paths.
- **Slack** posts go through `.github/scripts/slack.ts` and a `<message>-slack.ts` script, from a
  notify job (`notify` or `notify-*`) whose `if:` and steps all start with `always()` and whose
  last step is the "Post that the run failed" fallback (`horizon/tests/test_slack_workflows.py`
  checks them). The security message, and where the secret scan's verified secrets are, post to
  `PERMITIO_SECURITY_ALERTS_SLACK_WEBHOOK_URL`; everything else (the release, the gate alerts on
  `main` and the scratch environment sweep) to `PERMITIO_RND_SLACK_WEBHOOK_URL`.
  Both are organization secrets. After changing a message, run
  `node .github/scripts/slack-previews.ts` and review the diff of its golden files.
- **This repository is public.** Never commit a secret, an internal hostname, the name of a
  private repository or a customer name, and keep them out of commit messages and pull request
  text. Refer to internal work by ticket ID (`PER-1234`).
- **Git.** Branch from `main`, open a pull request, do not push to `main`. Commit subjects are
  imperative, at most 72 characters, with a type prefix (`fix:`, `feat:`, `ci:`, `test:`).
- **Releases** are cut by maintainers from [docs/releasing.md](docs/releasing.md). Do not change
  `release.yml`, `helm_release.yml` or the chart's `version` or `appVersion` without reading it.

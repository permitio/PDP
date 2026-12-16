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
  release, in a scratch Permit environment of its own (see
  [Leftover scratch environments](#leftover-scratch-environments)). It does not run on pull
  requests until it has a record of passing runs on those environments (PER-20486); there its
  check reports as skipped.
- The PDP is tested on each of the three kinds of key it accepts. `pdp-tester` runs it on an
  environment key. `pdp-tester-key-modes` runs the same cases with the PDP on a project key
  (`PDP_PROJECT_API_KEY` and `PDP_ACTIVE_ENV`) and on an organization key (`PDP_ORG_API_KEY`,
  `PDP_ACTIVE_PROJECT` and `PDP_ACTIVE_ENV`), one matrix leg each, so the PDP derives the
  environment's key itself. It runs where `pdp-tester` runs. The project-key leg uses
  `PDP_TESTER_PROJECT_API_KEY`; the organization-key leg also needs `PDP_TESTER_ORG_API_KEY`
  (see [Permit keys for CI](#permit-keys-for-ci)), and fails naming it when it is missing.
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
- A pull request from a fork has no access to the secrets that the image build and helm_test
  read, so those jobs cannot pass on it; a maintainer has to run them from a branch in this
  repository.

## Permit keys for CI

Every Permit environment CI creates, and every key it runs the PDP on, belongs to the Permit
organization **PDP Repository Tests**, in production (`https://api.permit.io`). The organization
is for this repository's tests alone. CI reads two Permit API keys of it, both repository
secrets:

| Secret | Kind of key | Access | What uses it |
|---|---|---|---|
| `PDP_TESTER_PROJECT_API_KEY` | Project-level, of a project in the organization: the CI project | WRITE | `pdp-tester`, `helm_test` and both legs of `pdp-tester-key-modes` create their scratch environment with it, read that environment's API key and delete it. The project-key leg of `pdp-tester-key-modes` runs the PDP on it. `scratch-env-sweep.yml` lists and deletes leftovers with it. |
| `PDP_TESTER_ORG_API_KEY` | Organization-level, of the same organization | WRITE | The organization-key leg of `pdp-tester-key-modes` runs the PDP on it. |

- **No environment key is stored.** `pdp-tester` and `helm_test` run the PDP on the key of the
  environment they created, which they read with the project key and which goes when the
  environment is deleted.
- **WRITE, not READ.** Creating and deleting an environment and reading its API key each need
  WRITE on the project. The PDP on an organization key reads the environment's API key itself
  (`GET /v2/api-key/{project}/{environment}`), which the API serves only to a WRITE or ADMIN
  key.
- **One organization.** The end-to-end tester refuses an organization key of any organization
  but the project key's, and fails the organization-key leg before it creates anything.
- **No ids in the repository.** The CI project is whichever project `PDP_TESTER_PROJECT_API_KEY`
  belongs to: no file names it or the organization by id. The jobs ask the API for the key's
  scope (`GET /v2/api-key/scope`), fail on any key but a project's, and mask the project's and
  the organization's ids in their public logs.

To set or rotate a key, create it in the organization's settings in the Permit app, then store
it; `gh` prompts for the value, so it stays out of the shell history:

```bash
gh secret set PDP_TESTER_PROJECT_API_KEY -R permitio/PDP
gh secret set PDP_TESTER_ORG_API_KEY -R permitio/PDP
```

A job that needs a key that is not set fails naming the secret. Pull requests from forks get
neither key, and neither do Dependabot's (see below).

## Leftover scratch environments

The `pdp-tester` and `helm_test` jobs of `tests.yml` each run against a Permit environment of
their own. Each creates a scratch environment in the CI project
([Permit keys for CI](#permit-keys-for-ci)), with the key
`pdp-ci-<run id>-<run attempt>-tester` or `pdp-ci-<run id>-<run attempt>-helm`, runs the PDP on
that environment's API key, and deletes the environment in its last step.
`.github/scripts/scratch_envs.py project` finds the CI project from the key's scope and masks its
ids in the job's log. Every key CI makes starts with `pdp-ci-` (`SCRATCH_ENV_PREFIX` in
`tests.yml`), and the sweep below touches no other key, so an environment made in the project by
hand stays. A run GitHub starts for Dependabot gets no Actions secrets, so on Dependabot's pull
requests `helm_test` makes no environment and installs the chart with its placeholder key.

`pdp-tester-key-modes` does not make its environments itself: the end-to-end tester can set the
PDP up on a project or organization key only on an environment it creates (its `TEMP_ENV`). Each
leg's tester creates `pdp-ci-<run id>-<run attempt>-project-<8 characters>` or `...-org-...` with
the same project key, and deletes it when its run ends. The leg's last step then runs the
tester's own sweep for that leg's run id (`python -m pdp_tester.sweep_temp_envs`), which deletes
what a killed run left, and the daily sweep below matches these keys too.

The last step of each job runs whatever happened before it, and
`.github/scripts/scratch_envs.py delete` deletes the environment by its id, or by its key when
there is no id or the id finds none. It sends a request again when it gets no answer, or 408,
429, 500, 502, 503 or 504, waiting at least what `Retry-After` asks, for up to three minutes. It reports the
environment deleted only once a GET by its id and one by its key both answer 404, and deletes it
again while either still finds it. When it cannot, the step logs a `Scratch env leaked` warning
that says what the API answered, adds it to the job summary, and fails; the job goes on, since a
leak says nothing about the PDP. The script gets the key in its environment, never on its
command line, and runs as `python3 -I`.

A run killed before its last step, a lost runner, or a delete that fails still leaves an
environment behind, with its API keys. `.github/workflows/scratch-env-sweep.yml` runs every day
at 04:47 UTC. It lists the CI project's environments whose key is `pdp-ci-<run id>-` followed by
lowercase letters, digits and dashes, and that are older than 6 hours, and touches no other
environment. 6 hours is past the end of any run that could still use one: the jobs that create
them stop after 30 minutes, and GitHub stops any job on its hosted runners after 6 hours. The
script refuses an age under 1 hour.

The sweep deletes nothing until asked. To delete:

- **once**: Actions, `Scratch Environment Sweep`, Run workflow, with `delete` ticked, or
  `gh workflow run scratch-env-sweep.yml -R permitio/PDP -f delete=true`. Unticked, the run only
  lists.
- **on every scheduled run**: a maintainer sets the repository variable `SCRATCH_ENV_SWEEP` to
  `delete`, once a run that only lists shows in its job summary nothing but this repository's
  environments:

  ```bash
  gh variable set SCRATCH_ENV_SWEEP --body delete -R permitio/PDP
  ```

  `gh variable delete SCRATCH_ENV_SWEEP -R permitio/PDP`, or any other value, sends the
  scheduled runs back to listing only.

Each run's job summary lists the leftovers it found, with their id, creation time and age, and
what became of each, and counts the younger CI environments it kept. The sweep exits 1 when a
leftover it tried to delete still exists, and 2 when it did not run: the listing failed, or
`PDP_TESTER_PROJECT_API_KEY` is not set or is not a project's key. The `Notify Slack` job
posts to the R&D channel (`PERMITIO_RND_SLACK_WEBHOOK_URL`) on a scheduled run that found a
leftover or did not pass, a cancelled one included, and on every manual run.
`.github/scripts/scratch-env-sweep-slack.ts` words the message, and says which of these
happened:

- **found, none deleted**, a notice (`:information_source:`): the run only listed them. The key
  of each names the run that left it (`pdp-ci-<run id>-<run attempt>-tester` or `-helm`), and
  that run's delete step says why. Then delete them with a manual run with `delete` ticked.
- **deleted** (`:wastebasket:`): the run deleted them. Look at the runs that left them, as
  above.
- **could not all be deleted**, an alert (`:rotating_light:`) with the counts found, deleted and
  still there: the job summary says what the API answered for each one still there. Run the
  workflow again, or delete them by hand in the CI project.
- **did not complete**, an alert: the sweep job failed or was cancelled before the sweep wrote
  its counts, or the sweep could not run. There is no result, which is not a clean one. Read the
  log and run the workflow again.
- **no leftover** (`:white_check_mark:`): only a manual run posts it.

A post Slack refuses, or a missing secret on `permitio/PDP`, fails `Notify Slack`, and its last
step then posts that the run failed, with the run's link, using nothing from the checkout.

## Releases

Maintainers cut releases. Publishing a GitHub release starts `release.yml`, which tests, builds,
scans and publishes `permitio/pdp-v2` to Docker Hub and, for a stable release, redeploys Permit's
PDP fleet. A push to `main` that changes `charts/pdp/Chart.yaml` starts `helm_release.yml`, which
publishes the Helm chart when its `version` is new. After each stable release, bump the chart's
`appVersion` in a pull request, image first and chart second. [docs/releasing.md](docs/releasing.md)
has the steps, the approvals and what to do when a job fails. A published release also starts
`api_reference.yml`, which publishes the release's `openapi.json` and a Redoc page to `gh-pages`.

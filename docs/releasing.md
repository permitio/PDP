# Releasing the PDP

A release publishes the `permitio/pdp-v2` image to Docker Hub and, for a stable release, redeploys
the PDP fleet that Permit runs. The Helm chart in `charts/pdp` is released separately, after the
image, from a version bump in `charts/pdp/Chart.yaml`. Only maintainers cut releases.

This guide matches `.github/workflows/release.yml`, `.github/workflows/helm_release.yml` and
`.github/workflows/api_reference.yml`. When any of them changes, change this guide in the same
pull request.

## The release in one picture

Publishing a GitHub release starts the workflow `Build and Push PDP Docker Image`
(`release.yml`). Each box is one job, and a job starts only when the one before it passed.

```mermaid
flowchart LR
  A[GitHub release published] --> B[check-release]
  B --> C[pdp-tests]
  C --> D[build-pdp-release]
  D --> E[scan-pdp-release]
  E --> F["publish-pdp-release<br/>(approval: dockerhub-release)"]
  F --> G[verify-pdp-release]
  G --> H["update-pdp-api-ecs-service<br/>(stable releases only)"]
```

## Before you release

1. Pick the version. Use `X.Y.Z` for a stable release and `X.Y.Z-rcN` for a release candidate,
   with no `v` prefix: recent releases have no prefix, and the chart's `appVersion` names the image
   tag. The workflow also accepts a `v` prefix and `-betaN`, and rejects anything that is not
   `X.Y.Z` plus an optional `-rcN`, `-rc.N`, `-betaN` or `-beta.N`.
2. Pick the commit. It must be on `main`: `check-release` fails a tag whose commit is not an
   ancestor of `main`. The release runs the whole `tests.yml` suite again on that commit, so a
   commit that is red on `main` cannot be released.
3. To promote a release candidate, release the stable version from `main`. Promotion builds the
   image again from that commit and scans it again; it does not re-tag the release candidate.

## Cut the release

1. On the repository's Releases page choose **Draft a new release**. Create the new tag on
   publish, set the target to `main` (or to the chosen commit on `main`), and generate the notes.
2. For a release candidate or a beta, tick **Set as a pre-release**. The checkbox decides whether
   `latest` moves and the fleet is redeployed, so `check-release` fails a `-rc` or `-beta` tag
   published without it, and a stable tag published with it. Nothing is built before that failure.
3. Publish. From a terminal, the same is
   `gh release create <tag> --target main --generate-notes` (add `--prerelease` for a release
   candidate).
4. Open the workflow run under Actions. The build job is slow (36 minutes for 0.9.16) because the
   arm64 image builds under emulation, and it is limited to 90 minutes.
5. When `publish-pdp-release` waits, open **Review deployments**, select `dockerhub-release` and
   approve. The approver must be on the R&D team. Whoever cut the release may approve it: the
   approval comes after the build and the scan, so it is a check on an image that has already
   passed.
6. When the run is green, confirm the tag on Docker Hub and the release announcement in Slack;
   for a stable release, also the notice that the production redeploy passed.
7. For a stable release, bump the chart (below).

## What each job does

| Job | What it does |
| --- | --- |
| `check-release` | Fails unless the tag is semver, its commit is on `main`, and the pre-release flag matches the tag: a `-rc` or `-beta` tag must be a pre-release and any other tag must not be. Nothing else runs before it. |
| `pdp-tests` | Runs `tests.yml` on the release commit: pre-commit, gitleaks, pytests, Rust CI, cargo audit and deny, Python audit, the Docker Scout gate, pdp-tester. |
| `build-pdp-release` | Builds one multi-platform (`linux/amd64`, `linux/arm64`) OCI archive and uploads it as a run artifact. It has no registry credential, reads no build cache and pins layer timestamps to the commit time. The version the PDP reports is the tag up to its first `-` (`0.9.18-rc1` reports `0.9.18`). |
| `scan-pdp-release` | Scans each platform of that exact archive with Trivy and Docker Scout, uses the waivers in `.trivyignore.yaml` and `.docker/scout/pdp-v2.vex.json`, generates a CycloneDX SBOM per platform and checks the image's files against an allow-list. An unwaived CRITICAL or HIGH finding fails the job and nothing is published. |
| `publish-pdp-release` | Runs in the `dockerhub-release` environment. Logs in to Docker Hub through OIDC with a 10-minute token, copies the scanned archive byte for byte to `permitio/pdp-v2:<tag>` (and to `latest` for a stable release), checks that the registry serves the index that was scanned, then writes a build provenance attestation for the index and an SBOM attestation for each platform. |
| `verify-pdp-release` | Runs `gh attestation verify` on what was published: the provenance of the index and the SBOM of each platform, against this workflow file, this commit and a GitHub-hosted runner. |
| `update-pdp-api-ecs-service` | Stable releases only. Runs in the `production` environment, assumes the AWS role from the `PDP_CICD_AWS_ROLE` secret through OIDC and forces a new deployment of the PDP fleet's ECS service. |
| `notify` | Once every job above but the redeploy has ended, posts the release's outcome to R&D (`PERMITIO_RND_SLACK_WEBHOOK_URL`, `.github/scripts/release-slack.ts`): the tag, the Docker Hub link, the image index digest and whether `latest` moved, with a reminder to bump the chart's `appVersion` for a stable release; or that the release failed, what the first job that stopped means, and how each job ended. When that message cannot be posted, its last step posts that the run failed. |
| `notify-deploy` | Stable releases only, once `update-pdp-api-ecs-service` has ended. Posts the redeploy's outcome to R&D (`PERMITIO_RND_SLACK_WEBHOOK_URL`, `.github/scripts/deploy-slack.ts`): that the redeploy of `permitio/pdp-v2:<tag>` passed, or that it failed or was cancelled or timed out, with the run's link. When that message cannot be posted, its last step posts that the run failed and how the redeploy ended. |

A pre-release publishes `permitio/pdp-v2:<tag>` only: it does not move `latest` and does not
redeploy anything.

A pull request from a branch in this repository that changes `release.yml` or the `Dockerfile`
runs `build-pdp-release` and `scan-pdp-release` without pushing, so a change to the release path
is exercised before a release.

## After a stable release: bump the chart

Do the image first, then the chart. `helm_release.yml` refuses to publish a chart whose
`appVersion` image is not on Docker Hub.

1. Wait for the release run to finish and confirm `permitio/pdp-v2:<tag>` is on Docker Hub.
2. In a pull request change `charts/pdp/Chart.yaml`: set `appVersion` to the released version
   (for example `"0.9.18"`) and raise `version`, the chart's own version. A new chart version is
   what makes a chart release. Nothing else in the chart needs to change: with an empty
   `pdp.image.tag` the chart deploys `permitio/pdp-v2:<appVersion>`.
3. Merge it. A push to `main` that changes `charts/pdp/Chart.yaml` starts `Helm Release Workflow`:
   the `helm-release` job runs in the `helm-release` environment, which needs an approval from the
   R&D team on `main`. It checks that `permitio/pdp-v2:<appVersion>` exists on Docker Hub, then
   chart-releaser packages the chart, creates the GitHub release `pdp-<version>` and updates the
   chart index on `gh-pages`.

A chart-only change, with no new PDP release, takes the same path: raise `version` and leave
`appVersion` alone. A change to `Chart.yaml` that does not raise `version` releases nothing, because
chart-releaser skips versions that already exist.

## The API reference

Publishing a release also starts `Publish API Reference` (`api_reference.yml`), beside
`release.yml` and without waiting for it. It needs no approval.

- `build` runs the same gate as `check-release` (`check_release_tag.sh`), then builds the PDP's
  FastAPI app from the release commit with that commit's `uv.lock`, and writes `openapi.json` in
  the form a running PDP serves. It has a read-only token.
- `publish`, the only job with a write token, runs none of the release's code. It copies the spec
  and the Redoc page (`docs/api-reference/redoc/index.html`) to `gh-pages` under
  `api/v<version>/`, and for a stable release also to the root `openapi.json` and `redoc/`. It
  fails if anything else on the branch changed, so the Helm chart repo there (`index.yaml`,
  `README.md`, and a `CNAME` file if Pages has a custom domain) is never touched. When
  chart-releaser pushed to `gh-pages` in the meantime, it rebases over that push and tries again.

A failure here does not affect the image. To re-publish or backfill a release, run the workflow
from `main` with the tag, and tick `update-latest` to also replace the root copy. A run from
another branch builds the spec and skips `publish`.

## When a job fails

Nothing reaches Docker Hub before `publish-pdp-release`. Do not reuse a tag after a failed release:
fix the cause on `main` and cut the next version.

| Failed job | What it means | What to do |
| --- | --- | --- |
| `check-release` | The tag is not semver, its commit is not on `main`, or the pre-release flag disagrees with the tag. | Cut the release again from `main` with a valid tag and a matching pre-release flag. |
| `pdp-tests` | The release commit fails a CI gate. | Fix it on `main`. |
| `build-pdp-release` | The image did not build. | Read the build log, fix on `main`. |
| `scan-pdp-release` | An unwaived CRITICAL or HIGH finding on one platform, or a scanner did not finish. | Download the `trivy-release-<tag>-<arch>` artifact and follow [image-vulnerability-management.md](image-vulnerability-management.md). |
| `publish-pdp-release` | The push failed, usually the Docker Hub OIDC exchange. | In Docker Home, the OIDC connection's **Failures** list shows the subject it received. Check the tag on Docker Hub, then re-run the failed job. |
| `verify-pdp-release` | The image is public but its attestations did not verify. The fleet was not redeployed. | Open the run to see which check failed. Re-run the job once the cause is fixed. |
| `update-pdp-api-ecs-service` | The image is published and verified, but the redeploy failed. | Read the step that failed and re-run the job. |

`publish-pdp-release` reads the scanned image archive and the SBOMs from the run's artifacts, which
are kept for one day. Within that day, re-running only the failed jobs works; after it, re-run all
jobs, which builds and scans the image again.

## Verify a published image

Images published by `release.yml` carry a build provenance attestation and one CycloneDX SBOM
attestation per platform. Images published before the attestation steps were added carry none.
Verify with the GitHub CLI, signed in to GitHub (`gh auth login`, which the CLI uses to fetch the
attestations) and to Docker Hub (`docker login`, which it uses to read the image):

```bash
gh attestation verify oci://index.docker.io/permitio/pdp-v2:<tag> \
  --repo permitio/PDP \
  --signer-workflow permitio/PDP/.github/workflows/release.yml
```

An SBOM is attested against a platform's own digest, which `docker buildx imagetools inspect
permitio/pdp-v2:<tag>` lists:

```bash
gh attestation verify oci://index.docker.io/permitio/pdp-v2@sha256:<platform digest> \
  --repo permitio/PDP \
  --predicate-type https://cyclonedx.org/bom \
  --signer-workflow permitio/PDP/.github/workflows/release.yml
```

## Settings the release relies on

The release expects its environments to be configured as below. They live in the repository
settings, and the OIDC grants in Docker Hub and AWS, not in the files, so a pull request cannot
change them and CI does not check them.

| Environment | Used by | Rules |
| --- | --- | --- |
| `dockerhub-release` | `publish-pdp-release` | Release tags only, approval by the R&D team, no admin bypass. Docker Hub grants the image push to this environment's OIDC subject and to nothing else. |
| `production` | `update-pdp-api-ecs-service` | Release tags only, no reviewers. The job reads the `PDP_CICD_AWS_ROLE` secret, and the AWS role trusts this environment's OIDC subject. |
| `helm-release` | `helm-release` in `helm_release.yml` | `main` only, approval by the R&D team, no admin bypass. |
| `github-pages` | GitHub's own Pages build, started by each push to `gh-pages` | Pages deploys from the `gh-pages` branch; the environment allows that branch only. Serves the Helm chart repo and the API reference. |

The names of the other secrets and variables a release reads (the OPA source access, the Docker Hub
OIDC connection) are in `release.yml` and `tests.yml`. The release tests' `pdp-tester` and
`pdp-tester-key-modes` jobs create and delete scratch Permit environments with the repository
secret `PDP_TESTER_PROJECT_API_KEY`, and the organization-key leg of `pdp-tester-key-modes`
also reads the repository secret `PDP_TESTER_ORG_API_KEY`: both are keys of the Permit
organization "PDP Repository Tests" (CONTRIBUTING.md, "Permit keys for CI"). Both Slack
messages post to the R&D channel's webhook, the organization secret
`PERMITIO_RND_SLACK_WEBHOOK_URL`, which this repository must be able to read.

![PDP.png](imgs/PDP.png)
# Permit.io PDP
The PDP (Policy decision point) syncs with the authorization service and maintains up-to-date policy cache for open policy agent.

## Running a PDP
PDPs are connected to your [Permit.io account](https://docs.permit.io/quickstart) using an API Key.
Check out the [Permit.io documentation](https://docs.permit.io/manage-your-account/projects-and-env#fetching-and-rotating-the-api-key) to learn how to get an Environment API Key.

You can run a PDP in a docker container by running the following command:
```bash
docker run -it -p 7766:7000 -e PDP_API_KEY=<YOUR_API_KEY> -e PDP_DEBUG=True permitio/pdp-v2:latest
```

The image runs as the user `permit` (UID 1000, GID 1001). It also runs under any other user ID in
group 0, which is what OpenShift assigns to a pod.

### Offline mode
With `PDP_ENABLE_OFFLINE_MODE=true` the PDP keeps a backup of its configuration, policy and data, and
starts from it when it cannot reach the control plane. Keep the backup directory on a volume, or it
is gone with the container:
```bash
docker run -it -p 7766:7000 -e PDP_API_KEY=<YOUR_API_KEY> -e PDP_ENABLE_OFFLINE_MODE=true \
  -v pdp-backup:/app/backup permitio/pdp-v2:latest
```
Mount the directory, not a single file in it: each new backup replaces the file.

What the PDP does at startup depends on the control plane's answer to its request for the
configuration:

| Answer | Offline mode on | Offline mode off |
| --- | --- | --- |
| A complete configuration | Uses it and backs it up | Uses it |
| 401 | Does not start: the API key is not valid. The backup is kept | Does not start |
| Any other status, an incomplete configuration, or no answer | Retries, then starts from the backup. Does not start without a usable one | Does not start, and keeps trying |

- With a usable backup the PDP waits up to 15 seconds for the control plane, and then starts from it.
  It keeps that configuration until its next restart, also once the control plane is back. Its policy
  and data update as soon as it can connect.
- The backup needs an environment's API key, the one it was written with. With a project or
  organization key, every start asks the control plane for the environment's key.
- The policy backup belongs to one environment. A PDP of another one logs that and starts as it does
  without a backup. Give each environment its own volume.
- If you upgrade the PDP and change its environment at the same time, start with an empty volume.
- A damaged backup is logged and counts as missing, and so does one whose import was cut short three
  times in a row. An empty policy or empty data never replaces a backup that has some.
- A data source that adds to the root path is written after the root path, which replaces its data.
  Until its data comes again, the PDP keeps the last backup, for 15 minutes at most. After that, or
  without a backup to keep, it writes one without that data and logs the missing path.
- When OPA restarts, `/healthy` and `/ready` fail until OPA has the backup, or the whole policy and
  data from the control plane. With Docker, also pass
  `-e PDP_HORIZON_HEALTH_CHECK_FAILURE_THRESHOLD=36`: it gives OPA 3 minutes to load them before the
  PDP restarts its policy process, instead of one. The Helm chart does this by itself. A load that
  takes more than 3 minutes needs a higher value. While the PDP can reach the control plane, a
  policy update, or data that it fetched, waits 60 seconds at most for the backup. The PDP then
  stops loading the backup and gets the policy and data from the control plane.
- In the Helm chart, set `offlineMode.enabled`, and `offlineMode.persistence.enabled` to keep the
  backup when a pod is replaced. The claim stays when you uninstall the release. A release with
  another name must name it in `offlineMode.persistence.existingClaim`.
  [values.yaml](charts/pdp/values.yaml) describes the options.

### Deploying PDP to Production
You can deploy the PDP to production in multiple designs. See the [Permit.io documentation](https://docs.permit.io/concepts/pdp/overview) for more information.

## API reference
The PDP's OpenAPI spec and a Redoc page are published as static files on this repository's
GitHub Pages site (the `gh-pages` branch, which also holds the Helm chart repo):

| Path | Content |
|------|---------|
| `/openapi.json`, `/redoc/` | the latest stable release |
| `/api/v<version>/openapi.json`, `/api/v<version>/redoc/` | one release, e.g. `/api/v0.9.17/redoc/` |

`.github/workflows/api_reference.yml` publishes them for every published release; a pre-release
gets only its versioned copy. To re-publish or backfill a release, run the workflow from `main`
with its tag, and `update-latest` checked if it should also replace the root copy.

The spec is generated without running a PDP: `.github/scripts/generate_openapi.py` builds the
FastAPI app and writes `app.openapi()` in the form a running PDP serves at `/openapi.json`.
To generate it locally:
```bash
uv run --locked python .github/scripts/generate_openapi.py --output openapi.json
```
The Redoc page is `docs/api-reference/redoc/index.html`.

## Contributing
[CONTRIBUTING.md](CONTRIBUTING.md) covers setup, tests, lint, dependencies, running the parts
locally, commit and pull request rules, and the release process.

## Building a Custom PDP Docker image
Run `make` to list every target and the variables they read.

The build compiles Permit's OPA build from the private `permitio/permit-opa` repository, which
`build_opal_bundle.sh` clones over SSH into `../permit-opa`.

For ARM architecture:
```
VERSION=<TAG> make build-arm64
```
For AMD64 architecture:
```
VERSION=<TAG> make build-amd64
```

### Building without access to the OPA build repository
`PDP_VANILLA=true` builds the image with upstream OPA instead (`OPA_BUILD=vanilla`), for
development without access to that repository. It works with every build target:
```
PDP_VANILLA=true VERSION=<TAG> make build
```
Permit-generated policies call builtins that exist only in Permit's OPA build, so an image built
this way cannot evaluate them. To evaluate Permit policies, use the published `permitio/pdp-v2`
image.

### Running the image in development mode
```
VERSION=<TAG> API_KEY=<PDP_API_KEY> make run
```

## More documentation
- [CONTRIBUTING.md](CONTRIBUTING.md): setup, tests, lint, pull requests and releases
- [docs/releasing.md](docs/releasing.md): cutting a release, the approvals it needs, verifying the
  published image's attestations, and releasing the Helm chart
- [docs/image-vulnerability-management.md](docs/image-vulnerability-management.md): how CVEs in the
  image are found, triaged and cleared
- [SECURITY.md](SECURITY.md): reporting a vulnerability
- [AGENTS.md](AGENTS.md): the repository layout, commands and rules for coding agents

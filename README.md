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

"""Write the PDP's OpenAPI spec to a file, without running a PDP.

The spec a running PDP serves at /openapi.json is horizon's FastAPI schema: pdp-server
(pdp-server/src/openapi.rs) fetches it from horizon and re-serializes it with serde_json, which
sorts every object's keys and writes compact JSON. This script builds the same FastAPI app the
way horizon/tests/test_route_auth_audit.py does (PermitPDP's route setup on a bare OpalClient,
with no control plane, OPA or network) and writes app.openapi() in that same form, so the file
is byte-identical to what a PDP of the same commit serves.

Usage, from the repository root:
    uv run --frozen python .github/scripts/generate_openapi.py --output openapi.json

--repo-root points it at another checkout (an older release tag), run in that checkout's own
environment: `uv run --frozen --project <checkout> python <this script> --repo-root <checkout> ...`.
"""

import argparse
import json
import sys
from pathlib import Path

DEFAULT_REPO_ROOT = Path(__file__).resolve().parents[2]


def build_openapi(repo_root: Path) -> dict:
    """Build the PDP app from the horizon package under repo_root and return its OpenAPI schema."""
    if not (repo_root / "horizon" / "pdp.py").is_file():
        raise FileNotFoundError(f"{repo_root} has no horizon/pdp.py; pass the PDP checkout as --repo-root")
    # horizon is not an installed package (pyproject.toml: package = false); the image runs it
    # from /app and the tests from the repo root, so put the root on the path the same way.
    sys.path.insert(0, str(repo_root))
    from opal_client.client import OpalClient  # noqa: PLC0415 - needs the path set above

    from horizon.pdp import PermitPDP  # noqa: PLC0415

    class SpecOnlyPDP(PermitPDP):
        """PermitPDP's app and routes, without the remote config fetch or OPAL startup."""

        def __init__(self):
            self._setup_temp_logger()
            self._opal = OpalClient()
            app = self._opal.app
            self._override_app_metadata(app)
            self._configure_api_routes(app)
            self._app = app

    return SpecOnlyPDP().app.openapi()


def serialize(spec: dict) -> str:
    """Serialize the way pdp-server's serde_json does: sorted keys, compact, raw UTF-8."""
    return json.dumps(spec, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--output", type=Path, required=True, help="where to write the spec")
    parser.add_argument(
        "--repo-root",
        type=Path,
        default=DEFAULT_REPO_ROOT,
        help="the PDP checkout to build the app from (default: the one holding this script)",
    )
    args = parser.parse_args()

    spec = build_openapi(args.repo_root.resolve())
    if not spec.get("paths"):
        print(f"::error::The generated OpenAPI spec has no paths; refusing to write {args.output}.")
        return 1
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(serialize(spec), encoding="utf-8")
    print(f"Wrote {args.output}: OpenAPI {spec.get('openapi')}, {len(spec['paths'])} paths.")
    return 0


if __name__ == "__main__":
    sys.exit(main())

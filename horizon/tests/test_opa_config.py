"""What the PDP hands OPA: the OPA config file, and the inline OPA config OPAL starts OPA with.

OPA reads decision log and plugin settings only from its config file. The file used to be written
only with decision logs on, so a PDP with them off never loaded its plugins (permit_graph among
them) and its ReBAC user permissions came back empty.

OPA 1.23.3 and later refuse Policy API access to package `system` and below. The file allows
`system.log`, where the operator's policy may mask decision logs, and with OPAL's healthcheck policy
on its package, and no other.
"""

import importlib.util
import itertools
import re
from collections.abc import Iterator
from pathlib import Path
from types import SimpleNamespace
from typing import Any, NamedTuple

import pytest
import yaml
from loguru import logger
from opal_client.config import EngineLogFormat, opal_client_config
from opal_client.engine.options import OpaServerOptions

from horizon.config import sidecar_config
from horizon.enforcer.opa import config_maker
from horizon.enforcer.opa.config_maker import (
    OPAL_HEALTHCHECK_POLICY_PACKAGE,
    get_opa_config_file_path,
)
from horizon.pdp import PermitPDP

API_KEY = "test-pdp-api-key"
BACKEND_TIER = "https://logs.example.test"
EVERY_INTERFACE = "0.0.0.0:8181"
PLUGINS: dict[str, dict[str, int | bool | str]] = {
    "permit_graph": {},
    "envoy_ext_authz_grpc": {"addr": ":9191", "path": "permit/root"},
}


class OpaSettings(NamedTuple):
    decision_logs: bool
    plugins: dict[str, dict[str, int | bool | str]]
    bearer_required: bool
    console: bool = False
    opal_healthcheck: bool = False

    @property
    def id(self) -> str:
        return "-".join(
            [
                "decision-logs" if self.decision_logs else "no-decision-logs",
                "plugins" if self.plugins else "no-plugins",
                "bearer-required" if self.bearer_required else "bearer-optional",
                "console" if self.console else "no-console",
                "opal-healthcheck" if self.opal_healthcheck else "no-opal-healthcheck",
            ]
        )


ALL_SETTINGS = [
    OpaSettings(*combination)
    for combination in itertools.product(
        [True, False], [PLUGINS, {}], [True, False], [True, False], [True, False]
    )
]


@pytest.fixture
def opa_files(monkeypatch, tmp_path) -> SimpleNamespace:
    """Write the OPA files under tmp_path, and answer the API key lookup without a control plane."""
    files = SimpleNamespace(
        config=tmp_path / "opa" / "config.yaml", authz=tmp_path / "opa" / "basic-authz.rego"
    )
    monkeypatch.setattr(sidecar_config, "OPA_CONFIG_FILE_PATH", str(files.config))
    monkeypatch.setattr(sidecar_config, "OPA_AUTH_POLICY_FILE_PATH", str(files.authz))
    monkeypatch.setattr(sidecar_config, "OPA_DECISION_LOG_INGRESS_BACKEND_TIER_URL", BACKEND_TIER)
    monkeypatch.setattr(config_maker, "get_env_api_key", lambda: API_KEY)
    monkeypatch.setattr("horizon.pdp.get_env_api_key", lambda: API_KEY)
    return files


@pytest.fixture
def inline_opa_config(monkeypatch) -> OpaServerOptions:
    """The image's OPAL_INLINE_OPA_CONFIG.

    The OPAL settings the PDP may change are restored after.
    """
    shipped = OpaServerOptions(v0_compatible=True)
    monkeypatch.setattr(opal_client_config, "INLINE_OPA_CONFIG", shipped)
    monkeypatch.setattr(
        opal_client_config, "POLICY_STORE_AUTH_TOKEN", opal_client_config.POLICY_STORE_AUTH_TOKEN
    )
    monkeypatch.setattr(
        opal_client_config, "POLICY_STORE_AUTH_TYPE", opal_client_config.POLICY_STORE_AUTH_TYPE
    )
    monkeypatch.setattr(opal_client_config, "INLINE_OPA_LOG_FORMAT", EngineLogFormat.NONE)
    return shipped


@pytest.fixture
def logged_warnings() -> Iterator[list[str]]:
    """Every loguru message at WARNING or above emitted during the test."""
    messages: list[str] = []
    sink_id = logger.add(
        lambda message: messages.append(message.record["message"]), level="WARNING"
    )
    yield messages
    logger.remove(sink_id)


def _configure(monkeypatch, settings: OpaSettings) -> None:
    monkeypatch.setattr(sidecar_config, "OPA_DECISION_LOG_ENABLED", settings.decision_logs)
    monkeypatch.setattr(sidecar_config, "OPA_PLUGINS", settings.plugins)
    monkeypatch.setattr(sidecar_config, "OPA_BEARER_TOKEN_REQUIRED", settings.bearer_required)
    monkeypatch.setattr(sidecar_config, "OPA_DECISION_LOG_CONSOLE", settings.console)
    monkeypatch.setattr(
        opal_client_config, "OPA_HEALTH_CHECK_POLICY_ENABLED", settings.opal_healthcheck
    )


def _expected_config(settings: OpaSettings) -> dict[str, Any]:
    expected: dict[str, Any] = {}
    if settings.decision_logs:
        expected["services"] = {
            "permit_io": {"url": BACKEND_TIER, "credentials": {"bearer": {"token": API_KEY}}},
        }
    if settings.decision_logs or settings.console:
        expected["decision_logs"] = {}
    if settings.console:
        expected["decision_logs"]["console"] = True
    if settings.decision_logs:
        expected["decision_logs"] |= {
            "service": "permit_io",
            "resource": sidecar_config.OPA_DECISION_LOG_INGRESS_ROUTE,
            "reporting": {
                "min_delay_seconds": sidecar_config.OPA_DECISION_LOG_MIN_DELAY,
                "max_delay_seconds": sidecar_config.OPA_DECISION_LOG_MAX_DELAY,
                "upload_size_limit_bytes": sidecar_config.OPA_DECISION_LOG_UPLOAD_SIZE_LIMIT,
            },
        }
    if settings.plugins:
        # A plugin with an empty config is written as `permit_graph:`, which YAML reads as null.
        expected["plugins"] = {
            plugin_id: plugin_config or None
            for plugin_id, plugin_config in settings.plugins.items()
        }
    allowed_packages = ["system.log"]
    if settings.opal_healthcheck:
        allowed_packages.append("system.opal")
    expected["server"] = {"apis": {"policy": {"allowed_packages": allowed_packages}}}
    return expected


def _configure_inline_opa_config() -> OpaServerOptions:
    PermitPDP._configure_inline_opa_config()
    config = opal_client_config.INLINE_OPA_CONFIG
    assert isinstance(config, OpaServerOptions)
    return config


@pytest.mark.parametrize("settings", ALL_SETTINGS, ids=lambda settings: settings.id)
def test_the_config_file_holds_what_is_enabled(monkeypatch, opa_files, settings: OpaSettings):
    # Whether callers of OPA need a bearer token does not change the file: the permit_io
    # credentials are what OPA uploads decision logs with.
    _configure(monkeypatch, settings)

    path = get_opa_config_file_path(sidecar_config)

    assert path == str(opa_files.config)
    contents = Path(path).read_text()
    assert yaml.safe_load(contents) == _expected_config(settings)
    assert (API_KEY in contents) == settings.decision_logs


@pytest.mark.usefixtures("opa_files")
@pytest.mark.parametrize("opal_healthcheck", [True, False], ids=["healthcheck", "no-healthcheck"])
@pytest.mark.parametrize(
    ("package", "allowed"),
    [
        ("system.log", True),
        ("system.log.fields", True),
        ("system", False),
        ("system.authz", False),
        ("system.logs", False),
        ("system.health", False),
    ],
)
def test_of_the_system_packages_the_policy_api_may_write_the_log_one(
    monkeypatch, package: str, *, allowed: bool, opal_healthcheck: bool
):
    """OPA allows a listed package and those below it."""
    _configure(
        monkeypatch,
        OpaSettings(
            decision_logs=True, plugins={}, bearer_required=True, opal_healthcheck=opal_healthcheck
        ),
    )

    config = yaml.safe_load(Path(get_opa_config_file_path(sidecar_config)).read_text())

    listed = config["server"]["apis"]["policy"]["allowed_packages"]
    assert any(f"{package}.".startswith(f"{name}.") for name in listed) == allowed


@pytest.mark.usefixtures("inline_opa_config")
@pytest.mark.parametrize("settings", ALL_SETTINGS, ids=lambda settings: settings.id)
def test_opa_gets_the_config_file_whatever_is_enabled(
    monkeypatch, opa_files, settings: OpaSettings
):
    # With everything off too: without the file, OPA refuses a policy in system.log.
    _configure(monkeypatch, settings)

    configured = _configure_inline_opa_config()

    assert configured.config_file == str(opa_files.config)
    assert yaml.safe_load(opa_files.config.read_text()) == _expected_config(settings)
    assert configured.authentication == ("token" if settings.bearer_required else "off")
    assert configured.files == ([str(opa_files.authz)] if settings.bearer_required else None)
    assert configured.v0_compatible is True  # the image's own setting is kept
    # Console decision logs reach the PDP's output only with OPA's log lines shown.
    shown = opal_client_config.INLINE_OPA_LOG_FORMAT == EngineLogFormat.FULL
    assert shown == settings.console


@pytest.mark.usefixtures("inline_opa_config")
@pytest.mark.parametrize("bearer_required", [True, False], ids=["bearer", "no-bearer"])
@pytest.mark.parametrize("named_in", ["inline config", "OPA_RUN_CONFIG_FILE"])
def test_the_operators_config_file_is_kept_when_the_pdp_has_nothing_to_enable(
    monkeypatch, opa_files, logged_warnings, named_in: str, *, bearer_required: bool
):
    """OPA reads OPA_RUN_CONFIG_FILE itself, unless it is started with a config file."""
    user_config_file = "/etc/opa/user-config.yaml"
    in_inline_config = user_config_file if named_in == "inline config" else None
    if in_inline_config is None:
        monkeypatch.setenv("OPA_RUN_CONFIG_FILE", user_config_file)
    monkeypatch.setattr(
        opal_client_config,
        "INLINE_OPA_CONFIG",
        OpaServerOptions(v0_compatible=True, config_file=in_inline_config),
    )
    _configure(
        monkeypatch, OpaSettings(decision_logs=False, plugins={}, bearer_required=bearer_required)
    )

    configured = _configure_inline_opa_config()

    assert configured.config_file == in_inline_config
    assert not opa_files.config.exists()
    assert configured.authentication == ("token" if bearer_required else "off")
    assert logged_warnings == []


@pytest.mark.usefixtures("opa_files", "inline_opa_config")
@pytest.mark.parametrize("bearer_required", [True, False], ids=["bearer", "no-bearer"])
@pytest.mark.parametrize("inline", [{}, {"v0_compatible": True}], ids=["empty", "image-default"])
def test_opa_listens_on_every_interface_unless_the_config_names_an_address(
    monkeypatch, inline: dict[str, Any], *, bearer_required: bool
):
    """OPAL's default from 0.10.0 on, loopback, closes 8181 to applications that query OPA."""
    monkeypatch.setattr(
        opal_client_config, "INLINE_OPA_CONFIG", OpaServerOptions.model_validate(inline)
    )
    _configure(
        monkeypatch, OpaSettings(decision_logs=False, plugins={}, bearer_required=bearer_required)
    )

    assert _configure_inline_opa_config().addr == EVERY_INTERFACE


@pytest.mark.usefixtures("opa_files", "inline_opa_config")
@pytest.mark.parametrize("bearer_required", [True, False], ids=["bearer", "no-bearer"])
def test_an_address_in_the_inline_config_is_kept(monkeypatch, *, bearer_required: bool):
    monkeypatch.setattr(
        opal_client_config,
        "INLINE_OPA_CONFIG",
        OpaServerOptions.model_validate({"addr": "127.0.0.1:8181"}),
    )
    _configure(
        monkeypatch, OpaSettings(decision_logs=False, plugins={}, bearer_required=bearer_required)
    )

    assert _configure_inline_opa_config().addr == "127.0.0.1:8181"


@pytest.mark.usefixtures("inline_opa_config")
def test_a_different_config_file_in_the_inline_config_is_replaced_with_a_warning(
    monkeypatch, opa_files, logged_warnings
):
    user_config_file = "/etc/opa/user-config.yaml"
    monkeypatch.setattr(
        opal_client_config,
        "INLINE_OPA_CONFIG",
        OpaServerOptions(v0_compatible=True, config_file=user_config_file),
    )
    _configure(
        monkeypatch, OpaSettings(decision_logs=False, plugins=PLUGINS, bearer_required=False)
    )

    configured = _configure_inline_opa_config()

    assert configured.config_file == str(opa_files.config)
    assert len(logged_warnings) == 1
    assert user_config_file in logged_warnings[0]
    assert str(opa_files.config) in logged_warnings[0]


@pytest.mark.usefixtures("inline_opa_config")
def test_the_pdp_config_file_already_in_the_inline_config_is_kept_without_a_warning(
    monkeypatch, opa_files, logged_warnings
):
    monkeypatch.setattr(
        opal_client_config,
        "INLINE_OPA_CONFIG",
        OpaServerOptions(v0_compatible=True, config_file=str(opa_files.config)),
    )
    _configure(
        monkeypatch, OpaSettings(decision_logs=False, plugins=PLUGINS, bearer_required=False)
    )

    configured = _configure_inline_opa_config()

    assert configured.config_file == str(opa_files.config)
    assert logged_warnings == []


def test_the_allowed_package_is_the_one_opal_client_loads_its_healthcheck_policy_into():
    # opal-client ships the policy and PUTs it through the Policy API; a package renamed upstream
    # would be refused again while the config still allowed the old one.
    spec = importlib.util.find_spec("opal_client")
    assert spec is not None
    assert spec.origin is not None
    policy = Path(spec.origin).parent / opal_client_config.OPA_HEALTH_CHECK_POLICY_PATH
    package = re.search(r"^package\s+(\S+)", policy.read_text(), re.MULTILINE)

    assert package is not None
    assert package.group(1) == OPAL_HEALTHCHECK_POLICY_PACKAGE

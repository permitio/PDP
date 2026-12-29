from pathlib import Path

import jinja2
from opal_client.config import opal_client_config
from opal_common.logger import logger

from horizon.config import SidecarConfig
from horizon.startup.api_keys import get_env_api_key

TEMPLATES_PATH = Path(__file__).parent.parent.parent / "static" / "templates"

# OPA 1.23.3 and later refuse Policy API access to package `system` and everything below it unless
# the package is allowed in server.apis.policy.allowed_packages. OPAL loads every policy through it.
# In this package OPA looks for the rules that mask or drop decision logs, which the operator's
# policy may hold.
DECISION_LOG_POLICY_PACKAGE = "system.log"
# The package of opal-client's healthcheck policy (engine/healthcheck/opal.rego).
OPAL_HEALTHCHECK_POLICY_PACKAGE = "system.opal"


def get_jinja_environment() -> jinja2.Environment:
    # Renders OPA's YAML config, not HTML: HTML-escaping would corrupt the values it fills in.
    return jinja2.Environment(loader=jinja2.FileSystemLoader(TEMPLATES_PATH))  # noqa: S701


def persist_to_file(contents: str, path: str) -> str:
    path_obj = Path(path).expanduser()
    path_obj.parent.mkdir(parents=True, exist_ok=True)
    path_obj.write_text(contents)
    return str(path_obj)


def get_opa_config_file_path(
    sidecar_config: SidecarConfig,
    template_path="config.yaml.template",
) -> str:
    """Renders a template that implements the OPA config file.

    The template follows the official spec:
    https://www.openpolicyagent.org/docs/latest/configuration/

    puts the rendered contents in a file and returns the path to that file.

    NOTE: Not all features of the config are implemented - only decision logs (upload and
    console), plugins, and the Policy API's allowed packages. The permit_io service and the API
    key OPA sends to it are written only when decision logs are enabled: uploading them is the
    service's only use. Console decision logs do not depend on the upload.

    Of the `system` packages, the Policy API may write `system.log` and, with OPAL's healthcheck
    policy enabled, that policy's (and the packages below them). Every other one stays protected.
    """
    env = get_jinja_environment()
    target_path = sidecar_config.OPA_CONFIG_FILE_PATH
    decision_logs_enabled = sidecar_config.OPA_DECISION_LOG_ENABLED
    decision_logs_backend_tier = (
        sidecar_config.OPA_DECISION_LOG_INGRESS_BACKEND_TIER_URL or sidecar_config.CONTROL_PLANE
    )
    policy_api_allowed_packages = [DECISION_LOG_POLICY_PACKAGE]
    if opal_client_config.OPA_HEALTH_CHECK_POLICY_ENABLED:
        policy_api_allowed_packages.append(OPAL_HEALTHCHECK_POLICY_PACKAGE)
    logger.info(
        (
            "Writing the OPA config file: decision log upload {upload}; console decision "
            "logs {console}; plugins: {plugins}; Policy API access to system packages: {allowed}"
        ),
        upload=f"to {decision_logs_backend_tier}" if decision_logs_enabled else "disabled",
        console="enabled" if sidecar_config.OPA_DECISION_LOG_CONSOLE else "disabled",
        plugins=", ".join(sidecar_config.OPA_PLUGINS) or "none",
        allowed=", ".join(policy_api_allowed_packages),
    )

    try:
        template = env.get_template(template_path)
        contents = template.render(
            decision_logs_enabled=decision_logs_enabled,
            cloud_service_url=decision_logs_backend_tier,
            bearer_token=get_env_api_key() if decision_logs_enabled else None,
            log_ingress_endpoint=sidecar_config.OPA_DECISION_LOG_INGRESS_ROUTE,
            min_delay_seconds=sidecar_config.OPA_DECISION_LOG_MIN_DELAY,
            max_delay_seconds=sidecar_config.OPA_DECISION_LOG_MAX_DELAY,
            upload_size_limit_bytes=sidecar_config.OPA_DECISION_LOG_UPLOAD_SIZE_LIMIT,
            log_to_console=sidecar_config.OPA_DECISION_LOG_CONSOLE,
            plugins=sidecar_config.OPA_PLUGINS,
            policy_api_allowed_packages=policy_api_allowed_packages,
        )
    except jinja2.TemplateNotFound:
        logger.error(f"could not find the template: {template_path}")
        raise
    except jinja2.TemplateError:
        logger.error(f"could not render the template: {template_path}")
        raise

    return persist_to_file(contents, target_path)


def get_opa_authz_policy_file_path(
    sidecar_config: SidecarConfig,
    template_path="authz.rego.template",
) -> str:
    """Renders a template that implements a rego policy for OPA authz.

    The policy is the one demonstrated here:
    https://www.openpolicyagent.org/docs/latest/security/#token-based-authentication-example

    puts the rendered contents in a file and returns the path to that file.
    """
    env = get_jinja_environment()
    target_path = sidecar_config.OPA_AUTH_POLICY_FILE_PATH

    try:
        template = env.get_template(template_path)
        contents = template.render(
            bearer_token=get_env_api_key(),
            allow_metrics_unauthenticated=sidecar_config.ALLOW_METRICS_UNAUTHENTICATED,
        )
    except jinja2.TemplateNotFound:
        logger.error(f"could not find the template: {template_path}")
        raise
    except jinja2.TemplateError:
        logger.error(f"could not render the template: {template_path}")
        raise

    return persist_to_file(contents, target_path)

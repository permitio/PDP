"""Render tests for the Helm chart in charts/pdp.

They live here because the required `pytests` job runs pytest on all of `horizon/tests/`, and
that job installs Helm for them. Without Helm on PATH they skip locally and fail in CI, so a
runner that lost Helm cannot pass them silently.
"""

import os
import re
import shutil
import subprocess
from pathlib import Path
from typing import Any

import pytest
import yaml

CHART = Path(__file__).resolve().parents[2] / "charts" / "pdp"
APP_VERSION = yaml.safe_load((CHART / "Chart.yaml").read_text(encoding="utf-8"))["appVersion"]
TEMPLATE = ["template", "pdp", str(CHART), "--namespace", "pdp"]
EXISTING_SECRET = {"existingApiKeySecret": {"name": "pdp-api-key", "key": "api-key"}}
USER_PROVIDED_SECRET = {
    "userProvidedSecret": True,
    "pdpEnvs": [{"name": "PDP_API_KEY", "value": "vault:secret/data/pdp#api-key"}],
}
SCHEDULING_KEYS = {"nodeSelector", "tolerations", "affinity", "topologySpreadConstraints"}
SCHEDULING = {
    "nodeSelector": {"pool": "pdp"},
    "tolerations": [
        {"key": "dedicated", "operator": "Equal", "value": "pdp", "effect": "NoSchedule"}
    ],
    "affinity": {
        "nodeAffinity": {
            "requiredDuringSchedulingIgnoredDuringExecution": {
                "nodeSelectorTerms": [
                    {"matchExpressions": [{"key": "pool", "operator": "In", "values": ["pdp"]}]}
                ]
            }
        }
    },
    "topologySpreadConstraints": [
        {
            "maxSkew": 1,
            "topologyKey": "topology.kubernetes.io/zone",
            "whenUnsatisfiable": "ScheduleAnyway",
            "labelSelector": {"matchLabels": {"app": "permitio-pdp"}},
        }
    ],
}

# What the chart rendered before its probes and security contexts became values. A default
# render must keep producing exactly this.
DEFAULT_POD_FIELDS = {"containers", "volumes"}
DEFAULT_CONTAINER_FIELDS = {
    "name",
    "image",
    "imagePullPolicy",
    "ports",
    "env",
    "resources",
    "livenessProbe",
    "readinessProbe",
    "volumeMounts",
}
DEFAULT_LIVENESS = {
    "httpGet": {"path": "/health", "port": 7000},
    "initialDelaySeconds": 10,
    "periodSeconds": 10,
}
DEFAULT_READINESS = {
    "httpGet": {"path": "/healthy", "port": 7000},
    "initialDelaySeconds": 10,
    "periodSeconds": 10,
}
OPENSHIFT = {"openshift": {"enabled": True}}
OPENSHIFT_POD_SECURITY_CONTEXT = {
    "runAsNonRoot": True,
    "seccompProfile": {"type": "RuntimeDefault"},
}
OPENSHIFT_SECURITY_CONTEXT = {
    "allowPrivilegeEscalation": False,
    "capabilities": {"drop": ["ALL"]},
    "runAsNonRoot": True,
    "seccompProfile": {"type": "RuntimeDefault"},
}

# pdp.probes.<name> -> the container field it sets.
PROBE_FIELDS = {
    "startup": "startupProbe",
    "liveness": "livenessProbe",
    "readiness": "readinessProbe",
}
PROBES = {
    "startup": {
        "httpGet": {"path": "/healthy", "port": 7000},
        "periodSeconds": 10,
        "failureThreshold": 30,
    },
    "liveness": {"tcpSocket": {"port": 7000}, "periodSeconds": 10, "failureThreshold": 3},
    "readiness": {
        "httpGet": {"path": "/healthy", "port": 7000},
        "periodSeconds": 5,
        "failureThreshold": 2,
    },
}
# values.yaml's security example: the user goes in the container's context, because the pod's
# also applies to the logs-forwarder sidecar, which must run as root.
POD_SECURITY_CONTEXT = {"seccompProfile": {"type": "RuntimeDefault"}}
SECURITY_CONTEXT = {
    "runAsNonRoot": True,
    "runAsUser": 1000,
    "runAsGroup": 1001,
    "allowPrivilegeEscalation": False,
    "capabilities": {"drop": ["ALL"]},
}
# On OpenShift the SCC assigns the user, so the example leaves runAsUser and runAsGroup out.
OPENSHIFT_VALUES_SECURITY_CONTEXT = {
    key: value for key, value in SECURITY_CONTEXT.items() if key not in {"runAsUser", "runAsGroup"}
}
# The optional values other than scheduling and probes: (value under pdp, "pod" or "container",
# the field it sets there, an example).
OPTIONAL_FIELDS = [
    ("podSecurityContext", "pod", "securityContext", POD_SECURITY_CONTEXT),
    ("automountServiceAccountToken", "pod", "automountServiceAccountToken", False),
    ("terminationGracePeriodSeconds", "pod", "terminationGracePeriodSeconds", 45),
    ("securityContext", "container", "securityContext", SECURITY_CONTEXT),
    ("lifecycle", "container", "lifecycle", {"preStop": {"exec": {"command": ["sleep", "15"]}}}),
]
OFFLINE = {"offlineMode": {"enabled": True}}
PERSISTENCE = {"offlineMode": {"enabled": True, "persistence": {"enabled": True}}}
SHARED_PERSISTENCE = {
    "offlineMode": {
        "enabled": True,
        "persistence": {"enabled": True, "accessModes": ["ReadWriteMany"]},
    }
}
THRESHOLD = "PDP_HORIZON_HEALTH_CHECK_FAILURE_THRESHOLD"
BACKUP_CLAIM = "permitio-pdp-offline-backup"
EVERY_OPTIONAL_VALUE = {
    **SCHEDULING,
    "probes": PROBES,
    **{value: example for value, _, _, example in OPTIONAL_FIELDS},
}


def _helm() -> str:
    helm = shutil.which("helm")
    if helm is None:
        message = "helm is not on PATH: install Helm to run the chart tests"
        if os.environ.get("CI", ""):
            pytest.fail(message)
        pytest.skip(message)
    return helm


def _helm_run(
    tmp_path: Path, command: list[str], values: dict[str, Any] | None
) -> subprocess.CompletedProcess[str]:
    args = [_helm(), *command]
    if values is not None:
        values_file = tmp_path / "values.yaml"
        values_file.write_text(yaml.safe_dump(values), encoding="utf-8")
        args += ["--values", str(values_file)]
    return subprocess.run(args, capture_output=True, text=True, check=False)


def _render(tmp_path: Path, values: dict[str, Any] | None = None) -> list[dict[str, Any]]:
    result = _helm_run(tmp_path, TEMPLATE, values)
    assert result.returncode == 0, result.stderr
    return [doc for doc in yaml.safe_load_all(result.stdout) if doc]


def _of_kind(docs: list[dict[str, Any]], kind: str) -> list[dict[str, Any]]:
    return [doc for doc in docs if doc["kind"] == kind]


def _pod_spec(docs: list[dict[str, Any]]) -> dict[str, Any]:
    [deployment] = _of_kind(docs, "Deployment")
    return deployment["spec"]["template"]["spec"]


def _container(docs: list[dict[str, Any]], name: str) -> dict[str, Any]:
    [container] = [c for c in _pod_spec(docs)["containers"] if c["name"] == name]
    return container


def _pdp_container(docs: list[dict[str, Any]]) -> dict[str, Any]:
    return _container(docs, "permitio-pdp")


def _pdp_env(docs: list[dict[str, Any]], *names: str) -> list[dict[str, Any]]:
    """The PDP container's env entries with the given names, in render order."""
    return [entry for entry in _pdp_container(docs).get("env") or [] if entry["name"] in names]


@pytest.mark.parametrize(
    "values",
    [
        pytest.param(None, id="defaults"),
        pytest.param({"pdp": SCHEDULING}, id="scheduling"),
        pytest.param({"pdp": EXISTING_SECRET}, id="existing-secret"),
        pytest.param({"pdp": USER_PROVIDED_SECRET}, id="user-provided-secret"),
        pytest.param({"pdp": {"userProvidedSecret": True}}, id="user-provided-secret-without-envs"),
        pytest.param({"pdp": EVERY_OPTIONAL_VALUE}, id="every-optional-value"),
        pytest.param(
            {
                **OPENSHIFT,
                "pdp": {
                    **EVERY_OPTIONAL_VALUE,
                    "securityContext": OPENSHIFT_VALUES_SECURITY_CONTEXT,
                },
            },
            id="every-optional-value-openshift",
        ),
        pytest.param(OFFLINE, id="offline-mode"),
        pytest.param(PERSISTENCE, id="offline-mode-persistence"),
        pytest.param({**PERSISTENCE, **OPENSHIFT}, id="offline-mode-persistence-openshift"),
    ],
)
def test_chart_lints_clean(tmp_path, values):
    result = _helm_run(tmp_path, ["lint", "--strict", str(CHART)], values)
    assert result.returncode == 0, result.stdout + result.stderr


def test_default_render_sets_no_scheduling_constraints(tmp_path):
    assert not SCHEDULING_KEYS & _pod_spec(_render(tmp_path)).keys()


def test_scheduling_values_reach_the_pod_spec(tmp_path):
    pod = _pod_spec(_render(tmp_path, {"pdp": SCHEDULING}))
    assert {key: pod[key] for key in SCHEDULING_KEYS} == SCHEDULING


@pytest.mark.parametrize("key", sorted(SCHEDULING_KEYS))
def test_each_scheduling_value_renders_on_its_own(tmp_path, key):
    pod = _pod_spec(_render(tmp_path, {"pdp": {key: SCHEDULING[key]}}))
    assert pod[key] == SCHEDULING[key]
    assert not (SCHEDULING_KEYS - {key}) & pod.keys()


@pytest.mark.parametrize(
    ("values", "volumes"),
    [
        pytest.param(
            {"pdp": {"logs_forwarder": {"enabled": True}}},
            ["fluent-bit-config", "logs"],
            id="logs-forwarder",
        ),
        pytest.param(
            {"openshift": {"enabled": True}}, ["tmp-volume", "opa-volume"], id="openshift"
        ),
    ],
)
def test_scheduling_values_sit_beside_the_optional_volumes(tmp_path, values, volumes):
    pod = _pod_spec(_render(tmp_path, {**values, "pdp": {**values.get("pdp", {}), **SCHEDULING}}))
    assert {key: pod[key] for key in SCHEDULING_KEYS} == SCHEDULING
    assert [volume["name"] for volume in pod["volumes"]] == volumes


@pytest.mark.parametrize(
    ("values", "pod_fields", "container_fields"),
    [
        pytest.param(None, set(), set(), id="defaults"),
        pytest.param(
            OPENSHIFT,
            {"serviceAccountName", "securityContext"},
            {"securityContext"},
            id="openshift",
        ),
    ],
)
def test_default_render_adds_no_optional_fields(tmp_path, values, pod_fields, container_fields):
    docs = _render(tmp_path, values)
    assert _pod_spec(docs).keys() == DEFAULT_POD_FIELDS | pod_fields
    assert _pdp_container(docs).keys() == DEFAULT_CONTAINER_FIELDS | container_fields


@pytest.mark.parametrize(
    "values", [pytest.param(None, id="defaults"), pytest.param(OPENSHIFT, id="openshift")]
)
def test_default_probes_are_unchanged(tmp_path, values):
    container = _pdp_container(_render(tmp_path, values))
    assert container["livenessProbe"] == DEFAULT_LIVENESS
    assert container["readinessProbe"] == DEFAULT_READINESS
    assert "startupProbe" not in container


def test_openshift_keeps_its_security_contexts_by_default(tmp_path):
    docs = _render(tmp_path, OPENSHIFT)
    assert _pod_spec(docs)["securityContext"] == OPENSHIFT_POD_SECURITY_CONTEXT
    assert _pdp_container(docs)["securityContext"] == OPENSHIFT_SECURITY_CONTEXT


@pytest.mark.parametrize("probe", sorted(PROBES))
def test_a_probe_set_in_values_replaces_only_that_probe_whole(tmp_path, probe):
    container = _pdp_container(_render(tmp_path, {"pdp": {"probes": {probe: PROBES[probe]}}}))
    expected = {"livenessProbe": DEFAULT_LIVENESS, "readinessProbe": DEFAULT_READINESS}
    # Replaced, not merged: a tcpSocket liveness probe must not keep the default's httpGet.
    expected[PROBE_FIELDS[probe]] = PROBES[probe]
    assert {
        field: container[field] for field in PROBE_FIELDS.values() if field in container
    } == expected


def test_probes_set_to_null_render_the_defaults(tmp_path):
    container = _pdp_container(_render(tmp_path, {"pdp": {"probes": None}}))
    assert container["livenessProbe"] == DEFAULT_LIVENESS
    assert container["readinessProbe"] == DEFAULT_READINESS
    assert "startupProbe" not in container


@pytest.mark.parametrize(
    ("value", "where", "field", "example"),
    OPTIONAL_FIELDS,
    ids=[value for value, _, _, _ in OPTIONAL_FIELDS],
)
def test_each_optional_value_renders_on_its_own(tmp_path, value, where, field, example):
    docs = _render(tmp_path, {"pdp": {value: example}})
    pod, container = _pod_spec(docs), _pdp_container(docs)
    assert (pod if where == "pod" else container)[field] == example
    added = (pod.keys() - DEFAULT_POD_FIELDS, container.keys() - DEFAULT_CONTAINER_FIELDS)
    assert added == (({field}, set()) if where == "pod" else (set(), {field}))


@pytest.mark.parametrize(
    ("value", "example"),
    [("automountServiceAccountToken", True), ("terminationGracePeriodSeconds", 0)],
    ids=["automount-true", "grace-period-zero"],
)
def test_scalar_values_render_whatever_they_are_set_to(tmp_path, value, example):
    # 0 here and false in OPTIONAL_FIELDS: a `with` block would drop both.
    assert _pod_spec(_render(tmp_path, {"pdp": {value: example}}))[value] == example


def test_security_contexts_set_in_values_replace_the_openshift_ones(tmp_path):
    docs = _render(
        tmp_path,
        {
            **OPENSHIFT,
            "pdp": {
                "podSecurityContext": POD_SECURITY_CONTEXT,
                "securityContext": OPENSHIFT_VALUES_SECURITY_CONTEXT,
            },
        },
    )
    pod = _pod_spec(docs)
    assert pod["serviceAccountName"] == "permitio-pdp-sa"
    assert pod["securityContext"] == POD_SECURITY_CONTEXT
    assert _pdp_container(docs)["securityContext"] == OPENSHIFT_VALUES_SECURITY_CONTEXT


def test_the_security_example_leaves_the_logs_forwarder_as_root(tmp_path):
    """values.yaml's example sets the user on the PDP container only.

    A user in the pod's context would also reach the fluent-bit sidecar, which then can't open its
    database under /var/log.
    """
    docs = _render(
        tmp_path,
        {
            "pdp": {
                "logs_forwarder": {"enabled": True},
                "podSecurityContext": POD_SECURITY_CONTEXT,
                "securityContext": SECURITY_CONTEXT,
            }
        },
    )
    pod = _pod_spec(docs)
    [sidecar] = [c for c in pod["containers"] if c["name"] == "fluentbit"]
    assert "securityContext" not in sidecar
    assert not {"runAsUser", "runAsGroup", "runAsNonRoot"} & pod["securityContext"].keys()
    assert _pdp_container(docs)["securityContext"] == SECURITY_CONTEXT


@pytest.mark.parametrize(
    ("values", "message"),
    [
        pytest.param(
            {"automountServiceAccountToken": "false"},
            'pdp.automountServiceAccountToken must be true or false, got the string "false"',
            id="automount-string",
        ),
        pytest.param(
            {"terminationGracePeriodSeconds": "30"},
            "pdp.terminationGracePeriodSeconds must be a whole number of seconds, 0 or more,"
            ' got the string "30"',
            id="grace-period-string",
        ),
        pytest.param(
            {"terminationGracePeriodSeconds": -1},
            "pdp.terminationGracePeriodSeconds must be a whole number of seconds, 0 or more",
            id="grace-period-negative",
        ),
        pytest.param(
            {"terminationGracePeriodSeconds": 30.5},
            "pdp.terminationGracePeriodSeconds must be a whole number of seconds, 0 or more",
            id="grace-period-fraction",
        ),
    ],
)
def test_pod_values_of_the_wrong_type_fail_to_render(tmp_path, values, message):
    result = _helm_run(tmp_path, TEMPLATE, {"pdp": values})
    assert result.returncode != 0
    assert message in result.stderr


@pytest.mark.parametrize(
    "values",
    [
        pytest.param(None, id="defaults"),
        pytest.param({"pdp": {"userProvidedSecret": False}}, id="user-provided-secret-off"),
        # A null in a values file removes the key, which must read as false.
        pytest.param({"pdp": {"userProvidedSecret": None}}, id="user-provided-secret-null"),
    ],
)
def test_api_key_comes_from_the_chart_secret_by_default(tmp_path, values):
    docs = _render(tmp_path, values)
    [secret] = _of_kind(docs, "Secret")
    assert secret["metadata"]["name"] == "permitio-pdp-secret"
    assert set(secret["data"]) == {"ApiKey"}
    assert _pdp_env(docs, "PDP_API_KEY") == [
        {
            "name": "PDP_API_KEY",
            "valueFrom": {"secretKeyRef": {"name": "permitio-pdp-secret", "key": "ApiKey"}},
        }
    ]


def test_existing_secret_replaces_the_chart_secret(tmp_path):
    docs = _render(tmp_path, {"pdp": EXISTING_SECRET})
    assert not _of_kind(docs, "Secret")
    assert _pdp_env(docs, "PDP_API_KEY") == [
        {
            "name": "PDP_API_KEY",
            "valueFrom": {"secretKeyRef": {"name": "pdp-api-key", "key": "api-key"}},
        }
    ]


def test_user_provided_secret_leaves_the_api_key_to_pdp_envs(tmp_path):
    docs = _render(tmp_path, {"pdp": USER_PROVIDED_SECRET})
    assert not _of_kind(docs, "Secret")
    assert _pdp_env(docs, "PDP_API_KEY") == [
        {"name": "PDP_API_KEY", "value": "vault:secret/data/pdp#api-key"}
    ]


def test_user_provided_secret_without_pdp_envs_sets_no_api_key(tmp_path):
    docs = _render(tmp_path, {"pdp": {"userProvidedSecret": True}})
    assert not _of_kind(docs, "Secret")
    assert not _pdp_env(docs, "PDP_API_KEY")


def test_user_provided_secret_and_existing_secret_together_fail_to_render(tmp_path):
    result = _helm_run(tmp_path, TEMPLATE, {"pdp": {**EXISTING_SECRET, **USER_PROVIDED_SECRET}})
    assert result.returncode != 0
    assert "pdp.userProvidedSecret and pdp.existingApiKeySecret cannot both be set" in result.stderr


@pytest.mark.parametrize("value", ["false", "true"])
def test_user_provided_secret_given_as_a_string_fails_to_render(tmp_path, value):
    # A quoted "false" is truthy in a template, so without this check it would drop PDP_API_KEY.
    result = _helm_run(tmp_path, TEMPLATE, {"pdp": {"userProvidedSecret": value}})
    assert result.returncode != 0
    assert (
        f'pdp.userProvidedSecret must be true or false, got the string "{value}"' in result.stderr
    )


def test_app_version_is_a_stable_pdp_release() -> None:
    """The default image is a fixed stable release, never a floating tag such as latest."""
    assert isinstance(APP_VERSION, str)
    assert re.fullmatch(r"\d+\.\d+\.\d+", APP_VERSION), APP_VERSION


@pytest.mark.parametrize(
    "values",
    [
        pytest.param(None, id="defaults"),
        pytest.param({"pdp": {"image": {"tag": ""}}}, id="empty-tag"),
        # A null in a values file removes the key, which must fall back like an empty tag.
        pytest.param({"pdp": {"image": {"tag": None}}}, id="null-tag"),
    ],
)
def test_pdp_image_defaults_to_the_app_version(
    tmp_path: Path, values: dict[str, Any] | None
) -> None:
    """Without a tag the PDP runs the chart's appVersion, not latest."""
    image = _container(_render(tmp_path, values), "permitio-pdp")["image"]
    assert image == f"permitio/pdp-v2:{APP_VERSION}"


@pytest.mark.parametrize("tag", ["0.9.16", "latest"])
def test_an_explicit_pdp_image_tag_wins(tmp_path: Path, tag: str) -> None:
    """A tag set in values replaces the appVersion, latest included."""
    image = _container(_render(tmp_path, {"pdp": {"image": {"tag": tag}}}), "permitio-pdp")["image"]
    assert image == f"permitio/pdp-v2:{tag}"


def test_logs_forwarder_image_is_pinned_by_digest(tmp_path: Path) -> None:
    """The fluent-bit sidecar runs the exact image the chart was released with."""
    docs = _render(tmp_path, {"pdp": {"logs_forwarder": {"enabled": True}}})
    image = _container(docs, "fluentbit")["image"]
    assert re.fullmatch(r"fluent/fluent-bit:[\w.]+@sha256:[0-9a-f]{64}", image), image


# -------------------------------------------------------------------------------- offline mode


def _offline_volume(docs: list[dict[str, Any]]) -> dict[str, Any]:
    """The pod's backup volume, without its name. The PDP must mount it where it writes."""
    [volume] = [v for v in _pod_spec(docs)["volumes"] if v["name"] == "offline-backup"]
    mounts = _pdp_container(docs)["volumeMounts"]
    assert {"name": "offline-backup", "mountPath": "/app/backup"} in mounts
    return {key: value for key, value in volume.items() if key != "name"}


@pytest.mark.parametrize(
    "values",
    [
        pytest.param(None, id="defaults"),
        # What `helm upgrade --reuse-values` passes from a release made before the setting.
        pytest.param({"offlineMode": None}, id="null"),
        pytest.param({"offlineMode": {"enabled": True, "persistence": None}}, id="null-section"),
    ],
)
def test_nothing_is_persisted_unless_asked(tmp_path: Path, values: dict[str, Any] | None) -> None:
    """No claim, no fsGroup and no rollout strategy render without persistence."""
    docs = _render(tmp_path, values)
    [deployment] = _of_kind(docs, "Deployment")
    assert not _of_kind(docs, "PersistentVolumeClaim")
    assert "strategy" not in deployment["spec"]
    assert "securityContext" not in _pod_spec(docs)


def test_offline_mode_is_off_by_default(tmp_path: Path) -> None:
    """The default render sets no offline mode variable and mounts no backup volume."""
    docs = _render(tmp_path)
    assert not _pdp_env(docs, "PDP_ENABLE_OFFLINE_MODE")
    assert not _pod_spec(docs)["volumes"]
    assert not _pdp_container(docs)["volumeMounts"]


@pytest.mark.parametrize(
    ("probes", "expected"),
    [
        pytest.param(
            None,
            {
                "httpGet": {"path": "/health", "port": 7000},
                "periodSeconds": 5,
                "failureThreshold": 36,
            },
            id="default",
        ),
        pytest.param({"startup": PROBES["startup"]}, PROBES["startup"], id="startup-in-values"),
        # The default one could hold back, or fail, a probe that suits this PDP.
        pytest.param({"liveness": PROBES["liveness"]}, None, id="liveness-in-values"),
    ],
)
def test_offline_mode_gives_the_pdp_time_to_start_from_its_backup(
    tmp_path: Path, probes: dict[str, Any] | None, expected: dict[str, Any] | None
) -> None:
    """The startup probe holds the default liveness probe back until the PDP is up."""
    container = _pdp_container(_render(tmp_path, {**OFFLINE, "pdp": {"probes": probes}}))
    assert container.get("startupProbe") == expected


@pytest.mark.parametrize(
    ("values", "expected"),
    [
        pytest.param({}, None, id="off"),
        pytest.param(OFFLINE, "36", id="on"),
        pytest.param(
            {"pdp": {"pdpEnvs": [{"name": THRESHOLD, "value": "60"}]}}, "60", id="off-own"
        ),
        pytest.param(
            {**OFFLINE, "pdp": {"pdpEnvs": [{"name": "A", "value": "b"}]}}, "36", id="on-another"
        ),
        pytest.param(
            {**OFFLINE, "pdp": {"pdpEnvs": [{"name": THRESHOLD, "value": 60}]}}, "60", id="on-own"
        ),
        pytest.param(
            {**OFFLINE, "pdp": {"pdpEnvs": [{"name": THRESHOLD, "value": ""}]}}, "", id="on-empty"
        ),
    ],
)
def test_offline_mode_gives_the_backup_time_to_load(
    tmp_path: Path, values: dict[str, Any], expected: str | None
) -> None:
    """The variable is set once: of two with the same name, the PDP would get the last."""
    env = _pdp_env(_render(tmp_path, values), THRESHOLD)
    assert env == ([] if expected is None else [{"name": THRESHOLD, "value": expected}])


@pytest.mark.parametrize(
    ("values", "expected"),
    [
        pytest.param({}, DEFAULT_LIVENESS, id="off"),
        pytest.param(OFFLINE, {**DEFAULT_LIVENESS, "failureThreshold": 18}, id="on"),
        pytest.param(
            {**OFFLINE, "pdp": {"probes": {"startup": PROBES["startup"]}}},
            {**DEFAULT_LIVENESS, "failureThreshold": 18},
            id="on-own-startup",
        ),
        pytest.param(
            {**OFFLINE, "pdp": {"probes": {"liveness": PROBES["liveness"]}}},
            PROBES["liveness"],
            id="on-own-liveness",
        ),
    ],
)
def test_offline_mode_changes_only_the_default_liveness_probe(
    tmp_path: Path, values: dict[str, Any], expected: dict[str, Any]
) -> None:
    """A probe in the values stays as it is, and so does the default readiness probe."""
    container = _pdp_container(_render(tmp_path, values))
    assert container["livenessProbe"] == expected
    assert container["readinessProbe"] == DEFAULT_READINESS


def test_offline_mode_alone_keeps_the_backup_for_the_life_of_the_pod(tmp_path: Path) -> None:
    """An emptyDir outlives a container restart, which the container's own file system does not."""
    docs = _render(tmp_path, OFFLINE)
    assert _pdp_env(docs, "PDP_ENABLE_OFFLINE_MODE") == [
        {"name": "PDP_ENABLE_OFFLINE_MODE", "value": "true"}
    ]
    assert _offline_volume(docs) == {"emptyDir": {}}


@pytest.mark.parametrize(
    ("values", "volumes"),
    [
        pytest.param({}, ["offline-backup"], id="alone"),
        pytest.param(
            {"pdp": {"logs_forwarder": {"enabled": True}}},
            ["fluent-bit-config", "logs", "offline-backup"],
            id="logs-forwarder",
        ),
        pytest.param(OPENSHIFT, ["tmp-volume", "opa-volume", "offline-backup"], id="openshift"),
    ],
)
def test_persistence_mounts_the_claim_beside_the_other_volumes(
    tmp_path: Path, values: dict[str, Any], volumes: list[str]
) -> None:
    """The backup is in a claim the chart creates, of the default size and storage class."""
    docs = _render(tmp_path, {**PERSISTENCE, **values})
    [claim] = _of_kind(docs, "PersistentVolumeClaim")
    assert claim["metadata"]["name"] == BACKUP_CLAIM
    assert claim["spec"] == {
        "accessModes": ["ReadWriteOnce"],
        "resources": {"requests": {"storage": "1Gi"}},
    }
    assert _offline_volume(docs) == {"persistentVolumeClaim": {"claimName": BACKUP_CLAIM}}
    assert [volume["name"] for volume in _pod_spec(docs)["volumes"]] == volumes


def test_the_claim_takes_its_settings_from_values(tmp_path: Path) -> None:
    """Storage class, size and access modes reach the claim."""
    persistence = {
        "enabled": True,
        "storageClass": "shared",
        "size": "5Gi",
        "accessModes": ["ReadWriteMany"],
    }
    values = {"offlineMode": {"enabled": True, "persistence": persistence}}
    [claim] = _of_kind(_render(tmp_path, values), "PersistentVolumeClaim")
    assert claim["spec"] == {
        "accessModes": ["ReadWriteMany"],
        "storageClassName": "shared",
        "resources": {"requests": {"storage": "5Gi"}},
    }


@pytest.mark.parametrize(
    ("annotations", "expected"),
    [
        pytest.param(None, {"helm.sh/resource-policy": "keep"}, id="none"),
        pytest.param(
            {"team": "a"}, {"helm.sh/resource-policy": "keep", "team": "a"}, id="beside-the-values"
        ),
    ],
)
def test_helm_keeps_the_claim_with_the_backup(
    tmp_path: Path, annotations: dict[str, str] | None, expected: dict[str, str]
) -> None:
    """An uninstalled release, or persistence turned off by mistake, does not cost the backup."""
    docs = _render(tmp_path, {**PERSISTENCE, "annotations": annotations})
    [claim] = _of_kind(docs, "PersistentVolumeClaim")
    assert claim["metadata"]["annotations"] == expected


def test_an_existing_claim_is_used_instead_of_a_new_one(tmp_path: Path) -> None:
    """The chart then creates no claim."""
    persistence = {"enabled": True, "existingClaim": "my-claim"}
    docs = _render(tmp_path, {"offlineMode": {"enabled": True, "persistence": persistence}})
    assert not _of_kind(docs, "PersistentVolumeClaim")
    assert _offline_volume(docs) == {"persistentVolumeClaim": {"claimName": "my-claim"}}


@pytest.mark.parametrize(
    ("values", "expected"),
    [
        pytest.param({}, {"fsGroup": 1001}, id="default"),
        pytest.param(
            {"pdp": {"podSecurityContext": POD_SECURITY_CONTEXT}},
            {**POD_SECURITY_CONTEXT, "fsGroup": 1001},
            id="beside-the-values",
        ),
        pytest.param(
            {"pdp": {"podSecurityContext": {"fsGroup": 2000}}}, {"fsGroup": 2000}, id="values-win"
        ),
        # Group 0, which the image supports. Sprig's merge would take 0 for an empty value.
        pytest.param({"pdp": {"podSecurityContext": {"fsGroup": 0}}}, {"fsGroup": 0}, id="group-0"),
        # The SCC assigns fsGroup there, and refuses one outside the namespace's range.
        pytest.param(OPENSHIFT, OPENSHIFT_POD_SECURITY_CONTEXT, id="openshift"),
    ],
)
def test_the_image_group_can_write_to_the_claim(
    tmp_path: Path, values: dict[str, Any], expected: dict[str, Any]
) -> None:
    """The mount hides the image's own writable directory, so the pod needs an fsGroup."""
    docs = _render(tmp_path, {**PERSISTENCE, **values})
    assert _pod_spec(docs)["securityContext"] == expected


def test_a_rollout_adds_no_pod_beside_the_one_that_holds_the_volume(tmp_path: Path) -> None:
    """With the default surge pod, a rollout to another node waits for the volume forever."""
    [deployment] = _of_kind(_render(tmp_path, PERSISTENCE), "Deployment")
    assert deployment["spec"]["strategy"] == {
        "type": "RollingUpdate",
        "rollingUpdate": {"maxSurge": 0, "maxUnavailable": 1},
    }


def test_several_replicas_can_share_a_read_write_many_claim(tmp_path: Path) -> None:
    """Such a claim needs no special rollout either."""
    docs = _render(tmp_path, {**SHARED_PERSISTENCE, "pdp": {"replicas": 3}})
    [deployment] = _of_kind(docs, "Deployment")
    assert deployment["spec"]["replicas"] == 3
    assert "strategy" not in deployment["spec"]


@pytest.mark.parametrize(
    ("values", "message"),
    [
        pytest.param(
            {**PERSISTENCE, "pdp": {"replicas": 2}},
            "offlineMode.persistence keeps one backup, and pdp.replicas is 2. Set pdp.replicas",
            id="replicas-on-read-write-once",
        ),
        pytest.param(
            {
                "offlineMode": {
                    "enabled": True,
                    "persistence": {"enabled": True, "existingClaim": "my-claim"},
                },
                "pdp": {"replicas": 2},
            },
            "the access modes of an existing claim cannot be changed",
            id="replicas-on-an-existing-claim",
        ),
        pytest.param(
            {"offlineMode": {"persistence": {"enabled": True}}},
            "offlineMode.persistence.enabled needs offlineMode.enabled",
            id="persistence-without-offline-mode",
        ),
        pytest.param(
            {"offlineMode": {"enabled": "false"}},
            'offlineMode.enabled must be true or false, got the string "false"',
            id="enabled-string",
        ),
        pytest.param(
            {"offlineMode": {"enabled": True, "persistence": {"enabled": "false"}}},
            'offlineMode.persistence.enabled must be true or false, got the string "false"',
            id="persistence-string",
        ),
        pytest.param(
            {**OFFLINE, "pdp": {"pdpEnvs": [{"name": "PDP_ENABLE_OFFLINE_MODE", "value": "true"}]}},
            "pdp.pdpEnvs sets PDP_ENABLE_OFFLINE_MODE, which offlineMode.enabled takes care of",
            id="env-set-twice",
        ),
        pytest.param(
            {
                **PERSISTENCE,
                "pdp": {"pdpEnvs": [{"name": "PDP_OFFLINE_MODE_BACKUP_DIR", "value": "/data"}]},
            },
            "pdp.pdpEnvs sets PDP_OFFLINE_MODE_BACKUP_DIR, which offlineMode.enabled takes care of",
            id="another-backup-directory",
        ),
    ],
)
def test_offline_settings_that_cannot_work_fail_to_render(
    tmp_path: Path, values: dict[str, Any], message: str
) -> None:
    """The render says which setting to change."""
    result = _helm_run(tmp_path, TEMPLATE, values)
    assert result.returncode != 0
    assert message in result.stderr

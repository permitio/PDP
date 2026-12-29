from typing import Annotated, cast

from fastapi import Depends, HTTPException, Request
from loguru import logger
from opal_client import OpalClient

from horizon.config import sidecar_config
from horizon.facts.timeout_policy import TimeoutPolicy
from horizon.facts.update_subscriber import DataUpdateSubscriber


def get_opal_client(request: Request) -> OpalClient:
    # Starlette's State holds untyped attributes; horizon/pdp.py sets this one at startup.
    return cast("OpalClient", request.app.state.opal_client)


OpalClientDependency = Annotated[OpalClient, Depends(get_opal_client)]

_data_update_subscriber: DataUpdateSubscriber | None = None


def get_data_update_subscriber(
    opal_client: OpalClientDependency,
) -> DataUpdateSubscriber | None:
    """The subscriber that publishes facts updates and waits for this PDP to apply them.

    None when OPAL's data updater is disabled (OPAL_DATA_UPDATER_ENABLED=false): the PDP then
    applies no data updates, so it has none to publish or wait for.
    """
    data_updater = opal_client.data_updater or None
    if data_updater is None:
        return None
    global _data_update_subscriber  # noqa: PLW0603 - built on first use, then shared by every request
    if _data_update_subscriber is None:
        _data_update_subscriber = DataUpdateSubscriber(data_updater)

    return _data_update_subscriber


DataUpdateSubscriberDependency = Annotated[
    DataUpdateSubscriber | None, Depends(get_data_update_subscriber)
]


def get_wait_timeout(request: Request) -> float | None:
    wait_timeout = request.headers.get("X-Wait-timeout", sidecar_config.LOCAL_FACTS_WAIT_TIMEOUT)
    if not wait_timeout:
        return None
    try:
        wait_timeout = float(wait_timeout)
    except ValueError as e:
        logger.error(f"Invalid X-Wait-timeout header, expected float, got {wait_timeout!r}")
        raise HTTPException(
            status_code=400,
            detail=f"Invalid X-Wait-timeout header, expected float, got {wait_timeout!r}",
        ) from e
    if wait_timeout < 0:
        return None
    return wait_timeout


WaitTimeoutDependency = Annotated[float | None, Depends(get_wait_timeout)]


def get_timeout_policy(request: Request) -> TimeoutPolicy:
    policy_str = request.headers.get("X-Timeout-Policy", sidecar_config.LOCAL_FACTS_TIMEOUT_POLICY)
    try:
        return TimeoutPolicy(policy_str.lower())
    except ValueError as e:
        logger.error(
            f"Invalid X-Timeout-Policy header, expected one of {list(TimeoutPolicy)}, "
            f"got {policy_str!r}"
        )
        raise HTTPException(
            status_code=400,
            detail=(
                "Invalid X-Timeout-Policy header, expected one of "
                f"{[p.value for p in TimeoutPolicy]}, got {policy_str!r}"
            ),
        ) from e


TimeoutPolicyDependency = Annotated[TimeoutPolicy, Depends(get_timeout_policy)]

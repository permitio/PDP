from collections.abc import Callable, Iterable
from typing import Any
from uuid import UUID, uuid4

from fastapi import (
    APIRouter,
    Depends,
    HTTPException,
    Response,
    status,
)
from fastapi import (
    Request as FastApiRequest,
)
from loguru import logger
from opal_common.schemas.data import DataSourceEntry

from horizon.authentication import enforce_pdp_token
from horizon.facts.client import FactsClient, FactsClientDependency
from horizon.facts.dependencies import (
    DataUpdateSubscriberDependency,
    TimeoutPolicyDependency,
    WaitTimeoutDependency,
)
from horizon.facts.opal_forwarder import (
    create_data_source_entry,
    create_data_update_entry,
)
from horizon.facts.timeout_policy import TimeoutPolicy
from horizon.facts.update_subscriber import DataUpdatePublishError, DataUpdateSubscriber

facts_router = APIRouter(dependencies=[Depends(enforce_pdp_token)])


@facts_router.post("/users")
async def create_user(
    request: FastApiRequest,
    client: FactsClientDependency,
    update_subscriber: DataUpdateSubscriberDependency,
    wait_timeout: WaitTimeoutDependency,
    timeout_policy: TimeoutPolicyDependency,
):
    return await forward_request_then_wait_for_update(
        client,
        request,
        update_subscriber,
        wait_timeout,
        path="/users",
        entries_callback=lambda r, body, update_id: [
            create_data_source_entry(
                obj_type="users",
                obj_id=body["id"],
                obj_key=body["key"],
                authorization_header=r.headers["Authorization"],
                update_id=update_id,
            )
        ],
        timeout_policy=timeout_policy,
    )


@facts_router.post("/tenants")
async def create_tenant(
    request: FastApiRequest,
    client: FactsClientDependency,
    update_subscriber: DataUpdateSubscriberDependency,
    wait_timeout: WaitTimeoutDependency,
    timeout_policy: TimeoutPolicyDependency,
):
    return await forward_request_then_wait_for_update(
        client,
        request,
        update_subscriber,
        wait_timeout,
        path="/tenants",
        entries_callback=lambda r, body, update_id: [
            create_data_source_entry(
                obj_type="tenants",
                obj_id=body["id"],
                obj_key=body["key"],
                authorization_header=r.headers["Authorization"],
                update_id=update_id,
            )
        ],
        timeout_policy=timeout_policy,
    )


@facts_router.put("/users/{user_id}")
async def sync_user(
    *,
    request: FastApiRequest,
    client: FactsClientDependency,
    update_subscriber: DataUpdateSubscriberDependency,
    wait_timeout: WaitTimeoutDependency,
    timeout_policy: TimeoutPolicyDependency,
    user_id: str,
):
    return await forward_request_then_wait_for_update(
        client,
        request,
        update_subscriber,
        wait_timeout,
        path=f"/users/{user_id}",
        entries_callback=lambda r, body, update_id: [
            create_data_source_entry(
                obj_type="users",
                obj_id=body["id"],
                obj_key=body["key"],
                authorization_header=r.headers["Authorization"],
                update_id=update_id,
            )
        ],
        timeout_policy=timeout_policy,
    )


@facts_router.patch("/users/{user_id}")
async def update_user(
    *,
    request: FastApiRequest,
    client: FactsClientDependency,
    update_subscriber: DataUpdateSubscriberDependency,
    wait_timeout: WaitTimeoutDependency,
    timeout_policy: TimeoutPolicyDependency,
    user_id: str,
):
    return await forward_request_then_wait_for_update(
        client,
        request,
        update_subscriber,
        wait_timeout,
        path=f"/users/{user_id}",
        entries_callback=lambda r, body, update_id: [
            create_data_source_entry(
                obj_type="users",
                obj_id=body["id"],
                obj_key=body["key"],
                authorization_header=r.headers["Authorization"],
                update_id=update_id,
            )
        ],
        timeout_policy=timeout_policy,
    )


def create_role_assignment_data_entries(
    request: FastApiRequest, body: dict[str, Any], update_id: UUID
) -> Iterable[DataSourceEntry]:
    if not body.get("resource_instance"):
        yield create_data_source_entry(
            obj_type="role_assignments",
            obj_id=body["user_id"],
            obj_key=f"user:{body['user']}",
            authorization_header=request.headers["Authorization"],
            update_id=update_id,
        )
        yield create_data_source_entry(
            obj_type="users",
            obj_id=body["user_id"],
            obj_key=body["user"],
            authorization_header=request.headers["Authorization"],
            update_id=update_id,
        )
    else:
        # note that user_id == subject_id,
        # and user == user_key == subject_key == subject_str
        yield create_data_source_entry(
            obj_type="role_assignments",
            obj_id=body["user_id"],
            obj_key=f"user:{body['user']}",
            authorization_header=request.headers["Authorization"],
            update_id=update_id,
        )


@facts_router.post("/users/{user_id}/roles")
async def assign_user_role(
    *,
    request: FastApiRequest,
    client: FactsClientDependency,
    update_subscriber: DataUpdateSubscriberDependency,
    wait_timeout: WaitTimeoutDependency,
    timeout_policy: TimeoutPolicyDependency,
    user_id: str,
):
    return await forward_request_then_wait_for_update(
        client,
        request,
        update_subscriber,
        wait_timeout,
        path=f"/users/{user_id}/roles",
        entries_callback=create_role_assignment_data_entries,
        timeout_policy=timeout_policy,
    )


@facts_router.delete("/users/{user_id}/roles")
async def unassign_user_role(
    *,
    request: FastApiRequest,
    client: FactsClientDependency,
    update_subscriber: DataUpdateSubscriberDependency,
    wait_timeout: WaitTimeoutDependency,
    timeout_policy: TimeoutPolicyDependency,
    user_id: str,
):
    return await forward_request_then_wait_for_update(
        client,
        request,
        update_subscriber,
        wait_timeout,
        path=f"/users/{user_id}/roles",
        query_params={"return_deleted": True},
        entries_callback=create_role_assignment_data_entries,
        timeout_policy=timeout_policy,
    )


@facts_router.post("/role_assignments")
async def create_role_assignment(
    request: FastApiRequest,
    client: FactsClientDependency,
    update_subscriber: DataUpdateSubscriberDependency,
    wait_timeout: WaitTimeoutDependency,
    timeout_policy: TimeoutPolicyDependency,
):
    return await forward_request_then_wait_for_update(
        client,
        request,
        update_subscriber,
        wait_timeout,
        path="/role_assignments",
        entries_callback=create_role_assignment_data_entries,
        timeout_policy=timeout_policy,
    )


@facts_router.delete("/role_assignments")
async def delete_role_assignment(
    request: FastApiRequest,
    client: FactsClientDependency,
    update_subscriber: DataUpdateSubscriberDependency,
    wait_timeout: WaitTimeoutDependency,
    timeout_policy: TimeoutPolicyDependency,
):
    return await forward_request_then_wait_for_update(
        client,
        request,
        update_subscriber,
        wait_timeout,
        path="/role_assignments",
        entries_callback=create_role_assignment_data_entries,
        timeout_policy=timeout_policy,
        query_params={"return_deleted": True},
    )


@facts_router.post("/resource_instances")
async def create_resource_instance(
    request: FastApiRequest,
    client: FactsClientDependency,
    update_subscriber: DataUpdateSubscriberDependency,
    wait_timeout: WaitTimeoutDependency,
    timeout_policy: TimeoutPolicyDependency,
):
    return await forward_request_then_wait_for_update(
        client,
        request,
        update_subscriber,
        wait_timeout,
        path="/resource_instances",
        entries_callback=lambda r, body, update_id: [
            create_data_source_entry(
                obj_type="resource_instances",
                obj_id=body["id"],
                obj_key=f"{body['resource']}:{body['key']}",
                authorization_header=r.headers["Authorization"],
                update_id=update_id,
            ),
        ],
        timeout_policy=timeout_policy,
    )


@facts_router.patch("/resource_instances/{instance_id}")
async def update_resource_instance(
    *,
    request: FastApiRequest,
    client: FactsClientDependency,
    update_subscriber: DataUpdateSubscriberDependency,
    wait_timeout: WaitTimeoutDependency,
    timeout_policy: TimeoutPolicyDependency,
    instance_id: str,
):
    return await forward_request_then_wait_for_update(
        client,
        request,
        update_subscriber,
        wait_timeout,
        path=f"/resource_instances/{instance_id}",
        entries_callback=lambda r, body, update_id: [
            create_data_source_entry(
                obj_type="resource_instances",
                obj_id=body["id"],
                obj_key=f"{body['resource']}:{body['key']}",
                authorization_header=r.headers["Authorization"],
                update_id=update_id,
            ),
        ],
        timeout_policy=timeout_policy,
    )


@facts_router.post("/relationship_tuples")
async def create_relationship_tuple(
    request: FastApiRequest,
    client: FactsClientDependency,
    update_subscriber: DataUpdateSubscriberDependency,
    wait_timeout: WaitTimeoutDependency,
    timeout_policy: TimeoutPolicyDependency,
):
    return await forward_request_then_wait_for_update(
        client,
        request,
        update_subscriber,
        wait_timeout,
        path="/relationship_tuples",
        entries_callback=lambda r, body, update_id: [
            create_data_source_entry(
                obj_type="relationships",
                obj_id=body["object_id"],
                obj_key=body["object"],
                authorization_header=r.headers["Authorization"],
                update_id=update_id,
            ),
        ],
        timeout_policy=timeout_policy,
    )


def cast_delete_200_to_204(response: Response) -> Response:
    if response.status_code == status.HTTP_200_OK:
        return Response(status_code=204)
    return response


async def forward_request_without_local_update(
    client: FactsClient,
    request: FastApiRequest,
    *,
    path: str,
    query_params: dict[str, Any] | None = None,
) -> Response:
    """Forward a facts write from a PDP whose OPAL data updater is disabled.

    Returns the backend's response.

    Such a PDP applies no data updates, so it has none to publish or wait for, and X-Wait-timeout
    and X-Timeout-Policy do not apply. The write goes out without the consistent-update header: that
    header tells the control plane this PDP publishes the change itself, so the control plane sends
    no data update for it to any PDP in the environment.
    """
    if "X-Wait-timeout" in request.headers:
        logger.debug(
            "Ignoring X-Wait-timeout: OPAL's data updater is disabled, so this PDP "
            "does not apply facts updates and has none to wait for"
        )
    response = await client.send_forward_request(request, path, query_params=query_params)
    return client.convert_response(response)


async def forward_request_then_wait_for_update(
    client: FactsClient,
    request: FastApiRequest,
    update_subscriber: DataUpdateSubscriber | None,
    wait_timeout: float | None,
    *,
    path: str,
    update_id: UUID | None = None,
    entries_callback: Callable[[FastApiRequest, dict[str, Any], UUID], Iterable[DataSourceEntry]],
    timeout_policy: TimeoutPolicy = TimeoutPolicy.IGNORE,
    query_params: dict[str, Any] | None = None,
) -> Response:
    if update_subscriber is None:
        return await forward_request_without_local_update(
            client, request, path=path, query_params=query_params
        )

    _update_id = update_id or uuid4()
    response = await client.send_forward_request(
        request, path, query_params=query_params, is_consistent_update=True
    )
    body = client.extract_body(response)
    if body is None:
        return client.convert_response(response)

    try:
        data_update_entry = create_data_update_entry(
            list(entries_callback(request, body, _update_id)), update_id=_update_id
        )
    except KeyError as e:
        logger.warning(
            f"Missing required field {e.args[0]} in the response body, skipping wait for update."
        )
        return client.convert_response(response)

    try:
        wait_result = await update_subscriber.publish_and_wait(
            data_update_entry,
            timeout=wait_timeout,
        )
    except DataUpdatePublishError as e:
        if timeout_policy == TimeoutPolicy.FAIL:
            logger.error(
                f"Data update {_update_id} could not be confirmed as published ({e}); "
                "failing the request per the timeout policy"
            )
            raise HTTPException(
                status_code=status.HTTP_424_FAILED_DEPENDENCY,
                detail=f"Update could not be confirmed as published: {e}",
            ) from e
        logger.warning(
            f"Data update {_update_id} could not be confirmed as published ({e}); "
            "returning the backend response per the timeout policy"
        )
        return client.convert_response(response)
    if wait_result:
        return client.convert_response(response)
    if timeout_policy == TimeoutPolicy.FAIL:
        logger.error("Timeout waiting for update and policy is set to fail")
        raise HTTPException(
            status_code=status.HTTP_424_FAILED_DEPENDENCY,
            detail="Timeout waiting for update to be received",
        )
    logger.warning("Timeout waiting for update and policy is set to ignore")
    return client.convert_response(response)


@facts_router.api_route(
    "/{full_path:path}",
    methods=["DELETE", "GET", "HEAD", "OPTIONS", "PATCH", "POST", "PUT"],
    include_in_schema=False,
)
async def forward_remaining_requests(
    request: FastApiRequest, client: FactsClientDependency, full_path: str
):
    forward_request = await client.build_forward_request(request, full_path)
    response = await client.send(forward_request, stream=True)
    return client.convert_response(response, stream=True)

from typing import Any
from uuid import UUID

from horizon.enforcer.schemas import BaseSchema


class KongAuthorizationInputRequestHttp(BaseSchema):
    host: str
    port: int
    # Any key type, as a bare dict allowed (see AuthorizationResult in schemas.py).
    tls: dict[Any, Any]
    method: str
    scheme: str
    path: str
    querystring: dict[str, str]
    headers: dict[str, str]


class KongAuthorizationInputRequest(BaseSchema):
    http: KongAuthorizationInputRequestHttp


class KongAuthorizationInputService(BaseSchema):
    host: str
    created_at: int
    connect_timeout: int
    id: UUID
    procotol: str
    name: str
    read_timeout: int
    port: int
    updated_at: int
    ws_id: UUID
    retries: int
    write_timeout: int


class KongAuthorizationInputRouteService(BaseSchema):
    id: UUID


class KongAuthorizationInputRoute(BaseSchema):
    id: UUID
    paths: list[str]
    protocols: list[str]
    strip_path: bool
    created_at: int
    ws_id: UUID
    request_buffering: bool
    updated_at: int
    preserve_host: bool
    regex_priority: int
    response_buffering: bool
    https_redirect_status_code: int
    path_handling: str
    service: KongAuthorizationInputRouteService


class KongAuthorizationInputConsumer(BaseSchema):
    id: UUID
    username: str


class KongAuthorizationInput(BaseSchema):
    request: KongAuthorizationInputRequest
    client_ip: str | None = None
    service: KongAuthorizationInputService | None = None
    route: KongAuthorizationInputRoute | None = None
    consumer: KongAuthorizationInputConsumer | None = None


class KongAuthorizationQuery(BaseSchema):
    """the format of is_allowed_kong() input"""

    input: KongAuthorizationInput


class KongWrappedAuthorizationQuery(BaseSchema):
    user: dict[Any, Any]
    resource: dict[Any, Any]
    action: str


class KongAuthorizationResult(BaseSchema):
    result: bool = False

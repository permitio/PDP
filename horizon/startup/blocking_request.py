from http import HTTPStatus
from typing import Any

import requests

from horizon.startup.exceptions import ControlPlaneResponseError, InvalidPDPTokenError

_SUCCESS_STATUSES = range(200, 300)


def _describe_status(status_code: int) -> str:
    """The status with its standard phrase, when it has one. Never the server's own text."""
    try:
        return f"HTTP {status_code} {HTTPStatus(status_code).phrase}"
    except ValueError:
        return f"HTTP {status_code}"


def _json_object(method: str, url: str, response: requests.Response) -> dict[str, Any]:
    """Return the JSON object a 2xx response holds, and raise on any other response.

    The status decides first, also when the answer has a JSON body. The errors name the status and
    what is wrong with the body, never the body itself.

    Raises:
        InvalidPDPTokenError: the status is 401.
        ControlPlaneResponseError: any other status outside 2xx, or a body that is not a JSON
            object.
    """
    status_code = response.status_code
    if status_code == HTTPStatus.UNAUTHORIZED:
        msg = f"{method} {url} returned HTTP 401 Unauthorized: the control plane rejected the key."
        raise InvalidPDPTokenError(msg)

    answer = f"{method} {url} returned {_describe_status(status_code)}"
    if status_code not in _SUCCESS_STATUSES:
        raise ControlPlaneResponseError(answer, status_code)
    try:
        body = response.json()
    except ValueError:
        # Not chained: the parser's error carries the whole body.
        msg = f"{answer} with a body that is not JSON"
        raise ControlPlaneResponseError(msg, status_code) from None
    if not isinstance(body, dict):
        msg = f"{answer} with a body that is not a JSON object"
        raise ControlPlaneResponseError(msg, status_code)
    return body


class BlockingRequest:
    def __init__(
        self,
        token: str | None,
        extra_headers: dict[str, str | None] | None = None,
        timeout: float = 60,
    ):
        self._token = token
        self._extra_headers = {k: v for k, v in (extra_headers or {}).items() if v is not None}
        self._timeout = timeout

    def _headers(self) -> dict[str, str]:
        headers = {}
        if self._token is not None:
            headers["Authorization"] = f"Bearer {self._token}"

        headers.update(self._extra_headers)
        return headers

    def get(self, url: str, params=None) -> dict[str, Any]:
        """Utility method to send a *blocking* HTTP GET request and get the response back."""
        response = requests.get(url, headers=self._headers(), params=params, timeout=self._timeout)
        return _json_object("GET", url, response)

    def post(self, url: str, payload: dict[str, Any] | None = None, params=None) -> dict[str, Any]:
        """Utility method to send a *blocking* HTTP POST request with a JSON payload.

        Gets the response back.
        """
        response = requests.post(
            url, json=payload, headers=self._headers(), params=params, timeout=self._timeout
        )
        return _json_object("POST", url, response)

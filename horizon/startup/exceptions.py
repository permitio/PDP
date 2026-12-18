from http import HTTPStatus

import requests

_CLIENT_ERRORS = range(400, 500)
# The 4xx statuses that ask for the same request again later.
_RETRYABLE_CLIENT_ERRORS = frozenset({HTTPStatus.REQUEST_TIMEOUT, HTTPStatus.TOO_MANY_REQUESTS})


class NoRetryError(Exception): ...


class InvalidPDPTokenError(NoRetryError): ...


class ApiKeyError(Exception): ...


class ControlPlaneResponseError(requests.RequestException):
    """The control plane answered, but not with the JSON object it was asked for.

    It is a ``requests.RequestException``, as a failed connection is, so callers handle an answer
    they cannot use the way they handle no answer at all.
    """

    def __init__(self, message: str, status_code: int) -> None:
        super().__init__(message)
        self.status_code = status_code

    @property
    def is_rejected_request(self) -> bool:
        """Whether the status blames the request itself: a 4xx other than 408 and 429."""
        return (
            self.status_code in _CLIENT_ERRORS and self.status_code not in _RETRYABLE_CLIENT_ERRORS
        )


class IncompleteRemoteConfigError(Exception):
    """The control plane's config parses, but lacks a part the PDP cannot run without."""

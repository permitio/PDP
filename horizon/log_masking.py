"""What OPAL's masking leaves of a decision in the PDP's log lines.

In a log line OPAL writes ``***`` for each quoted value whose name is that of a credential, such as
``"token": "..."``. OPAL 0.10.0 counts ``key`` among these names, and in a decision that is the name
of the user's and the resource's key. It also ends a value at the first quote in it, so a line of
JSON is not JSON any more when a masked value has a quote in it.

OPAL has no setting for either. Remove this module when the pin of opal-common moves to a release
that needs neither change: horizon/tests/test_log_masking.py fails on every other version.
PER-22039.
"""

import re

from opal_common import http_utils


def _quoted_pair(name: str) -> re.Pattern[str]:
    """OPAL's pattern of a quoted name and its quoted value, in JSON or the repr of a dict.

    A quote in the value has a backslash before it. In JSON that is itself a string in JSON
    (``nested``) the closing quote has one, and a quote in the value has three. A value without a
    closing quote ends at the first such quote in it, as in OPAL's own pattern.
    """
    return re.compile(
        rf"(?P<prefix>(?P<q>\\?[\"'])(?P<name>{name})(?P=q)\s*:\s*(?P<vq>(?P<nested>\\)?[\"']))"
        r"(?P<value>"
        r"(?:[^\\\"'\n]++|(?(nested)(?:\\{4}|\\{3}[\"'])|\\.)|(?!(?P=vq))[\\\"'])*+(?=(?P=vq))"
        r"|.*?)(?P=vq)"
    )


_PAIR = _quoted_pair(r"[A-Za-z0-9_.\-]{1,128}")
_AUTHORIZATION_PAIR = _quoted_pair(r"(?i:(?:proxy-)?authorization)")
_opal_mask_pair = http_utils._mask_sensitive_pair  # noqa: SLF001 - see the module's docstring


def _mask_pair(match: re.Match[str]) -> str:
    """Mask the value as OPAL does, unless its name is ``key``."""
    masked = match[0] if match["name"] == "key" else _opal_mask_pair(match)
    if masked != match[0]:
        return masked
    # The value stays as it is, but for the pairs in it: it can be JSON too.
    return f"{match['prefix']}{_PAIR.sub(_mask_pair, match['value'])}{match['vq']}"


def show_object_keys_in_logs() -> None:
    """Have every log line of this process show the values named ``key``, and stay JSON if it was.

    Every other name that OPAL masks stays masked, such as ``api_key``, and so does a parameter
    named ``key`` in a URL. Of a value named ``key``, only the pairs, headers and URLs in it that
    OPAL masks are.
    """
    http_utils._QUOTED_PAIR_RE = _PAIR  # noqa: SLF001 - see the module's docstring
    http_utils._QUOTED_AUTH_HEADER_RE = _AUTHORIZATION_PAIR  # noqa: SLF001 - as above
    # To ty, each function is a type of its own.
    http_utils._mask_sensitive_pair = _mask_pair  # ty: ignore[invalid-assignment]  # noqa: SLF001

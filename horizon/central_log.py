"""The handler that ships the PDP's log to a central log drain (``PDP_CENTRAL_LOG_ENABLED``)."""

import functools
import json
import logging
from typing import Any, override

from logzio.handler import LogzioHandler
from opal_common.http_utils import redact_sensitive_text
from opal_common.logging_utils.scrubbing import escape_control_characters


@functools.lru_cache(maxsize=1024)
def _hides_values_of(name: str) -> bool:
    """Whether OPAL writes ``***`` for a quoted value with this name."""
    return redact_sensitive_text(f'"{name}": "-"').endswith('"***"')


def _mask_text(text: str) -> str:
    """The text masked as on the console, where OPAL first writes each line break as an escape.

    OPAL's patterns end a quoted value at a line break. A value with one in it is masked only in
    the text without line breaks, and then that text is the answer.
    """
    masked = redact_sensitive_text(text)
    one_line = escape_control_characters(masked)
    if one_line == masked:
        return masked
    masked_line = redact_sensitive_text(one_line)
    return masked if masked_line == one_line else masked_line


def _mask_value(value: Any, name: str = "") -> Any:  # noqa: ANN401 - any value of a JSON document
    if not isinstance(value, str):
        return value
    return "***" if _hides_values_of(name) else _mask_text(value)


def _mask_strings(document: dict[str, Any]) -> None:
    """Mask each string in a JSON document on its own, in place.

    Not recursive: a user's attributes can be nested deeper than Python calls can.
    """
    pending: list[Any] = [document]
    while pending:
        branch = pending.pop()
        if isinstance(branch, dict):
            items = [(_mask_text(name), _mask_value(value, name)) for name, value in branch.items()]
            branch.clear()
            branch.update(items)
            pending.extend(branch.values())
        elif isinstance(branch, list):
            branch[:] = [_mask_value(value) for value in branch]
            pending.extend(branch)


class CentralLogHandler(LogzioHandler):
    """Ships each record masked as OPAL masks the lines of the console and the log file.

    OPAL masks what it writes itself. In a record for another sink it masks only the message and
    the extra values that are strings: a traceback and a dict stay as they are.

    For a sink with ``serialize=True``: the record then has loguru's ``text`` and ``record``.
    """

    @override
    def format_message(self, message: logging.LogRecord) -> dict[str, Any]:
        """The record's fields, masked in every one of them.

        ``message`` holds the text and the record once more, as JSON. It is written again from
        the masked ones: OPAL's patterns do not see a value in JSON that is inside other JSON,
        and what they change in JSON can end up as text that is none.
        """
        fields = super().format_message(message)
        del fields["message"]  # written again below
        masked = json.loads(json.dumps(fields, default=str))
        _mask_strings(masked)
        masked["message"] = json.dumps(
            {"text": masked["text"], "record": masked["record"]}, ensure_ascii=False
        )
        return masked

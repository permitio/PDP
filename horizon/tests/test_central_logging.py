"""The sink that ships the PDP's logs to a central log drain (``PDP_CENTRAL_LOG_ENABLED``)."""

import json
import subprocess
import sys
import textwrap
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]


def test_sink_starts_no_helper_process() -> None:
    """Turning the sink on leaves no extra process running beside Horizon (PER-21353).

    loguru builds the sink's queue from multiprocessing locks. With forkserver, Linux's default
    start method since Python 3.14, those locks keep a resource tracker process running, which
    warns about leaked semaphores every time the PDP stops. Runs in a child interpreter: the sink
    is process-wide. The child ships nothing: the real handler has a thread that sends every few
    seconds, and the child would wait for it when it ends.
    """
    code = """
    import logging
    from multiprocessing import resource_tracker
    import horizon.pdp
    from horizon.config import sidecar_config
    from horizon.pdp import PermitPDP, logger
    horizon.pdp.CentralLogHandler = lambda **_: logging.NullHandler()
    sidecar_config.CENTRAL_LOG_ENABLED = True
    sidecar_config.CENTRAL_LOG_TOKEN = "fake-token"
    before = len(logger._core.handlers)
    PermitPDP._configure_cloud_logging(object())  # self is unused
    print("sinks added:", len(logger._core.handlers) - before)
    print("tracker pid:", resource_tracker._resource_tracker._pid)
    """
    result = subprocess.run(
        [sys.executable, "-c", textwrap.dedent(code)],
        cwd=REPO_ROOT,
        capture_output=True,
        text=True,
        timeout=120,
        check=False,  # asserted below, with stderr
    )
    assert result.returncode == 0, result.stderr
    assert result.stdout.splitlines()[-2:] == ["sinks added: 1", "tracker pid: None"]


def test_records_are_masked_as_on_the_console() -> None:
    """A record keeps its message, its keys and its traceback, but no credential (PER-22928).

    Runs in a child interpreter, with a sender that keeps the records instead of sending them.
    """
    code = """
    import json
    import logging
    import sys
    from logzio import handler
    from opal_common.logger import configure_logs
    from horizon.config import sidecar_config
    from horizon.log_masking import show_object_keys_in_logs
    from horizon.pdp import PermitPDP, logger

    credential, local_value = sys.argv[1:]
    sent = []

    class Sender:
        def __init__(self, **_):
            pass

        def append(self, record):
            sent.append(json.loads(json.dumps(record)))

        def flush(self):
            pass

    handler.LogzioSender = Sender
    sidecar_config.CENTRAL_LOG_ENABLED = True
    sidecar_config.CENTRAL_LOG_TOKEN = "fake-token"
    show_object_keys_in_logs()
    configure_logs()
    PermitPDP._configure_cloud_logging(object())  # self is unused
    logger.complete()
    sent.clear()

    try:
        try:
            json.loads(local_value)  # loguru shows variables only for code that is in a file
        except ValueError as error:
            headers = {"authorization": f"Bearer {credential}"}
            raise ValueError(f"refused {headers}") from error
    except ValueError:
        logger.exception("A request failed")
    as_json = json.dumps({"token": credential})
    attributes = {"token": credential, "since": {1, 2}, "session": as_json}
    logger.info("A decision", debug={"user": {"key": "alice", "attributes": attributes}})
    logging.getLogger("a.library").warning("the reply: %s", as_json)
    try:
        raise ValueError(f"https://example.com/?token=\\u00e9{credential} {as_json}")
    except ValueError:
        logger.exception("A fetch failed")
    logger.warning("cut short: {}", str(headers)[:-2])
    logger.info("two lines", reply={"body": f'"private_key": "BEGIN\\n{credential}"'})
    nested = {"https://user:password@example.com": "allowed"}
    for _ in range(1100):  # deeper than Python's limit of nested calls
        nested = {"nested": nested}
    logger.info("a deep one", debug=nested)
    logger.complete()
    print(json.dumps(sent))
    """
    credential, local_value = "fake-credential", "value-of-a-variable"
    result = subprocess.run(
        [sys.executable, "-c", textwrap.dedent(code), credential, local_value],
        cwd=REPO_ROOT,
        capture_output=True,
        text=True,
        timeout=120,
        check=False,  # asserted below, with stderr
    )
    assert result.returncode == 0, result.stderr
    shipped = result.stdout.splitlines()[-1]
    records = json.loads(shipped)
    failed, decided, *_ = records

    messages = ["A request failed", "A decision", "the reply: ", "A fetch failed", "cut short: "]
    messages += ["two lines", "a deep one"]
    assert len(records) == len(messages)
    for record, message in zip(records, messages, strict=True):
        assert message in record["text"]
        assert json.loads(record["message"]) == {key: record[key] for key in ("text", "record")}
    assert "\nValueError: refused" in failed["text"]
    assert "ValueError: refused" in failed["exception"]
    user = decided["extra"]["debug"]["user"]
    assert user["key"] == "alice"
    assert user["attributes"]["token"] == "***"
    assert json.loads(user["attributes"]["session"]) == {"token": "***"}
    assert '{"https://***@example.com": "allowed"}' in shipped
    assert credential not in shipped
    assert local_value not in shipped

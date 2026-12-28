"""The sink that ships the PDP's logs to a central log drain (``PDP_CENTRAL_LOG_ENABLED``)."""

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
    is process-wide.
    """
    code = """
    from multiprocessing import resource_tracker
    from horizon.config import sidecar_config
    from horizon.pdp import PermitPDP, logger
    sidecar_config.CENTRAL_LOG_ENABLED = True
    sidecar_config.CENTRAL_LOG_TOKEN = "fake-token"
    sidecar_config.CENTRAL_LOG_DRAIN_URL = "http://127.0.0.1:9"  # nothing listens there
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

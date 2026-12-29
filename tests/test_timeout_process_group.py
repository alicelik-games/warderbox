"""A process-isolated tool that times out is stopped together with every
process it started, so a subprocess cannot carry the work on."""

from __future__ import annotations

import os
import subprocess
import sys
import time

import pytest

from warderbox import WarderBox
from warderbox.timeout import TimeoutExecutor, TimeoutPolicy

pytestmark = pytest.mark.skipif(sys.platform == "win32", reason="needs fork")


def _alive(pid: int) -> bool:
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    # A zombie waiting to be reaped is not running.
    out = subprocess.run(["ps", "-o", "stat=", "-p", str(pid)], capture_output=True, text=True)
    return bool(out.stdout.strip()) and not out.stdout.strip().startswith("Z")


def _gone(pid: int, within: float = 5.0) -> bool:
    deadline = time.time() + within
    while time.time() < deadline:
        if not _alive(pid):
            return True
        time.sleep(0.05)
    return False


def test_subprocesses_of_a_timed_out_tool_are_stopped(tmp_path):
    pid_file = tmp_path / "pids"
    shield = WarderBox()
    shield.set_timeout(TimeoutExecutor(TimeoutPolicy(default_seconds=0.5, isolation="process")))

    @shield.tool()
    def migrate() -> str:
        child = subprocess.Popen(["sleep", "30"])
        grandchild = subprocess.Popen(["sh", "-c", "sleep 30 & echo $! ; wait"],
                                      stdout=subprocess.PIPE, text=True)
        nested = grandchild.stdout.readline().strip()
        pid_file.write_text(f"{child.pid} {grandchild.pid} {nested}")
        time.sleep(30)
        return "done"

    result = migrate()

    assert result.error and "timeout" in result.error.lower()
    pids = [int(p) for p in pid_file.read_text().split()]
    assert len(pids) == 3
    for pid in pids:
        assert _gone(pid), f"process {pid} still running"


def test_finished_tool_returns_normally(tmp_path):
    shield = WarderBox()
    shield.set_timeout(TimeoutExecutor(TimeoutPolicy(default_seconds=5, isolation="process")))

    @shield.tool()
    def quick() -> str:
        return subprocess.run(["echo", "hi"], capture_output=True, text=True).stdout.strip()

    result = quick()
    assert result.success and result.output == "hi"


@pytest.mark.parametrize("seconds", [0, -1, float("nan"), float("inf"), "30", True])
def test_invalid_deadlines_are_refused(seconds):
    with pytest.raises((ValueError, TypeError)):
        TimeoutPolicy(default_seconds=seconds)
    with pytest.raises((ValueError, TypeError)):
        TimeoutPolicy(tool_timeouts={"t": seconds})
    with pytest.raises((ValueError, TypeError)):
        TimeoutExecutor(TimeoutPolicy()).execute("t", lambda: 1, timeout_override=seconds)


def test_small_override_is_not_replaced_by_the_default():
    from warderbox.timeout import TimeoutError as ToolTimeout

    executor = TimeoutExecutor(TimeoutPolicy(default_seconds=30))
    start = time.time()
    with pytest.raises(ToolTimeout):
        executor.execute("t", lambda: time.sleep(2), timeout_override=0.1)
    assert time.time() - start < 1.5

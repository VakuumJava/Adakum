"""Bound subprocess output while it is produced, with a group timeout on POSIX."""
from dataclasses import dataclass
import math
import os
import selectors
import signal
import subprocess
import time


@dataclass
class Result:
    returncode: int
    stdout: bytes
    stderr: bytes
    duration: float
    error: str = ''


def run(argv, *, cwd=None, env=None, timeout=60, max_output=2 * 1024 * 1024):
    if not math.isfinite(timeout) or timeout <= 0 or max_output < 1:
        raise ValueError('positive timeout and output limit required')
    start = time.monotonic()
    proc = subprocess.Popen(argv, cwd=cwd, env=env, stdin=subprocess.DEVNULL,
                            stdout=subprocess.PIPE, stderr=subprocess.PIPE, start_new_session=True)
    output = {'stdout': bytearray(), 'stderr': bytearray()}
    total, error, killed_at = 0, '', None

    def stop(reason):
        nonlocal error, killed_at
        if not error:
            error, killed_at = reason, time.monotonic()
        try:
            os.killpg(proc.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass

    try:
        with selectors.DefaultSelector() as selector:
            for name in output:
                pipe = getattr(proc, name)
                os.set_blocking(pipe.fileno(), False)
                selector.register(pipe, selectors.EVENT_READ, name)
            while selector.get_map():
                stamp = time.monotonic()
                if not error and stamp - start >= timeout:
                    stop('timeout')
                if killed_at is not None and stamp - killed_at > 1:
                    break
                for key, _ in selector.select(.05):
                    chunk = os.read(key.fileobj.fileno(), 65536)
                    if not chunk:
                        selector.unregister(key.fileobj)
                        continue
                    keep = min(len(chunk), max(0, max_output - total))
                    output[key.data].extend(chunk[:keep])
                    total += keep
                    if keep < len(chunk) and not error:
                        stop('output_limit')
            if proc.poll() is None:
                remaining = max(.01, timeout - (time.monotonic() - start))
                try:
                    proc.wait(timeout=remaining)
                except subprocess.TimeoutExpired:
                    stop('timeout')
            proc.wait(timeout=2)
    finally:
        if proc.poll() is None:
            stop('interrupted')
            proc.wait(timeout=2)
        proc.stdout.close()
        proc.stderr.close()
    return Result(proc.returncode, bytes(output['stdout']), bytes(output['stderr']),
                  time.monotonic() - start, error)

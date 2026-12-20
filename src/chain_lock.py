from __future__ import annotations

from contextlib import contextmanager
from pathlib import Path
import os
import threading
import time

_CHAIN_THREAD_LOCKS: dict[str, threading.Lock] = {}
_CHAIN_REGISTRY_LOCK = threading.Lock()


def _thread_lock_for(path: Path) -> threading.Lock:
    key = str(path.resolve())
    with _CHAIN_REGISTRY_LOCK:
        return _CHAIN_THREAD_LOCKS.setdefault(key, threading.Lock())


@contextmanager
def chain_exclusive_lock(target_path: Path, timeout_s: float = 5.0):
    """Cross-platform advisory process lock plus an in-process thread lock."""
    lock_path = target_path.parent / f".{target_path.name}.lock"
    lock_path.parent.mkdir(parents=True, exist_ok=True)
    t_lock = _thread_lock_for(lock_path)
    deadline = time.monotonic() + timeout_s
    with t_lock:
        fd = os.open(str(lock_path), os.O_CREAT | os.O_RDWR, 0o600)
        try:
            if os.name == "nt":
                import msvcrt
                # msvcrt.locking locks a byte range; ensure byte zero exists.
                if os.fstat(fd).st_size == 0:
                    os.write(fd, b"\0")
                    os.lseek(fd, 0, os.SEEK_SET)
                while True:
                    try:
                        os.lseek(fd, 0, os.SEEK_SET)
                        msvcrt.locking(fd, msvcrt.LK_NBLCK, 1)
                        break
                    except OSError:
                        if time.monotonic() >= deadline:
                            raise TimeoutError(f"Timed out waiting for chain lock: {lock_path}")
                        time.sleep(0.01)
                try:
                    yield lock_path
                finally:
                    os.lseek(fd, 0, os.SEEK_SET)
                    msvcrt.locking(fd, msvcrt.LK_UNLCK, 1)
            else:
                import fcntl
                while True:
                    try:
                        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                        break
                    except BlockingIOError:
                        if time.monotonic() >= deadline:
                            raise TimeoutError(f"Timed out waiting for chain lock: {lock_path}")
                        time.sleep(0.01)
                try:
                    yield lock_path
                finally:
                    fcntl.flock(fd, fcntl.LOCK_UN)
        finally:
            os.close(fd)

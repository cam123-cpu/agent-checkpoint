"""One writer at a time for the settings files (`keys.json`, `policy.json`), across processes.

The command line manages keys and policy while the server runs. Reading a file, changing it and
writing it back is only safe if nobody else writes in between: otherwise the second writer puts
back what the first removed, and a revoked key works again. The operating system releases the
lock if a process dies, so a crash can't leave it held.
"""

from __future__ import annotations

import os
import secrets
import threading
import time
from contextlib import contextmanager

LOCK_SECONDS = 10.0
REPLACE_SECONDS = 5.0


class SettingsBusy(TimeoutError):
    """Another process held the lock too long. Nothing was changed."""


if os.name == "nt":
    import msvcrt

    def _try_lock(fd: int) -> bool:
        os.lseek(fd, 0, os.SEEK_SET)
        try:
            msvcrt.locking(fd, msvcrt.LK_NBLCK, 1)
            return True
        except OSError:
            return False

    def _unlock(fd: int) -> None:
        os.lseek(fd, 0, os.SEEK_SET)
        msvcrt.locking(fd, msvcrt.LK_UNLCK, 1)
else:
    import fcntl

    def _try_lock(fd: int) -> bool:
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            return True
        except OSError:
            return False

    def _unlock(fd: int) -> None:
        fcntl.flock(fd, fcntl.LOCK_UN)


class FileLock:
    """Held by one thread of one process at a time; the same thread may take it again."""

    def __init__(self, path: str):
        self.path = path
        self._thread = threading.RLock()
        self._depth = 0
        self._fd = -1

    @contextmanager
    def __call__(self):
        deadline = time.monotonic() + LOCK_SECONDS
        if not self._thread.acquire(timeout=LOCK_SECONDS):
            raise SettingsBusy("the settings are being changed by someone else; try again")
        try:
            if self._depth == 0:
                fd = os.open(self.path, os.O_RDWR | os.O_CREAT, 0o600)
                try:
                    while not _try_lock(fd):
                        if time.monotonic() > deadline:
                            raise SettingsBusy("the settings are being changed by another process; try again")
                        time.sleep(0.02)
                except BaseException:
                    os.close(fd)
                    raise
                self._fd = fd
            self._depth += 1
            try:
                yield
            finally:
                self._depth -= 1
                if self._depth == 0:
                    try:
                        _unlock(self._fd)
                    finally:
                        os.close(self._fd)
                        self._fd = -1
        finally:
            self._thread.release()


def _patiently(action):
    """Windows refuses to replace a file while someone reads it, and to open one being replaced."""
    deadline = time.monotonic() + REPLACE_SECONDS
    while True:
        try:
            return action()
        except PermissionError:
            if os.name != "nt" or time.monotonic() > deadline:
                raise
            time.sleep(0.01)


def write_atomic(path: str, text: str) -> None:
    """Replace the file in one step, on disk before it counts. Never a half-written file."""
    tmp = f"{path}.{os.getpid()}.{secrets.token_hex(4)}.tmp"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(text)
            f.flush()
            os.fsync(f.fileno())
        _patiently(lambda: os.replace(tmp, path))
    except BaseException:
        if os.path.exists(tmp):
            os.remove(tmp)
        raise


def read_text(path: str) -> str:
    def read():
        with open(path, encoding="utf-8") as f:
            return f.read()
    return _patiently(read)

"""Local state coordination. Lock files are permanent; never unlink them.

Cooperating writers on a local filesystem only. Copying or restoring old signing
state can still reuse a one-time key; this is not hardware rollback protection.
"""
import errno
import os
import re
import tempfile
import time
from contextlib import contextmanager
from pathlib import Path

from ._parse import load_json

# The errors msvcrt.locking gives when another writer holds the byte: EACCES for a non-blocking ask, EDEADLOCK
# (36 on Windows) for a blocking one that gave up.
_LOCK_HELD = frozenset({errno.EACCES, 36, getattr(errno, 'EDEADLOCK', 36), getattr(errno, 'EDEADLK', 36)})


@contextmanager
def state_lock(path):
    path = Path(path).resolve()
    # The lock file stays empty: flock locks the open file, and msvcrt.locking locks byte 0 of it, which Windows
    # allows past the end of a file, so no byte has to be written for either to hold. A lock file left with one
    # byte in it by another build locks the same way.
    with open(str(path) + '.lock', 'a+b') as handle:
        handle.seek(0)
        if os.name == 'nt':
            import msvcrt
            # LK_LOCK gives up after ten one-second tries and raises OSError, so with more than about ten
            # writers waiting at once some of them fail. Ask without blocking and wait in between, with no
            # deadline: the same behaviour as flock below, which waits until the lock is free.
            # Only a lock held by another writer is waited out (EACCES, or EDEADLOCK, which is errno 36 on
            # Windows); any other failure, such as a volume without byte-range locks, is raised.
            delay = 0.005
            while True:
                try:
                    msvcrt.locking(handle.fileno(), msvcrt.LK_NBLCK, 1)
                    break
                except OSError as exc:
                    if exc.errno not in _LOCK_HELD:
                        raise
                    time.sleep(delay)
                    delay = min(delay * 2, 0.05)
        else:
            import fcntl
            fcntl.flock(handle.fileno(), fcntl.LOCK_EX)
        try:
            yield
        finally:
            handle.seek(0)
            if os.name == 'nt':
                msvcrt.locking(handle.fileno(), msvcrt.LK_UNLCK, 1)
            else:
                fcntl.flock(handle.fileno(), fcntl.LOCK_UN)


# Windows refuses to replace or open a file while another process holds it open without
# sharing: a second signer reading the state, a backup tool, a virus scanner. That is a
# short wait, not a failure, so both operations are retried for a bounded time.
_BUSY_WAIT_SECONDS = 10.0


def _retry_while_busy(operation):
    deadline = time.monotonic() + _BUSY_WAIT_SECONDS
    delay = 0.005
    while True:
        try:
            return operation()
        except PermissionError:
            if os.name != 'nt' or time.monotonic() >= deadline:
                raise
            time.sleep(delay)
            delay = min(delay * 2, 0.2)


def _replace(name, path):
    _retry_while_busy(lambda: os.replace(name, path))


def read_state_text(path):
    """The state file's text, waiting out a moment in which another process is replacing it."""
    return _retry_while_busy(lambda: Path(path).read_text(encoding='utf-8'))


def _no_duplicate_keys(pairs):
    out = {}
    for key, value in pairs:
        if key in out:
            raise ValueError(f"the key {key!r} is given twice")
        out[key] = value
    return out


def _no_constant(name):
    raise ValueError(f"{name} is not a JSON number")


def read_state_json(path):
    """The state file's JSON, read as strictly as a report is: a key given twice (one reader takes the first value,
    another the last, so an editor or a merge that duplicates `next_index` could move it back), NaN or Infinity, and
    nesting past the one limit every reader here applies are each a ValueError, as text that is not JSON is."""
    text = read_state_text(path)
    try:
        return load_json(text, object_pairs_hook=_no_duplicate_keys, parse_constant=_no_constant)
    except RecursionError:
        raise ValueError("signing state nested deeper than this reader follows") from None


_MKSTEMP_PART = re.compile(r'[a-z0-9_]{8}')


def remove_stale_temps(path):
    """Temporary copies of the state left by a writer that was killed between writing and renaming. They hold the
    seed, so they are removed. Call only while holding `state_lock(path)`: no live writer can own one then."""
    path = Path(path)
    prefix = path.name + '.'
    with os.scandir(path.parent) as entries:
        # exactly `<name>.<8 characters from mkstemp>.tmp`: no other key's temporary file has that shape
        stale = [e.path for e in entries if e.name.startswith(prefix) and e.name.endswith('.tmp')
                 and _MKSTEMP_PART.fullmatch(e.name[len(prefix):-len('.tmp')])]
    for name in stale:
        try:
            os.unlink(name)
        except OSError:
            pass


def atomic_write(path, data):
    path = Path(path)
    fd, name = tempfile.mkstemp(prefix=path.name + '.', suffix='.tmp', dir=path.parent)
    try:
        with os.fdopen(fd, 'wb') as handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        _replace(name, path)
        if os.name != 'nt':
            directory = os.open(path.parent, os.O_RDONLY)
            try:
                os.fsync(directory)
            finally:
                os.close(directory)
    finally:
        if os.path.exists(name):
            os.unlink(name)

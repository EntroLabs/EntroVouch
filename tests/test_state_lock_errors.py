"""The Windows lock wait waits out another writer and nothing else.

`state_lock` asks msvcrt for the byte without blocking and sleeps between tries. It once retried on every OSError,
so a failure that is not another writer holding the lock (a volume without byte-range locks, say) was retried for
ever. These tests run the Windows branch on every platform with a stand-in msvcrt module.
"""
import errno
import os
import sys
import threading
import types

import pytest

from entrovouch import _state_io


class _OsAsWindows:
    """The os module, except that it says it is Windows."""
    name = 'nt'

    def __getattr__(self, attr):
        return getattr(os, attr)


def _fake_msvcrt(errors):
    calls = []

    def locking(fd, mode, nbytes):
        calls.append(mode)
        if mode == 'NB' and errors:
            raise OSError(errors.pop(0), 'stand-in')

    return types.SimpleNamespace(LK_NBLCK='NB', LK_UNLCK='UN', locking=locking), calls


def _run_with(monkeypatch, tmp_path, errors):
    fake, calls = _fake_msvcrt(list(errors))
    monkeypatch.setitem(sys.modules, 'msvcrt', fake)
    monkeypatch.setattr(_state_io, 'os', _OsAsWindows())
    with _state_io.state_lock(tmp_path / 'state.json'):
        pass
    return calls


def test_a_lock_held_by_another_writer_is_waited_out(monkeypatch, tmp_path):
    calls = _run_with(monkeypatch, tmp_path, [errno.EACCES, 36, errno.EACCES])
    assert calls == ['NB', 'NB', 'NB', 'NB', 'UN']


@pytest.mark.parametrize('code', [errno.EINVAL, errno.EBADF, errno.ENOSPC])
def test_any_other_lock_failure_is_raised_at_once(monkeypatch, tmp_path, code):
    result = {}

    def attempt():
        try:
            _run_with(monkeypatch, tmp_path, [code] * 1000)
            result['outcome'] = 'acquired'
        except OSError as exc:
            result['outcome'] = exc.errno

    worker = threading.Thread(target=attempt, daemon=True)
    worker.start()
    worker.join(5)
    assert not worker.is_alive(), 'state_lock kept retrying a failure that is not another writer'
    assert result['outcome'] == code


def test_the_two_held_lock_codes_are_the_ones_windows_gives():
    assert errno.EACCES in _state_io._LOCK_HELD
    assert 36 in _state_io._LOCK_HELD
    assert errno.EINVAL not in _state_io._LOCK_HELD

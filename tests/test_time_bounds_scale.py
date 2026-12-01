"""The tests' time bounds are multiplied by SLOW, how many times slower this machine is than the reference: at least 1,
at most 50, and set by hand through ENTROVOUCH_TIME_SCALE."""
import os
import subprocess
import sys
from pathlib import Path

from _speed import SLOW

HERE = Path(__file__).resolve().parent


def _slow_with(env_value):
    env = {k: v for k, v in os.environ.items() if k != "ENTROVOUCH_TIME_SCALE"}
    if env_value is not None:
        env["ENTROVOUCH_TIME_SCALE"] = env_value
    code = "import sys; sys.path.insert(0, sys.argv[1]); import _speed; print(_speed.SLOW)"
    out = subprocess.run([sys.executable, "-c", code, str(HERE)], capture_output=True, text=True, env=env, timeout=120)
    return float(out.stdout.strip())


def test_slow_is_between_one_and_fifty():
    assert 1.0 <= SLOW <= 50.0


def test_slow_is_set_by_hand_and_never_below_one():
    assert _slow_with("3") == 3.0
    assert _slow_with("0.5") == 1.0
    assert 1.0 <= _slow_with(None) <= 50.0

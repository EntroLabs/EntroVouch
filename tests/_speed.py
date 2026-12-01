"""How many times slower this machine's processor is than the one the tests' time bounds were set on.

A test that bounds how long a reading takes measures the CPU time of this process (`time.process_time()`), which other
programs on a busy machine do not add to, and multiplies its bound by `SLOW`, so the bound keeps its meaning on a slower
processor (a shared CI runner, a virtual machine): a reading that takes time in proportion to its input stays inside
it, and one that grows with the square of its input still takes many times longer than any bound. `SLOW` is measured
once per run, as CPU time, on a fixed piece of work: 1 on a machine as fast as the reference or faster, at most 50.
ENTROVOUCH_TIME_SCALE sets it by hand (a number of at least 1). A test that times a child process measures the wall
clock and is bounded the same way."""
import os
import re
import time

# CPU seconds the work below takes on the machine the bounds were set on, the best of three runs
REFERENCE = 0.28
_NAME = re.compile(r"[A-Za-z_]\w*(?:\.\w+)*")


def _work() -> float:
    text = "name.attr = value  # a comment\n" * 20_000
    t = time.process_time()
    for _ in range(24):
        _NAME.findall(text)
        sum(len(line.split()) for line in text.splitlines())
    return time.process_time() - t


def _measure() -> float:
    given = os.environ.get("ENTROVOUCH_TIME_SCALE")
    if given:
        return max(1.0, float(given))
    return max(1.0, min(min(_work() for _ in range(3)) / REFERENCE, 50.0))


SLOW = _measure()

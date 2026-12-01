# Contributing

Issues and pull requests are welcome. A security problem goes through [SECURITY.md](SECURITY.md), not an issue.

**A report of a wrong finding** is most useful with a small input that reproduces it, the command, the version
(`--version` on any command) and what the finding should have said. A finding that is true but unwanted is not a
false finding; [docs/WHAT_IS_READ.md](docs/WHAT_IS_READ.md) says what each tool reads and reports.

**A change to the tools** comes with a test that fails without it. A fix for a false finding asserts both halves:
the false finding is gone, and a true one next to it is still reported. Anything that can change a report on any
tree changes the version (the rule is in `entrovouch/_version.py`) and regenerates `examples/` with
`python examples/regenerate.py`.

**Before a pull request:**

```bash
python -m pytest -q
```

The suite needs only `pytest`; `pip install -e ".[test]"` adds the property-based and schema tests. The workflow in
`.github/workflows/` runs it with those extras on Linux, Windows and macOS under Python 3.11 to 3.14, and with
`pytest` alone on Linux under Python 3.11, 3.14 and 3.15, on every push to `main` and every pull request. The
package itself takes no dependencies outside the standard library.

A test that bounds how long a reading takes measures this process's CPU time, which other programs on a busy machine
do not add to, and multiplies its bound by `SLOW` (`tests/_speed.py`): how many times slower the processor running it
is than the one the bounds were set on, measured once per run on a fixed piece of work, and 1 on one as fast or faster.
A test that times a child process measures the wall clock. Set `ENTROVOUCH_TIME_SCALE` to give `SLOW` by hand.

Contributions are accepted under the project's [Apache License 2.0](LICENSE).

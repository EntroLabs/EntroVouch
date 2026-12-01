"""key_provenance reads a Python file holding many string literals over several lines in time in proportion to it.

The line a credential shape stands on inside such a literal is found in the literal's own source text. That text is
cut from the file's lines, split once per file, exactly as `ast.get_source_segment` cuts it; the standard function
splits the whole source again on every call. Checked here against the standard function on every node of generated
and real sources (CRLF, lone CR, form feed, tabs, non-ASCII text), and a file of 4,000 such literals is read in a few
seconds with one finding on the right line for each."""
from __future__ import annotations

import ast
import random
import subprocess
import sys
from pathlib import Path

import pytest

import entrovouch
from entrovouch import key_provenance as kp
from _speed import SLOW

ROOT = str(Path(entrovouch.__file__).resolve().parent.parent)
B32 = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"


def _ak(i: int) -> str:
    return "AKIA" + "".join(B32[(i >> (5 * k)) % 32] for k in range(4)) + "QRSTUVWXYZ23"


def _many(n: int, nl: str = "\n") -> str:
    return "".join(f"x{i} = '''note{nl}{_ak(i)}{nl}'''{nl}" for i in range(n))


def _same_as_the_standard_function(src: str, multi_line_strings_only: bool = False) -> int:
    tree = ast.parse(src)
    lines = kp._SourceLines(src)
    n = 0
    for node in ast.walk(tree):
        if multi_line_strings_only and not (isinstance(node, ast.Constant) and isinstance(node.value, str)
                                            and (node.end_lineno or 0) > node.lineno):
            continue
        if hasattr(node, "lineno"):
            assert lines.segment(node) == ast.get_source_segment(src, node), (src[:200], ast.dump(node)[:200])
            n += 1
    return n


PIECES = ["x = 1", "s = '''a\nb'''", "t = 'é' + \"ü\"", "\tdef f():\n\t\treturn '''\r\nAKIA'''",
          "d = {'k': '''v\rw'''}", "\f# form feed", "y = ('a'\n     'b')", "z = f'''{1}\n{2}'''",
          "w = r'''\\n\n\\r'''", "u = '中文' ; v = '''\n中\n'''", "if True:\n    q = '''\n\n'''"]
NL = ["\n", "\r\n", "\r"]


def test_the_segment_is_the_standard_functions_on_generated_sources():
    rng = random.Random(20261128)
    checked = 0
    for _ in range(3000):
        nl = rng.choice(NL)
        body = nl.join(rng.choice(PIECES).replace("\n", nl) for _ in range(rng.randint(1, 8))
                       if not rng.random() < 0.05) + rng.choice(["", nl])
        try:
            ast.parse(body)
        except SyntaxError:
            continue
        checked += _same_as_the_standard_function(body)
    assert checked > 20000


def test_the_segment_is_the_standard_functions_on_the_package_itself():
    """Every string literal over several lines in the package's own modules (the nodes the tool cuts)."""
    checked = 0
    for p in sorted(Path(entrovouch.__file__).resolve().parent.glob("*.py")):
        checked += _same_as_the_standard_function(p.read_text(encoding="utf-8"), multi_line_strings_only=True)
    assert checked > 500


def test_each_position_over_several_lines_is_cut_once():
    """Python 3.11 gives every text part and format spec of an f-string the f-string's position; a position is cut
    once however its parts interleave with other literals, and each answer is still the standard function's."""
    joins = []

    class Counting(kp._SourceLines):
        @staticmethod
        def _join(lines, *where):
            joins.append(where)
            return kp._SourceLines._join(lines, *where)

    src = ("x = f'''" + "".join(f'AKIA{B32[i % 32] * 4}QRSTUVWXYZ23 {{v:{{"""\nAKIA{B32[i % 32] * 4}QRSTUVWX23"""}}}}\n'
                                for i in range(40)) + "'''\n")
    tree = ast.parse(src)
    lines = Counting(src)
    nodes = [n for n in ast.walk(tree) if hasattr(n, "lineno") and (n.end_lineno or 0) > n.lineno]
    for node in nodes + nodes[::-1] + nodes:
        assert lines.segment(node) == ast.get_source_segment(src, node)
    assert len(joins) == len(set(joins)) == len({(n.lineno, n.col_offset, n.end_lineno, n.end_col_offset)
                                                 for n in nodes})


def test_no_location_gives_none_as_the_standard_function_does():
    node = ast.Constant("x")
    assert kp._SourceLines("x = 1\n").segment(node) is None
    node.lineno, node.col_offset, node.end_lineno, node.end_col_offset = 1, 0, None, None
    assert kp._SourceLines("x = 1\n").segment(node) is None is ast.get_source_segment("x = 1\n", node)


@pytest.mark.parametrize("nl", ["\n", "\r\n", "\r"])
def test_each_shape_stands_on_its_own_line(tmp_path, nl):
    (tmp_path / "m.py").write_bytes(_many(50, nl).encode())
    r = kp.scan_key_provenance(tmp_path)
    lines = sorted(f["line"] for f in r.findings if f["kind"] == "literal-key")
    assert lines == [3 * i + 2 for i in range(50)]


def test_four_thousand_literals_are_read_in_a_few_seconds(tmp_path):
    (tmp_path / "m.py").write_text(_many(4000), encoding="utf-8")
    code = ("import sys, time; sys.path.insert(0, sys.argv[1]); from entrovouch import key_provenance as kp; "
            "t = time.perf_counter(); r = kp.scan_key_provenance(sys.argv[2]); "
            "print(time.perf_counter() - t, sum(f['kind'] == 'literal-key' for f in r.findings))")
    try:
        p = subprocess.run([sys.executable, "-I", "-c", code, ROOT, str(tmp_path)], capture_output=True, timeout=60)
    except subprocess.TimeoutExpired:
        pytest.fail("not done in 60 seconds")
    assert p.returncode == 0, p.stderr
    took, n = p.stdout.decode().split()
    assert int(n) == 4000
    assert float(took) < 6.0 * SLOW, took

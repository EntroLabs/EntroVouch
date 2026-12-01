"""How key_provenance searches a Python string literal for a provider credential's published shape.

A shape is a mask, and no finding, when the run of characters without a space that holds it has eight or more `x`,
`X` or `*` in a row (`AKIAXXXXXXXX...`, `ghp_xxxx...`, `sk_live_...********`). A mask elsewhere in the same
literal (a masked example on another line, a rule of asterisks, `password=********` before a token) does not hide a
real shape beside it, and the finding is on the real shape's line. The parts of one f-string that share a position
(on Python 3.11) are searched once per pattern."""
from __future__ import annotations

import ast
import time

import pytest

from entrovouch import key_provenance as kp
from _speed import SLOW

K = "AKI" "AIOSFODNN7EXAMPLE"
G = "ghp_" + "aB3dE5fG7hJ9kL1mN3pQ5rS7tU9vW1xY3zA5"
SL = "sk_live_" + "4eC39HqLyjWDarjtT1zdp7dc"
X36 = "x" * 36

MASKED = {
    "aws": 'S = "AKI' 'AXXXXXXXXXXXXXXXX"\n',
    "aws-in-text": 'S = "id = AKI' 'AXXXXXXXXXXXXXXXX please replace"\n',
    "aws-partly-masked": 'S = "AKI' 'A1234XXXXXXXXXXXX"\n',
    "password": 'S = "password=********"\n',
    "github": 'S = "ghp_' + X36 + '"\n',
    "github-partly-masked": 'S = "ghp_aB3dE5fG' + "x" * 30 + '"\n',
    "github-pat": 'S = "github_pat_' + "X" * 30 + '"\n',
    "stripe-mask-after": 'S = "sk_live_abcdefghijklmnop********"\n',
    "slack": 'S = "xox' 'b-123456-XXXXXXXXXXXX"\n',
    "slack-mask-after": 'S = "xox' 'b-1234567890-********"\n',
    "google": 'S = "AIza' + "X" * 35 + '"\n',
    "bearer": 'S = "Authorization: Bearer ' + "x" * 24 + '"\n',
    "bearer-mask-after": 'S = "Authorization: Bearer abcdefghijklmnopqrstuv********"\n',
    "several-lines": 'S = """\nexample:\n  id = AKI' 'AXXXXXXXXXXXXXXXX\n  token = ghp_' + X36 + '\n"""\n',
    "docstring": '"""\nSet AWS_ACCESS_KEY_ID=AKI' 'AXXXXXXXXXXXXXXXX before running.\n"""\n',
    "one-run-with-a-mask": f'S = "id={K},xxxxxxxxxx"\n',
}

BESIDE = {
    "asterisk-rule-in-a-docstring": (f'"""\n********************\nSettings\n********************\nid = {K}\n"""\n', 5),
    "masked-example-then-real": (f'CONF = """\n# example: AKI' f'AXXXXXXXXXXXXXXXX\naws_access_key_id = {K}\n"""\n', 3),
    "real-then-masked-example": (f'CONF = """\naws_access_key_id = {K}\n# example: AKI' 'AXXXXXXXXXXXXXXXX\n"""\n', 2),
    "masked-password-and-a-token": (f'MSG = "password=******** token={G}"\n', 1),
    "placeholder-then-real": (f'S = """\nphone: xxxxxxxxxx\nid = {K}\n"""\n', 3),
    "masked-then-real-of-one-kind": (f'S = """\nstripe = sk_live_{"X" * 24}\nstripe = {SL}\n"""\n', 3),
    "masked-bearer-then-real": ('S = """\nAuthorization: Bearer ' + "x" * 24
                                + '\nAuthorization: Bearer abcDEF123456ghiJKL7890mno\n"""\n', 3),
    "fstring-masked-example-then-real": (f'r = 1\nS = f"""\nexample = AKI' f'AXXXXXXXXXXXXXXXX ({{r}})\nreal = {K}\n"""\n',
                                         4),
}


def _rows(tmp_path, text):
    (tmp_path / "m.py").write_text(text, encoding="utf-8", newline="")
    r = kp.scan_key_provenance(tmp_path)
    return r.verdict, sorted(f["line"] for f in r.findings if "has the shape of" in f["detail"])


@pytest.mark.parametrize("name", sorted(MASKED))
def test_a_masked_value_is_not_a_finding(tmp_path, name):
    assert _rows(tmp_path, MASKED[name]) == ("NOTHING-FOUND", [])


@pytest.mark.parametrize("name", sorted(BESIDE))
def test_a_mask_beside_a_real_shape_does_not_hide_it(tmp_path, name):
    text, line = BESIDE[name]
    assert _rows(tmp_path, text) == ("REVIEW", [line])


def test_the_mask_is_read_per_literal(tmp_path):
    assert _rows(tmp_path, f'A = "# example: AKI' f'AXXXXXXXXXXXXXXXX"\nB = "{K}"\n') == ("REVIEW", [2])
    assert _rows(tmp_path, 'A = "# example: AKI' 'AXXXXXXXXXXXXXXXX"\nB = "nothing here"\n') == ("NOTHING-FOUND", [])


def test_the_first_shape_that_is_not_a_mask_is_returned():
    rx = kp._CREDENTIAL_SHAPES[0][0]
    text = "AKI" "AXXXXXXXXXXXXXXXX AKI" "A1234XXXXXXXXXXXX,AKI" "AIOSFODNN7EXAMPL0 " + K
    m = kp._unmasked_shape(rx, text)
    assert m is not None and m.group() == K
    assert kp._unmasked_shape(rx, "AKI" "AXXXXXXXXXXXXXXXX " * 3) is None
    assert kp._unmasked_shape(rx, K + ",xxxxxxxx " + K) is not None and \
        kp._unmasked_shape(rx, K + ",xxxxxxxx " + K).start() == len(K) + 10
    assert kp._unmasked_shape(rx, "xxxxxxxx\t" + K + "\nxxxxxxxx").group() == K
    assert kp._unmasked_shape(rx, "note: xxxxxxxx " + K).group() == K
    assert kp._unmasked_shape(rx, "") is None and kp._unmasked_shape(rx, "no shape here") is None
    # seven in a row is not a mask
    assert kp._unmasked_shape(rx, K + ",xxxxxxx").group() == K
    assert kp._unmasked_shape(rx, K + ",xxxxxxxx") is None


def test_seven_masking_characters_beside_a_shape_do_not_hide_it(tmp_path):
    assert _rows(tmp_path, f'S = "id={K},xxxxxxx"\n') == ("REVIEW", [1])


@pytest.mark.parametrize("unit, tail", [("AKI" "AXXXXXXXXXXXXXXXX,", ""), ("AKI" "AXXXXXXXXXXXXXXXX ", ""),
                                        ("AKI" "AXXXXXXXXXXXXXXXX\n", ""), ("Bearer xxxxxxxxxxxxxxxxxxxxxxxx ", ""),
                                        (K + ",", "xxxxxxxx")])
def test_many_masked_shapes_are_read_in_time_in_proportion_to_the_text(unit, tail):
    """The last case is one run of shapes joined by commas with the mask at its end: every shape in it is masked,
    and the run is read for a mask once, not once per shape."""
    rx = kp._CREDENTIAL_SHAPES[6 if unit.startswith("Bearer") else 0][0]
    real = " Bearer abcDEF123456ghiJKL7890mno" if unit.startswith("Bearer") else " " + K
    text = unit * (1_000_000 // len(unit)) + tail + real
    t = time.perf_counter()
    m = kp._unmasked_shape(rx, text)
    took = time.perf_counter() - t
    assert m is not None and m.end() == len(text)
    assert took < 5.0 * SLOW, took


def test_the_parts_of_an_fstring_that_share_a_position_are_searched_once_per_pattern():
    """Python 3.11 gives every text part of an f-string the f-string's position; there a shape spelled with escapes
    in each part (none written as it stands) would otherwise make each part search the whole f-string again. On
    3.12 and later each part has its own position and is searched once."""
    calls = []

    class Counting(kp._SourceLines):
        def segment(self, node):
            calls.append((node.lineno, node.col_offset, node.end_lineno, node.end_col_offset))
            return super().segment(node)

    src = "x = 1\ns = f'''\n" + "".join(f"\\x41KIA{c * 4}QRSTUVWXYZ23 {{x}}\n" for c in "ABCDEFGH" * 25) + "'''\n"
    tree = ast.parse(src)
    lines = Counting(src)
    parts = [n for n in ast.walk(tree) if isinstance(n, ast.Constant) and isinstance(n.value, str)
             and (n.end_lineno or 0) > n.lineno]
    rx = kp._CREDENTIAL_SHAPES[0][0]
    shaped = [n for n in parts if rx.search(n.value)]
    assert len(shaped) == 200
    for node in shaped + shaped[::-1]:
        # no shape is written as it stands, so each part keeps the line its part starts on
        assert kp._shape_line(lines, node, rx) == node.lineno
    positions = {(n.lineno, n.col_offset, n.end_lineno, n.end_col_offset) for n in shaped}
    assert len(calls) == len(set(calls)) == len(positions)


def test_each_file_keeps_its_own_lines(tmp_path):
    """Two files with a string at the same position: each finding is on its own file's line."""
    (tmp_path / "a.py").write_text(f'S = """\n{K}\nnote\n"""\n', encoding="utf-8")
    (tmp_path / "b.py").write_text(f'S = """\nnote\n{K}\n"""\n', encoding="utf-8")
    r = kp.scan_key_provenance(tmp_path)
    assert sorted((f["file"], f["line"]) for f in r.findings) == [("a.py", 2), ("b.py", 3)]


def test_a_part_found_once_keeps_its_own_line():
    """The kept line is the one the search found, for each pattern: a shape of one kind on line 4 and of another on
    line 5 of one string are each reported on their own line."""
    src = f'S = """\nnote\nnote\n{K}\n{G}\n"""\n'
    tree = ast.parse(src)
    node = next(n for n in ast.walk(tree) if isinstance(n, ast.Constant))
    lines = kp._SourceLines(src)
    aws, gh = kp._CREDENTIAL_SHAPES[0][0], kp._CREDENTIAL_SHAPES[1][0]
    for _ in range(2):
        assert kp._shape_line(lines, node, aws) == 4
        assert kp._shape_line(lines, node, gh) == 5

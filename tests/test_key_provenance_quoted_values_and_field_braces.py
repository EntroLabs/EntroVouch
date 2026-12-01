"""What key_provenance reads of a configuration value written in quotes or followed by a comment, and which braces of
an f-string's source are a field's.

A value in quotes holds no comment: a `#` or `;` inside the quotes is text of the value, so a masked quoted value
stays masked. For a value without quotes, the mask test and the shape test both read the text before the comment, so
neither a mask nor a credential shape in the comment decides whether the value is masked. A value without quotes is
read to the end of its line, its comment included, so the comment counts toward the eight-character minimum. In an
f-string's source only a field's brace ends a run of text: a brace in a plain string joined to it, a doubled brace
and a brace inside a string in a field are text."""
from __future__ import annotations

import ast
import time

import pytest

from entrovouch import key_provenance as kp
from _speed import SLOW

K = "AKI" "A2E0A8F3B244C9986"
K2 = "AKI" "A3F9B0C1D2E4A6B8C"
M = "AKI" "AXXXXXXXXXXXXXXXX"
EX = "AKI" "AIOSFODNN7EXAMPLE"
P = "Zq8vRt2LmN4pXw7K"


def _scan(tmp_path, name, text):
    (tmp_path / name).write_text(text, encoding="utf-8", newline="\n")
    r = kp.scan_key_provenance(tmp_path)
    return r.verdict, sorted(f["line"] for f in r.findings)


# a masked value in quotes with `#` or `;` after white space inside the quotes: the mask is the value's own text
QUOTED_MASKED = {
    "yaml-dq-hash": ("c.yaml", 'password: "abc #xxxxxxxx"\n'),
    "yaml-dq-hash-stars": ("c.yaml", 'password: "see vault #********"\n'),
    "yaml-sq-semi-stars": ("c.yaml", "password: 'value ;********'\n"),
    "yaml-dq-hash-then-comment": ("c.yaml", 'password: "abc #xxxxxxxx"  # masked\n'),
    "ini-dq-semi-stars": ("c.ini", '[s]\npassword = "user ;********"\n'),
    "toml-dq-hash": ("c.toml", 'password = "abc #xxxxxxxx"\n'),
    "env-dq-hash": (".env", 'PASSWORD="abc #xxxxxxxx"\n'),
    "env-sq-semi": (".env", "PASSWORD='user ;********'\n"),
    "env-dq-hash-trailing-spaces": (".env", 'PASSWORD="abc #xxxxxxxx"   \n'),
    "env-dq-hash-then-comment": (".env", 'PASSWORD="abc #xxxxxxxx" # set in CI\n'),
    "env-dq-space-first-then-comment": (".env", 'PASSWORD=" ab #xxxxxxxx" # set in CI\n'),
    "env-export-sq-then-comment": (".env", "export PASSWORD='see vault ;********'  # note\n"),
}


@pytest.mark.parametrize("case", sorted(QUOTED_MASKED))
def test_a_comment_marker_inside_quotes_does_not_cut_a_masked_value(tmp_path, case):
    name, text = QUOTED_MASKED[case]
    assert _scan(tmp_path, name, text) == ("NOTHING-FOUND", [])


# the true neighbours: a real value in quotes with `#` inside, a value without quotes whose text before the comment is
# not a mask, and an env value with text after its closing quote, whose comment is cut for the mask test
QUOTED_REAL = {
    "yaml-dq-real-hash": ("c.yaml", f'password: "{P} #note"\n', 1),
    "toml-dq-real-semi": ("c.toml", f'password = "{P} ;note"\n', 1),
    "yaml-plain-hash-mask": ("c.yaml", "password: abcdefgh #xxxxxxxx\n", 1),
    "env-plain-hash-mask": (".env", "PASSWORD=abcdefgh #xxxxxxxx\n", 1),
    "env-dq-then-comment-mask": (".env", f'PASSWORD="{P}" # "********"\n', 1),
    "env-dq-then-text-mask": (".env", f"PASSWORD=\"{P}\" # it's ********\n", 1),
    "ini-dq-real-then-comment": ("c.ini", f'[s]\npassword = "{P}" ; ********\n', 2),
    "env-dq-real-hash-then-comment-mask": (".env", f'PASSWORD="{P} #note" # ********\n', 1),
    "env-dq-real-then-mask-comment": (".env", f'PASSWORD="{P}" # ********\n', 1),
    # the closing quote is found in the value as it is read, with the commas and spaces at its start removed
    "env-dq-commas-first-then-mask-comment": (".env", 'PASSWORD=",,,,Zq8vRt2LmN" # ********\n', 1),
    "env-dq-spaces-first-then-mask-comment": (".env", 'PASSWORD="   Zq8vRt2LmN" # ********\n', 1),
}


@pytest.mark.parametrize("case", sorted(QUOTED_REAL))
def test_a_real_value_beside_a_comment_marker_is_still_reported(tmp_path, case):
    name, text, line = QUOTED_REAL[case]
    assert _scan(tmp_path, name, text) == ("REVIEW", [line])


# a masked value with a credential shape only in its comment: the shape test reads the text before the comment, as
# the mask test does, so the value is masked with and without quotes
SHAPE_IN_COMMENT = {
    "yaml-maskid-example": ("c.yaml", f"aws_access_key_id: {M}  # e.g. {EX}\n"),
    "yaml-stars-real": ("c.yaml", f"password: ********  # old one was {K}\n"),
    "env-maskid-example": (".env", f"AWS_ACCESS_KEY_ID={M} # e.g. {EX}\n"),
    "ini-maskid-example": ("c.ini", f"[s]\naws_access_key_id = {M} ; e.g. {EX}\n"),
    "toml-quoted-maskid-example": ("c.toml", f'aws_access_key_id = "{M}"  # e.g. {EX}\n'),
    "yaml-quoted-maskid-example": ("c.yaml", f'aws_access_key_id: "{M}"  # e.g. {EX}\n'),
}


@pytest.mark.parametrize("case", sorted(SHAPE_IN_COMMENT))
def test_a_shape_in_the_comment_does_not_make_a_masked_value_real(tmp_path, case):
    name, text = SHAPE_IN_COMMENT[case]
    assert _scan(tmp_path, name, text) == ("NOTHING-FOUND", [])


SHAPE_BEFORE_COMMENT = {
    "yaml-maskid-then-real": ("c.yaml", f"aws_access_key_id: {M} {K}  # note\n", 1),
    "yaml-real-then-mask-comment": ("c.yaml", f"aws_access_key_id: {K}  # e.g. {M}\n", 1),
    "env-real-then-example": (".env", f"AWS_ACCESS_KEY_ID={K} # e.g. {EX}\n", 1),
    "yaml-quoted-maskid-real-inside": ("c.yaml", f'aws_access_key_id: "{M} {K}"  # note\n', 1),
}


@pytest.mark.parametrize("case", sorted(SHAPE_BEFORE_COMMENT))
def test_a_shape_before_the_comment_is_read_as_it_was(tmp_path, case):
    name, text, line = SHAPE_BEFORE_COMMENT[case]
    assert _scan(tmp_path, name, text) == ("REVIEW", [line])


def test_the_mask_and_the_shape_read_the_same_text():
    assert kp._masked_value(f"{M}  # e.g. {EX}") and kp._masked_value(f"********  # {K}")
    assert not kp._masked_value(f"{M} {K}  # note") and not kp._masked_value(f"{P}  # ********")
    assert kp._masked_value("see vault #********", quoted=True) and not kp._masked_value("see vault #********")
    assert not kp._masked_value(f"{K} #xxxxxxxx", quoted=True)        # in quotes, the whole value is read for both
    assert kp._masked_value("********\t# set me") and not kp._masked_value(f"{P}\t# ********")


# the eight-character minimum: a value without quotes is read to the end of its line, its comment included, unless the
# rest of the line holds a quote; a quoted value is read inside its quotes, except in a `.env` file, where the rest of
# the line is the value
LENGTH = {
    "yaml-short": ("c.yaml", "password: root\n", []),
    "yaml-short-comment": ("c.yaml", "password: root  # local\n", [1]),
    "yaml-short-comment-quote": ("c.yaml", "password: root  # don't share\n", []),
    "yaml-short-quoted-comment": ("c.yaml", 'password: "root"  # local\n', []),
    "ini-short-comment": ("c.ini", "[s]\npassword = root ; local\n", [2]),
    "toml-short-quoted-comment": ("c.toml", 'password = "root"  # local\n', []),
    "env-short-quoted": (".env", 'PASSWORD="root"\n', []),
    "env-short-quoted-comment": (".env", 'PASSWORD="root"  # local\n', [1]),
    "yaml-eight": ("c.yaml", "password: abcdefgh\n", [1]),
    "yaml-seven": ("c.yaml", "password: abcdefg\n", []),
}


@pytest.mark.parametrize("case", sorted(LENGTH))
def test_the_length_minimum_counts_what_the_line_reader_takes(tmp_path, case):
    name, text, rows = LENGTH[case]
    assert _scan(tmp_path, name, text) == ("REVIEW" if rows else "NOTHING-FOUND", rows)


# a quoted key with a quoted value and a comment, a tab before a comment, and `}}` in an f-string
def test_a_quoted_key_with_a_quoted_value_and_a_comment_is_read(tmp_path):
    assert _scan(tmp_path, "c.yaml", f'"password": "{P}"  # rotated\n') == ("REVIEW", [1])


def test_a_tab_before_the_comment_starts_it(tmp_path):
    (tmp_path / "a").mkdir()
    (tmp_path / "b").mkdir()
    assert _scan(tmp_path / "a", "c.yaml", f"password: {P}\t# ********\n") == ("REVIEW", [1])
    assert _scan(tmp_path / "b", "c.yaml", "password: ********\t# set me\n") == ("NOTHING-FOUND", [])


def test_a_doubled_closing_brace_is_text_of_the_run(tmp_path):
    """`}}` in an f-string is a brace of the text: the id before it is one masked run with the `x` after it, in the
    value and in the source, so the row is the real id's line on every version."""
    src = 'x = 1\nS = f"""\n' + K + "}}xxxxxxxx {x}\nnote\n" + K2 + '\n"""\n'
    assert _scan(tmp_path, "m.py", src) == ("REVIEW", [5])


# the lines a multi-line f-string's rows take, the same on every Python version
FSTRING_LINES = {
    "plain-close-brace-joined": ('v = 1\nS = (f"""{v}\n"""\n     "%s}xxxxxxxx\\n"\n     "%s")\n' % (K, K2), 5),
    "plain-open-brace-joined": ('v = 1\nS = (f"""{v}\n"""\n     "xxxxxxxx{%s\\n"\n     "%s")\n' % (K, K2), 5),
    "tripled-braces": ('x = 1\nS = f"""\n%s{{{x}}}xxxxxxxx\n"""\n' % K, 3),
    "tripled-open": ('x = 1\nS = f"""\n%s{{{x}xxxxxxxx\n"""\n' % K, 3),
    "brace-in-a-string-in-a-field": ('d = {}\nS = f"""\n{d["{"]}%s}}xxxxxxxx\nnote\n%s\n"""\n' % (K, K2), 5),
    "single-field": ('x = 1\nS = f"""\n%s{x}xxxxxxxx\n"""\n' % K, 3),
}


@pytest.mark.parametrize("case", sorted(FSTRING_LINES))
def test_an_fstrings_rows_keep_their_lines_on_every_version(tmp_path, case):
    src, line = FSTRING_LINES[case]
    assert _scan(tmp_path, "m.py", src) == ("REVIEW", [line])


def test_the_braces_of_fields_are_found_in_the_source():
    fb = kp._field_braces
    assert fb('f"a{x}b"') == [3, 5]
    assert fb('"a{x}b"') == [] and fb("b'{x}'") == []                 # a plain string and bytes have no fields
    assert fb('f"{{a}}"') == [] and fb('f"{{{x}}}"') == [4, 6]         # doubled braces are text
    assert fb('f"{x:>{w}}"') == [2, 6, 8, 9]                           # a nested field in a format spec
    assert fb('f"{x:{w}}}}"') == [2, 5, 7, 8]                          # a field's close, then a doubled brace
    assert fb('f"a}b{{c"') == [3]                                      # a stray close does not open a field
    assert fb('"a"  # see \'x\nf"{x}"') == [16, 18]                    # a quote in a comment opens no literal
    assert fb('f"{d[\'}\']}"') == [2, 9]                               # a brace in a string in a field is text
    assert fb('f"\\N{DIGIT ONE}{x}"') == [15, 17]                      # a named character is text
    assert fb('rf"\\N{x}"') == [5, 7] and fb('f"\\{x}"') == [3, 5]     # no escape in a raw string, nor of a brace
    assert fb('"}" f"{x}"  # {c}\n"{"') == [6, 8]                      # joined literals and a comment between them
    assert fb('f"a\\"{x}"') == [5, 7] and fb('f"""a"{x}"""') == [6, 8]  # a quote that does not close the literal
    assert fb('f"{x') == [2] and fb("") == []                          # an unclosed literal ends the text


def test_a_field_brace_list_ends_a_run_where_it_is():
    rx = kp._CREDENTIAL_SHAPES[0][0]
    text = 'f"' + K + "{{x}}xxxxxxxx " + K2 + '"'                     # doubled braces: one masked run
    assert kp._unmasked_shape(rx, text, kp._field_braces(text)).group() == K2
    text = 'f"' + K + "{{{x}}}xxxxxxxx " + K2 + '"'                    # a field between doubled braces
    assert kp._unmasked_shape(rx, text, True).group() == K
    text = 'f"xxxxxxxx{x}' + K + '{y}xxxxxxxx"'
    assert kp._unmasked_shape(rx, text, True).group() == K
    assert kp._unmasked_shape(rx, text, []) is None and kp._unmasked_shape(rx, text) is None
    text = '"' + K + '}xxxxxxxx" f"{x}"'                               # a brace of a plain string is text
    assert kp._unmasked_shape(rx, text, True) is None


def test_field_braces_of_one_fstring_are_found_once_per_position():
    src = 'x = 1\nS = f"""\n' + "".join(f"{K}{{x}}xxxxxxxx\n" for _ in range(3)) + '"""\n'
    tree = ast.parse(src)
    lines = kp._SourceLines(src, tree)
    calls = []
    real = kp._field_braces

    def counting(text):
        calls.append(len(text))
        return real(text)

    kp._field_braces = counting
    try:
        node = next(n for n in ast.walk(tree) if isinstance(n, ast.JoinedStr))
        seg = lines.segment(node)
        first = lines.field_braces(node, seg)
        assert lines.field_braces(node, seg) is first and len(calls) == 1
        plain = next(n for n in ast.walk(tree) if isinstance(n, ast.Constant) and n.value == 1)
        assert lines.field_braces(plain, "1") == [] and len(calls) == 1
    finally:
        kp._field_braces = real


def test_field_braces_and_quoted_values_are_read_in_time_in_proportion(tmp_path):
    """About 1 MB each: an f-string of fields, doubled braces, escapes and strings in fields; a plain string of
    braces joined to an f-string; `.env` and YAML lines of quoted values with `#` inside."""
    chunk = "a{x}{{b}}\\N{DIGIT ONE}{d['}']}" + "x" * 20
    t = time.process_time()
    assert len(kp._field_braces('f"' + chunk * 25000 + '"')) == 4 * 25000
    assert kp._field_braces('"' + "{}" * 500000 + '" f"{x}"') == [1000005, 1000007]
    assert time.process_time() - t < 5 * SLOW
    for name, line in (("e/.env", 'PASSWORD="abc #xxxxxxxx"\n'), ("y/c.yaml", 'password: "see #********"\n')):
        (tmp_path / name).parent.mkdir()
        (tmp_path / name).write_text(line * ((1 << 20) // len(line)), encoding="utf-8", newline="\n")
        t = time.process_time()
        assert kp.scan_key_provenance(tmp_path / name.split("/")[0]).verdict == "NOTHING-FOUND"
        assert time.process_time() - t < 20 * SLOW

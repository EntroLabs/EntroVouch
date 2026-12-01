"""Where key_provenance reads a mask, and on which line a shape is reported.

In a configuration or `.env` file, a provider credential's shape is a mask by the run of characters without a space
that holds it, as in a Python literal, and a value is a mask when its text before a comment holds eight or more `x`,
`X` or `*` in a row: a mask in a comment after the value (`# format: AKIAXXXXXXXX...`) does not hide a real
value, and a value in quotes with a comment after it is read. In a Python literal, the mask is read in the value and
the line in the source text, where a field's brace in an f-string ends a run as it ends the text part in the value;
a shape not written there as a shape that is not a mask keeps the literal's first line."""
from __future__ import annotations

import ast
import time

import pytest

from entrovouch import key_provenance as kp
from _speed import SLOW

K = "AKI" "A2E0A8F3B244C9986"
M = "AKI" "AXXXXXXXXXXXXXXXX"
P = "Zq8vRt2LmN4pXw7K"
SL = "sk_live_" + "4eC39HqLyjWDarjtT1zdp7dc"


def _scan(tmp_path, name, text):
    (tmp_path / name).write_text(text, encoding="utf-8", newline="\n")
    r = kp.scan_key_provenance(tmp_path)
    return r.verdict, sorted(f["line"] for f in r.findings)


# a real value with a mask in a comment after it, or elsewhere in its line, and the line it is reported on
REAL = {
    "env-comment-example": (".env", f"AWS_ACCESS_KEY_ID={K} # format: {M}\n", 1),
    "env-comment-mask": (".env", f"AWS_ACCESS_KEY_ID={K} # was xxxxxxxxxxxx\n", 1),
    "env-quoted-comment-stars": (".env", f'PASSWORD="{P}"  # ********\n', 1),
    "yaml-comment-example": ("c.yaml", f"aws_access_key_id: {K}  # format: {M}\n", 1),
    "yaml-quoted-comment-example": ("c.yaml", f"aws_access_key_id: '{K}'  # format: {M}\n", 1),
    "yaml-password-comment-stars": ("c.yaml", f"password: {P}  # ********\n", 1),
    "yaml-quoted-password-comment-stars": ("c.yaml", f'password: "{P}"  # ********\n', 1),
    "yaml-quoted-password-comment": ("c.yaml", f'password: "{P}"  # rotated monthly\n', 1),
    "yaml-password-comment-apostrophe": ("c.yaml", f"password: {P}  # don't share\n", 1),
    "yaml-list-mapping-quoted-comment": ("c.yaml", f'- password: "{P}1"  # rotated\n', 1),
    "yaml-quoted-comma-comment": ("c.yaml", f'password: "{P}",  # rotated\n', 1),
    "yaml-hint-comment-mask": ("c.yaml", f"stripe_key_hint: {SL}  # was {M}\n", 1),
    "yaml-space-mask": ("c.yaml", f"aws_access_key_id: '{K} xxxxxxxx'\n", 1),
    "ini-comment-example": ("c.ini", f"[s]\naws_access_key_id = {K} ; format: {M}\n", 2),
    "ini-password-semicolon-stars": ("c.ini", f"[s]\npassword = {P} ; ********\n", 2),
    "ini-quoted-semicolon": ("c.ini", f'[s]\npassword = "{P}" ; note\n', 2),
    "toml-comment-example": ("c.toml", f'aws_access_key_id = "{K}"  # format: {M}\n', 1),
    "toml-password-comment": ("c.toml", f'password = "{P}"  # rotated\n', 1),
    "toml-comment-without-space": ("c.toml", f'password = "{P}"# rotated\n', 1),
    "props-comment-line": ("app.properties", f"# format: {M}\naws.access.key.id={K}\n", 2),
}


@pytest.mark.parametrize("case", sorted(REAL))
def test_a_mask_in_a_comment_does_not_hide_a_real_value(tmp_path, case):
    name, text, line = REAL[case]
    assert _scan(tmp_path, name, text) == ("REVIEW", [line])


# a masked value, alone, in quotes, with a word before it, or with a comment after it: never a finding
MASKED = {
    "env-masked-id": (".env", f"AWS_ACCESS_KEY_ID={M}\n"),
    "env-masked-id-comment": (".env", f"AWS_ACCESS_KEY_ID={M}  # replace me\n"),
    "env-stars": (".env", "PASSWORD=********\n"),
    "env-stars-comment": (".env", "PASSWORD=********  # set me\n"),
    "yaml-stars": ("c.yaml", "password: ********\n"),
    "yaml-stars-comment": ("c.yaml", "password: ********  # set in the vault\n"),
    "yaml-stars-quoted-comment": ("c.yaml", 'password: "********"  # set me\n'),
    "yaml-x-comment-apostrophe": ("c.yaml", "password: xxxxxxxxxx  # don't share\n"),
    "yaml-masked-sk-hint": ("c.yaml", f"stripe_key_hint: sk_live_{'X' * 24}  # was {M}\n"),
    "yaml-masked-bearer": ("c.yaml", "auth_token: Bearer " + "x" * 24 + "\n"),
    "yaml-masked-bearer-comment": ("c.yaml", "auth_token: Bearer " + "x" * 24 + "  # example\n"),
    "yaml-bearer-stars": ("c.yaml", "auth_token: Bearer ********\n"),
    "yaml-word-then-stars": ("c.yaml", f"password: {P} ********\n"),
    "yaml-one-run-with-a-mask": ("c.yaml", f"aws_access_key_id: {K},xxxxxxxx\n"),
    "yaml-hash-without-a-space": ("c.yaml", f"password: {P}#********\n"),
    "ini-masked-id": ("c.ini", f"[s]\naws_access_key_id = {M}\n"),
    "toml-stars-comment": ("c.toml", 'password = "********"  # set me\n'),
    "toml-masked-sk": ("c.toml", f'stripe_key_hint = "sk_live_{"X" * 24}"\n'),
    "props-stars": ("app.properties", "password=********\n"),
    "json-masked-hint": ("c.json", '{"stripe_key_hint": "%s"}\n' % M),
}


@pytest.mark.parametrize("case", sorted(MASKED))
def test_a_masked_configuration_value_is_not_a_finding(tmp_path, case):
    name, text = MASKED[case]
    assert _scan(tmp_path, name, text) == ("NOTHING-FOUND", [])


# a value in quotes then a comment is read as any value is: what is not a secret stays not one
@pytest.mark.parametrize("text", [
    'token_url: "https://example.com/oauth/token"  # endpoint\n',
    'version: "1.2.3"  # pinned\n',
    'password: "{db_password}"  # from the environment\n',
    'password: "{{ vault_password }}"  # templated\n',
    'password: "changeme"  # replace\n',
    'name: "service"  # a name\n',
    "password: none  # unset # don't set it\n",
])
def test_a_quoted_value_then_a_comment_is_read_as_any_value(tmp_path, text):
    """The value ends at its closing quote, or at the first white space before a comment."""
    assert _scan(tmp_path, "c.yaml", text) == ("NOTHING-FOUND", [])


def test_an_env_file_is_read_by_its_own_line_form(tmp_path):
    """`NAME=value` only: a line written as YAML in an `.env` file is not an assignment there."""
    assert _scan(tmp_path, ".env", f'password: "{P}"  # rotated\n') == ("NOTHING-FOUND", [])


def test_the_value_and_its_mask_read_by_run():
    assert kp._masked_value("********") and kp._masked_value(M) and kp._masked_value("Bearer ********")
    assert kp._masked_value("xxxxxxxx  # set me") and kp._masked_value(f"{K},xxxxxxxx")
    assert not kp._masked_value(f"{P}  # ********") and not kp._masked_value(f"{K} # format: {M}")
    assert not kp._masked_value(f"{P} ; ********") and not kp._masked_value(f"{K} xxxxxxxx")
    assert not kp._masked_value(P) and not kp._masked_value("xxxxxxx")
    assert kp._provider_credential(f"{K}  # format: {M}") and not kp._provider_credential(f"{M}  # replace {M}")
    assert kp._provider_credential(f"{K} xxxxxxxx") and not kp._provider_credential(f"{K},xxxxxxxx")
    # a Python literal keeps the whole literal's mask for a key-named assignment
    assert kp._address_or_bracket_token(f"{P}  # ********") and not kp._address_or_bracket_token(
        f"{P}  # ********", config=True)


LONG_LINES = {   # each about 1 MB, none read by the line pattern alone (a quote after the value)
    "spaced-words-then-a-quote": lambda: "password: " + "a " * 400_000 + "b'",
    "quoted-then-spaces": lambda: "password: '" + "a" * 800_000 + "'" + " " * 400_000 + "x",
    "quoted-then-hashes": lambda: "password: '" + "a" * 800_000 + "' " + "#" * 10,
    "words-then-a-hash-and-quote": lambda: "password: " + "ab " * 300_000 + "#'",
    "stars-then-a-comment": lambda: "password: " + "*" * 1_000_000 + "  # " + "x" * 10,
    "keys-and-masks-then-a-quote": lambda: "aws_access_key_id: " + (K + " xxxxxxxx ") * 30_000 + "#'",
}


@pytest.mark.parametrize("case", sorted(LONG_LINES))
def test_a_long_configuration_line_is_read_in_time_in_proportion_to_it(tmp_path, case):
    (tmp_path / "c.yaml").write_text(LONG_LINES[case]() + "\n", encoding="utf-8")
    t = time.process_time()
    kp.scan_key_provenance(tmp_path)
    assert time.process_time() - t < 5 * SLOW


# ------------------------------------------------------------------------------------ the line of a Python shape

def _rows(tmp_path, text):
    (tmp_path / "m.py").write_text(text, encoding="utf-8", newline="")
    r = kp.scan_key_provenance(tmp_path)
    return r.verdict, sorted(f["line"] for f in r.findings if "has the shape of" in f["detail"])


def test_a_key_touching_a_field_and_a_mask_keeps_its_line(tmp_path):
    """In the value the field ends the key's text part, so the key is no mask; in the f-string's source the field
    ends its run too, so on every version the key is reported on the line it is written on."""
    assert _rows(tmp_path, f'sep = ","\nS = f"""\n{K}{{sep}}xxxxxxxx\n"""\n') == ("REVIEW", [3])
    # a doubled brace is text, not a field: the key and the mask are one run, a mask, and not reported
    d = tmp_path / "doubled"
    d.mkdir()
    assert _rows(d, f'S = f"""\n{K}{{{{xxxxxxxx\n"""\n') == ("NOTHING-FOUND", [])


def test_an_escape_between_a_mask_and_a_key_keeps_the_first_line(tmp_path):
    """The escape is white space in the value, so the key is reported; in the source text the key and the mask are
    one run, so the key is not written there as a shape that is not a mask, and the finding keeps the string's first
    line, as a key spelled with escapes does."""
    for i, esc in enumerate(("\\t", "\\x20", "\\n", "\\u3000")):
        d = tmp_path / str(i)
        d.mkdir()
        assert _rows(d, f'S = """\nnote\nxxxxxxxx{esc}{K}\n"""\n') == ("REVIEW", [1]), esc
    d = tmp_path / "spelled"
    d.mkdir()
    assert _rows(d, 'S = """\nnote\nxxxxxxxx\\t\\x41KIA2E0A8F3B244C9986\n"""\n') == ("REVIEW", [1])
    # the same key written again as a mask's neighbour never takes the line
    d = tmp_path / "again-masked"
    d.mkdir()
    assert _rows(d, f'"""\n\\x41KIA2E0A8F3B244C9986,example\n{M},{K}\n"""\n') == ("REVIEW", [1])
    d = tmp_path / "written-later"
    d.mkdir()
    assert _rows(d, f'S = """\nnote\nxxxxxxxx\\t{K}\nnote {K}\n"""\n') == ("REVIEW", [4])


def test_joins_across_lines_are_read_as_documented(tmp_path):
    """The mask is read in the value, where a join with no white space makes the text on both lines one run, and
    the line in the source text, where each line is its own run."""
    d = tmp_path / "joined"
    d.mkdir()
    assert _rows(d, f'S = ("id={K},"\n     "pw=********")\n') == ("NOTHING-FOUND", [])
    d = tmp_path / "joined-space"
    d.mkdir()
    assert _rows(d, f'S = ("id={K}, "\n     "pw=********")\n') == ("REVIEW", [1])
    d = tmp_path / "continued"
    d.mkdir()
    assert _rows(d, f'S = """\n{K},\\\nxxxxxxxx\nnote\nAKI' 'AIOSFODNN7EXAMPLE\n"""\n') == ("REVIEW", [2])


def test_a_mask_before_the_shape_in_its_run_is_a_mask(tmp_path):
    assert _rows(tmp_path, f'S = "********{K}"\n') == ("NOTHING-FOUND", [])
    assert _rows(tmp_path, f'S = "xxxxxxxx-{K} done"\n') == ("NOTHING-FOUND", [])
    assert _rows(tmp_path, f'S = "xxxxxxxx- {K} done"\n') == ("REVIEW", [1])


def test_an_escaped_line_break_before_a_shape_does_not_move_its_line(tmp_path):
    assert _rows(tmp_path, f'S = """a\\nb\\nc\nnote\n{K}\n"""\n') == ("REVIEW", [3])


def test_a_brace_in_a_plain_string_does_not_end_a_run(tmp_path):
    """Only an f-string has fields: in a plain string `}` is text, so the key and the mask touching it are one run,
    a mask, and the real key on the next line takes the line."""
    assert _rows(tmp_path, f'S = """\nnote\n{K}}}xxxxxxxx\n{K}\n"""\n') == ("REVIEW", [4])


def test_a_field_ends_a_run_only_in_an_fstrings_source():
    rx = kp._CREDENTIAL_SHAPES[0][0]
    assert kp._unmasked_shape(rx, f"f'{K}{{s}}xxxxxxxx'", fields=True).group() == K
    assert kp._unmasked_shape(rx, f"f'{K}{{s}}xxxxxxxx'") is None
    assert kp._unmasked_shape(rx, f"f'xxxxxxxx{{s}}{K}'", fields=True).group() == K
    assert kp._unmasked_shape(rx, f"f'{K}{{{{xxxxxxxx'", fields=True) is None
    assert kp._unmasked_shape(rx, f"f'xxxxxxxx}}}}{K}'", fields=True) is None


def test_the_parts_of_an_fstring_keep_their_lines_on_every_version(tmp_path):
    """Run on the oldest supported Python too: there every part of an f-string has the f-string's position."""
    src = f'sep = ","\nS = f"""\nnote\n{K}{{sep}}xxxxxxxx\n"""\n'
    (tmp_path / "m.py").write_text(src, encoding="utf-8")
    tree = ast.parse(src)
    lines = kp._SourceLines(src, tree)
    rx = kp._CREDENTIAL_SHAPES[0][0]
    parts = [n for n in ast.walk(tree) if isinstance(n, ast.Constant) and isinstance(n.value, str)
             and rx.search(n.value)]
    assert [kp._shape_line(lines, n, rx) for n in parts] == [4]
    fstring = next(n for n in ast.walk(tree) if isinstance(n, ast.JoinedStr))
    plain = next(n for n in ast.walk(tree) if isinstance(n, ast.Constant) and n.value == ",")
    assert lines.is_fstring(fstring) and not lines.is_fstring(plain)
    assert not kp._SourceLines(src).is_fstring(fstring)       # without a tree no segment is read as an f-string


def test_many_fstring_parts_with_a_field_beside_each_key_are_read_in_time(tmp_path):
    body = "".join(f"AKIA{c * 4}QRSTUVWXYZ23{{x}}xxxxxxxx\n" for c in "ABCDEFGHIJKLMNOP" * 1500)
    (tmp_path / "m.py").write_text(f"x = 1\nS = f'''\n{body}'''\n", encoding="utf-8")
    t = time.process_time()
    r = kp.scan_key_provenance(tmp_path)
    assert time.process_time() - t < 30 * SLOW
    assert r.verdict == "REVIEW" and 3 in {f["line"] for f in r.findings}

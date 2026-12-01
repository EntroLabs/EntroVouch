"""key_provenance: after a mark and white space, a run holding `://` is read as a comment, as TOOLS states, while a run
holding `:` or `//` without it is the value; a run holding white space of any script is a comment, while one holding a
digit of any script is the value; under a dotted key in a bundle a word with digits and then a colon or `*` is a
password, while a label word with a colon or `*` and a word with digits are interface text; a mark before the word is
not a label's mark; a placeholder in a value is read on its text before a comment. Each test asserts both halves."""
from pathlib import Path

import pytest

from entrovouch import key_provenance as kp

P = "Zq8vRt2LmN4pXw7K"
TOOLS = (Path(__file__).resolve().parent.parent / "docs" / "TOOLS.md").read_text(encoding="utf-8")


def _rows(tmp_path, sub, name, text):
    d = tmp_path / sub
    d.mkdir()
    (d / name).write_bytes(text.encode("utf-8"))
    return [(f["line"], f["kind"]) if isinstance(f, dict) else (f.line, f.kind)
            for f in kp.scan_key_provenance(d, "case").findings]


def test_tools_states_the_address_exception_and_the_tool_does_what_it_says(tmp_path):
    assert "holding a digit and no `://` is the value too" in " ".join(TOOLS.split())
    assert "`password = # s3://bucket/key1` are not reported" in " ".join(TOOLS.split())
    assert _rows(tmp_path, "address", "app.properties", "password = # s3://bucket/key1\n") == []
    assert _rows(tmp_path, "run", "app.properties", f"password = # {P}\n") == [(1, "literal-key")]


@pytest.mark.parametrize("value_line,note_line", [
    ("password = # Zq8v:Rt2LmN4pXw7K\n", "password = # https://vault.example/s1\n"),
    ("password = # Zq8v//Rt2LmN4pXw7K\n", "password = # file:///etc/secret1\n"),
    ("password = # Zq٨vRtLmNpXwKab\n", "password = # ZqvRtLmNpXwKabcd\n"),
    (f"password = # Zq8v​Rt2LmN4pXw7K\n", "password = # Zq8v Rt2LmN4pXw7K\n"),
])
def test_a_run_without_an_address_or_white_space_is_the_value_and_the_rest_is_a_comment(tmp_path, value_line,
                                                                                         note_line):
    assert _rows(tmp_path, "value", "app.properties", value_line) == [(1, "literal-key")]
    assert _rows(tmp_path, "note", "app.properties", note_line) == []


@pytest.mark.parametrize("name,password_line,label_line", [
    ("ApplicationResources.properties", "prompt.password=Summer2024*\n", "prompt.password=Password*\n"),
    ("messages.properties", "db.password=Hunter2024:\n", "login.password=Passwort1\n"),
    ("messages_de.properties", "smtp.password=Welcome1*\n", "label.password=Kennwort:\n"),
    ("messages.properties", "db.password=Summer2024＊\n", "label.password=Password：\n"),
    ("messages.properties", "label.password=*Password\n", "label.password=Password*\n"),
    ("ApplicationResources.properties", "prompt.password=Wonderland!\n", "prompt.password=Wonderland:\n"),
])
def test_a_word_with_digits_and_a_mark_is_a_password_and_a_label_is_not(tmp_path, name, password_line, label_line):
    assert _rows(tmp_path, "password", name, password_line) == [(1, "literal-key")]
    assert _rows(tmp_path, "label", name, label_line) == []


def test_a_placeholder_glued_to_a_value_before_a_comment_is_read_on_that_text(tmp_path):
    assert _rows(tmp_path, "value", "c.yaml", "password: Zq8v%s-Rt2LmN4pXw7K  # x\n") == [(1, "literal-key")]
    assert _rows(tmp_path, "message", "c.yaml", "password: Zq8vRt2 %s  # x\n") == []

"""key_provenance: under a dotted key in a bundle, a word in a script without case with digits after it is interface
text, as TOOLS states, while the same value in a configuration file, or with a colon or `*` after the digits, is
reported; the digits are 0 to 9, read on the text before a comment, and a mark before them ends the word; in a
`.properties` file an entry with white space alone between its name and its value is not read, as TOOLS states, while
one written with `=` or `:` is. Each test asserts both halves."""
from pathlib import Path

import pytest

from entrovouch import key_provenance as kp

P = "Zq8vRt2LmN4pXw7K"
TOOLS = " ".join((Path(__file__).resolve().parent.parent / "docs" / "TOOLS.md").read_text(encoding="utf-8").split())


def _rows(tmp_path, sub, name, text):
    d = tmp_path / sub
    d.mkdir()
    (d / name).write_bytes(text.encode("utf-8"))
    return [(f["line"], f["kind"]) if isinstance(f, dict) else (f.line, f.kind)
            for f in kp.scan_key_provenance(d, "case").findings]


def test_tools_states_a_caseless_word_with_digits_and_the_tool_does_what_it_says(tmp_path):
    assert ("in a bundle named so, a capitalised word or a word in a script without case with digits 0 to 9 after it "
            "(`login.password=Passwort1`, `db.password=密码密码2024` in `messages_de.properties`) is interface text too"
            ) in TOOLS
    assert ("in a bundle named so, such a word with digits 0 to 9 after it too (`app.login.password=Passwort1`, "
            "`db.password=密码密码2024`)" in TOOLS)
    assert ("In a file read as a bundle by its content such a word is a password (`mail.smtp.password=Spring2024` "
            "in an `application.properties` of interface text is reported)" in TOOLS)
    assert _rows(tmp_path, "bundle", "messages_zh.properties", "db.password=密码密码2024\n") == []
    assert _rows(tmp_path, "config", "application.properties", "db.password=密码密码2024\n") == [(1, "literal-key")]


@pytest.mark.parametrize("name,line", [
    ("messages_zh.properties", "db.password=密码密码2024*\n"),
    ("messages_ja.properties", "db.password=パスワード1234：\n"),
    ("messages.properties", "password=密码密码2024\n"),
])
def test_a_caseless_word_with_digits_and_a_mark_or_under_a_name_that_is_not_dotted_is_reported(tmp_path, name, line):
    assert _rows(tmp_path, "case", name, line) == [(1, "literal-key")]


@pytest.mark.parametrize("label_line,password_line", [
    ("login.password=Passwort1  # de\n", "login.password=Passwort1:  # de\n"),
    ("login.password=Summer2024\n", "login.password=Summer2024:\n"),
    ("prompt.password=Password:\n", "prompt.password=Password:1\n"),
    ("prompt.password=Summer2024\n", "prompt.password=Summer２０２４\n"),
])
def test_digits_0_to_9_after_a_word_are_read_on_the_text_before_a_comment_and_a_mark_ends_the_word(
        tmp_path, label_line, password_line):
    assert _rows(tmp_path, "label", "ApplicationResources.properties", label_line) == []
    assert _rows(tmp_path, "password", "ApplicationResources.properties", password_line) == [(1, "literal-key")]


def test_tools_states_the_white_space_separator_limit_and_the_tool_does_what_it_says(tmp_path):
    assert "so an entry written with white space alone between them (`password Zq8vRt2LmN4pXw7K`)" in TOOLS
    assert _rows(tmp_path, "space", "app.properties", f"password {P}\n") == []
    assert _rows(tmp_path, "tab", "app.properties", f"password\t{P}\n") == []


@pytest.mark.parametrize("line", [f"password = {P}\n", f"password : {P}\n", f"password\t={P}\n", f"password:{P}\n"])
def test_an_entry_written_with_an_equals_sign_or_a_colon_is_read(tmp_path, line):
    assert _rows(tmp_path, "case", "app.properties", line) == [(1, "literal-key")]

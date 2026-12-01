"""key_provenance: a `#` or `;` with text directly after it at the start of a value without quotes is the value, as
Java reads a `.properties` file, `configparser` an INI file by default and python-dotenv a `.env` file, and a string in
quotes is a string whatever it starts with; in YAML a `#` starts a comment. A comment after each value does not make a
`.properties` file of dotted passwords a bundle of interface text, and a real bundle with comments is still one."""
import pytest

from entrovouch import key_provenance as kp

P = "Zq8vRt2LmN4pXw7K"


def _rows(tmp_path, name, text):
    (tmp_path / name).write_bytes(text.encode("utf-8"))
    return [(f["line"], f["kind"]) if isinstance(f, dict) else (f.line, f.kind)
            for f in kp.scan_key_provenance(tmp_path, "case").findings]


@pytest.mark.parametrize("name,text,row", [
    (".env", f'DB_PASSWORD= "#{P}"  # set in CI\n', 1),
    (".env", f"DB_PASSWORD= '#{P}'  # set in CI\n", 1),
    (".env", f'DB_PASSWORD= ";{P}"  # set in CI\n', 1),
    (".env", f'export DB_PASSWORD= "#{P}"  # set in CI\n', 1),
    (".env", f'DB_PASSWORD= "#{P}"  # set in CI\r\n', 1),
    (".env", f"DB_PASSWORD= ;{P}\n", 1),
    (".env", f"DB_PASSWORD= #{P}\n", 1),
    (".env", f"DB_PASSWORD=\t#{P}\n", 1),
    ("c.ini", f"[s]\npassword = #{P}\n", 2),
    ("c.ini", f"[s]\npassword = ;{P}\n", 2),
    ("app.properties", f"password = #{P}\n", 1),
    ("app.properties", f"password= ;{P}\n", 1),
    ("app.properties", f"db.password= #{P}\n", 1),
    ("c.yaml", f"password: ;{P}\n", 1),
])
def test_a_mark_with_text_after_it_at_a_value_start_is_the_value(tmp_path, name, text, row):
    assert _rows(tmp_path, name, text) == [(row, "literal-key")]


@pytest.mark.parametrize("name,text", [
    # the empty values: a mark with white space or the line's end after it, or the empty string
    (".env", "DB_PASSWORD=  # set your password here\n"),
    (".env", 'DB_PASSWORD=""  # required\n'),
    (".env", "DB_PASSWORD= #\n"),
    ("c.yaml", "password:  # set me\n"),
    ("c.ini", "[s]\npassword = ; set your password here\n"),
    ("app.properties", "password= # set me\n"),
    # YAML: a `#` after white space always starts a comment
    ("c.yaml", f"password: #{P}\n"),
    ("c.yml", "password: #set-your-password-here\n"),
])
def test_an_empty_value_and_a_yaml_comment_are_still_not_reported(tmp_path, name, text):
    assert _rows(tmp_path, name, text) == []


@pytest.mark.parametrize("comment", ["  # prod", " ; prod", "  # ********", "\t# rotated"])
def test_a_comment_after_each_dotted_password_does_not_make_a_bundle(tmp_path, comment):
    text = "".join(f"{k}={v}{comment}\n" for k, v in [
        ("db.password", "Summer2024!"), ("mail.smtp.password", "Welcome123"),
        ("ldap.bind.password", "Winter2023#"), ("admin.password", "Passw0rd1")])
    assert _rows(tmp_path, "application.properties", text) == [(n, "literal-key") for n in (1, 2, 3, 4)]


def test_a_commented_password_that_starts_as_a_sentence_is_still_a_password(tmp_path):
    text = "".join(f"{k}={P}  # rotated\n" for k in
                   ("db.password", "mail.password", "ldap.password", "admin.password"))
    assert _rows(tmp_path, "application.properties", text) == [(n, "literal-key") for n in (1, 2, 3, 4)]


def test_a_bundle_of_interface_text_with_comments_is_still_a_bundle(tmp_path):
    text = ("login.title=Sign in to your account  # header\n"
            "login.password=Password  # field label\n"
            "login.submit=Log in  # button\n"
            "login.forgot=Forgot your password?  # link\n")
    assert _rows(tmp_path, "app.properties", text) == []

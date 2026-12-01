"""key_provenance: outside YAML, a `#` or `;`, white space and then one run of eight or more characters holding a digit
at the start of a value is the value, as Java, `configparser` and python-dotenv read it, while a note after a mark is
still a comment; a format placeholder in a comment does not make a value a message, while a message is still one; a
capitalised word with a field label's colon or `*` after it is a label in a bundle of interface text, while a password
in that bundle and the same text in a configuration file are still reported. Each test asserts both halves."""
import pytest

from entrovouch import key_provenance as kp

P = "Zq8vRt2LmN4pXw7K"
LOGIN = ("login.title=Sign in to your account\nlogin.user=User name\nlogin.submit=Log in\n"
         "login.forgot=Forgot your password?\n")
STRUTS = ("label.username=Username:\nlabel.password=Password:\nlabel.confirm=Confirm password:\n"
          "button.login=Log in\nerror.password.required=Password is required.\n")


def _rows(tmp_path, sub, name, text):
    d = tmp_path / sub
    d.mkdir()
    (d / name).write_bytes(text.encode("utf-8"))
    return [(f["line"], f["kind"]) if isinstance(f, dict) else (f.line, f.kind)
            for f in kp.scan_key_provenance(d, "case").findings]


@pytest.mark.parametrize("name,value_line,row,note_line", [
    ("app.properties", f"password = # {P}\n", 1, "password = # required\n"),
    ("app.properties", f"password= ; {P}\n", 1, "password= ; set me\n"),
    ("app.properties", "password = # Summer2024!\n", 1, "password = # https://vault.example/s1\n"),
    ("app.properties", "password = # Zq8v4pX7\n", 1, "password = # Zq8v4pX\n"),
    ("c.ini", f"[s]\npassword = # {P}\n", 2, "[s]\npassword = ; changeme\n"),
    ("c.ini", f"[s]\npassword = ; {P}\n", 2, "[s]\npassword = ; set your password here\n"),
    ("c.ini", f"[s]\r\npassword = # {P}\r\n", 2, "[s]\r\npassword = # p@ssword\r\n"),
    ("c.yaml", f"password: ; {P}\n", 1, f"password: # {P}\n"),
    (".env", f"DB_PASSWORD= # {P}\n", 1, "DB_PASSWORD= # required\n"),
    (".env", f"DB_PASSWORD= ; {P}  # old\n", 1, "SECRET_KEY= # openssl rand -hex 32\n"),
    (".env", f'DB_PASSWORD= "# {P}"\n', 1, "DB_PASSWORD= # set me\n"),
    ("app.properties", "password = #CorrectHorseBattery\n", 1, "password = # set me\n"),
])
def test_a_mark_space_and_a_run_with_a_digit_is_the_value_and_a_note_is_a_comment(
        tmp_path, name, value_line, row, note_line):
    assert _rows(tmp_path, "value", name, value_line) == [(row, "literal-key")]
    assert _rows(tmp_path, "note", name, note_line) == []


@pytest.mark.parametrize("name,real_line,row,message_line", [
    ("c.yaml", f"password: {P}  # see {{0}}\n", 1, "password: Unbekanntes Element: %s  # de\n"),
    ("c.yaml", f"api_key: {P}  # rotate every %d days\n", 1, "api_key: Element %d fehlt  # x\n"),
    (".env", f"DB_PASSWORD={P}  # see {{0}}\n", 1, 'DB_PASSWORD="Bitte # {0} eingeben"\n'),
    ("c.ini", f"[s]\npassword = {P} ; 50% i.e. half\n", 2, "[s]\npassword = Passwort für %s ; de\n"),
    ("app.properties", f"db.password={P}  # set by %s\n", 1, "password=Passwort für %s  # de\n"),
])
def test_a_placeholder_in_a_comment_does_not_make_a_message_and_a_message_is_one(
        tmp_path, name, real_line, row, message_line):
    assert _rows(tmp_path, "real", name, real_line) == [(row, "literal-key")]
    assert _rows(tmp_path, "message", name, message_line) == []


def test_a_provider_credential_with_a_placeholder_after_it_is_still_reported_and_a_message_is_not(tmp_path):
    assert _rows(tmp_path, "shape", ".env", "AWS_ACCESS_KEY_ID=AKI" "AZ7Q2M4W8X5V3N6PB used by %s\n") == [
        (1, "literal-key")]
    assert _rows(tmp_path, "message", ".env", f"DB_PASSWORD={P} used by %s\n") == []


@pytest.mark.parametrize("label_name,label_text,real_name,real_text,row", [
    ("messages.properties", "label.password=Password:\n", "messages.properties", f"db.password={P}\n", 1),
    ("ApplicationResources.properties", "prompt.password=Password:\n",
     "ApplicationResources.properties", "prompt.password=Summer2024!\n", 1),
    ("messages.properties", "label.password=Password*\n",
     "application.properties", "spring.datasource.password=Password:\n", 1),
    ("messages_de.properties", "label.password=Kennwort:\n",
     "messages_de.properties", "db.password=Summer2024!  # prod\n", 1),
    ("messages_ja.properties", "login.password=パスワードを入力してください：\n",
     "messages_ja.properties", f"db.password={P}  # prod\n", 1),
    ("messages.properties", "password=Password  # the label\n",
     "messages.properties", "password=Hunter2024  # prod\n", 1),
    ("app.properties", LOGIN + "login.password=Password:\n", "app.properties", LOGIN + "db.password=Summer2024!  # prod\n", 5),
    ("ApplicationResources.properties", STRUTS,
     "ApplicationResources.properties", STRUTS + f"db.password={P}\n", 6),
])
def test_a_field_label_in_a_bundle_is_a_label_and_a_password_is_still_reported(
        tmp_path, label_name, label_text, real_name, real_text, row):
    assert _rows(tmp_path, "label", label_name, label_text) == []
    assert _rows(tmp_path, "real", real_name, real_text) == [(row, "literal-key")]

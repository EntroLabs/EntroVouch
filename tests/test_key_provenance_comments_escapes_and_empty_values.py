"""key_provenance in configuration and `.env` files: a comment after a value does not hide it under a name read only
when its value holds no space; a value whose text before its comment is empty assigns nothing; a quote escaped with
a backslash inside a double-quoted string is text of the string where the file's syntax says so (`.env`, YAML,
TOML), and nowhere else; an f-string prefix in any case is an f-string's."""
import pytest

from entrovouch import key_provenance as kp
from _speed import SLOW

P = "Zq8vRt2LmN4pXw7K"
K = "AKI" "A2E0A8F3B244C9986"
M = "AKI" "AXXXXXXXXXXXXXXXX"
B = "\\"


def _rows(tmp_path, name, text):
    (tmp_path / name).write_bytes(text.encode("utf-8"))
    return [(f["line"], f["kind"]) if isinstance(f, dict) else (f.line, f.kind)
            for f in kp.scan_key_provenance(tmp_path, "case").findings]


@pytest.mark.parametrize("name,text,row", [
    ("values.yaml", f"auth:\n  rootPassword: {P}  # set before deploy\n", 2),
    ("values.yaml", f"adminPassword: {P}  # ********\n", 1),
    ("values.yaml", f"apiKey: {P}\t# change me\n", 1),
    ("c.toml", f"client-secret = {P}  # change me\n", 1),
    ("c.ini", f"[s]\napiKey = {P} ; change me\n", 2),
    ("app.properties", f"spring.datasource.password={P}  # rotated monthly\n", 1),
    ("app.properties", f"db.password={P} #********\n", 1),
    ("app.properties", f"db.password={P}  # rotated\r\n", 1),
])
def test_a_comment_after_a_value_does_not_hide_it_under_a_name_read_by_its_value(tmp_path, name, text, row):
    assert _rows(tmp_path, name, text) == [(row, "literal-key")]


@pytest.mark.parametrize("name,text", [
    ("values.yaml", "adminPassword: Change me later  # todo\n"),
    ("values.yaml", "apiKey: see the docs  # x\n"),
    ("app.properties", "db.password=set in vault  # ops\n"),
    ("values.yaml", "adminPassword: ********  # set before deploy\n"),
    ("values.yaml", "adminPassword: Change me\n"),
])
def test_words_or_a_mask_before_the_comment_are_still_not_reported(tmp_path, name, text):
    assert _rows(tmp_path, name, text) == []


@pytest.mark.parametrize("name,text", [
    # a value in quotes holds no comment, so a `#` inside it is not where the value's text ends
    ("values.yaml", f'apiKey: "{P} #note"\n'),
    (".env", f'dbPassword="{P} #note"\n'),
    # in `.env` a comment starts only after the closing quote
    (".env", f'dbPassword="{P} #x" # c\n'),
])
def test_a_comment_mark_inside_quotes_does_not_shorten_the_value_a_name_is_read_by(tmp_path, name, text):
    assert _rows(tmp_path, name, text) == []


@pytest.mark.parametrize("name,text", [
    (".env", 'DB_PASSWORD=""  # set your password here\n'),
    (".env", "DB_PASSWORD=''  # set your password here\n"),
    (".env", 'export SECRET_KEY=""  # generate with openssl rand -hex 32\n'),
    (".env", "DB_PASSWORD=  # set your password here\n"),
    (".env", 'DB_PASSWORD=""\t# set your password here\n'),
    (".env.example", 'STRIPE_API_KEY=""  # from the dashboard\n'),
    (".env", f'PASSWORD="" # {P}\n'),
    ("c.yaml", "password:  # set your password here\n"),
    ("c.yaml", "auth:\n  password: # set your password here\n"),
    ("c.ini", "[s]\npassword = ; set your password here\n"),
])
def test_an_empty_value_with_a_comment_after_it_is_not_reported(tmp_path, name, text):
    assert _rows(tmp_path, name, text) == []


@pytest.mark.parametrize("name,text,row", [
    (".env", f'DB_PASSWORD="{P}"  # set in CI\n', 1),
    (".env", f"DB_PASSWORD={P}  # set in CI\n", 1),
    (".env", f"DB_PASSWORD=#{P}\n", 1),
    (".env", f'DB_PASSWORD= "#{P}"\n', 1),
    ("c.yaml", f'password: "#{P}"\n', 1),
    (".env", 'PASSWORD="root"  # local\n', 1),
    ("c.yaml", "password: root  # local\n", 1),
    ("c.yaml", f"password: {P}  # ********\n", 1),
])
def test_a_value_before_its_comment_is_still_reported(tmp_path, name, text, row):
    assert _rows(tmp_path, name, text) == [(row, "literal-key")]


@pytest.mark.parametrize("name,text", [
    (".env", f'PASSWORD="see {B}"vault{B}" #********"\n'),
    (".env", f'PASSWORD="see {B}"vault{B}" #********" # c\n'),
    (".env", f'export PASSWORD="a {B}" #********" # c\n'),
    (".env", f'PASSWORD="a {B}" ;********"\r\n'),
    ("c.yaml", f'password: "Zq8vRt2L {B}" #********"\n'),
    ("c.yaml", f'db:\n  password: "Zq8vRt2L {B}" #********"\n'),
    ("c.yaml", f'- password: "Zq8vRt2L {B}" #********2"\n'),
    ("c.yaml", f'"password": "Zq8vRt2L {B}" #********",  # c\n'),
    ("c.yml", f'password:\t"Zq8vRt2L {B}"\t;********"\n'),
    ("c.yaml", f'aws_access_key_id: "{K} {B}" #xxxxxxxx"\n'),
    ("c.toml", f'password = "Zq8vRt2L {B}" #********"\n'),
    ("c.toml", f'password = "Zq8vRt2L {B}" #********"  # c\n'),
    # a single-quoted `.env` string still ends at its quote, and a comment starts only after it
    (".env", "PASSWORD='see vault #********' # c\n"),
])
def test_an_escaped_quote_inside_double_quotes_does_not_end_a_masked_value(tmp_path, name, text):
    assert _rows(tmp_path, name, text) == []


@pytest.mark.parametrize("name,text,row", [
    (".env", f'PASSWORD="{P}{B}"x" # ********\n', 1),
    (".env", f'PASSWORD="{P}{B}{B}" # ********\n', 1),
    (".env", f'AWS_ACCESS_KEY_ID="{K}{B}"" # format {M}\n', 1),
    (".env", f"PASSWORD='a {B}' #********' # c\n", 1),
    ("c.yaml", f'password: "{P}{B}{B}"  # rotated\n', 1),
    ("c.yaml", f'password: "{P}"  # ********\n', 1),
    ("c.yaml", f'"password": "{P}",  # rotated\n', 1),
    ("c.toml", f'password = "C:{B}{B}{P}{B}{B}"  # rotated\n', 1),
    # a single-quoted YAML string and a TOML literal string have no backslash escape: the quote after it closes them
    ("c.yaml", f"password: 'Zq8vRt2L {B}' #********'\n", 1),
    ("c.yaml", f"password: '{P}{B}'  # ********\n", 1),
    ("c.toml", f"password = 'Zq8vRt2L {B}' #********'\n", 1),
    ("c.toml", f"password = '{P}{B}'  # ********\n", 1),
    # INI and .cfg read no escape in quotes
    ("c.ini", f'[s]\npassword = "Zq8vRt2L {B}" ;********"\n', 2),
    ("setup.cfg", f'[s]\npassword = "Zq8vRt2L {B}" #********"\n', 2),
])
def test_a_backslash_is_read_as_an_escape_only_where_the_syntax_has_one(tmp_path, name, text, row):
    assert _rows(tmp_path, name, text) == [(row, "literal-key")]


def test_the_escaped_reading_is_linear(tmp_path):
    # one long double-quoted value of escaped quotes and comment marks, with no closing quote, in YAML and in `.env`
    import time
    for name, text in (("c.yaml", "password: \"" + (B + "\" #" * 60000) + "\n"),
                       (".env", "PASSWORD=\"" + (B + "\" #" * 60000) + "\n")):
        d = tmp_path / name.strip(".")
        d.mkdir()
        t = time.process_time()
        (d / name).write_text(text, encoding="utf-8")
        kp.scan_key_provenance(d, "case")
        assert time.process_time() - t < 20 * SLOW


# an f-string prefix in upper case or of two letters is an f-string's, so a field's brace ends a run there
@pytest.mark.parametrize("prefix", ["F", "FR", "Rf", "rF"])
def test_an_fstring_prefix_in_any_case_ends_a_run_at_a_fields_brace(tmp_path, prefix):
    text = 'x = 1\nS = %s"""\nAKI' 'A2E0A8F3B244C9986{x}xxxxxxxx\nAKI' 'A3F9B0C1D2E4A6B8C\n"""\n' % prefix
    assert 3 in [row for row, _ in _rows(tmp_path, "m.py", text)]

"""key_provenance on a JSON file the parser refuses, and its printed scope statement against what it reads.

A `.json` file whose text the parser refuses (a comment, a trailing comma, a cut-off file, an integer longer than
Python converts) has values that were not read: it is listed in files_not_parsed and the verdict is REVIEW, never
NOTHING-FOUND. Its private-key armour is still searched. A valid file is read as before, and a file holding only
white space holds nothing to read and is not listed.

The scope statement printed in every report says what is listed in not_scanned and what is searched inside an
archive, that a literal is read through a hex or base64 transform (`binascii.unhexlify` as much as `bytes.fromhex`),
and that a Python name that is only `key` or `token` is not a key name; each sentence is checked here against the
run it describes."""
from __future__ import annotations

import io
import zipfile

import pytest

from entrovouch.key_provenance import scan_key_provenance

V = "Zx9QwErTy7UiOp3AsDfGhJkL"
PEM = ("---" "--BEGIN PRIVATE KEY-----\nMIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC7VJTUt9Us8cKj\n"
       "MzEfYyjiWA4R4/M2bS1GB4t7NXp98C3SC6dVMvDuictGeurT8jNbvJZHtCSuYEvu\n-----END PRIVATE KEY-----\n")

REFUSED = {
    "line_comment": (".vscode/settings.json", '{\n  // editor settings\n  "api_key": "' + V + '"\n}\n'),
    "trailing_comma": ("tsconfig.json", '{\n  "compilerOptions": {},\n  "api_key": "' + V + '",\n}\n'),
    "block_comment": (".devcontainer/devcontainer.json", '/* c */ {"remoteEnv": {"API_KEY": "' + V + '"}}'),
    "cut_off": ("c.json", '{"api_key": "' + V + '"'),
    "long_integer": ("c.json", '{"n": ' + "1" * 4301 + ', "api_key": "' + V + '"}'),
    "jwks_comment": ("keys.jwks", '// c\n{"keys": []}'),
    "jwk_trailing_comma": ("k.jwk", '{"kty": "oct", "k": "' + V + '",}'),
}


def _write(root, rel, data):
    p = root / rel
    p.parent.mkdir(parents=True, exist_ok=True)
    if isinstance(data, bytes):
        p.write_bytes(data)
    else:
        p.write_text(data, encoding="utf-8", newline="")


@pytest.mark.parametrize("case", sorted(REFUSED))
def test_a_json_file_the_parser_refuses_is_listed_and_never_clean(tmp_path, case):
    rel, text = REFUSED[case]
    _write(tmp_path, rel, text)
    rep = scan_key_provenance(tmp_path)
    assert [d["file"] for d in rep.files_not_parsed] == [rel]
    assert "could not be parsed as JSON" in rep.files_not_parsed[0]["detail"]
    assert rep.verdict == "REVIEW"
    assert rep.files_scanned == 1


def test_the_same_assignment_in_valid_json_is_still_reported(tmp_path):
    _write(tmp_path, "tsconfig.json", '{\n  "compilerOptions": {},\n  "api_key": "' + V + '"\n}\n')
    rep = scan_key_provenance(tmp_path)
    assert rep.files_not_parsed == []
    assert [(f["file"], f["line"], f["kind"]) for f in rep.findings] == [("tsconfig.json", 3, "literal-key")]


def test_valid_json_with_nothing_in_it_stays_clean(tmp_path):
    _write(tmp_path, "tsconfig.json", '{"compilerOptions": {"strict": true}}\n')
    rep = scan_key_provenance(tmp_path)
    assert rep.files_not_parsed == [] and rep.verdict == "NOTHING-FOUND"


@pytest.mark.parametrize("text", ["", "\n", "  \n\t\n", "﻿"])
def test_a_json_file_holding_only_white_space_is_not_listed(tmp_path, text):
    _write(tmp_path, "empty.json", text)
    _write(tmp_path, "ok.json", '{"a": 1}')
    rep = scan_key_provenance(tmp_path)
    assert rep.files_not_parsed == [] and rep.verdict == "NOTHING-FOUND"


def test_armour_in_a_refused_json_file_is_still_found(tmp_path):
    _write(tmp_path, "c.json", '{\n // c\n "private_key": "' + PEM + '"\n}\n')
    rep = scan_key_provenance(tmp_path)
    assert [d["file"] for d in rep.files_not_parsed] == ["c.json"]
    assert [f["kind"] for f in rep.findings] == ["key-file-in-tree"]


def test_two_refused_files_are_listed_in_name_order_once_each(tmp_path):
    _write(tmp_path, "b.json", "{,}")
    _write(tmp_path, "a.json", "{,}")
    rep = scan_key_provenance(tmp_path)
    assert [d["file"] for d in rep.files_not_parsed] == ["a.json", "b.json"]


def test_the_scope_statement_names_a_refused_json_file(tmp_path):
    _write(tmp_path, "tsconfig.json", '{"a": 1,}')
    rep = scan_key_provenance(tmp_path)
    assert "a JSON file that holds text the parser refuses" in rep.scope_statement
    assert rep.files_not_parsed and rep.verdict == "REVIEW"


def _zip(members: dict) -> bytes:
    b = io.BytesIO()
    with zipfile.ZipFile(b, "w", zipfile.ZIP_DEFLATED) as z:
        for name, text in members.items():
            z.writestr(name, text)
    return b.getvalue()


@pytest.mark.parametrize("member, text", [(".env", "API_KEY=" + V + "\n"),
                                          ("config.yaml", "api_key: " + V + "\n"),
                                          ("settings.py", 'API_KEY = "' + V + '"\n')])
def test_the_scope_statement_says_what_an_archive_is_searched_for(tmp_path, member, text):
    """Inside an archive only private-key armour is searched: a secret assigned in an archived file is not read, and
    the archive, opened and read to the end, is not listed in not_scanned. The printed statement says exactly that."""
    _write(tmp_path, "bundle.zip", _zip({member: text}))
    rep = scan_key_provenance(tmp_path)
    assert rep.findings == [] and rep.verdict == "NOTHING-FOUND"
    assert all(not v for v in rep.not_scanned.values())
    assert "what compressed archives hold" not in rep.scope_statement
    assert ("inside an archive only private-key armour is searched, so a secret assigned in an archived .env, "
            "configuration or Python file is not read and the archive is not listed for it") in rep.scope_statement
    assert "archives it could not open or read to the end" in rep.scope_statement


def test_armour_inside_an_archive_is_found(tmp_path):
    _write(tmp_path, "bundle.zip", _zip({"k.pem": PEM}))
    rep = scan_key_provenance(tmp_path)
    assert [f["kind"] for f in rep.findings] == ["key-file-in-tree"]


def test_an_archive_not_opened_is_listed_in_not_scanned(tmp_path):
    _write(tmp_path, "bundle.zip", b"PK\x03\x04" + b"\0" * 40)
    _write(tmp_path, "a.py", "x = 1\n")
    rep = scan_key_provenance(tmp_path)
    assert rep.not_scanned["archives_not_opened"] == ["bundle.zip"]
    assert rep.verdict == "REVIEW"


@pytest.mark.parametrize("src, found", [
    ('KEY = "' + V + '"\n', False),
    ('token = "' + V + '"\n', False),
    ('import base64\nKEY = base64.b64decode("WnY5UXdFclR5N1VpT3AzQXNEZkdoSmtM")\n', False),
    ('def connect(host, token="' + V + '"):\n    return host\n', False),
    ('TOKEN = "ghp' '_aB3dE6gH9jK2mN5pQ8sT1vW4yZ7bC0eF3hJ6"\n', True),
    ('api_key = "' + V + '"\n', True),
])
def test_the_scope_statement_says_a_python_name_that_is_only_key_or_token_is_not_a_key_name(tmp_path, src, found):
    _write(tmp_path, "a.py", src)
    rep = scan_key_provenance(tmp_path)
    assert bool(rep.findings) == found
    assert ("in Python a name that is only key or token is not a key name (a value under it with a provider "
            "credential's published shape is still reported)") in rep.scope_statement


@pytest.mark.parametrize("rel, text", [(".env", "KEY=" + V + "\n"), ("c.json", '{"token": "' + V + '"}'),
                                       ("c.yaml", "token: " + V + "\n")])
def test_outside_python_a_value_with_a_digit_under_key_or_token_is_read(tmp_path, rel, text):
    _write(tmp_path, rel, text)
    rep = scan_key_provenance(tmp_path)
    assert [f["kind"] for f in rep.findings] == ["literal-key"]


HEX = "a1b2c3d4" * 8


@pytest.mark.parametrize("src", [
    'import binascii\nSECRET_KEY = binascii.unhexlify("' + HEX + '")\n',
    'from binascii import unhexlify\nSECRET_KEY = unhexlify("' + HEX + '")\n',
    'import binascii\nSECRET_KEY = binascii.a2b_hex("' + HEX + '")\n',
    'import binascii\nSECRET_KEY = binascii.a2b_base64("WnY5UXdFclR5N1VpT3AzQXNEZkdoSmtM")\n',
    'SECRET_KEY = bytes.fromhex("' + HEX + '")\n',
])
def test_a_literal_through_a_binascii_hex_or_base64_transform_is_read_as_the_scope_statement_says(tmp_path, src):
    _write(tmp_path, "a.py", src)
    rep = scan_key_provenance(tmp_path)
    assert [(f["line"], f["kind"]) for f in rep.findings] == [(2 if src.startswith(("import", "from")) else 1,
                                                                "literal-key")]
    assert "through a hex, base64 or repeat transform" in rep.scope_statement


@pytest.mark.parametrize("src", [
    'import binascii\nDIGEST = binascii.unhexlify("' + HEX + '")\n',
    'import binascii, os\nSECRET_KEY = binascii.unhexlify(os.environ["K"])\n',
])
def test_a_transform_of_a_value_that_is_not_a_literal_or_not_a_key_is_not_reported(tmp_path, src):
    _write(tmp_path, "a.py", src)
    rep = scan_key_provenance(tmp_path)
    assert rep.findings == [] and rep.verdict == "NOTHING-FOUND"

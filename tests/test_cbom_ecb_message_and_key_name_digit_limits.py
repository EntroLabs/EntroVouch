"""What docs/TOOLS.md says about four limits of `cbom` and `key_provenance`, checked against the run it describes.

- ECB mode is reported when written as an attribute (`modes.ECB()`, `AES.MODE_ECB`) in a file whose text holds a
  cipher library's import words, a comment included; a mode imported by name is not read.
- In the text of a message, a string on either side of `%` is not read; a tuple or dictionary on its right is.
- A name with a digit joined to its key word is not read as a key name in any spelling or file, unless another key
  word stands as a word of its own in it; a digit after its own `_` is read.
- After a key is committed and removed, the tree left is reported as any tree is: `NOT-ANALYSED`, exit 2, when
  nothing is left that it reads, including a tree left with only files over 16 MiB or archives it cannot open."""
from __future__ import annotations

import base64
import json
import os
import random
import subprocess
from pathlib import Path

import pytest

from entrovouch.cbom import build_cbom
from entrovouch.key_provenance import scan_key_provenance

ECB = ("ECB mode", "REVIEW")
DOCS = (Path(__file__).resolve().parent.parent / "docs" / "TOOLS.md").read_text(encoding="utf-8")


def _pairs(tmp_path, src):
    (tmp_path / "m.py").write_text(src, encoding="utf-8")
    return sorted({(c["primitive"], c["quantum"]) for c in build_cbom(tmp_path).components})


@pytest.mark.parametrize("src", [
    "from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes\nc = Cipher(algorithms.AES(k), modes.ECB())\n",
    "from cryptography.hazmat.primitives.ciphers import modes as m\nc = m.ECB()\n",
    "from Crypto.Cipher import AES\nc = AES.new(k, AES.MODE_ECB)\n",
    "from Cryptodome.Cipher import DES3\nc = DES3.new(k, mode=DES3.MODE_ECB)\n",
    "# from Crypto.Cipher import AES\nimport x\nc = x.MODE_ECB\n",
    "# import cryptography\nimport x\nc = x.ECB()\n"],
    ids=["pyca-modes", "pyca-alias", "pycryptodome", "cryptodome-keyword", "comment-crypto", "comment-pyca"])
def test_ecb_written_as_an_attribute_in_a_file_holding_the_import_words_is_reported(tmp_path, src):
    assert ECB in _pairs(tmp_path, src)


@pytest.mark.parametrize("src,rest", [
    ("from Crypto.Cipher import AES\nfrom Crypto.Cipher.AES import MODE_ECB\nc = AES.new(k, MODE_ECB)\n",
     [("AES", "SAFE")]),
    ("from Crypto.Cipher.AES import new, MODE_ECB\nc = new(k, MODE_ECB)\n", [("AES", "SAFE")]),
    ("from cryptography.hazmat.primitives.ciphers import Cipher, algorithms\n"
     "from cryptography.hazmat.primitives.ciphers.modes import ECB\nc = Cipher(algorithms.AES(k), ECB())\n",
     [("AES", "SAFE"), ("pyca/cryptography (classical default suite)", "REVIEW")]),
    ("from Crypto.Cipher import AES\nc = AES.new(k, AES.MODE_CBC, iv)\n", [("AES", "SAFE")]),
    ("import x\nc = x.MODE_ECB\n", [])],
    ids=["by-name-crypto", "by-name-new", "by-name-pyca", "cbc", "no-library-words"])
def test_a_mode_imported_by_name_another_mode_and_a_file_without_the_words_give_no_ecb(tmp_path, src, rest):
    assert _pairs(tmp_path, src) == rest


def test_the_status_table_says_how_ecb_is_read():
    assert "ECB mode written as an attribute (`modes.ECB()`, `AES.MODE_ECB`) in a file whose text holds" in DOCS
    assert "a comment holding one counts" in DOCS
    assert "`from Crypto.Cipher.AES import MODE_ECB`, then `AES.new(k, MODE_ECB)`, gives AES `SAFE` alone" in DOCS
    assert "ECB mode in a file that imports" not in DOCS


LIB = "from cryptography.hazmat.primitives import hashes\nimport logging\nlog = logging.getLogger()\n"


@pytest.mark.parametrize("call,rsa", [
    ("log.info('%s failed' % 'RSA')", False), ("log.info('RSA %s' % x)", False), ("log.info('RSA failed')", False),
    ("log.info('%s failed' % ('RSA',))", True), ("log.info('%s %s' % (a, 'RSA'))", True),
    ("log.info('%(a)s failed' % {'a': 'RSA'})", True)],
    ids=["string-right", "string-left", "plain", "tuple", "tuple-two", "dictionary"])
def test_a_string_on_either_side_of_percent_is_not_read_and_a_tuple_or_dictionary_on_its_right_is(tmp_path, call, rsa):
    assert any(p.startswith("RSA") for p, _ in _pairs(tmp_path, LIB + call + "\n")) == rsa


def test_a_jws_header_in_a_tuple_on_the_right_of_percent_is_read(tmp_path):
    h = '\'{"alg": "none"}\''
    assert not any(q == "BROKEN" for _, q in _pairs(tmp_path, f"print('bad %s' % {h})\n"))
    assert any(q == "BROKEN" for _, q in _pairs(tmp_path, f"print('bad %s' % ({h},))\n"))
    assert "a tuple or dictionary on the\n  right of `%` is read" in DOCS


VAL = "q8Zr4Lp2Wx9Tn6Kd3Hs7"
WORDS = ["secret", "key", "signing", "hmac", "token", "password", "passphrase", "salt", "seed"]


def _read(tmp_path, name, form):
    d = tmp_path / form.strip(".")
    d.mkdir(parents=True)
    if form == ".env":
        (d / ".env").write_text(f"{name}={VAL}\n", encoding="utf-8")
    elif form == "py":
        (d / "a.py").write_text(f'{name} = "{VAL}"\n', encoding="utf-8")
    elif form == "yaml":
        (d / "a.yaml").write_text(f"{name}: {VAL}\n", encoding="utf-8")
    else:
        (d / "a.json").write_text(json.dumps({name: VAL}), encoding="utf-8")
    return bool(scan_key_provenance(d).findings)


@pytest.mark.parametrize("form", [".env", "py", "yaml", "json"])
@pytest.mark.parametrize("word", WORDS)
def test_a_digit_joined_to_a_key_word_is_not_read_and_after_its_own_underscore_is(tmp_path, word, form):
    assert not _read(tmp_path / "a", f"DB_{word.upper()}1", form)
    assert not _read(tmp_path / "b", "db" + word.capitalize() + "3", form)
    assert _read(tmp_path / "c", f"DB_{word.upper()}_2", form)
    assert _read(tmp_path / "d", f"DB_{word.upper()}", form)


@pytest.mark.parametrize("form", [".env", "py", "yaml", "json"])
def test_the_names_the_limit_gives_are_read_as_it_says(tmp_path, form):
    for i, (name, read) in enumerate([("apiKey2", False), ("api_key2", False), ("DB_PASSWORD1", False),
                                      ("GITHUB_TOKEN2", False), ("TOKEN1", False), ("SECRET_KEY1", True),
                                      ("API_KEY_2", True), ("DB_PASSWORD_2", True)]):
        p = tmp_path / str(i)
        p.mkdir()
        assert _read(p, name, form) == read, name
    assert "`signing`, `hmac`, `token`, `password`, `passphrase`, `salt` or `seed`) is not read as a key name" in DOCS


ENV = dict(os.environ, GIT_CONFIG_NOSYSTEM="1", GIT_CONFIG_GLOBAL=os.devnull)
_BODY = base64.b64encode(bytes(random.Random(7).randrange(256) for _ in range(600))).decode()
PEM = ("---" "--BEGIN PRIVATE KEY-----\n" + "\n".join(_BODY[i:i + 64] for i in range(0, len(_BODY), 64))
       + "\n-----END PRIVATE KEY-----\n")       # (built when the test runs, so the source holds no key)
CORRUPT_ZIP = b"PK\x03\x04" + b"\0" * 60
SEVENZ = b"7z\xbc\xaf\x27\x1c" + b"\0" * 60
BIG = b"x" * (16 * 1024 * 1024 + 1)


def _git(d, *a):
    subprocess.run(["git", "-c", "user.name=t", "-c", "user.email=t@t", *a], cwd=d, env=ENV, check=True,
                   capture_output=True, timeout=60)


@pytest.mark.parametrize("files,verdict", [
    ({"README.md": b"hi\n"}, "NOTHING-FOUND"),
    ({"c.json": b'{"a": 1,}'}, "REVIEW"),
    ({"README.md": b"hi\n", "a.zip": CORRUPT_ZIP}, "REVIEW"),
    ({"a.zip": CORRUPT_ZIP}, "NOT-ANALYSED"),
    ({"a.7z": SEVENZ}, "NOT-ANALYSED"),
    ({"big.txt": BIG}, "NOT-ANALYSED"),
    ({"README.md": b"hi\n", "big.txt": BIG}, "NOTHING-FOUND"),
    ({}, "NOT-ANALYSED")],
    ids=["readme", "refused-json", "readme-corrupt-zip", "corrupt-zip", "7z", "big-file", "readme-big-file", "empty"])
def test_the_tree_left_after_a_key_is_removed_is_reported_as_any_tree_is(tmp_path, files, verdict):
    _git(tmp_path, "init", "-q")
    (tmp_path / "id_rsa").write_text(PEM, encoding="utf-8")
    _git(tmp_path, "add", "-A")
    _git(tmp_path, "commit", "-q", "-m", "a")
    (tmp_path / "id_rsa").unlink()
    for name, data in files.items():
        (tmp_path / name).write_bytes(data)
    _git(tmp_path, "add", "-A")
    _git(tmp_path, "commit", "-q", "-m", "b")
    rep = scan_key_provenance(tmp_path)
    assert (rep.verdict, rep.findings) == (verdict, [])


def test_the_git_history_sentence_names_the_trees_that_are_not_analysed():
    assert ("`NOT-ANALYSED`, exit 2, when nothing is left that it reads (only `.git/` and other skipped directories, "
            "files over\n16 MiB, or archives it cannot open") in DOCS

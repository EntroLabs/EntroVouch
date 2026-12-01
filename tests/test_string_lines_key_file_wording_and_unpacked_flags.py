"""Where a finding inside a multi-line string is reported, what a key file's finding says was checked, and a hash's
`usedforsecurity=False` passed inside a `**` dictionary. Each test asserts the reading and the true neighbour
that must still be reported."""
from __future__ import annotations

from pathlib import Path

import pytest

from entrovouch.cbom import build_cbom
from entrovouch.key_provenance import scan_key_provenance

# a shape the detector reports (AWS's own documented example id), and a key body the armour search accepts
AWS_ID = "AKIA" + "IOSFODNN7EXAMPLE"
_RSA_ARMOUR = "-----BEGIN " + "RSA PRIVATE KEY-----"
PEM_KEY = (_RSA_ARMOUR + "\n" + "MIIEowIBAAKCAQEAu1SU1LfVLPHCozMxH2Mo4lgOEePzNm0tRgeLezV6ffAt0gun\n" * 4
           + "-----END " + "RSA PRIVATE KEY-----\n")
PEM_CERT = ("-----BEGIN CERTIFICATE-----\n" + "MIIDazCCAlOgAwIBAgIUJ2Wq3vV1Zb0dXcA5fBvG6e5mQ2AwDQYJKoZIhvcNAQEL\n" * 4
            + "-----END CERTIFICATE-----\n")
PEM_CSR = ("-----BEGIN CERTIFICATE REQUEST-----\n" + "MIICijCCAXICAQAwRTELMAkGA1UEBhMCQVUxEzARBgNVBAgMClNvbWUtU3RhdGUx\n" * 4
           + "-----END CERTIFICATE REQUEST-----\n")


def _get(item, field):
    return item[field] if isinstance(item, dict) else getattr(item, field)


def _write(tmp_path: Path, files: dict) -> Path:
    for name, text in files.items():
        p = tmp_path / name
        p.parent.mkdir(parents=True, exist_ok=True)
        if isinstance(text, bytes):
            p.write_bytes(text)
        else:
            p.write_text(text, encoding="utf-8")
    return tmp_path


def _kp(tmp_path, files):
    _write(tmp_path, files)
    return [(_get(f, "file"), _get(f, "line"), _get(f, "detail")) for f in scan_key_provenance(tmp_path).findings]


# ------------------------------------------------- a credential shape inside a string that spans several lines
def test_a_shape_inside_a_module_docstring_is_reported_at_its_own_line(tmp_path):
    # a module whose docstring documents a configuration example
    src = f'"""Example config.\n\n   aws_access_key_id={AWS_ID}\n"""\nX = 1\n'
    assert _kp(tmp_path, {"mod.py": src}) == [
        ("mod.py", 3, "a string literal has the shape of an AWS access key id")]


def test_a_shape_far_down_a_long_docstring_is_reported_at_its_own_line(tmp_path):
    body = "".join(f"   line {k}\n" for k in range(2, 76))
    src = f'"""Plugin documentation.\n{body}   aws_access_key_id = {AWS_ID}\n"""\n'
    assert [line for _, line, _ in _kp(tmp_path, {"__init__.py": src})] == [76]


@pytest.mark.parametrize("src,line", [
    # a string on one line: its own line, as before
    (f'import os\n\nKEY_ID = "{AWS_ID}"\n', 3),
    # a triple-quoted block assigned to a name, the shape on its fourth line
    (f'x = 1\nTEMPLATE = """\n[default]\nregion = us-east-1\naws_access_key_id = {AWS_ID}\n"""\n', 5),
    # literals joined across lines: the shape is in the second piece
    (f'MESSAGE = ("first piece, "\n           "id {AWS_ID}")\n', 2),
    # a docstring inside a function
    (f'def f():\n    """Use it like this:\n\n        client(id="{AWS_ID}")\n    """\n', 4),
    # escapes before the shape do not move it: `\\n` written out is one source line
    (f'NOTE = """one\\ntwo\\nthree\n{AWS_ID}\n"""\n', 2),
])
def test_a_shape_is_reported_on_the_line_it_is_written_on(tmp_path, src, line):
    found = _kp(tmp_path, {"m.py": src})
    assert [(f, ln) for f, ln, d in found if "AWS access key id" in d] == [("m.py", line)], found


def test_a_shape_spelled_with_escapes_keeps_the_literals_first_line(tmp_path):
    # written with an escape, the shape is not in the source text as written, so no later line can be named for it
    spelled = AWS_ID.replace("I", "\\x49", 1)
    found = _kp(tmp_path, {"m.py": f'X = 0\nDOC = """\nid {spelled}\n"""\n'})
    assert [(f, ln) for f, ln, d in found if "AWS access key id" in d] == [("m.py", 2)], found


def test_a_shape_in_a_notebook_cell_is_still_reported_at_the_cell(tmp_path):
    import json
    nb = {"cells": [{"cell_type": "code", "source": ["x = 1\n"]},
                    {"cell_type": "code", "source": ['"""\n', f"id {AWS_ID}\n", '"""\n']}],
          "metadata": {}, "nbformat": 4, "nbformat_minor": 5}
    found = _kp(tmp_path, {"n.ipynb": json.dumps(nb)})
    assert [(f, ln) for f, ln, d in found if "AWS access key id" in d] == [("n.ipynb", 2)], found


# ------------------------------------------------- a file named like key material: what was checked
_NAMED = "a file named like key material is in the tree (no private key was recognised in its contents)"


@pytest.mark.parametrize("name,text", [
    ("cert-key.pem", PEM_CERT), ("csr.pem", PEM_CSR), ("ssl-dhparams.pem", "-----BEGIN DH PARAMETERS-----\nMIIB\n"
                                                                            "-----END DH PARAMETERS-----\n"),
    ("server.key", "not a key at all\n"),
])
def test_a_named_key_file_with_no_private_key_says_none_was_recognised(tmp_path, name, text):
    found = _kp(tmp_path, {name: text})
    assert found == [(name, 1, _NAMED)], found
    assert not any("not recognised as PEM" in d for _, _, d in found)


def test_an_archive_under_a_key_files_name_says_the_same(tmp_path):
    import io
    import zipfile
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        z.writestr("readme.txt", "nothing here\n")
    assert _kp(tmp_path, {"bundle.p12": buf.getvalue()}) == [("bundle.p12", 1, _NAMED)]


def test_a_named_key_file_holding_a_private_key_is_still_reported_by_its_armour(tmp_path):
    found = _kp(tmp_path, {"server.key": PEM_KEY, "chain.pem": PEM_CERT + PEM_KEY})
    assert sorted(found) == [
        ("chain.pem", 1 + PEM_CERT.count("\n"), _RSA_ARMOUR + " in a file committed to the tree"),
        ("server.key", 1, _RSA_ARMOUR + " in a file committed to the tree")]


# ------------------------------------------------- usedforsecurity=False passed inside a `**` dictionary
def _md5(tmp_path, src):
    _write(tmp_path, {"h.py": src})
    return [(_get(c, "line"), _get(c, "quantum")) for c in build_cbom(tmp_path).components
            if _get(c, "primitive") == "MD5"]


@pytest.mark.parametrize("call", [
    # the flag through typing.cast of a dictionary written out
    "hashlib.new('md5', **cast(Dict[str, Any], {\"usedforsecurity\": False}))",
    "hashlib.md5(b'x', **{'usedforsecurity': False})",
    "hashlib.md5(b'x', **dict(usedforsecurity=False))",
    "hashlib.new('md5', b'x', **typing.cast(dict, {'usedforsecurity': False}))",
    "hashlib.md5(b'x', **OPTS)",
])
def test_the_flag_inside_an_unpacked_dictionary_is_read(tmp_path, call):
    src = ("import hashlib\nimport typing\nfrom typing import Any, Dict, cast\n"
           "OPTS = {'usedforsecurity': False}\n" + call + "\n")
    assert _md5(tmp_path, src) == [(5, "REVIEW")]


@pytest.mark.parametrize("call", [
    "hashlib.md5(b'x')",                                                    # no flag
    "hashlib.md5(b'x', **{'usedforsecurity': True})",                       # the flag says security
    "hashlib.md5(b'x', **{'usedforsecurity': False, 'usedforsecurity': True})",   # the last key counts
    "hashlib.md5(b'x', **{'usedforsecurity': False, **more})",              # another dictionary could change it
    "hashlib.md5(b'x', **{'usedforsecurity': False, name: True})",          # a key that could be the same word
    "hashlib.md5(b'x', **options)",                                         # a name bound twice
    "hashlib.md5(b'x', **unknown)",                                         # a name never bound
    "hashlib.md5(b'x', **cast_like(dict, {'usedforsecurity': False}))",     # not typing.cast
    "hashlib.md5(b'x', **kwargs_for(False))",                               # a call whose result is not shown
])
def test_a_dictionary_that_does_not_settle_the_flag_leaves_md5_broken(tmp_path, call):
    src = ("import hashlib\nfrom typing import cast\noptions = {'usedforsecurity': False}\n"
           "options = {}\n" + call + "\n")
    assert _md5(tmp_path, src) == [(5, "BROKEN")]


@pytest.mark.parametrize("src", [
    # a parameter of the same name shadows the module's dictionary
    "OPTS = {'usedforsecurity': False}\ndef f(OPTS, data):\n    return hashlib.md5(data, **OPTS)\n",
    # an item set after the binding
    "OPTS = {'usedforsecurity': False}\nOPTS['usedforsecurity'] = True\nhashlib.md5(b'x', **OPTS)\n",
    # a method that changes it
    "OPTS = {'usedforsecurity': False}\nOPTS.update(usedforsecurity=True)\nhashlib.md5(b'x', **OPTS)\n",
    # passed on to code that could change it
    "OPTS = {'usedforsecurity': False}\nprepare(OPTS)\nhashlib.md5(b'x', **OPTS)\n",
    # an alias that could be changed
    "OPTS = {'usedforsecurity': False}\nALIAS = OPTS\nALIAS['usedforsecurity'] = True\nhashlib.md5(b'x', **OPTS)\n",
    # bound again in a loop or a with statement
    "OPTS = {'usedforsecurity': False}\nfor OPTS in [{}]:\n    pass\nhashlib.md5(b'x', **OPTS)\n",
    # a local of the same name somewhere else in the file
    "OPTS = {'usedforsecurity': False}\ndef g():\n    OPTS = {'usedforsecurity': True}\n    return hashlib.md5(b'x', **OPTS)\n",
], ids=["parameter", "item", "update", "passed", "alias", "loop", "local"])
def test_a_dictionary_the_file_can_change_leaves_md5_broken(tmp_path, src):
    """These forms pass usedforsecurity=True or a dictionary the file does not settle; the hash keeps its status."""
    found = _md5(tmp_path, "import hashlib\n" + src)
    assert found and all(q == "BROKEN" for _line, q in found), found


def test_a_dictionary_used_only_by_unpacking_still_settles_the_flag(tmp_path):
    src = ("import hashlib\nOPTS = {'usedforsecurity': False}\n"
           "a = hashlib.md5(b'x', **OPTS)\nb = hashlib.new('md5', b'y', **OPTS)\n")
    assert _md5(tmp_path, src) == [(3, "REVIEW"), (4, "REVIEW")]


def test_cast_named_by_another_module_is_not_typing_cast(tmp_path):
    src = ("import hashlib\nfrom mylib import cast\n"
           "hashlib.md5(b'x', **cast(dict, {'usedforsecurity': False}))\n")
    assert _md5(tmp_path, src) == [(3, "BROKEN")]

"""pq_triage and pq_discover: a curve's name in the token of a row of no curve family; the result fields a report's
row carries; a header line that names a key type and gives no key; a quoted word outside a PEM file's blocks; the
type of an encrypted container's content; PBES2 with no parameter; a character standard output cannot hold.

Each test holds both halves: the thing that is not read is named, and its well-formed neighbour is read.
"""
from __future__ import annotations

import io
import json
import sys

import pytest

from entrovouch import pq_discover as D
from entrovouch import pq_triage as T
from test_pq_bodies_words_containers_and_what_a_policy_passes import DATA, R1024, RSA_SPKI, SCHEME
from test_pq_control_characters_header_lines_identifiers_and_report_shapes import (CLEAN, CURVE, DAY, ED, ML, NOT_READ,
                                                                                   PEM, TOP, TRANS, WEAK,
                                                                                   _encrypted_with, _run, _ssh2)
from test_pq_unread_is_never_clean_or_pass import _der, _oid, _seq
from test_pq_whole_key_blobs_own_levels_and_measured_sizes import ED25519, RSA1024, _blob


# ------------------------------------------------------------------ a curve's name in a row of no curve family

def _row(primitive, detail, category="signature/kem", **more):
    return {"file": "sig.c", "line": 1, "primitive": primitive, "category": category, "quantum": "VULNERABLE",
            "detail": detail, **more}


@pytest.mark.parametrize("token", ["RSA_P256_SIGN", "RSA_X25519_KEX", "RSA_BRAINPOOLP384R1", "RSA_EDDSA_MODE",
                                   "RSA_SECP384R1", "RSA_ED448", "rsa_curve25519", "RSA_PRIME256V1"])
def test_a_curve_named_in_the_token_of_an_rsa_row_states_no_curve(tmp_path, token):
    (tmp_path / "sig.c").write_text(f"int x = {token};\n", encoding="utf-8")
    report = {"components": [_row("RSA", f'c: token "{token}"')]}
    for policy in (TOP, TRANS):
        row = T.build([("r", report)], tmp_path, policy, DAY)["rows"][0]
        assert (row["triage"], row["policy_verdict"]) == ("RSA-SIZE-UNKNOWN", "REVIEW"), (token, row)


@pytest.mark.parametrize("primitive,detail,cls", [
    ("ECDSA", 'c: token "ECDSA_P256_SIGN"', "CURVE-256"),
    ("ECDH", 'c: token "ECDH_X25519"', "CURVE-256"),
    ("EC", 'c: token "EC_SECP384R1"', "CLASSICAL-ROOT-SIZE"),
    ("EdDSA", 'c: token "EDDSA_ED448"', "EDDSA"),
    ("X25519", 'c: name part "X25519"', "CURVE-256"),
    ("Ed25519", 'c: token "ED25519_SIGN"', "CURVE-256"),
    ("ECC Brainpool", 'c: token "BRAINPOOLP384R1"', "CURVE-OTHER"),
    ("elliptic curve", 'c: token "secp256k1"', "CURVE-256"),
])
def test_a_row_of_a_curve_family_keeps_the_curve_its_detail_names(tmp_path, primitive, detail, cls):
    (tmp_path / "sig.c").write_text("int x = 1;\n", encoding="utf-8")
    row = T.build([("r", {"components": [_row(primitive, detail)]})], tmp_path, TOP, DAY)["rows"][0]
    assert row["triage"] == cls, row


def test_a_scan_of_such_names_passes_no_rsa_row(tmp_path):
    (tmp_path / "sig.c").write_text("int a = RSA_P256_SIGN;\nint b = RSA_PKCS1_SIGN;\n", encoding="utf-8")
    rep = D.scan(tmp_path)
    rows = T.build([("r", rep)], tmp_path, TRANS, DAY)["rows"]
    rsa = [(r["line"], r["triage"], r["policy_verdict"]) for r in rows if r["primitive"] == "RSA"]
    assert rsa == [(1, "RSA-SIZE-UNKNOWN", "REVIEW"), (2, "RSA-SIZE-UNKNOWN", "REVIEW")], rows


# ------------------------------------------------------------------ the fields this tool writes are its own

OWN = {"report": "someone-else.json", "triage": "PQ-TOP", "hint": "comment line", "incomplete": "x",
       "policy_verdict": "PASS", "policy_reason": "said the report"}


@pytest.mark.parametrize("policy", [None, TOP, TRANS], ids=["no_policy", "top", "transitional"])
def test_a_result_field_that_a_reports_row_carries_is_dropped(tmp_path, policy):
    report = {"components": [dict(_row("RSA", "x", line=9), **OWN)]}
    for root in (None, tmp_path):
        res = T.build([("mine.json", report)], root, policy, DAY)
        row = res["rows"][0]
        assert row["report"] == "mine.json" and row["triage"] == "RSA-SIZE-UNKNOWN" and "incomplete" not in row
        assert row["hint"] == T.NOT_READ
        assert row.get("policy_verdict") == (None if policy is None else "REVIEW")
        assert "said the report" not in json.dumps(res) and "PASS" not in T.render_markdown(res).split("Detail")[-1]


def test_a_row_without_such_fields_is_graded_as_before(tmp_path):
    (tmp_path / "a.go").write_text("x := mlkem.GenerateKey1024()\n", encoding="utf-8")
    safe = {"file": "a.go", "line": 1, "primitive": "ML-KEM-1024", "category": "kem", "quantum": "SAFE", "detail": "d"}
    row = T.build([("mine.json", {"components": [safe]})], tmp_path, TOP, DAY)["rows"][0]
    assert (row["report"], row["triage"], row["policy_verdict"]) == ("mine.json", "PQ-TOP", "PASS") and "hint" not in row


def test_the_command_shows_no_verdict_a_report_wrote(tmp_path, capsys):
    (tmp_path / "r.json").write_text(json.dumps({"components": [dict(_row("RSA", "x", line=9), **OWN)]}),
                                     encoding="utf-8")
    assert T.main([str(tmp_path / "r.json"), "--json", str(tmp_path / "o.json")]) == 0
    out = capsys.readouterr().out
    row = json.loads((tmp_path / "o.json").read_text(encoding="utf-8"))["rows"][0]
    assert "PASS" not in out and "policy_verdict" not in row and row["report"] == "r.json"


# ------------------------------------------------------------------ a header line that names a key type

DAMAGED = "ssh-rsa " + _blob(*RSA1024, b"extra")
OTHER = "ssh-rsa " + _blob(*ED25519)


@pytest.mark.parametrize("header", ["Comment: " + DAMAGED, "Comment: " + OTHER, 'Comment: "' + DAMAGED + '"',
                                    "Comment: ssh-rsa", "Subject: ssh-ed25519 AAAA"])
def test_a_header_line_that_names_a_key_type_and_gives_no_key_is_named(tmp_path, header):
    for name in ("id.pub", "authorized_keys"):
        rep, _res, rows, not_parsed = _run(tmp_path / name.replace(".", "_"), {name: _ssh2(header)})
        assert sorted(rows) == sorted([CURVE, NOT_READ]) and not_parsed == [name], (name, rows)
        assert "line 2" in rep["files_not_parsed"][0]["detail"]


@pytest.mark.parametrize("header,want", [
    ("Comment: " + R1024, [CURVE, WEAK]),
    ('Comment: "2048-bit RSA, converted by me@host from OpenSSH"', [CURVE]),
    ("Comment: an rsa key, ssh and all", [CURVE]),
    ("x-private-use: ecdsa", [CURVE]),
])
def test_a_header_line_with_a_key_or_with_plain_words_names_nothing(tmp_path, header, want):
    _rep, _res, rows, not_parsed = _run(tmp_path, {"id.pub": _ssh2(header)})
    assert sorted(rows) == sorted(want) and not not_parsed, rows


# ------------------------------------------------------------------ a quoted word outside a PEM file's blocks

@pytest.mark.parametrize("line", ['note="' + R1024 + '"', 'command="' + R1024 + '"', 'command="a" ' + R1024,
                                  'x note="' + R1024 + '"', R1024])
@pytest.mark.parametrize("name", ["a.pem", "a.crt", "a.key", "a.cer"])
def test_outside_the_blocks_of_a_pem_file_every_word_is_read(tmp_path, name, line):
    rep, _res, rows, not_parsed = _run(tmp_path, {name: PEM.decode() + line + "\n"})
    assert sorted(rows) == sorted([ML, WEAK]) and rep["verdict"] != CLEAN, rows


def test_an_authorized_keys_option_value_is_still_not_read_as_a_key(tmp_path):
    line = 'command="' + R1024 + '" ' + ED
    _rep, _res, rows, not_parsed = _run(tmp_path / "a", {"authorized_keys": line + "\n"})
    assert rows == [CURVE] and not not_parsed
    rep, _res, rows, _np = _run(tmp_path / "b", {"a.pem": PEM.decode() + "# only a note\n"})
    assert rows == [ML] and rep["verdict"] == CLEAN


# ------------------------------------------------------------------ an encrypted container's content is data

@pytest.mark.parametrize("ctype", [_der(0x06, RSA_SPKI), _der(0x06, b"\x80" * 10), _oid("1.2.840.113549.1.7.2"),
                                   _oid("1.2.840.113549.1.1.1"), _der(0x06, b"")],
                         ids=["a_key", "not_an_identifier", "signed_data", "rsa", "empty"])
def test_encrypted_content_of_a_type_other_than_data_is_not_read(tmp_path, ctype):
    _rep, _res, rows, not_parsed = _run(tmp_path, {"s.p12": _encrypted_with(SCHEME, ctype=ctype)})
    assert "unparsed keystore" in [r[0] for r in rows] and not_parsed == ["s.p12"], rows


PBES2 = "1.2.840.113549.1.5.13"


@pytest.mark.parametrize("alg", [_seq(_oid(PBES2)), _seq(_oid(PBES2), _der(0x05, b"")), _seq(_oid(PBES2), _seq())],
                         ids=["no_parameter", "null", "no_schemes"])
def test_pbes2_without_its_two_schemes_is_not_read(tmp_path, alg):
    _rep, _res, rows, not_parsed = _run(tmp_path, {"s.p12": _encrypted_with(alg)})
    assert "unparsed keystore" in [r[0] for r in rows] and not_parsed == ["s.p12"], rows


def test_a_container_of_data_under_pbes2_is_read(tmp_path):
    _rep, _res, rows, not_parsed = _run(tmp_path, {"s.p12": _encrypted_with(SCHEME, ctype=_oid(DATA))})
    assert "unparsed keystore" not in [r[0] for r in rows] and not not_parsed and ML in rows, rows


# ------------------------------------------------------------------ a character standard output cannot hold

@pytest.mark.parametrize("encoding", ["cp1252", "ascii", "utf-8"])
def test_the_markdown_is_printed_whatever_standard_output_can_hold(tmp_path, monkeypatch, encoding):
    name = "密钥.c"
    (tmp_path / name).write_text("int a = RSA_PKCS1_SIGN;\n", encoding="utf-8")
    (tmp_path / "r.json").write_text(json.dumps({"components": [dict(_row("RSA", "x"), file=name)]}), encoding="utf-8")
    for main, argv in ((T.main, [str(tmp_path / "r.json"), "--root", str(tmp_path)]), (D.main, [str(tmp_path)])):
        raw = io.BytesIO()
        monkeypatch.setattr(sys, "stdout", io.TextIOWrapper(raw, encoding=encoding, newline="\n"))
        code = main(argv)
        sys.stdout.flush()
        text = raw.getvalue().decode(encoding)
        monkeypatch.undo()
        assert code in (0, 1) and "RSA" in text, (main.__module__, code)
        assert (name in text) if encoding == "utf-8" else ("\\u5bc6\\u94a5.c" in text), text[-300:]

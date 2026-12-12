"""pq_triage and pq_discover: a Diffie-Hellman word in a row of another family; a sign and white space after `-`,
`/` or `%`; a library's list of any length; a primitive of white space; a run of `=` before a blob; a character
beyond U+00FF in a UTF-16 OpenSSH key file; an output that cannot be written; an error printed to a narrow stream.

Each test holds both halves: the thing that is not read is named, and its well-formed neighbour is read.
"""
from __future__ import annotations

import io
import json
import sys
import time

import pytest

from _speed import SLOW
from entrovouch import pq_discover as D
from entrovouch import pq_triage as T
from test_pq_bodies_words_containers_and_what_a_policy_passes import R1024, R4096
from test_pq_control_characters_header_lines_identifiers_and_report_shapes import (CLEAN, CURVE, DAY, ED, ML, NOT_READ,
                                                                                   PEM, STRONG, TOP, TRANS, WEAK,
                                                                                   _run, _ssh2)
from test_pq_curve_names_own_fields_header_types_and_content_types import _row


def _grade(tmp_path, row, line="int x = 1;", policy=TRANS):
    (tmp_path / "sig.c").write_text(line + "\n", encoding="utf-8")
    got = T.build([("r", {"components": [row]})], tmp_path, policy, DAY)["rows"][0]
    return got["triage"], got["policy_verdict"]


# ------------------------------------------------------------------ a Diffie-Hellman word in a row of another family

@pytest.mark.parametrize("token", ["RSA_FFDHE_GROUP_FALLBACK", "RSA_MODP2048", "rsa_diffie_hellman", "RSA_DH_KEX",
                                   "RSA_WITH_DSA"])
def test_a_diffie_hellman_word_in_the_token_of_an_rsa_row_states_no_family(tmp_path, token):
    for policy in (TOP, TRANS):
        assert _grade(tmp_path, _row("RSA", f'c: token "{token}"'), policy=policy) == ("RSA-SIZE-UNKNOWN", "REVIEW")


def test_such_a_word_in_an_elliptic_curve_row_leaves_it_a_curve_row(tmp_path):
    assert _grade(tmp_path, _row("ECDH", 'c: token "ECDH_P256_FFDHE"'), policy=TOP)[0] == "CURVE-256"


@pytest.mark.parametrize("primitive,detail", [("DH", "c: token \"DH_generate_key\""), ("DSA", "x"),
                                              ("Diffie-Hellman", "modp2048"), ("FFDHE", "ffdhe2048 group")])
def test_a_diffie_hellman_or_dsa_row_keeps_its_class(tmp_path, primitive, detail):
    assert _grade(tmp_path, _row(primitive, detail), policy=TOP)[0] == "DH-OR-DSA"


def test_a_scan_of_such_a_name_passes_no_rsa_row(tmp_path):
    (tmp_path / "k.c").write_text("RSA_FFDHE_GROUP_FALLBACK(ctx);\nRSA_PADDING_FALLBACK(ctx);\n", encoding="utf-8")
    rows = T.build([("r", D.scan(tmp_path))], tmp_path, TRANS, DAY)["rows"]
    rsa = [(r["line"], r["triage"], r["policy_verdict"]) for r in rows if r["primitive"] == "RSA"]
    assert rsa == [(1, "RSA-SIZE-UNKNOWN", "REVIEW"), (2, "RSA-SIZE-UNKNOWN", "REVIEW")], rows


# ------------------------------------------------------------------ a sign and white space after `-`, `/` or `%`

RSA_LINE = dict(_row("RSA", "x"), file="sig.c", line=1)


@pytest.mark.parametrize("tail", ["/- (n)", "%- [1]", "-+ 2", "/+ 2", "- - 2", "/ -  {n}", "%+\t(n)", "-- 2", "/-.5",
                                  "*- (n)", "** - 2", "/-(n)", "/ - (n)", "-+2", "// - 2", "<< + (n)"])
def test_an_operand_with_a_sign_and_white_space_is_an_operand(tmp_path, tail):
    assert _grade(tmp_path, RSA_LINE, f"bits = 2048 {tail};") == ("RSA-SIZE-UNKNOWN", "REVIEW")


@pytest.mark.parametrize("tail", ["", " ", "-bit", " -bit key", " - ", " /", "-", " -+ x", " %- name"])
def test_a_size_with_no_operand_after_it_still_lowers(tmp_path, tail):
    assert _grade(tmp_path, RSA_LINE, f"bits = 2048{tail};", policy=TOP) == ("RSA-LT-3072", "FAIL")


def test_white_space_after_a_sign_is_walked_once():
    took = []
    for n in (20_000, 160_000):
        line = "bits = 2048 /-" + " " * n + ";"
        t = time.process_time()
        T.classify(dict(RSA_LINE), "", line)
        took.append(time.process_time() - t)
    assert took[1] < max(0.5 * SLOW, took[0] * 40), took


# ------------------------------------------------------------------ a library's list of any length

@pytest.mark.parametrize("inside", ["Curve25519/Ed25519", "X25519/" + "Ed25519, " * 30, "a" * 200 + "/Ed25519",
                                    "Curve25519/" + "b" * 5000])
def test_a_library_row_is_never_pass_whatever_the_length_of_its_list(tmp_path, inside):
    row = _row(f"NaCl ({inside})", "import nacl", category="signature/kem")
    assert _grade(tmp_path, row)[1] == "REVIEW"


@pytest.mark.parametrize("primitive", ["X25519", "X25519 (RFC 7748)", "X25519 / fallback", "X25519 (a) / (b)",
                                       "(X25519) / x"])
def test_a_row_with_no_list_in_brackets_is_no_library(tmp_path, primitive):
    assert _grade(tmp_path, _row(primitive, "x", category="kem")) == ("CURVE-256", "PASS")


def test_a_long_primitive_is_read_once():
    took = []
    for n in (20_000, 160_000):
        t = time.process_time()
        T._several("lib " + "(" * n + "a" * n)
        took.append(time.process_time() - t)
    assert took[1] < max(0.5 * SLOW, took[0] * 40), took


# ------------------------------------------------------------------ a primitive or category of white space

@pytest.mark.parametrize("field", ["primitive", "category", "quantum"])
@pytest.mark.parametrize("value", ["", " ", "\t", " \n "])
def test_a_field_of_white_space_is_a_field_the_row_lacks(tmp_path, field, value):
    safe = {"file": "a.go", "line": 0, "primitive": "ML-KEM-1024", "category": "kem", "quantum": "SAFE", "detail": "d"}
    assert _grade(tmp_path, safe, policy=TOP) == ("PQ-TOP", "PASS")
    got = T.build([("r", {"components": [{**safe, field: value}]})], tmp_path, TOP, DAY)["rows"][0]
    assert got["policy_verdict"] == "REVIEW" and field in got["incomplete"], got


# ------------------------------------------------------------------ a run of `=` before a blob

@pytest.mark.parametrize("form", ["ssh-rsa =BLOB", "ssh-rsa=BLOB", "ssh-rsa ==BLOB", "ssh-rsa==BLOB", "ssh-rsa===BLOB",
                                  "x==ssh-rsa BLOB", "ssh-rsa ====BLOB"])
def test_a_run_of_equals_signs_before_a_blob_parts_two_words(tmp_path, form):
    line = form.replace("ssh-rsa", "ssh-rsa").replace("BLOB", R1024.split(" ")[1])
    _rep, _res, rows, not_parsed = _run(tmp_path / "a", {"authorized_keys": ED + "\n" + line + "\n"})
    assert sorted(rows) == sorted([CURVE, WEAK]) and not not_parsed, rows
    rep, _res, rows, _np = _run(tmp_path / "b", {"a.pem": PEM.decode() + line + "\n"})
    assert sorted(rows) == sorted([ML, WEAK]) and rep["verdict"] != CLEAN
    _rep, _res, rows, not_parsed = _run(tmp_path / "c", {"id.pub": _ssh2("Comment: " + line)})
    assert sorted(rows) == sorted([CURVE, WEAK]) and not not_parsed, rows


def test_a_long_run_of_equals_signs_is_passed_over_once():
    took = []
    for n in (20_000, 160_000):
        line = "ssh-rsa " + "=" * n + " x"
        t = time.process_time()
        D._without_quoted(line)
        took.append(time.process_time() - t)
    assert took[1] < max(0.5 * SLOW, took[0] * 40), took


def test_padding_at_the_end_of_a_blob_is_part_of_the_blob(tmp_path):
    assert R4096.endswith("=") or R1024.endswith("=")
    _rep, _res, rows, not_parsed = _run(tmp_path, {"authorized_keys": R1024 + " me\n" + R4096 + "\n"})
    assert sorted(rows) == sorted([WEAK, STRONG]) and not not_parsed


# ------------------------------------------------------------------ a character beyond U+00FF in a UTF-16 key file

WIDE = "舰ਁ舂ā郞"               # what the first bytes of a key in DER decode to


@pytest.mark.parametrize("name", ["authorized_keys", "known_hosts", "administrators_authorized_keys", "id.pub"])
@pytest.mark.parametrize("encoding", ["utf-16", "utf-32"])
def test_bytes_that_decode_to_wide_characters_in_a_utf16_key_file_are_named(tmp_path, name, encoding):
    host = "host.example " if name == "known_hosts" else ""
    for at, text in enumerate([host + R4096 + " " + WIDE + "\n", host + R4096 + "\n# " + WIDE + "\n"]):
        rep, res, rows, not_parsed = _run(tmp_path / str(at), {name: text.encode(encoding)})
        assert STRONG in rows and not_parsed == [name], rows
        assert not all(r["policy_verdict"] == "PASS" for r in res["rows"])


@pytest.mark.parametrize("name", ["authorized_keys", "known_hosts"])
def test_a_utf8_key_file_with_such_a_comment_and_a_plain_utf16_one_are_read(tmp_path, name):
    host = "host.example " if name == "known_hosts" else ""
    _rep, _res, rows, not_parsed = _run(tmp_path / "a", {name: (host + R4096 + " " + WIDE + "\n").encode("utf-8")})
    assert rows == [STRONG] and not not_parsed
    _rep, _res, rows, not_parsed = _run(tmp_path / "b", {name: (host + R4096 + " café\n").encode("utf-16")})
    assert rows == [STRONG] and not not_parsed


# ------------------------------------------------------------------ an output that cannot be written

def _report(tmp_path, name="r.json"):
    (tmp_path / name).write_text(json.dumps({"components": [_row("RSA", "x", line=0)]}), encoding="utf-8")
    (tmp_path / "src").mkdir(exist_ok=True)
    (tmp_path / "src" / "a.c").write_text("int a = RSA_PKCS1_SIGN;\n", encoding="utf-8")
    return str(tmp_path / name)


@pytest.mark.parametrize("option", ["--json", "--md"])
def test_an_output_that_cannot_be_written_is_an_error_and_no_crash(tmp_path, monkeypatch, capsys, option):
    report = _report(tmp_path)

    def refuse(self, *a, **k):
        raise PermissionError(13, "Permission denied", str(self))

    monkeypatch.setattr("pathlib.Path.write_text", refuse)
    for main, argv in ((T.main, [report]), (D.main, [str(tmp_path / "src")])):
        assert main(argv + [option, str(tmp_path / "out.txt")]) == 2
        assert "could not be written" in capsys.readouterr().err
    monkeypatch.undo()
    assert T.main([report, option, str(tmp_path / "out.txt")]) == 0 and (tmp_path / "out.txt").read_text("utf-8")


@pytest.mark.parametrize("argv", [["nope✓.json"], ["R", "--policy", "✓nope"], ["R", "--root", "✓nodir"],
                                  ["R", "--date", "✓"]])
def test_an_error_is_printed_whatever_standard_error_can_hold(tmp_path, monkeypatch, argv):
    report = _report(tmp_path)
    raw = io.BytesIO()
    wrapper = io.TextIOWrapper(raw, encoding="cp1252", errors="strict", newline="\n")
    monkeypatch.setattr(sys, "stderr", wrapper)
    code = T.main([report if a == "R" else a for a in argv])
    wrapper.flush()
    text = raw.getvalue().decode("cp1252")
    wrapper.detach()
    monkeypatch.undo()
    assert code == 2 and "\\u2713" in text, text


def test_discover_prints_an_error_to_a_narrow_stream(tmp_path, monkeypatch):
    raw = io.BytesIO()
    wrapper = io.TextIOWrapper(raw, encoding="ascii", errors="strict", newline="\n")
    monkeypatch.setattr(sys, "stderr", wrapper)
    code = D.main([str(tmp_path / "no✓dir")])
    wrapper.flush()
    text = raw.getvalue().decode("ascii")
    wrapper.detach()
    monkeypatch.undo()
    assert code == 2 and "\\u2713" in text and "not a directory" in text

"""An OpenSSH key line is a type and a blob that is exactly a key of that type; a certificate is never graded by its
certified key alone. A JKS file holds the entries its format gives it. A parsed RSA key has the length of its
modulus, whatever that length is. A class a policy can pass comes from the row's own family: a word inside a
classical row's detail, or a level inside a hybrid group's name, gives a row nothing. Many sizes on one line take
time in proportion to the line.

Every key, certificate and keystore here is built from bytes in this file; none is a real key.
"""
from __future__ import annotations

import base64
import codecs
import datetime as dt
import json
import time

import pytest

from _speed import SLOW
from entrovouch import pq_discover as D
from entrovouch import pq_triage as T
from test_pq_key_rows_hybrid_lines_and_walk import _jks
from test_pq_review_status_file_rows_and_group_list_forms import _graded
from test_pq_split_directives_strict_structures_and_spellings import ML_CERT
from test_pq_swept_parts_expression_sizes_and_list_ends import _scan
from test_pq_unread_is_never_clean_or_pass import _der, _oid, _pem, _seq, _write

D0 = dt.date(2026, 12, 8)
TOP, TRANS = T.POLICIES["top-level-2026-12"], T.POLICIES["transitional-ir8547"]
UNPARSED_LINES = "unparsed OpenSSH key lines"
CERT = b"-cert-v01@openssh.com"
NOT_READ = "OpenSSH certificate signature (not read)"


def _string(value: bytes) -> bytes:
    return len(value).to_bytes(4, "big") + value


def _blob(*fields: bytes, tail: bytes = b"") -> str:
    return base64.b64encode(b"".join(map(_string, fields)) + tail).decode()


def _modulus(bits: int) -> bytes:
    """A positive number of `bits` bits as DER and SSH write it: a zero byte first where the top bit is set."""
    raw = ((1 << (bits - 1)) | 1).to_bytes((bits + 7) // 8, "big")
    return (b"\x00" if raw[0] & 0x80 else b"") + raw


E = b"\x01\x00\x01"
RSA1024 = (b"ssh-rsa", E, _modulus(1024))
RSA4096 = (b"ssh-rsa", E, _modulus(4096))
P384 = (b"ecdsa-sha2-nistp384", b"nistp384", b"\x04" + b"\x22" * 96)
P521 = (b"ecdsa-sha2-nistp521", b"nistp521", b"\x04" + b"\x22" * 132)
ED25519 = (b"ssh-ed25519", b"\x11" * 32)


def _certificate_blob(key: tuple, signer: tuple = RSA1024, cut: int = 0, tail: bytes = b"") -> str:
    """An OpenSSH certificate (PROTOCOL.certkeys) for `key`, signed in name by `signer`."""
    raw = _string(key[0] + CERT) + _string(b"\x55" * 32) + b"".join(map(_string, key[1:]))
    raw += (7).to_bytes(8, "big") + (1).to_bytes(4, "big") + _string(b"id") + _string(_string(b"alice"))
    raw += (0).to_bytes(8, "big") + (2 ** 64 - 1).to_bytes(8, "big") + _string(b"") + _string(b"") + _string(b"")
    raw += _string(b"".join(map(_string, signer))) + _string(_string(b"ssh-rsa") + _string(b"\x01" * 128))
    return base64.b64encode(raw[:len(raw) - cut] + tail).decode()


def _lines(tmp_path, name, text):
    rep, rows = _graded(_write(tmp_path, {name: text}))
    return ([(r["primitive"], r.get("key", ""), r["triage"], r["policy_verdict"]) for r in rows],
            [d["file"] for d in rep["files_not_parsed"]])


# ------------------------------------------------------------------ a key line is a type and a key of that type

@pytest.mark.parametrize("line", [
    "ecdsa-sha2-nistp384",                                              # a type and nothing after it
    "ecdsa-sha2-nistp384 comment",
    "ecdsa-sha2-nistp384 " + _blob(*P384)[:-8] + " me",                 # a damaged blob
    "ecdsa-sha2-nistp384 " + _blob(*RSA1024, tail=b"\x00\x00\x00") + " me",
    "ecdsa-sha2-nistp521 not-base64 me",
    "ssh-rsa",
    "ssh-rsa not-base64 me",
    "ssh-ed25519 " + _blob(b"ssh-ed25519", b"\x11" * 31),               # an Ed25519 key is 32 bytes
    "ssh-ed25519 " + _blob(b"ssh-ed25519", b"\x11" * 33),
    "ssh-ed448 " + _blob(b"ssh-ed448", b"\x11" * 32),
    "ssh-dss " + _blob(b"ssh-dss", b"\x01" * 129, b"\x02" * 21, b"\x83" * 128, b"\x04" * 128),   # a negative number
    "ssh-dss " + _blob(b"ssh-dss", b"\x01" * 129, b"\x02" * 21, b"\x03" * 128),                  # three numbers
    "sk-ssh-ed25519@openssh.com " + _blob(b"sk-ssh-ed25519@openssh.com", b"\x11" * 32),          # no application
    "sk-ssh-ed25519@openssh.com " + _blob(b"sk-ssh-ed25519@openssh.com", b"\x11" * 32, b"ssh:\x00\x01"),
])
def test_a_key_type_with_no_key_of_that_type_after_it_is_not_a_key(tmp_path, line):
    for name in ("authorized_keys", "id.pub", "known_hosts"):
        rows, not_parsed = _lines(tmp_path / name.replace(".", "_"), name, line + "\n")
        assert rows == [("file not parsed", "", "OTHER", "REVIEW")] and not_parsed == [name], (name, rows)
        # beside a key that is read, the line is named and the file listed
        rows, not_parsed = _lines(tmp_path / ("two_" + name.replace(".", "_")), name,
                                  "ssh-rsa " + _blob(*RSA4096) + " a\n" + line + "\n")
        assert [(p, v) for p, _k, _c, v in rows] == [("RSA", "PASS"), (UNPARSED_LINES, "REVIEW")], (name, rows)
        assert not_parsed == [name]


def test_a_key_after_a_type_that_has_none_is_read(tmp_path):
    line = "ecdsa-sha2-nistp384 ssh-rsa " + _blob(*RSA1024) + " comment\n"
    rows, not_parsed = _lines(tmp_path / "a", "authorized_keys", line)
    assert rows == [("RSA", "ssh-rsa (RSA-1024)", "RSA-LT-3072", "FAIL")] and not not_parsed
    line = "ssh-ed25519 " + _blob(*RSA1024) + " ecdsa-sha2-nistp521\n"
    rows, not_parsed = _lines(tmp_path / "b", "authorized_keys", line)
    assert rows == [("file not parsed", "", "OTHER", "REVIEW")] and not_parsed == ["authorized_keys"]


@pytest.mark.parametrize("key,row", [
    (RSA4096, ("RSA", "ssh-rsa (RSA-4096)", "CLASSICAL-ROOT-SIZE", "PASS")),
    (P384, ("ECDSA/EC", "ecdsa-sha2-nistp384 (P-384)", "CLASSICAL-ROOT-SIZE", "PASS")),
    (P521, ("ECDSA/EC", "ecdsa-sha2-nistp521 (P-521)", "CLASSICAL-ROOT-SIZE", "PASS")),
    (ED25519, ("Ed25519", "ssh-ed25519 (Ed25519)", "CURVE-256", "FAIL")),
])
def test_a_key_blob_holds_its_key_and_nothing_after_it(tmp_path, key, row):
    kind = key[0].decode()
    whole = _blob(*key)
    more = [_blob(*key, *RSA1024),                       # a second key's fields after the first
            _blob(*key, b""), _blob(*key, tail=b"\x00"),
            _blob(*key, b"\x00" * 300)]
    rows, not_parsed = _lines(tmp_path / "whole", "authorized_keys", f"{kind} {whole} me\n")
    assert rows == [row] and not not_parsed
    for i, blob in enumerate(more):
        rows, not_parsed = _lines(tmp_path / f"line{i}", "authorized_keys", f"{kind} {blob} me\n")
        assert rows == [("file not parsed", "", "OTHER", "REVIEW")] and not_parsed == ["authorized_keys"], (i, rows)
        # an RFC 4716 block
        body = "\n".join(blob[j:j + 70] for j in range(0, len(blob), 70))
        text = f"---- BEGIN SSH2 PUBLIC KEY ----\n{body}\n---- END SSH2 PUBLIC KEY ----\n"
        rows, not_parsed = _lines(tmp_path / f"block{i}", "k.pub", text)
        assert rows == [("file not parsed", "", "OTHER", "REVIEW")] and not_parsed == ["k.pub"], (i, rows)
        # a line beside a PEM block
        text = _pem("CERTIFICATE", ML_CERT).decode() + f"{kind} {blob} me\n"
        rows, not_parsed = _lines(tmp_path / f"beside{i}", "bundle.pem", text)
        assert (UNPARSED_LINES, "REVIEW") in [(p, v) for p, _k, _c, v in rows], (i, rows)
        assert not any(p in ("RSA", "ECDSA/EC", "Ed25519") for p, _k, _c, _v in rows) and not_parsed == ["bundle.pem"]
    text = _pem("CERTIFICATE", ML_CERT).decode() + f"{kind} {whole} me\n"
    rows, not_parsed = _lines(tmp_path / "beside", "bundle.pem", text)
    assert row in rows and not not_parsed


# ------------------------------------------------------------------ an OpenSSH certificate

@pytest.mark.parametrize("key,row", [
    (RSA4096, ("RSA", "ssh-rsa-cert-v01@openssh.com (RSA-4096)", "CLASSICAL-ROOT-SIZE", "PASS")),
    (P384, ("ECDSA/EC", "ecdsa-sha2-nistp384-cert-v01@openssh.com (P-384)", "CLASSICAL-ROOT-SIZE", "PASS")),
    (ED25519, ("Ed25519", "ssh-ed25519-cert-v01@openssh.com (Ed25519)", "CURVE-256", "FAIL")),
])
def test_a_certificate_is_its_key_and_a_row_for_what_signs_it(tmp_path, key, row):
    kind = (key[0] + CERT).decode()
    for signer in (RSA1024, RSA4096, P384):
        rows, not_parsed = _lines(tmp_path / f"s{len(signer[-1])}", "id-cert.pub",
                                  f"{kind} {_certificate_blob(key, signer)} me\n")
        assert rows == sorted([row, (NOT_READ, "signing key and signature not read", "OTHER", "REVIEW")],
                              key=lambda r: ("FAIL", "PASS", "REVIEW").index(r[3])) and not not_parsed
        assert not all(v == "PASS" for _p, _k, _c, v in rows)


def test_a_certificate_blob_holds_its_fields_and_nothing_after_them(tmp_path):
    kind = (P384[0] + CERT).decode()
    damaged = [_certificate_blob(P384, cut=4), _certificate_blob(P384, cut=140), _certificate_blob(P384, tail=b"\x00"),
               _certificate_blob(P384, tail=b"".join(map(_string, RSA1024))),
               _blob(P384[0] + CERT, b"\x55" * 32, *P384[1:]),                     # a nonce and a key, no certificate
               _certificate_blob((P384[0], b"nistp384", b"\x04" + b"\x22" * 64))]  # a P-256 point under P-384's name
    for i, blob in enumerate(damaged):
        rows, not_parsed = _lines(tmp_path / f"d{i}", "id-cert.pub", f"{kind} {blob} me\n")
        assert rows == [("file not parsed", "", "OTHER", "REVIEW")] and not_parsed == ["id-cert.pub"], (i, rows)


# ------------------------------------------------------------------ a JKS file holds two kinds of entry

def _entry(tag: int, alias: bytes, cert: bytes) -> bytes:
    return (tag.to_bytes(4, "big") + len(alias).to_bytes(2, "big") + alias + b"\x00" * 8
            + (5).to_bytes(2, "big") + b"X.509" + len(cert).to_bytes(4, "big") + cert)


def _keystore(magic: bytes, count: int, entries: bytes) -> bytes:
    return magic + (2).to_bytes(4, "big") + count.to_bytes(4, "big") + entries + b"\x00" * 20


JKS, JCEKS = b"\xfe\xed\xfe\xed", b"\xce\xce\xce\xce"


def test_a_jks_entry_of_a_kind_the_format_does_not_hold_is_not_read_past(tmp_path):
    good = _entry(2, b"root", ML_CERT)
    rep, rows, not_parsed = _scan(tmp_path / "ok", "t.jks", _keystore(JKS, 1, good))
    assert "unparsed keystore" not in {r["primitive"] for r in rows} and not not_parsed
    assert _keystore(JKS, 1, good) == _jks([(b"root", ML_CERT)]) + b"\x00" * 20
    for i, (magic, tag) in enumerate([(JKS, 3), (JKS, 7), (JKS, 0), (JCEKS, 7), (JCEKS, 0)]):
        store = _keystore(magic, 2, _entry(tag, b"x", ML_CERT) + good)
        rep, rows, not_parsed = _scan(tmp_path / f"t{i}", "t.jks", store)
        assert "unparsed keystore" in {r["primitive"] for r in rows} and not_parsed == ["t.jks"], (magic, tag)
        assert not any("secret key" in r["primitive"] for r in rows)
    # a JCEKS file holds a secret key entry, which is named
    rep, rows, not_parsed = _scan(tmp_path / "secret", "t.jceks", _keystore(JCEKS, 2, good + _entry(3, b"k", b"")))
    assert {"JCEKS secret key entry", "ML-DSA-87"} <= {r["primitive"] for r in rows}
    assert not any(r["policy_verdict"] == "PASS" for r in rows if "secret" in r["primitive"])


def test_a_jks_header_that_counts_more_entries_than_the_file_holds(tmp_path):
    good = _entry(2, b"root", ML_CERT)
    for count in (2, 3, 100):
        rep, rows, not_parsed = _scan(tmp_path / f"c{count}", "t.jks", _keystore(JKS, count, good))
        assert "unparsed keystore" in {r["primitive"] for r in rows} and not_parsed == ["t.jks"], count


# ------------------------------------------------------------------ rsaEncryption carries NULL or nothing

def test_an_rsa_key_identifier_carries_null_parameters_or_none(tmp_path):
    rsa, key = _oid("1.2.840.113549.1.1.1"), _seq(_der(0x02, _modulus(4096)), _der(0x02, E))
    hidden = _seq(_der(0x02, _modulus(1024)), _der(0x02, E))

    def spki(*parameters):
        return _seq(_seq(rsa, *parameters), _der(0x03, b"\x00" + key))

    for i, parameters in enumerate([(_der(0x05, b""),), ()]):
        rep, rows, not_parsed = _scan(tmp_path / f"ok{i}", "k.pem", _pem("PUBLIC KEY", spki(*parameters)))
        assert [(r["key"], r["triage"], r["policy_verdict"]) for r in rows] == [
            ("RSA (RSA-4096)", "CLASSICAL-ROOT-SIZE", "PASS")] and not not_parsed
    for i, parameter in enumerate([hidden, _der(0x04, b"\x01" * 8), _der(0x02, b"\x01"), _der(0x05, b"\x00")]):
        rep, rows, not_parsed = _scan(tmp_path / f"bad{i}", "k.pem", _pem("PUBLIC KEY", spki(parameter)))
        assert [r["primitive"] for r in rows] == ["unparsed PUBLIC KEY"] and not_parsed == ["k.pem"], i


# ------------------------------------------------------------------ a parsed key has the length of its modulus

@pytest.mark.parametrize("bits,want", [
    (256, ("RSA-LT-3072", "FAIL")), (384, ("RSA-LT-3072", "FAIL")), (511, ("RSA-LT-3072", "FAIL")),
    (512, ("RSA-LT-3072", "FAIL")), (2048, ("RSA-LT-3072", "FAIL")), (3071, ("RSA-LT-3072", "FAIL")),
    (3072, ("CLASSICAL-ROOT-SIZE", "PASS")), (16384, ("CLASSICAL-ROOT-SIZE", "PASS")),
    (16385, ("CLASSICAL-ROOT-SIZE", "PASS")), (20000, ("CLASSICAL-ROOT-SIZE", "PASS")),
])
def test_a_parsed_rsa_key_of_any_length_is_graded_by_that_length(tmp_path, bits, want):
    key = _seq(_der(0x02, _modulus(bits)), _der(0x02, E))
    files = {"a.pem": _pem("RSA PUBLIC KEY", key), "id.pub": "ssh-rsa " + _blob(b"ssh-rsa", E, _modulus(bits)) + "\n"}
    _rep, rows = _graded(_write(tmp_path, files))
    assert sorted((r["file"], r["key"], r["triage"], r["policy_verdict"]) for r in rows) == [
        ("a.pem", f"RSA (RSA-{bits})", *want), ("id.pub", f"ssh-rsa (RSA-{bits})", *want)]


@pytest.mark.parametrize("line", ["int rsa_bits = 20000;", "int rsa_bits = 384;", "RSA-99999 keys"])
def test_text_states_a_size_only_in_the_range_a_line_is_read_for(line):
    row = {"primitive": "RSA", "quantum": "VULNERABLE", "category": "signature/kem", "file": "a.c", "line": 1}
    assert T.classify(row, line_text=line) == "RSA-SIZE-UNKNOWN"
    assert T.classify(dict(row, key="RSA (RSA-20000)"), line_text=line) == "CLASSICAL-ROOT-SIZE"
    assert T.classify(dict(row, key="RSA (modulus not read)"), line_text=line) == "RSA-SIZE-UNKNOWN"


def test_a_stated_size_below_3072_passes_only_where_the_policy_allows_that_class(tmp_path):
    files = {"a.go": "key, _ := rsa.GenerateKey(rand.Reader, n)\n",
             "b.go": "key, _ := rsa.GenerateKey(rand.Reader, n) // bits = 2048 in the old build\n"}
    tree = _write(tmp_path, files)
    for policy, lowered in ((TOP, ("RSA-LT-3072", "FAIL")), (TRANS, ("RSA-LT-3072", "PASS"))):
        _rep, rows = _graded(tree, policy)
        got = {r["file"]: (r["triage"], r["policy_verdict"]) for r in rows if r["primitive"] == "RSA"}
        assert got == {"a.go": ("RSA-SIZE-UNKNOWN", "REVIEW"), "b.go": lowered}
    assert "RSA-LT-3072" in TRANS["allow_until"] and "RSA-LT-3072" in TOP["deny"]


# ------------------------------------------------------------------ a class comes from the row's own family

@pytest.mark.parametrize("word", ["lms", "hss", "xmss", "LMS", "XMSS"])
def test_a_hash_based_name_inside_a_classical_rows_detail_gives_it_nothing(tmp_path, word):
    line = f'EVP_PKEY_CTX *pctx = EVP_PKEY_CTX_new_from_name(app->{word}, "EC", NULL);\n'
    for policy in (TOP, TRANS):
        _rep, rows = _graded(_write(tmp_path / f"{word}{policy is TOP}", {"sign.c": line}), policy)
        ec = [(r["triage"], r["policy_verdict"]) for r in rows if r["primitive"] == "ECDSA/EC"]
        assert ec == [("OTHER", "REVIEW")], rows
    for q in ("VULNERABLE", "BROKEN"):
        row = {"primitive": "ECDSA/EC", "quantum": q, "category": "signature",
               "detail": f'c: token "new_from_name(app->{word}, "EC""'}
        assert T.classify(row) == "OTHER"
        assert T.classify(dict(row, primitive="RSA")) == "RSA-SIZE-UNKNOWN"


def test_a_stateful_hash_based_scheme_is_still_named(tmp_path):
    _rep, rows = _graded(_write(tmp_path, {"a.c": "int r = lms_sha256_verify(key, sig);\n"}))
    assert [(r["triage"], r["policy_verdict"]) for r in rows] == [("HASH-BASED-SIG", "PASS")]
    row = {"primitive": "ECDSA/EC", "quantum": "SAFE", "category": "signature", "detail": 'c: token "xmss"'}
    assert T.classify(dict(row, primitive="LMS/XMSS (stateful hash-based)")) == "HASH-BASED-SIG"


@pytest.mark.parametrize("line,want", [
    ("// key exchange: ML-KEM, or tls.SecP384r1MLKEM1024", ("PQ-LEVEL-UNSTATED", "REVIEW")),
    ("// key exchange: ML-KEM 512 or tls.SecP384r1MLKEM1024", ("PQ-LEVEL-UNSTATED", "REVIEW")),
    ("kem := mlkem.GenerateKey768() // fallback tls.SecP384r1MLKEM1024", ("PQ-LEVEL-UNSTATED", "REVIEW")),
    ("// key exchange: ML-KEM, or tls.X25519MLKEM768", ("PQ-LEVEL-UNSTATED", "REVIEW")),
    # the hybrid alone: the ML-KEM named is a part of the group
    ("groups := []tls.CurveID{tls.SecP384r1MLKEM1024}", ("HYBRID-TOP", "PASS")),
    # a level that stands on the line on its own is the row's
    ("// ML-KEM-1024, or tls.SecP384r1MLKEM1024", ("HYBRID-TOP", "PASS")),
    ("// MLKEM1024 and tls.SecP384r1MLKEM1024", ("HYBRID-TOP", "PASS")),
    ("// ML-KEM-512, or tls.SecP384r1MLKEM1024", ("PQ-BELOW-TOP", "PASS")),
    ("// ML-KEM-1024", ("PQ-TOP", "PASS")),
    ("// ML-KEM", ("PQ-LEVEL-UNSTATED", "REVIEW")),
])
def test_a_level_inside_a_hybrid_groups_name_is_not_the_level_of_a_name_beside_it(tmp_path, line, want):
    _rep, rows = _graded(_write(tmp_path, {"a.go": line + "\n"}))
    got = [(r["triage"], r["policy_verdict"]) for r in rows if r["primitive"] == "ML-KEM"]
    assert got == [want], rows


def test_a_quoted_token_inside_a_hybrid_name_states_no_level_in_a_report_of_any_tool():
    row = {"primitive": "ML-KEM", "quantum": "SAFE", "category": "kem", "detail": 'go: token "MLKEM1024"',
           "file": "a.go", "line": 1}
    assert T.classify(row, line_text="// ML-KEM, or tls.SecP384r1MLKEM1024") == "PQ-LEVEL-UNSTATED"
    assert T.classify(row, line_text="tls.SecP384r1MLKEM1024") == "HYBRID-TOP"
    assert T.classify(row, line_text="MLKEM1024") == "PQ-TOP"
    assert T.classify(row, line_text="MLKEM1024, tls.SecP384r1MLKEM1024") == "HYBRID-TOP"
    assert T.classify(row) == "PQ-TOP"                               # no line read: the row is all there is


# ------------------------------------------------------------------ a status no report gives, and a date

@pytest.mark.parametrize("status", ["WEAKENED", "safe", "SAFE "])
def test_a_status_no_report_gives_is_review_to_the_date_and_fail_after_it(status):
    row = {"triage": "CLASSICAL-ROOT-SIZE", "category": "signature", "quantum": status, "primitive": "x", "line": 1}
    assert T.check_row(row, TOP, dt.date(2031, 12, 31))[0] == "REVIEW"
    assert T.check_row(row, TOP, dt.date(2032, 1, 1))[0] == "FAIL"
    assert T.check_row(dict(row, quantum="VULNERABLE"), TOP, dt.date(2031, 12, 31))[0] == "PASS"
    assert T.check_row(dict(row, triage="PQ-TOP"), TOP, D0)[0] == "REVIEW"


@pytest.mark.parametrize("cls", ["NOT-A-CLASS", "", None, 7])
def test_a_denied_status_fails_a_row_whatever_else_it_lacks(cls):
    row = {"triage": cls, "category": "signature", "quantum": "BROKEN", "primitive": "x", "line": 1}
    for policy in (TOP, TRANS):
        assert T.check_row(row, policy, D0)[0] == "FAIL"
        assert T.check_row({"triage": cls, "quantum": "BROKEN"}, policy, D0)[0] == "FAIL"
        # the neighbour: the same row with a status no policy denies has no class to grade and is REVIEW
        assert T.check_row(dict(row, quantum="VULNERABLE"), policy, D0)[0] == "REVIEW"
        assert T.check_row(dict(row, quantum="SAFE"), policy, D0)[0] == "REVIEW"


@pytest.mark.parametrize("status", ["", None, 3])
def test_a_row_with_no_status_is_review_to_the_date_and_fail_after_it(status):
    row = {"triage": "CLASSICAL-ROOT-SIZE", "category": "signature", "quantum": status, "primitive": "x", "line": 1}
    for day in (D0, dt.date(2031, 12, 31)):
        assert T.check_row(row, TOP, day)[0] == "REVIEW"
    # an allowance that has run out is a denial, and a denial comes first whatever the row lacks
    assert T.check_row(row, TOP, dt.date(2032, 1, 1)) == ("FAIL", "CLASSICAL-ROOT-SIZE was allowed until 2031-12-31")
    assert T.check_row(dict(row, triage="PQ-TOP"), TOP, dt.date(2032, 1, 1))[0] == "REVIEW"


@pytest.mark.parametrize("lacks", ["category", "primitive", "line", "hint"])
def test_an_allowance_that_has_run_out_fails_a_row_whatever_it_lacks(lacks):
    row = {"triage": "CURVE-256", "category": "kem", "quantum": "VULNERABLE", "primitive": "X25519", "line": 4}
    row = {**row, "hint": T.NOT_READ} if lacks == "hint" else {k: v for k, v in row.items() if k != lacks}
    if lacks == "line":
        row["line"] = "four"
    for status in ("VULNERABLE", "REVIEW", "NOT-A-STATUS"):
        graded = dict(row, quantum=status)
        assert T.check_row(graded, TRANS, dt.date(2030, 12, 31))[0] == "REVIEW", (lacks, status)
        assert T.check_row(graded, TRANS, dt.date(2031, 1, 1)) == ("FAIL", "CURVE-256 was allowed until 2030-12-31")


@pytest.mark.parametrize("category,status,want", [
    ("key-material", "VULNERABLE", "REVIEW"), ("key", "VULNERABLE", "REVIEW"), ("library", "VULNERABLE", "REVIEW"),
    ("key-material", "SAFE", "PASS"), ("hash", "112-BIT", "PASS"), ("signature", "VULNERABLE", "PASS"),
    ("signature/kem", "VULNERABLE", "PASS"), ("kem", "VULNERABLE", "PASS"),
])
def test_an_allowance_passes_key_establishment_and_signature_rows_only(category, status, want):
    for cls, policy in (("CLASSICAL-ROOT-SIZE", TOP), ("CLASSICAL-ROOT-SIZE", TRANS), ("RSA-LT-3072", TRANS)):
        row = {"triage": cls, "category": category, "quantum": status, "primitive": "x", "line": 1}
        assert T.check_row(row, policy, D0)[0] == want, (cls, category, status)
        # past the date the allowance is a denial for every row
        assert T.check_row(row, policy, dt.date(2036, 1, 1))[0] == "FAIL"


def test_a_private_key_in_source_does_not_pass_on_a_name_beside_it(tmp_path):
    begin = "-----BEGIN EC " + "PRIVATE KEY-----"
    report = {"components": [{"file": "keys.py", "line": 1, "primitive": "EC private key (PEM in source)",
                              "category": "key-material", "quantum": "VULNERABLE", "detail": "PEM armour"},
                             {"file": "keys.py", "line": 1, "primitive": "ECDSA/EC", "category": "signature",
                              "quantum": "VULNERABLE", "detail": 'token "P384"'}]}
    tree = _write(tmp_path, {"keys.py": 'BACKUP_P384 = """' + begin + "\n"})
    for policy in (TOP, TRANS):
        rows = T.build([("r", report)], tree, policy, D0)["rows"]
        got = {r["primitive"]: (r["triage"], r["policy_verdict"]) for r in rows}
        assert got == {"EC private key (PEM in source)": ("CLASSICAL-ROOT-SIZE", "REVIEW"),
                       "ECDSA/EC": ("CLASSICAL-ROOT-SIZE", "PASS")}, got


@pytest.mark.parametrize("after,lowered", [
    ("* +2", False), ("* -n", False), ("** k", False), ("**2", False), ("+ .5e4", False), ("*.5", False),
    (".e3", False), (".E+3", False), ("e3", False), ("/ 2", False), ("- n", False), ("% n", False), ("<< 2", False),
    (">> (n)", False), ("// 2", False),
    ("", True), (";", True), ("<< n", True), ("| 4096", True), ("^ 7168", True), ("> key.pem", True), ("&& ok", True),
    ("? a : b", True), ("== n", True), ("in the old build", True), (".", True), ("u32", True),
])
def test_the_operators_looked_for_after_a_number_below_3072(after, lowered):
    row = {"primitive": "RSA", "detail": 'token "RSA"', "quantum": "VULNERABLE", "category": "signature/kem"}
    line = "rsa_bits = 2048" + ("" if after[:1] in (".", "e", "u", ";", "") else " ") + after
    assert T.classify(row, "", line) == ("RSA-LT-3072" if lowered else "RSA-SIZE-UNKNOWN"), line
    assert ("2048" in D.SIZE_WORD_RE.findall(line)) is lowered, line           # `pq_discover` reads it by one rule


def test_a_report_nested_deeper_than_every_command_reads_json_is_refused(tmp_path, capsys):
    report = {"components": [], "verdict": "NOTHING-VULNERABLE-FOUND", "files_not_read": [], "files_not_parsed": []}
    for depth, code in ((899, 0), (901, 2), (6000, 2)):
        deep = "[" * depth + "]" * depth               # written as text: no encoder nests this deep everywhere
        path = tmp_path / f"r{depth}.json"
        path.write_text(json.dumps({**report, "extra": 0})[:-2] + deep + "}", encoding="utf-8")
        assert T.main([str(path), "--policy", "top-level-2026-12", "--date", "2026-12-10"]) == code, depth
        err = capsys.readouterr().err
        assert ("nested too deeply" in err) is (code == 2)
    policy = tmp_path / "p.json"
    policy.write_text('{"deny": [], "more": ' * 950 + '{"deny": []}' + "}" * 950, encoding="utf-8")
    assert T.main([str(tmp_path / "r899.json"), "--policy", str(policy)]) == 2


# ------------------------------------------------------------------ many sizes on one line

LEADS = {"none": "RSA ", "spaces": " " * 300_000 + "RSA ", "tabs": "\t" * 300_000 + "RSA ",
         "comment": "# " + " " * 300_000 + "RSA "}


@pytest.mark.parametrize("lead,unit", [
    ("none", "bits=4096# "), ("none", "bits=4096// "), ("none", "bits=4096 /* c */ # "),
    ("spaces", "bits=4096# "), ("tabs", "bits=4096// "), ("comment", "bits=4096# "),
])
def test_many_sizes_on_one_line_take_time_in_proportion_to_the_line(lead, unit):
    line = LEADS[lead] + unit * 60_000
    started = time.process_time()
    assert set(T.sizes(T._RSA_BITS_WORD, line)) <= {4096}
    assert D._rsa_size(line) in (None, 4096)
    # the next line goes on with the expression, so no number on this one is seen to end; on a comment line
    # nothing is computed and each is
    assert T.rsa_size("", line, " " * 100_000 + "/ 2") == (4096 if lead == "comment" else None)
    assert time.process_time() - started < 5 * SLOW         # a search of the line once a number takes a minute and more


# ------------------------------------------------------------------ a key file in UTF-16 in which no key is read

OUTSIDE = "unparsed bytes outside the PEM blocks"


@pytest.mark.parametrize("name", ["k.pub", "k.pem", "k.key", "k.crt"])
@pytest.mark.parametrize("text", ["hello world\n", "ssh-dss\n", "ssh-dss AAAA user@host\n"])
def test_an_identifier_among_the_bytes_of_a_utf16_key_file_is_a_row_when_no_key_is_read(tmp_path, name, text):
    for bom, enc in ((codecs.BOM_UTF16_LE, "utf-16-le"), (codecs.BOM_UTF16_BE, "utf-16-be")):
        body = bom + (text + "# ").encode(enc)
        rep = D.scan(_write(tmp_path / enc / "named", {name: body + _oid("1.2.840.10045.2.1") + b" "}))
        assert OUTSIDE in [c["primitive"] for c in rep["components"]]
        assert [d["file"] for d in rep["files_not_parsed"]] == [name] and rep["verdict"] == "REVIEW-NEEDED"
        # the neighbour: the same text alone names no key algorithm; the file is listed all the same, with no such row
        rep = D.scan(_write(tmp_path / enc / "plain", {name: body}))
        assert OUTSIDE not in [c["primitive"] for c in rep["components"]]
        assert [d["file"] for d in rep["files_not_parsed"]] == [name] and rep["verdict"] == "REVIEW-NEEDED"

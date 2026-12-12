"""A TLS group list is read when its directive is split over lines or followed by a comment; both tools read one set
of hybrid spellings; a number is a size only when it is a whole number; a keystore, a certificate, a certificate
request and a trusted certificate hold the elements their formats give them and nothing beside; what stands outside
the PEM blocks of a key file is read for keys and for bytes that are not text; a file cited under several spellings
of its name is read once; a manifest built to exhaust the line search is read in proportion to its size; and an
input that is not a report is a REVIEW row.

Every key and keystore here is built from bytes in this file; none is a real key. The one certificate OpenSSL made
is a self-signed test certificate written with `openssl x509 -trustout`.
"""
from __future__ import annotations

import base64
import datetime as dt
import itertools
import unicodedata

import pytest

from entrovouch import pq_discover as D
from entrovouch import pq_triage as T
from test_pq_review_status_file_rows_and_group_list_forms import (CERT_BAG, CRL_BAG, DATA, GROUP_ROW, RSA_CERT, X509,
                                                                  _graded)
from test_pq_unread_is_never_clean_or_pass import (VECTORS, _bare_spki, _cert, _der, _oid, _pem, _rsa_spki, _seq,
                                                   _ssh_blob, _write)

D0 = dt.date(2026, 12, 8)
TOP, TRANS = T.POLICIES["top-level-2026-12"], T.POLICIES["transitional-ir8547"]
ML_DSA_87 = "2.16.840.1.101.3.4.3.19"
ML_CERT = _cert(_bare_spki(ML_DSA_87), ML_DSA_87)


def _verdicts(rows):
    return [(r["primitive"], r["policy_verdict"]) for r in rows]


# ------------------------------------------------------------------ a group list whose directive is split over lines

SPLIT = {
    "words_on_two_lines.conf": "ssl_conf_command\n    Groups {};\n",
    "words_many_lines_apart.conf": "ssl_conf_command\n\n\n\n\n\n\n\n\n\n\n\n    Curves {};\n",
    "comment_after_the_words.conf": "ssl_conf_command Groups # the groups\n    {};\n",
    "comment_between_the_words.conf": "ssl_conf_command # the option\n    Groups {};\n",
    "comment_line_before_the_list.conf": "ssl_ecdh_curve\n    # chosen groups\n\n    {};\n",
    "backslash_between_the_words.conf": "SSLOpenSSLConfCmd \\\n    Groups {}\n",
    "backslash_then_the_list.conf": "SSLOpenSSLConfCmd Groups \\\n    {}\n",
    "quoted_option_on_the_next_line.conf": "SSLOpenSSLConfCmd \\\n    \"Curves\" \"{}\"\n",
}


@pytest.mark.parametrize("name", sorted(SPLIT))
def test_a_group_list_is_read_when_its_directive_is_split_over_lines_or_followed_by_a_comment(tmp_path, name):
    for tag, policy in (("top", TOP), ("transitional", TRANS)):
        tree = _write(tmp_path / tag, {name: SPLIT[name].format("X25519MLKEM768:DEFAULT")})
        rep, rows = _graded(tree, policy)
        group = [r for r in rows if r["primitive"] == GROUP_ROW]
        assert [(r["line"], r["policy_verdict"]) for r in group] == [(1, "REVIEW")], (name, rows)
        assert '"DEFAULT"' in group[0]["detail"] and rep["verdict"] == "REVIEW-NEEDED"
    # the same directive over a list of known members gives no such row, and the clean verdict
    tree = _write(tmp_path / "known", {name: SPLIT[name].format("X25519MLKEM768:SecP384r1MLKEM1024")})
    rep, rows = _graded(tree)
    assert GROUP_ROW not in dict(_verdicts(rows)) and rep["verdict"] == "NOTHING-VULNERABLE-FOUND", (name, rows)


def test_a_comment_is_not_a_group_list_and_another_option_is_not_groups(tmp_path):
    files = {"commented_out.conf": "# ssl_ecdh_curve DEFAULT;\nssl_ecdh_curve X25519MLKEM768;\n",
             "comment_after_the_list.conf": "ssl_ecdh_curve X25519MLKEM768; # was DEFAULT\n",
             "comment_in_a_list.cnf": "Groups = X25519MLKEM768 # :DEFAULT\n",
             "another_option.conf": "ssl_conf_command\n    Ciphersuites DEFAULT;\nssl_ecdh_curve X25519MLKEM768;\n",
             "assigned_and_alone.cnf": "Groups =\nDEFAULT = 1\nCurves = X25519MLKEM768\n"}
    for name, text in files.items():
        rep, rows = _graded(_write(tmp_path / name.split(".")[0], {name: text}))
        assert GROUP_ROW not in dict(_verdicts(rows)), (name, rows)
        assert rep["verdict"] == "NOTHING-VULNERABLE-FOUND", (name, rep["verdict"])


def test_a_list_is_followed_eight_lines_past_the_line_its_directive_ends_on(tmp_path):
    for gap, cut in ((8, False), (9, True)):
        text = "ssl_conf_command\n\n\n    Groups\n" + "\n" * (gap - 1) + "    X25519MLKEM768:bogus;\n"
        rep, rows = _graded(_write(tmp_path / f"g{gap}", {"a.conf": text}))
        group = [r for r in rows if r["primitive"] == GROUP_ROW]
        assert len(group) == 1 and group[0]["line"] == 1
        assert ("goes on over more lines" in group[0]["detail"]) is cut, group[0]["detail"]
        assert ('"bogus"' in group[0]["detail"]) is not cut


# ------------------------------------------------------------------ one set of hybrid spellings in both tools

def _spellings():
    for curve, level in (("x25519", "768"), ("secp256r1", "768"), ("p256", "768"), ("secp384r1", "1024"),
                         ("p384", "1024")):
        for a, b in itertools.product(("", "-", "_"), repeat=2):
            for form in (str.lower, str.upper):
                yield form(f"{curve}{a}mlkem{b}{level}")


@pytest.mark.parametrize("name", sorted(set(_spellings())))
def test_every_documented_spelling_of_a_hybrid_group_is_one_row_in_both_tools(tmp_path, name):
    assert D._HYBRID_NAMES.fullmatch(name) and T._HYBRID_ANY.fullmatch(name)
    hybrid = "HYBRID-TOP" if name.endswith("1024") else "HYBRID-RFC10024"
    rep, rows = _graded(_write(tmp_path / "go", {"a.go": f'var g = "{name}"\n'}))
    assert "(RFC 10024)" in rows[0]["primitive"] and {r["triage"] for r in rows} == {hybrid}, rows
    assert {r["quantum"] for r in rows} == {"SAFE"} and rep["verdict"] == "NOTHING-VULNERABLE-FOUND"
    rep, rows = _graded(_write(tmp_path / "cnf", {"a.cnf": f"Groups = {name}\n"}))
    assert GROUP_ROW not in dict(_verdicts(rows)) and rep["verdict"] == "NOTHING-VULNERABLE-FOUND", rows


def test_the_two_tools_blank_out_and_grade_the_same_names():
    every = [pat for pat, _prim, _q in D._HYBRID_RULES]
    assert D._HYBRID_NAMES.pattern == "|".join(every)                    # built from the rules, not written twice
    names = set(_spellings()) | {"mlkem768x25519", "mlkem768x25519-sha256", "sntrup761x25519-sha512",
                                 "X25519Kyber768Draft00", "p256_kyber768", "P-256-MLKEM768", "X25519-ML-KEM-768",
                                 "p-384_mlkem1024", "x25519+mlkem768", "secp256r1mlkem1024", "p384mlkem768"}
    for name in names:
        core = name.rsplit("-sha", 1)[0]
        assert bool(D._HYBRID_NAMES.fullmatch(name)) == bool(T._HYBRID_ANY.fullmatch(core)), name


# ------------------------------------------------------------------ a size is a whole number

NOT_A_SIZE = ["let rsa_key_bits = 4096_000;", "double rsa_bits = 4096e3;", "double rsa_bits = 4096E+3;",
              "double rsa_bits = 4096.5;", "int rsa_bits = 4096'000;", "let rsa_key_bits = 40960;",
              "generateKeyPairSync('rsa', { modulusLength: 4096_000 })", "RSA-4096_000", "rsa_bits = 3072.25",
              "let k = Rsa::generate(4096_000);", "EVP_RSA_gen(4096e3);", "RSA_generate_key_ex(rsa, 4096.5, e, 0);",
              "k, _ := rsa.GenerateKey(rand.Reader, 40960)",
              # a number of 3072 or more is a size only where it is seen to end
              "rsa_bits = 4096.", "rsa_bits=4096e", "rsa_bits = 4096_", "rsa_bits = 4096.e3", "rsa_bits = 4096.E3"]
# a type suffix leaves a whole number what it is, in a generating call as after a size word
A_CALL_SIZE = ["let k = Rsa::generate(4096usize);", "EVP_RSA_gen(4096UL);", "RSA_generate_key_ex(rsa, 4096L, e, 0);",
               "k, _ := rsa.GenerateKey(rand.Reader, 4096)", "EVP_PKEY_CTX_set_rsa_keygen_bits(ctx, 4096u);",
               "kpg.initialize(4096L); // RSA"]
A_SIZE = [("let rsa_key_bits = 4096;", 4096), ("let rsa_key_bits = 4096u32;", 4096),
          ("rsa_bits = 3072, e = 65537", 3072), ("certbot --rsa-key-size 4096 --agree-tos", 4096),
          ("certbot --rsa-key-size=4096 --agree-tos", 4096),
          ("generateKeyPairSync('rsa', { modulusLength: 4096 })", 4096)]


def test_a_longer_number_or_one_that_is_not_whole_states_no_rsa_size(tmp_path):
    for i, text in enumerate(NOT_A_SIZE):
        assert T.rsa_size("", text) is None and D._rsa_size(text) is None, text
        rep, rows = _graded(_write(tmp_path / f"n{i}", {"a.rs": text + "\n"}))
        assert [(r["triage"], r["policy_verdict"]) for r in rows] == [("RSA-SIZE-UNKNOWN", "REVIEW")], (text, rows)
    for i, (text, size) in enumerate(A_SIZE):
        assert T.rsa_size("", text) == size and D._rsa_size(text) == size, text
        rep, rows = _graded(_write(tmp_path / f"y{i}", {"a.rs": text + "\n"}))
        assert [(r["triage"], r["policy_verdict"]) for r in rows] == [("RSA-SIZE-STATED", "REVIEW")], (text, rows)
    for i, text in enumerate(A_CALL_SIZE):
        assert T.rsa_call_size(text) == [4096], text
        rep, rows = _graded(_write(tmp_path / f"c{i}", {"a.rs": text + "\n"}))
        assert [(r["triage"], r["policy_verdict"]) for r in rows] == [("RSA-SIZE-STATED", "REVIEW")], (text, rows)


# ------------------------------------------------------------------ a trusted certificate and what follows it

# `openssl x509 -trustout -addtrust serverAuth -addreject emailProtection -setalias "example alias"` (OpenSSL 3.5.9)
# over a self-signed Ed25519 test certificate: the certificate, then OpenSSL's trust data
OPENSSL_TRUSTED = base64.b64decode(
    "MIIBSDCB+6ADAgECAhRm7NLTuBat/qyLbVhfcDtN1rPYaDAFBgMrZXAwGjEYMBYG"
    "A1UEAwwPdHJ1c3RlZCBleGFtcGxlMB4XDTI2MTIwODIxMTMyMloXDTM2MTIwNTIx"
    "MTMyMlowGjEYMBYGA1UEAwwPdHJ1c3RlZCBleGFtcGxlMCowBQYDK2VwAyEAE0rl"
    "y9tJ+b5XH/PVqHKPpsZGN6PfQBW1peMyTKrovvWjUzBRMB0GA1UdDgQWBBRSNsNV"
    "61rdy3agmkxpWvkhFRfkhjAfBgNVHSMEGDAWgBRSNsNV61rdy3agmkxpWvkhFRfk"
    "hjAPBgNVHRMBAf8EBTADAQH/MAUGAytlcANBAF29sYayQFogis8LKXH9Whjsw1Ng"
    "mORMeMiGSNkpO4lIj/guFF/ZPOj3l4ldRBzY2SU5VNRNXGAazI+76wDyRQMwJzAK"
    "BggrBgEFBQcDAaAKBggrBgEFBQcDBAwNZXhhbXBsZSBhbGlhcw==")
SERVER_AUTH = _seq(_oid("1.3.6.1.5.5.7.3.1"))
AFTER_A_TRUSTED_CERTIFICATE = {
    "a second certificate": RSA_CERT,
    "trust data, then a certificate": _seq(SERVER_AUTH) + RSA_CERT,
    "a certificate inside the trust data": _seq(SERVER_AUTH, RSA_CERT),
    "a certificate as the key identifier": _seq(SERVER_AUTH, _der(0x04, RSA_CERT)),
    "a public key among the other algorithms": _seq(_der(0xA1, _rsa_spki(2048))),
    "an element the trust data does not hold": _seq(SERVER_AUTH, _der(0x02, b"\x01")),
    "bytes that are not an element": b"\x30\x82\xff\xff",
}


def test_what_openssl_writes_after_a_trusted_certificate_is_expected(tmp_path):
    rep, rows = _graded(_write(tmp_path / "openssl", {"t.pem": _pem("TRUSTED CERTIFICATE", OPENSSL_TRUSTED)}),
                        TRANS)
    assert _verdicts(rows) == [("Ed25519", "PASS"), ("Ed25519", "PASS")] and rep["files_not_parsed"] == []
    for i, aux in enumerate((b"", _seq(), _seq(SERVER_AUTH), _seq(SERVER_AUTH, _der(0xA0, SERVER_AUTH[2:]),
                                                                 _der(0x0C, b"alias"), _der(0x04, bytes(20))))):
        rep, rows = _graded(_write(tmp_path / f"a{i}", {"t.pem": _pem("TRUSTED CERTIFICATE", ML_CERT + aux)}))
        assert _verdicts(rows) == [("ML-DSA-87", "PASS")] * 2 and rep["verdict"] == "NOTHING-VULNERABLE-FOUND", i


@pytest.mark.parametrize("what", sorted(AFTER_A_TRUSTED_CERTIFICATE))
def test_anything_else_after_a_trusted_certificate_is_named_not_passed_over(tmp_path, what):
    block = _pem("TRUSTED CERTIFICATE", ML_CERT + AFTER_A_TRUSTED_CERTIFICATE[what])
    rep, rows = _graded(_write(tmp_path, {"t.pem": block}))
    assert _verdicts(rows) == [("ML-DSA-87", "PASS")] * 2 + [("unparsed TRUSTED CERTIFICATE", "REVIEW")], what
    assert [d["file"] for d in rep["files_not_parsed"]] == ["t.pem"] and rep["verdict"] == "REVIEW-NEEDED"


# ------------------------------------------------------------------ a certificate, a request and a key hold no more

def _request(*more, info_more=()):
    info = _seq(_der(0x02, b"\x00"), _seq(), _bare_spki(ML_DSA_87), _der(0xA0, b""), *info_more)
    return _seq(info, _seq(_oid(ML_DSA_87)), _der(0x03, b"\x00\x01"), *more)


def _children(der):
    return [_der(t, v) for t, v in D._children(D._tlv(der, 0)[1])]


def test_an_element_beside_the_ones_a_request_a_certificate_or_a_key_holds_is_not_passed_over(tmp_path):
    tbs, alg, sig = _children(ML_CERT)
    spki = _bare_spki(ML_DSA_87)
    cases = {
        "CERTIFICATE REQUEST": [_request(RSA_CERT), _request(info_more=(RSA_CERT,)), _request(_rsa_spki(2048))],
        "CERTIFICATE": [_seq(_seq(*_children(tbs), _rsa_spki(2048)), alg, sig),
                        _seq(_seq(*_children(tbs), _der(0x04, RSA_CERT)), alg, sig)],
        "PUBLIC KEY": [_seq(*_children(spki), _rsa_spki(2048))],
    }
    for label, blobs in cases.items():
        for i, blob in enumerate(blobs):
            rep, rows = _graded(_write(tmp_path / f"{label[:4]}{i}", {"a.pem": _pem(label, blob)}))
            assert _verdicts(rows) == [(f"unparsed {label}", "REVIEW")], (label, i, rows)
            assert rep["verdict"] == "REVIEW-NEEDED"
    # each as its format holds it is read, and a certificate keeps its extensions and unique identifiers
    with_extensions = _seq(_seq(*_children(tbs), _der(0x81, b"\x00\x01"), _der(0xA3, _seq())), alg, sig)
    for label, blob in (("CERTIFICATE REQUEST", _request()), ("CERTIFICATE", ML_CERT),
                        ("CERTIFICATE", with_extensions), ("PUBLIC KEY", spki)):
        rep, rows = _graded(_write(tmp_path / f"ok{len(blob)}{label[:4]}", {"a.pem": _pem(label, blob)}))
        assert {v for _p, v in _verdicts(rows)} == {"PASS"} and rep["verdict"] == "NOTHING-VULNERABLE-FOUND", label


# ------------------------------------------------------------------ outside the PEM blocks of a key file

RSA_LINE = "ssh-rsa " + _ssh_blob(b"ssh-rsa", b"\x01\x00\x01", b"\x00\xc0" + bytes(255)) + " me@host\n"
PREAMBLE = ("Bag Attributes\n    friendlyName: example\nsubject=CN = example\nissuer=CN = example\n"
            "# accepts ssh-rsa and ssh-ed25519 keys; see ecdsa-sha2-nistp256 below\nssh-rsa is not a key here\n")


@pytest.mark.parametrize("ext", ["pem", "crt", "cer", "key"])
def test_a_key_or_bytes_outside_the_pem_blocks_of_a_key_file_is_a_row(tmp_path, ext):
    block = _pem("CERTIFICATE", ML_CERT)
    lines_before = block.count(b"\n")
    rep, rows = _graded(_write(tmp_path / "ssh", {f"c.{ext}": block + RSA_LINE.encode()}))
    assert _verdicts(rows) == [("RSA", "FAIL")] + [("ML-DSA-87", "PASS")] * 2
    assert rows[0]["line"] == lines_before + 1 and rows[0]["key"] == "ssh-rsa (RSA-2048)"
    assert rep["verdict"] == "MIGRATION-NEEDED"
    for i, tail in enumerate((RSA_CERT, b"\x00", b"text\x01more\n")):
        rep, rows = _graded(_write(tmp_path / f"der{i}", {f"c.{ext}": block + b"note\r\n" + tail}))
        assert _verdicts(rows) == [("ML-DSA-87", "PASS")] * 2 + [("unparsed bytes outside the PEM blocks", "REVIEW")]
        assert rows[-1]["line"] == lines_before + 2 and rows[-1]["evidence"] == "file"
        assert [d["file"] for d in rep["files_not_parsed"]] == [f"c.{ext}"] and rep["verdict"] == "REVIEW-NEEDED"
    # the text tools write around a block is not read as keys: the block's rows alone, and the clean verdict
    rep, rows = _graded(_write(tmp_path / "text", {f"c.{ext}": PREAMBLE.encode() + block + b"\nend of file\n"}))
    assert _verdicts(rows) == [("ML-DSA-87", "PASS")] * 2 and rep["verdict"] == "NOTHING-VULNERABLE-FOUND"
    assert {r["line"] for r in rows} == {PREAMBLE.count("\n") + 1}


# ------------------------------------------------------------------ a PKCS #12 file holds what RFC 7292 gives it

def _bag(bag_id, value, *more):
    return _seq(_oid(bag_id), _der(0xA0, value), *more)


def _cert_value(cert, *more):
    return _seq(_oid(X509), _der(0xA0, _der(0x04, cert)), *more)


def _ml_bag(*more):
    return _bag(CERT_BAG, _cert_value(ML_CERT), *more)


def _container(content, *more):
    return _seq(_oid(DATA), _der(0xA0, _der(0x04, content)), *more)


def _mac(*more, digest_more=(), parameters=_der(0x05, b"")):
    digest = _seq(_seq(_oid("2.16.840.1.101.3.4.2.1"), parameters), _der(0x04, bytes(32)), *digest_more)
    return _seq(digest, _der(0x04, b"salt"), _der(0x02, b"\x08\x00"), *more)


def _store(auth, mac=None):
    return _seq(_der(0x02, b"\x03"), auth, _mac() if mac is None else mac)


def _plain(*bags):
    return _store(_container(_seq(_container(_seq(*bags)))))


def _attribute(attr_id, *values):
    return _seq(_oid(attr_id), _der(0x31, b"".join(values)))


FRIENDLY_NAME, LOCAL_KEY_ID = "1.2.840.113549.1.9.20", "1.2.840.113549.1.9.21"
ORDINARY_ATTRIBUTES = _der(0x31, _attribute(FRIENDLY_NAME, _der(0x1E, "example".encode("utf-16-be")))
                           + _attribute(LOCAL_KEY_ID, _der(0x04, bytes(range(20)))))
MORE_THAN_THE_FORMAT_HOLDS = {
    "a third element in the authenticated safe's container": _store(_container(_seq(_container(_seq(_ml_bag()))),
                                                                               _seq(RSA_CERT))),
    "a third element in a data container": _store(_container(_seq(_container(_seq(_ml_bag()), _seq(RSA_CERT))))),
    "a fourth element in the MAC": _store(_container(_seq(_container(_seq(_ml_bag())))), _mac(_der(0x04, RSA_CERT))),
    "a third element in the MAC's digest": _store(_container(_seq(_container(_seq(_ml_bag())))),
                                                  _mac(digest_more=(RSA_CERT,))),
    "a certificate as the MAC algorithm's parameters": _store(_container(_seq(_container(_seq(_ml_bag())))),
                                                              _mac(parameters=RSA_CERT)),
    "a certificate as the MAC's salt": _store(_container(_seq(_container(_seq(_ml_bag())))), _seq(
        _seq(_seq(_oid("2.16.840.1.101.3.4.2.1"), _der(0x05, b"")), _der(0x04, bytes(32))), _der(0x04, RSA_CERT),
        _der(0x02, b"\x08\x00"))),
    "a fourth element in a bag": _plain(_ml_bag(ORDINARY_ATTRIBUTES, _seq(RSA_CERT))),
    "a third element in a bag that is not a set of attributes": _plain(_ml_bag(RSA_CERT)),
    "a third element in a certificate bag's value": _plain(_bag(CERT_BAG, _cert_value(ML_CERT,
                                                                                    _der(0x04, RSA_CERT)))),
    "a certificate as an attribute's value": _plain(_ml_bag(_der(0x31, _attribute(FRIENDLY_NAME, RSA_CERT)))),
    "a certificate inside an attribute's octet string": _plain(_ml_bag(_der(0x31, _attribute(
        LOCAL_KEY_ID, _der(0x04, RSA_CERT))))),
    "a public key as an attribute's value": _plain(_ml_bag(_der(0x31, _attribute(FRIENDLY_NAME, _rsa_spki(2048))))),
}


@pytest.mark.parametrize("what", sorted(MORE_THAN_THE_FORMAT_HOLDS))
def test_a_pkcs12_file_with_an_element_where_the_format_holds_none_is_named_not_clean(tmp_path, what):
    rep, rows = _graded(_write(tmp_path, {"a.p12": MORE_THAN_THE_FORMAT_HOLDS[what]}))
    got = _verdicts(rows)
    # what the format does hold is still read, and the file is named beside it
    assert ("unparsed keystore", "REVIEW") in got and got.count(("ML-DSA-87", "PASS")) == 2, (what, got)
    assert [d["file"] for d in rep["files_not_parsed"]] == ["a.p12"] and rep["verdict"] == "REVIEW-NEEDED"


def test_a_pkcs12_file_as_the_format_holds_it_is_read_and_a_revocation_list_is_a_row(tmp_path):
    rep, rows = _graded(_write(tmp_path / "plain", {"a.p12": _plain(_ml_bag(ORDINARY_ATTRIBUTES), _ml_bag())}))
    assert _verdicts(rows) == [("ML-DSA-87", "PASS")] * 4 + [("HMAC-SHA-256", "PASS")]
    assert rep["files_not_parsed"] == [] and rep["verdict"] == "NOTHING-VULNERABLE-FOUND"
    # a revocation list is signed, and neither it nor its signature is read: what stands in its place is not passed
    for i, held in enumerate((_seq(), RSA_CERT)):
        crl = _bag(CRL_BAG, _seq(_oid("1.2.840.113549.1.9.23.1"), _der(0xA0, _der(0x04, held))))
        rep, rows = _graded(_write(tmp_path / f"crl{i}", {"a.p12": _plain(crl)}))
        assert _verdicts(rows) == [("certificate revocation list", "REVIEW"), ("HMAC-SHA-256", "PASS")]
        assert rep["verdict"] == "REVIEW-NEEDED"
    # the keystores OpenSSL and keytool wrote carry attributes and a MAC, and none is named as holding more
    for path in sorted(VECTORS.iterdir()):
        if path.suffix in D.KEYSTORE_EXT:
            assert "unparsed keystore" not in {r["primitive"] for r in D._keystore(path.read_bytes(), path.name)}


# ------------------------------------------------------------------ one file under several spellings of its name

def test_a_file_cited_under_several_spellings_of_its_name_is_read_once_and_counted_once(tmp_path, monkeypatch):
    stored = "\u00e9\u00e9.go"                                          # two precomposed letters
    tree = _write(tmp_path, {stored: "k, _ := rsa.GenerateKey(rand.Reader, 4096)\n"})
    # each letter precomposed, or as a letter and a combining accent
    spellings = ["".join(p) + ".go" for p in itertools.product(("\u00e9", "e\u0301"), repeat=2)]
    assert len(set(spellings)) == 4 and {unicodedata.normalize("NFC", s) for s in spellings} == {stored}
    comps = [{"file": s, "line": 1, "primitive": "RSA", "category": "signature/kem", "quantum": "VULNERABLE",
              "detail": f"row {i}"} for s in spellings for i in range(T.ROWS_A_LINE // 2)]
    opened = []
    real_open = T._reads._open
    monkeypatch.setattr(T._reads, "_open", lambda path, *a, **k: opened.append(path) or real_open(path, *a, **k))
    rows = T.build([("r", {"verdict": "MIGRATION-NEEDED", "components": comps})], tree, TOP, D0)["rows"]
    read = [r for r in rows if r.get("hint") != T.NOT_READ]
    assert len(opened) == 1                                             # the file, once, for all four spellings
    assert len(rows) == 2 * T.ROWS_A_LINE and len(read) == T.ROWS_A_LINE
    assert {(r["triage"], r["policy_verdict"]) for r in read} == {("RSA-SIZE-STATED", "REVIEW")}
    assert {r["policy_verdict"] for r in rows if r.get("hint") == T.NOT_READ} == {"REVIEW"}


# ------------------------------------------------------------------ a manifest built to exhaust the line search

def test_a_cargo_manifest_built_to_exhaust_the_line_search_is_read_in_proportion_to_its_size():
    n = 3000
    words = [f"W{i:06d}" for i in range(n)]
    body = "".join(f'"{w} x" = {{ package = "pqcrypto" }}\n' for w in words)
    # one long table header that holds the first word of every name: each search would read the whole header
    crafted = '[target."' + " ".join(words) + " " + "F" * 200_000 + '".dependencies]\n' + body
    rows = D._cargo(crafted, "Cargo.toml")
    assert len(rows) == n and {r["dependency"] for r in rows} == {"pqcrypto"}        # every dependency is a row
    assert sum(1 for r in rows if r["line"] == 1) > n - 100              # the budget ran out; the rest cite line 1
    # the same dependencies under an ordinary header are each cited on their own line
    rows = D._cargo("[dependencies]\n" + body, "Cargo.toml")
    assert [r["line"] for r in rows] == list(range(2, n + 2))


# ------------------------------------------------------------------ an input that is not a report

@pytest.mark.parametrize("report", [[], "x", 3, None, [{"components": []}], {}, {"components": "x"},
                                    {"verdict": "NOTHING-VULNERABLE-FOUND"}])
def test_an_input_that_is_not_a_report_is_a_review_row_and_never_an_error(report):
    for policy in (TOP, TRANS):
        result = T.build([("r", report)], None, policy, D0)
        assert _verdicts(result["rows"]) == [("not a report", "REVIEW")]
        assert result["policy_counts"] == {"REVIEW": 1} and result["inputs"][0]["report"] == "r"
    assert "not a report" in T.render_markdown(T.build([("r", report)], None, TOP, D0))


def test_a_report_with_no_component_is_still_a_report():
    result = T.build([("r", {"tool": "ENTROVOUCH cbom", "components": []})], None, TOP, D0)
    assert result["rows"] == [] and result["inputs"][0]["tool"] == "ENTROVOUCH cbom"

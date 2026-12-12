"""What the tool does not read in a certificate, a request, a public key, trust data, a keystore or a key file is
swept for the object identifiers of the key algorithms it names, so a key there is a row and never a clean result;
an RSA key is two integers and nothing else; a number is an RSA size only as a decimal literal that no expression
continues and that the key's own words state; a TLS group list ends where the next directive starts and goes on
over a comment after a backslash; and a one-line file that names an algorithm is read, not counted as a link.

Every key, certificate and keystore here is built from bytes in this file; none is a real key.
"""
from __future__ import annotations

import base64
import codecs
import datetime as dt

import pytest

from entrovouch import pq_discover as D
from entrovouch import pq_triage as T
from test_pq_key_rows_hybrid_lines_and_walk import _jks
from test_pq_review_status_file_rows_and_group_list_forms import GROUP_ROW, RSA_CERT, _graded
from test_pq_split_directives_strict_structures_and_spellings import (FRIENDLY_NAME, ML_CERT, ML_DSA_87, _attribute,
                                                                      _container, _mac, _ml_bag, _plain, _store)
from test_pq_unread_is_never_clean_or_pass import _bare_spki, _der, _oid, _pem, _rsa_spki, _seq, _write

D0 = dt.date(2026, 12, 8)
TOP = T.POLICIES["top-level-2026-12"]
RSA, EC, SHA256_RSA = "1.2.840.113549.1.1.1", "1.2.840.10045.2.1", "1.2.840.113549.1.1.11"
ML_SPKI = _bare_spki(ML_DSA_87)
BASIC_CONSTRAINTS, ALT_KEY = "2.5.29.19", "2.5.29.72"
CA_TRUE, CA_FALSE = _seq(_der(0x01, b"\xff")), _seq()
NOT_PARSED = "files_not_parsed"


def _certificate(spki, sigalg=SHA256_RSA, after_the_key=b"", outer=None):
    name, sa = _seq(), _seq(_oid(sigalg))
    validity = _seq(_der(0x17, b"260101000000Z"), _der(0x17, b"270101000000Z"))
    tbs = _seq(_der(0xA0, _der(0x02, b"\x02")), _der(0x02, b"\x01"), sa, name, validity, name, spki, after_the_key)
    return _seq(tbs, sa if outer is None else outer, _der(0x03, b"\x00\x01"))


def _extensions(*extensions):
    return _der(0xA3, _seq(*[_seq(_oid(ext_id), _der(0x04, value)) for ext_id, value in extensions]))


def _scan(tmp_path, name, body):
    tree = _write(tmp_path, {name: body})
    rep, rows = _graded(tree)
    return rep, rows, [d["file"] for d in rep[NOT_PARSED]]


def _named(rows):
    return [(r["primitive"], r["policy_verdict"]) for r in rows]


# ------------------------------------------------------------------ a key named where the tool does not read

ML_ROWS = [("ML-DSA-87", "PASS"), ("ML-DSA-87", "PASS")]


def test_a_certificate_with_a_key_algorithm_in_an_extension_keeps_its_rows_and_gains_one(tmp_path):
    alt = _certificate(ML_SPKI, ML_DSA_87, _extensions((ALT_KEY, _rsa_spki(2048))))
    rep, rows, not_parsed = _scan(tmp_path / "alt", "c.pem", _pem("CERTIFICATE", alt))
    assert _named(rows) == ML_ROWS + [("unparsed part of a certificate", "REVIEW")], rows
    assert rep["verdict"] == "REVIEW-NEEDED" and not_parsed == ["c.pem"]
    # an extension that names no key algorithm leaves the certificate read in full
    plain = _certificate(ML_SPKI, ML_DSA_87, _extensions((BASIC_CONSTRAINTS, CA_TRUE)))
    rep, rows, not_parsed = _scan(tmp_path / "plain", "c.pem", _pem("CERTIFICATE", plain))
    assert _named(rows) == ML_ROWS and rep["verdict"] == "NOTHING-VULNERABLE-FOUND" and not not_parsed


def test_a_request_with_a_key_algorithm_among_its_attributes_keeps_its_rows_and_gains_one(tmp_path):
    def request(*attributes):
        info = _seq(_der(0x02, b"\x00"), _seq(), ML_SPKI, _der(0xA0, b"".join(attributes)))
        return _pem("CERTIFICATE REQUEST", _seq(info, _seq(_oid(ML_DSA_87)), _der(0x03, b"\x00\x01")))

    extension_request = "1.2.840.113549.1.9.14"
    rep, rows, not_parsed = _scan(tmp_path / "alt", "r.pem",
                                  request(_seq(_oid(extension_request), _der(0x31, _rsa_spki(2048)))))
    assert _named(rows) == ML_ROWS + [("unparsed part of a certificate request", "REVIEW")], rows
    assert not_parsed == ["r.pem"]
    rep, rows, not_parsed = _scan(tmp_path / "plain", "r.pem",
                                  request(_seq(_oid(extension_request), _der(0x31, _seq()))))
    assert _named(rows) == ML_ROWS and rep["verdict"] == "NOTHING-VULNERABLE-FOUND" and not not_parsed


STRICT = {
    # an AlgorithmIdentifier is an identifier and at most one parameter
    "a_third_element_in_the_key_algorithm": ("PUBLIC KEY", _seq(_seq(_oid(ML_DSA_87), _der(0x05, b""), _rsa_spki()),
                                                                _der(0x03, b"\x00" + bytes(32)))),
    "a_third_element_in_the_signature_algorithm": (
        "CERTIFICATE", _certificate(ML_SPKI, ML_DSA_87, outer=_seq(_oid(ML_DSA_87), _der(0x05, b""), RSA_CERT))),
    # the optional fields of a certificate stand once each
    "two_extension_fields": ("CERTIFICATE", _certificate(ML_SPKI, ML_DSA_87, _der(0xA3, _seq()) + _der(0xA3, RSA_CERT))),
    "an_identifier_field_twice": (
        "CERTIFICATE", _certificate(ML_SPKI, ML_DSA_87, _der(0x81, b"\x00") + _der(0x81, b"\x00" + RSA_CERT))),
    "identifier_fields_out_of_order": (
        "CERTIFICATE", _certificate(ML_SPKI, ML_DSA_87, _der(0x82, b"\x00") + _der(0x81, b"\x00"))),
}


@pytest.mark.parametrize("what", sorted(STRICT))
def test_a_structure_with_more_than_its_format_gives_it_is_unparsed(tmp_path, what):
    label, der = STRICT[what]
    rep, rows, not_parsed = _scan(tmp_path, "k.pem", _pem(label, der))
    assert _named(rows) == [(f"unparsed {label}", "REVIEW")], (what, rows)
    assert rep["verdict"] == "REVIEW-NEEDED" and not_parsed == ["k.pem"]


def _rsa_key(*elements, more=b""):
    return _pem("PUBLIC KEY", _seq(_seq(_oid(RSA), _der(0x05, b"")), _der(0x03, b"\x00" + _seq(*elements) + more)))


def _integer(bits):
    return _der(0x02, b"\x00" + ((1 << (bits - 1)) | 1).to_bytes(bits // 8, "big"))


EXPONENT = _der(0x02, b"\x01\x00\x01")
NOT_AN_RSA_KEY = {
    "a_second_key_after_the_first": _rsa_key(_integer(4096), EXPONENT, more=_seq(_integer(1024), EXPONENT)),
    "a_string_before_the_modulus": _rsa_key(_der(0x04, b"\xff" * 400), _integer(1024), EXPONENT),
    "three_integers": _rsa_key(_integer(4096), EXPONENT, EXPONENT),
    "one_integer": _rsa_key(_integer(4096)),
}


@pytest.mark.parametrize("what", sorted(NOT_AN_RSA_KEY))
def test_an_rsa_key_that_is_not_two_integers_states_no_size(tmp_path, what):
    rep, rows, not_parsed = _scan(tmp_path, "k.pem", NOT_AN_RSA_KEY[what])
    assert _named(rows) == [("unparsed PUBLIC KEY", "REVIEW")] and not_parsed == ["k.pem"], (what, rows)
    assert not [r for r in rows if r.get("key")]


def test_an_rsa_key_of_two_integers_is_sized_from_its_modulus(tmp_path):
    rep, rows, not_parsed = _scan(tmp_path, "k.pem", _rsa_key(_integer(4096), EXPONENT))
    assert [(r["key"], r["triage"], r["policy_verdict"]) for r in rows] == \
        [("RSA (RSA-4096)", "CLASSICAL-ROOT-SIZE", "PASS")] and not not_parsed


def test_a_certificate_is_a_ca_when_any_of_its_basic_constraints_says_so(tmp_path):
    for name, constraints, ca in (("twice", ((BASIC_CONSTRAINTS, CA_FALSE), (BASIC_CONSTRAINTS, CA_TRUE)), True),
                                  ("once", ((BASIC_CONSTRAINTS, CA_FALSE),), False)):
        der = _certificate(_rsa_spki(4096), SHA256_RSA, _extensions(*constraints))
        rep, rows, not_parsed = _scan(tmp_path / name, "c.pem", _pem("CERTIFICATE", der))
        assert [r.get("ca") for r in rows if r.get("key", "").startswith("RSA (")] == [ca], (name, rows)
        assert not not_parsed


TRUST = _seq(_oid("1.3.6.1.5.5.7.3.1"))
IN_TRUST_DATA = {
    "in_the_alias": _seq(TRUST, _der(0x0C, RSA_CERT)),
    "in_a_bit_string": _seq(TRUST, _seq(_der(0x03, b"\x00" + RSA_CERT))),
    "in_a_string_of_another_type": _seq(TRUST, _seq(_der(0x1E, RSA_CERT))),
    "split_over_two_key_identifiers": _seq(TRUST, _der(0x04, RSA_CERT[:50]), _der(0x04, RSA_CERT[50:])),
    "the_alias_before_the_trust_settings": _seq(_der(0x0C, b"example"), TRUST),
}


@pytest.mark.parametrize("what", sorted(IN_TRUST_DATA))
def test_trust_data_that_names_a_key_algorithm_or_is_out_of_order_is_a_row(tmp_path, what):
    rep, rows, not_parsed = _scan(tmp_path, "t.pem", _pem("TRUSTED CERTIFICATE", ML_CERT + IN_TRUST_DATA[what]))
    assert sorted(_named(rows)) == sorted(ML_ROWS + [("unparsed TRUSTED CERTIFICATE", "REVIEW")]), (what, rows)
    assert rep["verdict"] == "REVIEW-NEEDED" and not_parsed == ["t.pem"]


def test_trust_data_in_order_that_names_no_key_algorithm_is_expected(tmp_path):
    aux = _seq(TRUST, _der(0x0C, b"example"), _der(0x04, bytes(20)))
    rep, rows, not_parsed = _scan(tmp_path, "t.pem", _pem("TRUSTED CERTIFICATE", ML_CERT + aux))
    assert _named(rows) == ML_ROWS and rep["verdict"] == "NOTHING-VULNERABLE-FOUND" and not not_parsed


SHA256 = _seq(_oid("2.16.840.1.101.3.4.2.1"), _der(0x05, b""))
IN_A_KEYSTORE = {
    "in_a_bag_attribute_string": _plain(_ml_bag(_der(0x31, _attribute(FRIENDLY_NAME, _der(0x1E, RSA_CERT))))),
    "in_a_bag_attribute_bit_string": _plain(_ml_bag(_der(0x31, _attribute(FRIENDLY_NAME,
                                                                         _der(0x03, b"\x00" + RSA_CERT))))),
    "in_the_mac_parameters": _store(_container(_seq(_container(_seq(_ml_bag())))),
                                    _mac(parameters=_der(0x03, b"\x00" + RSA_CERT))),
    "in_the_mac_iteration_count": _store(_container(_seq(_container(_seq(_ml_bag())))),
                                         _seq(_seq(SHA256, _der(0x04, bytes(32))), _der(0x04, b"salt"),
                                              _der(0x02, RSA_CERT))),
}


@pytest.mark.parametrize("what", sorted(IN_A_KEYSTORE))
def test_a_key_algorithm_named_among_a_keystores_attributes_or_mac_values_is_a_row(tmp_path, what):
    rep, rows, not_parsed = _scan(tmp_path, "s.p12", IN_A_KEYSTORE[what])
    assert ("unparsed keystore", "REVIEW") in _named(rows), (what, rows)
    assert rep["verdict"] == "REVIEW-NEEDED" and not_parsed == ["s.p12"]


def test_a_keystore_whose_attributes_name_no_key_algorithm_is_read_in_full(tmp_path):
    ordinary = _der(0x31, _attribute(FRIENDLY_NAME, _der(0x1E, "example".encode("utf-16-be"))))
    rep, rows, not_parsed = _scan(tmp_path, "s.p12", _plain(_ml_bag(ordinary)))
    assert "unparsed keystore" not in dict(_named(rows)) and not not_parsed
    assert rep["verdict"] == "NOTHING-VULNERABLE-FOUND"


def test_a_jks_alias_that_names_a_key_algorithm_is_a_row(tmp_path):
    digest = bytes(20)
    rep, rows, not_parsed = _scan(tmp_path / "named", "s.jks", _jks([(_oid(RSA) + b"x", ML_CERT)]) + digest)
    assert ("unparsed keystore", "REVIEW") in _named(rows) and not_parsed == ["s.jks"]
    rep, rows, not_parsed = _scan(tmp_path / "plain", "s.jks", _jks([(b"example", ML_CERT)]) + digest)
    assert "unparsed keystore" not in dict(_named(rows)) and not not_parsed


def test_a_key_file_in_another_encoding_is_swept_before_it_is_decoded(tmp_path):
    text = _pem("PUBLIC KEY", ML_SPKI).decode().encode("utf-16-le")
    # an object identifier's bytes after the block, which decode to ordinary characters
    rep, rows, not_parsed = _scan(tmp_path / "named", "k.pem", codecs.BOM_UTF16_LE + text + _oid(EC) + b" ")
    assert _named(rows) == [("ML-DSA-87", "PASS"), ("unparsed bytes outside the PEM blocks", "REVIEW")], rows
    assert rep["verdict"] == "REVIEW-NEEDED" and not_parsed == ["k.pem"]
    rep, rows, not_parsed = _scan(tmp_path / "plain", "k.pem", codecs.BOM_UTF16_LE + text)
    assert _named(rows) == [("ML-DSA-87", "PASS")] and rep["verdict"] == "NOTHING-VULNERABLE-FOUND"


def test_a_key_file_with_no_pem_block_in_another_encoding_is_swept_too(tmp_path):
    blob = b"".join(len(field).to_bytes(4, "big") + field for field in (b"ssh-ed25519", bytes(32)))
    text = ("ssh-ed25519 " + base64.b64encode(blob).decode() + "\n# ").encode("utf-16-le")
    # an object identifier's bytes on a comment line, where they decode to ordinary characters
    rep = D.scan(_write(tmp_path / "named", {"k.pub": codecs.BOM_UTF16_LE + text + _oid(EC) + b" "}))
    assert [c["primitive"] for c in rep["components"]] == ["Ed25519", "unparsed bytes outside the PEM blocks"]
    assert [d["file"] for d in rep[NOT_PARSED]] == ["k.pub"]
    rep = D.scan(_write(tmp_path / "plain", {"k.pub": codecs.BOM_UTF16_LE + text}))
    assert [c["primitive"] for c in rep["components"]] == ["Ed25519"] and not rep[NOT_PARSED]


def test_a_pem_label_is_at_most_eighty_characters_in_all(tmp_path):
    def block(label):
        return f"-----BEGIN {label}-----\nAAAA\n-----END {label}-----\n"

    long = " ".join(["AB"] * 40)                                     # 119 characters, 80 of them not spaces
    rep, rows, not_parsed = _scan(tmp_path / "long", "k.pem", block(long))
    assert _named(rows) == [("unparsed PEM block", "REVIEW")] and not_parsed == ["k.pem"]
    eighty = long[:80]
    rep, rows, not_parsed = _scan(tmp_path / "eighty", "k.pem", block(eighty))
    assert _named(rows) == [(f"PEM block {eighty}", "REVIEW")] and not not_parsed


def test_rc4_under_pbes2_is_broken(tmp_path):
    def encrypted(cipher):
        kdf = _seq(_oid("1.2.840.113549.1.5.12"), _seq(_der(0x04, b"salt"), _der(0x02, b"\x08\x00")))
        scheme = _seq(_oid("1.2.840.113549.1.5.13"), _seq(kdf, _seq(_oid(cipher))))
        content = _seq(_oid("1.2.840.113549.1.7.1"), scheme, _der(0x80, bytes(16)))
        return _store(_container(_seq(_seq(_oid("1.2.840.113549.1.7.6"),
                                           _der(0xA0, _seq(_der(0x02, b"\x00"), content))))))

    rep, rows, _np = _scan(tmp_path / "rc4", "s.p12", encrypted("1.2.840.113549.3.4"))
    assert ("RC4", "BROKEN", "FAIL") in [(r["primitive"], r["quantum"], r["policy_verdict"]) for r in rows], rows
    assert rep["verdict"] == "BROKEN-CRYPTO"
    rep, rows, _np = _scan(tmp_path / "aes", "s.p12", encrypted("2.16.840.1.101.3.4.1.42"))
    assert ("AES-256-CBC", "REVIEW", "REVIEW") in [(r["primitive"], r["quantum"], r["policy_verdict"]) for r in rows]
    assert rep["verdict"] == "REVIEW-NEEDED"


# ------------------------------------------------------------------ an RSA size is a decimal literal on its own

NOT_A_SIZE = [
    "k, _ := rsa.GenerateKey(rand.Reader, 04000)",                   # an octal number in Go, C and Java
    "int rsa_bits = 04096;", "int rsa_bits = 0x1000;", "rsa_bits = 0o10000", "rsa_bits = 0b1000000000000",
    "int rsa_bits = 4096 / 2;", "int rsa_bits = 4096/2;", "rsa_bits = 4096 * n", "rsa_bits = 4096*2",
    "int rsa_bits = 4096 >> 1;", "int rsa_bits = 4096 << 1;", "int rsa_bits = 4096 - 1024;", "rsa_bits = 4096 - n",
    "rsa_bits = 4096 % 1000", "rsa_bits = 4096 + n", "rsa_bits = 4096 ** 2", "rsa_bits = 4096 // 2",
    "k, _ := rsa.GenerateKey(rand.Reader, 4096/2)", "EVP_RSA_gen(4096 >> 1);",
    # a size the key's own words do not state
    'k, _ := rsa.GenerateKey(rand.Reader, n); exec.Command("tar", "-b 4096", "-cf", out)',
    'rsa_4096_vectors_dir := "testdata"; k, _ := rsa.GenerateKey(rand.Reader, n)',
]
A_SIZE = [
    ("int rsa_bits = 4096; // RSA", 4096), ("int rsa_bits = 4096 /* RSA */;", 4096), ("rsa_bits = 4096 # RSA", 4096),
    ("{% set rsa_bits = 4096 %}", 4096), ("rsa_bits: 3072", 3072),
]
A_COMMAND_SIZE = [
    ("ssh-keygen -t rsa -b 4096 -f /tmp/key", 4096), ("ssh-keygen -b 4096 -t rsa", 4096),
    ("RUN ssh-keygen -q -t rsa -b4096 -N ''", 4096), ("openssl req -newkey rsa:4096 -keyout /tmp/key", 4096),
    ("openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:3072 >> log", 3072),
]


def test_an_octal_number_an_expression_or_another_things_number_states_no_rsa_size(tmp_path):
    for i, text in enumerate(NOT_A_SIZE):
        assert T.rsa_size("", text) is None and D._rsa_size(text) is None, text
        rep, rows = _graded(_write(tmp_path / f"n{i}", {"a.go": text + "\n"}))
        assert [(r["triage"], r["policy_verdict"]) for r in rows] == [("RSA-SIZE-UNKNOWN", "REVIEW")], (text, rows)
    for i, (text, size) in enumerate(A_SIZE):
        assert T.rsa_size("", text) == size and D._rsa_size(text) == size, text
        rep, rows = _graded(_write(tmp_path / f"y{i}", {"a.go": text + "\n"}))
        assert [(r["triage"], r["policy_verdict"]) for r in rows] == [("RSA-SIZE-STATED", "REVIEW")], (text, rows)
    for text, size in A_COMMAND_SIZE:
        assert D._rsa_size(text) == size, text


def test_rsa_before_a_number_states_a_size_when_the_number_ends_the_name():
    for own, size in (("RSA-4096", 4096), ("RSA 3072", 3072), ("rsa2048", 2048), ("RSA-4096-bit key", 4096),
                      ("rsa_4096_vectors", None), ("RSA4096Vectors", None), ("rsa-4096x", None)):
        assert T.rsa_size(own) == size, own


# ------------------------------------------------------------------ where a group list starts and ends

def _group_rows(tmp_path, name, text):
    rep, rows = _graded(_write(tmp_path, {name: text}))
    return rep, [(r["line"], r["detail"]) for r in rows if r["primitive"] == GROUP_ROW]


DIRECTIVE_FORMS = {
    "a_quoted_name.conf": '"ssl_ecdh_curve" {};\n',
    "a_name_in_single_quotes.conf": "'ssl_ecdh_curve' {};\n",
    "after_a_closing_brace.conf": "location / {{ }}ssl_ecdh_curve {};\n",
    "a_quoted_two_word_directive.conf": '"ssl_conf_command" "Groups" {};\n',
}


@pytest.mark.parametrize("name", sorted(DIRECTIVE_FORMS))
def test_a_directive_is_read_with_its_name_quoted_and_after_a_closing_brace(tmp_path, name):
    rep, group = _group_rows(tmp_path / "named", name, DIRECTIVE_FORMS[name].format("X25519MLKEM768:GC256A"))
    assert [line for line, _d in group] == [1] and '"GC256A"' in group[0][1], (name, group)
    assert rep["verdict"] == "REVIEW-NEEDED"
    rep, group = _group_rows(tmp_path / "known", name, DIRECTIVE_FORMS[name].format("X25519MLKEM768"))
    assert not group and rep["verdict"] == "NOTHING-VULNERABLE-FOUND", (name, group)


AFTER_A_BACKSLASH = {
    "a_comment_line.cnf": "[tls]\nGroups = X25519MLKEM768:\\\n# the next group\n{}\n",
    "a_blank_line.cnf": "[tls]\nGroups = X25519MLKEM768:\\\n\n{}\n",
    "both.cnf": "[tls]\nGroups = X25519MLKEM768:\\\n# one\n\n  # two\n{}\n",
    "an_argument.conf": "SSLOpenSSLConfCmd Groups X25519MLKEM768:\\\n# the next group\n{}\n",
}


@pytest.mark.parametrize("name", sorted(AFTER_A_BACKSLASH))
def test_a_list_goes_on_over_a_comment_or_blank_line_after_a_backslash(tmp_path, name):
    text = AFTER_A_BACKSLASH[name]
    rep, group = _group_rows(tmp_path / "named", name, text.format("GC256A"))
    assert len(group) == 1 and '"GC256A"' in group[0][1] and rep["verdict"] == "REVIEW-NEEDED", (name, group)
    rep, group = _group_rows(tmp_path / "known", name, text.format("SecP384r1MLKEM1024"))
    assert not group and rep["verdict"] == "NOTHING-VULNERABLE-FOUND", (name, group)


def test_a_list_ends_where_the_next_directive_starts(tmp_path):
    rep, group = _group_rows(tmp_path / "two", "nginx.conf", "ssl_ecdh_curve X25519MLKEM768 ssl_ecdh_curve GC256A;\n")
    assert len(group) == 1 and group[0][1].endswith('1 group list member(s) this tool does not name ("GC256A")')
    # a directive's name is not a member of the list before it, and each character belongs to one list at most
    line = "ssl_ecdh_curve X25519MLKEM768 " * 4000
    lists = D._group_lists([line])[0]
    assert len(lists) == 4000 and {text.strip() for text, _more in lists} == {"X25519MLKEM768"}
    assert sum(len(text) for text, _more in lists) <= len(line)
    rep, group = _group_rows(tmp_path / "many", "nginx.conf", line + "\n")
    assert not group and rep["verdict"] == "NOTHING-VULNERABLE-FOUND"


# ------------------------------------------------------------------ a hybrid's half and a curve beside it

def test_a_curve_named_beside_a_hybrid_is_graded_as_itself_in_any_spelling(tmp_path):
    for i, curve in enumerate(("CurveP256", "CURVEP256", "curvep256")):
        text = f"c := tls.Config{{CurvePreferences: []tls.CurveID{{tls.{curve}, tls.SecP256r1MLKEM768}}}}\n"
        rep, rows = _graded(_write(tmp_path / f"t{i}", {"a.go": text}))
        got = {r["primitive"]: (r["triage"], r["policy_verdict"]) for r in rows}
        assert got["ECC P-256"] == ("CURVE-256", "FAIL"), (curve, rows)
        assert got["SecP256r1MLKEM768 (RFC 10024)"] == ("HYBRID-RFC10024", "PASS")


def test_a_row_whose_token_is_part_of_the_hybrid_name_takes_the_hybrids_class():
    row = {"file": "a.py", "line": 1, "primitive": "X25519", "category": "kem", "quantum": "VULNERABLE",
           "detail": 'token "X25519" in a name'}
    assert T.classify(row, line_text="group = X25519MLKEM768") == "HYBRID-RFC10024"
    assert T.classify(row, line_text="groups = [X25519, X25519MLKEM768]") == "CURVE-256"
    # the row's own spelling standing outside the hybrid's name is the curve on its own
    row = dict(row, primitive="ECC P-256", detail='token "CURVEP256" in a name')
    assert T.classify(row, line_text="ids = [CURVEP256, SecP256r1MLKEM768]") == "CURVE-256"
    assert T.classify(row, line_text="ids = [SecP256r1MLKEM768]") == "HYBRID-RFC10024"


# ------------------------------------------------------------------ the walk, a manifest's lines, a refused input

def test_archive_folders_are_skipped_in_any_case_with_or_without_an_underscore(tmp_path):
    skipped = ["_archives", "_archived", "Archive", "ARCHIVED-2024", "_Archive_"]
    files = {f"{folder}/a.go": "k := rsa.GenerateKey\n" for folder in skipped + ["archiver", "Archivebox"]}
    rep = D.scan(_write(tmp_path, files))
    assert sorted(rep["not_scanned"]) == sorted(skipped)
    assert sorted(c["file"] for c in rep["components"]) == ["Archivebox/a.go", "archiver/a.go"]


def test_a_one_line_file_that_names_an_algorithm_is_read_and_one_that_names_a_file_is_a_link(tmp_path):
    named = _write(tmp_path / "named", {"curve.conf": "x25519", "x25519/README": "notes\n", "main.go": "package m\n"})
    rep = D.scan(named)
    assert [(c["file"], c["primitive"]) for c in rep["components"]] == [("curve.conf", "X25519")]
    assert rep["symbolic_links"] == 0 and rep["verdict"] == "MIGRATION-NEEDED"
    plain = _write(tmp_path / "plain", {"link.conf": "main.go", "main.go": "package m\n"})
    rep = D.scan(plain)
    assert rep["symbolic_links"] == 1 and not rep["components"] and rep["verdict"] == "NOTHING-VULNERABLE-FOUND"
    # a configuration file's one line is read by the configuration rules: a group list member no rule names
    listed = _write(tmp_path / "listed", {"tls.conf": "ssl_ecdh_curve/kex9000", "ssl_ecdh_curve/kex9000": "notes\n"})
    rep = D.scan(listed)
    assert [(c["file"], c["primitive"]) for c in rep["components"]] == [("tls.conf", GROUP_ROW)]
    assert rep["symbolic_links"] == 0 and rep["verdict"] == "REVIEW-NEEDED"


def test_a_cargo_dependency_declared_with_white_space_in_its_header_is_cited_on_its_line():
    for text, line in (('[package]\nname = "x"\n\n[ dependencies . rsa ]\nversion = "0.9"\n', 4),
                       ('\n\ndependencies . rsa = "0.9"\n', 3), ('\n[dependencies]\n\n  rsa = "0.9"\n', 4)):
        assert [r["line"] for r in D._cargo(text, "Cargo.toml")] == [line], text


@pytest.mark.parametrize("which", ["report", "policy"])
def test_a_report_or_policy_nested_too_deeply_is_refused_by_name(tmp_path, capsys, which):
    deep = tmp_path / "deep.json"
    deep.write_bytes(b"[" * 100_000 + b"]" * 100_000)
    good = tmp_path / "good.json"
    good.write_text('{"components": []}', encoding="utf-8")
    args = [str(deep)] if which == "report" else [str(good), "--policy", str(deep)]
    assert T.main(args) == 2
    assert "nested too deeply" in capsys.readouterr().err

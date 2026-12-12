"""The parts of a certificate and a request that stand between the ones read are held to their shapes: a version, a
validity, a critical flag, the parameters of a signature algorithm and of an RSASSA-PSS or RSAES-OAEP identifier. An
object identifier, a BOOLEAN and a NULL among a keystore's unread values are held to theirs. Every key on an OpenSSH
line is a row. An alias that is no label is named also in a JCEKS that ends in a secret key entry.

Every key, certificate and keystore here is built from bytes in this file; none is a real key.
"""
from __future__ import annotations

import pytest

from entrovouch import pq_discover as D
from test_pq_split_directives_strict_structures_and_spellings import (FRIENDLY_NAME, ML_CERT, ML_DSA_87, _attribute,
                                                                      _container, _mac, _ml_bag, _plain, _store)
from test_pq_swept_parts_expression_sizes_and_list_ends import ML_SPKI, _named, _scan
from test_pq_text_states_a_key_measures_and_labels_are_bounded import (KEY, ML_ROWS, UNPARSED_STORE, UNPARSED_TRUST,
                                                                       _rsa_public_key)
from test_pq_unread_is_never_clean_or_pass import _der, _oid, _pem, _seq
from test_pq_whole_key_blobs_own_levels_and_measured_sizes import (ED25519, JCEKS, P384, RSA1024, RSA4096,
                                                                   UNPARSED_LINES, _blob, _entry, _keystore, _lines)

NULL = _der(0x05, b"")
RSA, PSS, OAEP = "1.2.840.113549.1.1.1", "1.2.840.113549.1.1.10", "1.2.840.113549.1.1.7"
SHA256_RSA, SHA256, MGF1 = "1.2.840.113549.1.1.11", "2.16.840.1.101.3.4.2.1", "1.2.840.113549.1.1.8"
V3 = _der(0xA0, _der(0x02, b"\x02"))
VALIDITY = _seq(_der(0x17, b"260101000000Z"), _der(0x17, b"270101000000Z"))
# RFC 4055: a hash, a mask generation function over a hash, a salt length
PSS_PARAMETERS = _seq(_der(0xA0, _seq(_oid(SHA256), NULL)), _der(0xA1, _seq(_oid(MGF1), _seq(_oid(SHA256), NULL))),
                      _der(0xA2, _der(0x02, b"\x20")))
OAEP_PARAMETERS = _seq(_der(0xA0, _seq(_oid(SHA256), NULL)), _der(0xA1, _seq(_oid(MGF1), _seq(_oid(SHA256), NULL))),
                       _der(0xA2, _seq(_oid("1.2.840.113549.1.1.9"), _der(0x04, b"label"))))
RSA_4096 = _rsa_public_key(b"\x00" + b"\xc5" * 512)


def _cert(version=V3, validity=VALIDITY, spki=ML_SPKI, sigalg=None, extensions=b""):
    name, sa = _seq(), _seq(_oid(ML_DSA_87)) if sigalg is None else sigalg
    return _seq(_seq(version, _der(0x02, b"\x01"), sa, name, validity, name, spki, extensions), sa,
                _der(0x03, b"\x00\x01"))


def _request(version=_der(0x02, b"\x00"), sigalg=None):
    sa = _seq(_oid(ML_DSA_87)) if sigalg is None else sigalg
    return _seq(_seq(version, _seq(), ML_SPKI, _der(0xA0, b"")), sa, _der(0x03, b"\x00\x01"))


def _rsa_key(alg, *parameters):
    return _seq(_seq(_oid(alg), *parameters), _der(0x03, b"\x00" + RSA_4096))


def _extension(critical):
    return _der(0xA3, _seq(_seq(_oid("2.5.29.15"), critical, _der(0x04, _der(0x03, b"\x07\x80")))))


# ------------------------------------------------------------------ a version, a validity and a critical flag

NOT_THE_SHAPE = {
    "the version holds a key": _cert(version=_der(0xA0, KEY)),
    "the version is a number of two bytes": _cert(version=_der(0xA0, _der(0x02, b"\x00\x02"))),
    "the version is 4": _cert(version=_der(0xA0, _der(0x02, b"\x03"))),
    "the version holds two numbers": _cert(version=_der(0xA0, _der(0x02, b"\x02") + _der(0x02, b"\x02"))),
    "the validity is a key": _cert(validity=KEY),
    "the validity holds its two times and a key": _cert(validity=_seq(_der(0x17, b"260101000000Z"),
                                                                      _der(0x17, b"270101000000Z"), KEY)),
    "the validity holds one time": _cert(validity=_seq(_der(0x17, b"260101000000Z"))),
    "a time is not a time": _cert(validity=_seq(_der(0x17, b"260101000000Z"), _der(0x17, KEY))),
    "a time is a string of another type": _cert(validity=_seq(_der(0x0C, b"260101000000Z"),
                                                              _der(0x17, b"270101000000Z"))),
    "the critical flag holds a key": _cert(extensions=_extension(_der(0x01, KEY))),
    "the critical flag is two bytes": _cert(extensions=_extension(_der(0x01, b"\xff\xff"))),
    "the critical flag is empty": _cert(extensions=_extension(_der(0x01, b""))),
}
THE_SHAPE = {
    "version 3": _cert(),
    "version 2": _cert(version=_der(0xA0, _der(0x02, b"\x01"))),
    "version 1, written": _cert(version=_der(0xA0, _der(0x02, b"\x00"))),
    "version 1, not written": _cert(version=b""),
    "a GeneralizedTime": _cert(validity=_seq(_der(0x17, b"260101000000Z"), _der(0x18, b"20500101000000Z"))),
    "a time with an offset": _cert(validity=_seq(_der(0x17, b"2601010000+0100"), _der(0x17, b"270101000000Z"))),
    "a critical extension": _cert(extensions=_extension(_der(0x01, b"\xff"))),
    "an extension with no flag": _cert(extensions=_extension(b"")),
}


@pytest.mark.parametrize("what", sorted(NOT_THE_SHAPE))
def test_a_certificate_part_that_is_not_in_its_shape_is_not_passed_over(tmp_path, what):
    for name, body in (("c.der", NOT_THE_SHAPE[what]), ("c.pem", _pem("CERTIFICATE", NOT_THE_SHAPE[what]))):
        rep, rows, not_parsed = _scan(tmp_path / name[2:], name, body)
        assert not_parsed == [name] and rep["verdict"] == "REVIEW-NEEDED", (what, rows)
        assert any(r["primitive"].startswith("unparsed") and r["policy_verdict"] == "REVIEW" for r in rows), rows


@pytest.mark.parametrize("what", sorted(THE_SHAPE))
def test_a_certificate_with_its_parts_in_their_shapes_is_read(tmp_path, what):
    rep, rows, not_parsed = _scan(tmp_path, "c.der", THE_SHAPE[what])
    assert _named(rows) == ML_ROWS and not not_parsed and rep["verdict"] == "NOTHING-VULNERABLE-FOUND", (what, rows)


@pytest.mark.parametrize("version,read", [(_der(0x02, b"\x00"), True), (KEY, False), (_der(0x02, b"\x00\x00"), False),
                                          (_der(0x02, b""), False), (_der(0x04, b"\x00"), False)],
                         ids=["a_number", "a_key", "two_bytes", "no_bytes", "another_type"])
def test_a_request_version_is_one_byte(tmp_path, version, read):
    rep, rows, not_parsed = _scan(tmp_path, "r.pem", _pem("CERTIFICATE REQUEST", _request(version)))
    if read:
        assert _named(rows) == ML_ROWS and not not_parsed and rep["verdict"] == "NOTHING-VULNERABLE-FOUND", rows
    else:
        assert not_parsed == ["r.pem"] and rep["verdict"] == "REVIEW-NEEDED", rows
        assert not any(r["policy_verdict"] == "PASS" for r in rows), rows


# ------------------------------------------------------------------ the parameters of an algorithm identifier

@pytest.mark.parametrize("alg,parameters,read", [
    (RSA, (NULL,), True), (PSS, (), True), (PSS, (NULL,), True), (PSS, (PSS_PARAMETERS,), True),
    (PSS, (_seq(),), True), (OAEP, (OAEP_PARAMETERS,), True), (OAEP, (), True),
    (PSS, (KEY,), False), (OAEP, (KEY,), False), (PSS, (_seq(_der(0xA0, KEY)),), False),
    (PSS, (_seq(_der(0xA2, _der(0x02, bytes(9)))),), False), (PSS, (_der(0x04, b"salt"),), False),
    (OAEP, (_seq(_der(0xA2, _seq(_oid("1.2.840.113549.1.1.9"), _der(0x04, b"A" + KEY)))),), False),
    (PSS, (_seq(_der(0x03, b"\x00" + KEY)),), False),
], ids=["rsa_null", "pss_none", "pss_null", "pss_rfc4055", "pss_empty", "oaep_rfc4055", "oaep_none", "pss_a_key",
        "oaep_a_key", "pss_a_key_in_a_tag", "pss_a_count_of_nine_bytes", "pss_another_type", "oaep_a_key_as_the_label",
        "pss_a_bit_string"])
def test_the_parameters_of_an_rsa_pss_or_oaep_key_are_what_rfc_4055_gives_them(tmp_path, alg, parameters, read):
    for name, body in (("k.pem", _pem("PUBLIC KEY", _rsa_key(alg, *parameters))),
                       ("c.der", _cert(spki=_rsa_key(alg, *parameters)))):
        rep, rows, not_parsed = _scan(tmp_path / name[2:], name, body)
        sized = [(r["key"].split(",")[0], r["triage"], r["policy_verdict"]) for r in rows if r["primitive"] == "RSA"]
        if read:
            assert sized == [("RSA (RSA-4096" + (")" if alg == RSA else ""), "CLASSICAL-ROOT-SIZE", "PASS")], rows
            assert not not_parsed
        else:
            assert not sized and not_parsed == [name] and rep["verdict"] == "REVIEW-NEEDED", rows
            assert not any(r["policy_verdict"] == "PASS" for r in rows), rows


@pytest.mark.parametrize("sigalg,read", [
    (_seq(_oid(SHA256_RSA), NULL), True), (_seq(_oid(SHA256_RSA)), True), (_seq(_oid(PSS), PSS_PARAMETERS), True),
    (_seq(_oid(PSS)), True), (_seq(_oid(ML_DSA_87)), True), (_seq(_oid("1.2.3.4.5")), True),
    (_seq(_oid(SHA256_RSA), KEY), False), (_seq(_oid(SHA256_RSA), _der(0x05, b"\x00")), False),
    (_seq(_oid(SHA256_RSA), _seq()), False), (_seq(_oid(PSS), KEY), False),
    (_seq(_oid("1.2.840.10045.4.3.3"), KEY), False), (_seq(_oid("1.2.3.4.5"), KEY), False),
    (_seq(_oid("1.2.3.4.5"), _der(0x04, b"\x00")), False),
], ids=["rsa_null", "rsa_none", "pss_rfc4055", "pss_none", "ml_dsa", "not_named", "rsa_a_key", "rsa_a_null_with_bytes",
        "rsa_a_list", "pss_a_key", "ecdsa_a_key", "not_named_a_key", "not_named_bytes"])
def test_a_signature_algorithm_carries_null_parameters_or_none(tmp_path, sigalg, read):
    for name, body in (("c.der", _cert(sigalg=sigalg)), ("r.der", _request(sigalg=sigalg))):
        rep, rows, not_parsed = _scan(tmp_path / name[0], name, body)
        if read:
            assert sorted(r["detail"].split(":")[0].split(" ")[-1] for r in rows) == ["key", "signature"], rows
            assert not not_parsed
        else:
            assert not_parsed == [name] and rep["verdict"] == "REVIEW-NEEDED", rows
            assert not any(r["policy_verdict"] == "PASS" for r in rows), rows


# ------------------------------------------------------------------ an identifier, a BOOLEAN and a NULL have a size

def test_what_an_object_identifier_a_boolean_and_a_null_are():
    for plain in (_der(0x06, b"\x2a\x03"), _der(0x06, b"\x2a" + b"\x01" * 63), NULL, _der(0x01, b"\xff"),
                  _der(0x01, b"\x00"), _seq(_der(0x06, b"\x55\x1d\x25\x00"), NULL)):
        assert D._plain_values(plain), plain[:6]
    for other in (_der(0x06, KEY), _der(0x06, b"\x2a" + b"\x01" * 64), _der(0x06, b""), _der(0x06, b"\x2a\x83"),
                  _der(0x06, b"\x2a\x80\x01"), _der(0x05, b"\x00"), _der(0x05, KEY), _der(0x01, b""),
                  _der(0x01, b"\xff\xff"), _der(0x01, KEY), _seq(_der(0x31, _der(0x05, KEY)))):
        assert not D._plain_values(other), other[:6]


def _named_bag(value):
    return _plain(_ml_bag(_der(0x31, _attribute(FRIENDLY_NAME, value))))


KEYSTORE_VALUES = {
    "a key as an object identifier's bytes": _named_bag(_der(0x06, KEY)),
    "a key as a NULL's bytes": _named_bag(_der(0x05, KEY)),
    "a key as a BOOLEAN's bytes": _named_bag(_der(0x01, KEY)),
    "a key as the bytes of the MAC digest's NULL": _store(_container(_seq(_container(_seq(_ml_bag())))),
                                                          _mac(parameters=_der(0x05, KEY))),
}


@pytest.mark.parametrize("what", sorted(KEYSTORE_VALUES))
def test_a_keystore_value_longer_than_its_kind_is_named(tmp_path, what):
    rep, rows, not_parsed = _scan(tmp_path, "s.p12", KEYSTORE_VALUES[what])
    assert UNPARSED_STORE in _named(rows) and not_parsed == ["s.p12"] and rep["verdict"] == "REVIEW-NEEDED", rows
    plain = _named_bag(_der(0x06, b"\x55\x1d\x25\x00") + NULL + _der(0x01, b"\xff"))
    rep, rows, not_parsed = _scan(tmp_path / "plain", "s.p12", plain)
    assert UNPARSED_STORE not in _named(rows) and not not_parsed and rep["verdict"] == "NOTHING-VULNERABLE-FOUND"


def test_trust_data_with_a_key_as_an_object_identifiers_bytes_is_named(tmp_path):
    aux = _seq(_seq(_der(0x06, KEY)))
    rep, rows, not_parsed = _scan(tmp_path / "key", "t.pem", _pem("TRUSTED CERTIFICATE", ML_CERT + aux))
    assert sorted(_named(rows)) == sorted(ML_ROWS + [UNPARSED_TRUST]) and not_parsed == ["t.pem"], rows
    aux = _seq(_seq(_oid("1.3.6.1.5.5.7.3.1")))
    rep, rows, not_parsed = _scan(tmp_path / "use", "t.pem", _pem("TRUSTED CERTIFICATE", ML_CERT + aux))
    assert _named(rows) == ML_ROWS and not not_parsed and rep["verdict"] == "NOTHING-VULNERABLE-FOUND", rows


# ------------------------------------------------------------------ every key on a line is a row

WEAK = ("RSA", "ssh-rsa (RSA-1024)", "RSA-LT-3072", "FAIL")
STRONG = ("RSA", "ssh-rsa (RSA-4096)", "CLASSICAL-ROOT-SIZE", "PASS")
CURVE = ("ECDSA/EC", "ecdsa-sha2-nistp384 (P-384)", "CLASSICAL-ROOT-SIZE", "PASS")
R1024, R4096 = "ssh-rsa " + _blob(*RSA1024), "ssh-rsa " + _blob(*RSA4096)
EC384, ED = "ecdsa-sha2-nistp384 " + _blob(*P384), "ssh-ed25519 " + _blob(*ED25519)


@pytest.mark.parametrize("line,want", [
    (R4096 + " " + R1024, [STRONG, WEAK]),
    (R4096 + " me@example " + R1024 + " more", [STRONG, WEAK]),
    (EC384 + "\t" + R1024, [CURVE, WEAK]),
    (R4096 + "\x0c" + R1024, [STRONG, WEAK]),
    (R4096 + " " + EC384 + " " + R1024, [STRONG, CURVE, WEAK]),
    (R1024 + " " + R1024, [WEAK, WEAK]),
    (R4096 + " comment words", [STRONG]),
], ids=["two", "after_a_comment", "a_tab_apart", "a_form_feed_apart", "three", "one_key_twice", "one"])
def test_every_key_on_a_line_is_a_row(tmp_path, line, want):
    for name, lead in (("authorized_keys", ""), ("id.pub", ""), ("known_hosts", "host.example ")):
        rows, not_parsed = _lines(tmp_path / name.replace(".", "_"), name, lead + line + "\n")
        assert sorted(rows) == sorted(want) and not not_parsed, (name, rows)
    # beside a PEM block, in a file that is not an OpenSSH file
    text = _pem("CERTIFICATE", ML_CERT).decode() + line + "\n"
    rows, not_parsed = _lines(tmp_path / "pem", "bundle.pem", text)
    assert sorted(r for r in rows if r[0] != "ML-DSA-87") == sorted(want) and not not_parsed, rows


def test_quoted_option_text_is_still_not_read_as_a_key(tmp_path):
    line = 'command="' + R1024 + '" ' + ED + " me\n"
    rows, not_parsed = _lines(tmp_path, "authorized_keys", line)
    assert [r[0] for r in rows] == ["Ed25519"] and not not_parsed, rows


@pytest.mark.parametrize("after", [
    "ssh-rsa " + _blob(*RSA1024, tail=b"\x00"),                          # a key and a byte more
    "ecdsa-sha2-nistp384 " + _blob(*RSA1024),                            # a key of another type
    "ssh-ed25519 " + _blob(b"ssh-ed25519", b"\x11" * 31),
])
def test_a_blob_that_is_no_key_after_a_key_that_is_read_is_named(tmp_path, after):
    for name in ("authorized_keys", "id.pub", "known_hosts"):
        lead = "host.example " if name == "known_hosts" else ""
        rows, not_parsed = _lines(tmp_path / name.replace(".", "_"), name, lead + R4096 + " " + after + "\n")
        assert sorted(rows) == sorted([STRONG, (UNPARSED_LINES, "", "OTHER", "REVIEW")]), (name, rows)
        assert not_parsed == [name]
    # words after a key are its comment: a type with no blob after it there is not named
    rows, not_parsed = _lines(tmp_path / "words", "authorized_keys", R4096 + " my ssh-rsa key\n")
    assert rows == [STRONG] and not not_parsed


# ------------------------------------------------------------------ an alias before a secret key entry

@pytest.mark.parametrize("alias,named", [(b"example", False), (b"A" + KEY, True), (b"tab\there", True),
                                         (_oid(RSA), True)], ids=["a_label", "a_key", "a_control_character",
                                                                  "a_key_algorithm"])
def test_an_alias_that_is_no_label_is_named_in_a_jceks_that_ends_in_a_secret_key(tmp_path, alias, named):
    store = _keystore(JCEKS, 2, _entry(2, alias, ML_CERT) + _entry(3, b"k", b""))
    rep, rows, not_parsed = _scan(tmp_path / "first", "t.jceks", store)
    names = {r["primitive"] for r in rows}
    assert {"JCEKS secret key entry", "ML-DSA-87"} <= names
    assert ("unparsed keystore" in names) is named and (not_parsed == ["t.jceks"]) is named, rows
    # the alias of the secret key entry itself
    store = _keystore(JCEKS, 2, _entry(2, b"root", ML_CERT) + _entry(3, alias, b""))
    rep, rows, not_parsed = _scan(tmp_path / "second", "t.jceks", store)
    assert ("unparsed keystore" in {r["primitive"] for r in rows}) is named, rows

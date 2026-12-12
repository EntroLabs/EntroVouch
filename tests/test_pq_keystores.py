"""`pq_discover` reads PKCS #12 and JKS keystores, held to what OpenSSL and keytool print for the same files.

`tests/vectors/keystores/` holds nine throwaway keystores made by OpenSSL 3.5.9 and the JDK's keytool (its MANIFEST.md
records what each tool printed). No password is used here: certificates stored in the clear are read, and what is
encrypted is named by its protecting algorithm and marked unread, never called safe.
"""
from __future__ import annotations

import hashlib
import re
from pathlib import Path

import pytest

from entrovouch import pq_discover as D

KS = Path(__file__).resolve().parent / "vectors" / "keystores"


def _read(name: str) -> list[tuple[str, str, str]]:
    return [(c["quantum"], c["primitive"], c["detail"]) for c in D._keystore((KS / name).read_bytes(), name)]


def test_the_vendored_keystores_are_the_pinned_ones():
    block = re.search(r"```\n(.*?)```", (KS / "MANIFEST.md").read_text(encoding="utf-8"), re.S).group(1)
    listed = {line[66:]: line[:64] for line in block.splitlines() if line}
    assert {p.name for p in KS.iterdir() if p.name != "MANIFEST.md"} == set(listed)
    for name, digest in listed.items():
        assert hashlib.sha256((KS / name).read_bytes()).hexdigest() == digest, name


def test_certificates_in_the_clear_are_read_with_their_key_and_signature():
    got = _read("openssl_certs_clear.p12")
    assert ("VULNERABLE", "ECDSA/EC", "PKCS#12 certificate bag, certificate key: EC (P-384)") in got
    assert ("VULNERABLE", "ecdsa-with-SHA256", "PKCS#12 certificate bag, certificate signature: ecdsa-with-SHA256") in got
    trust = _read("openssl_trust_only.p12")
    assert ("VULNERABLE", "RSA", "PKCS#12 certificate bag, certificate key: RSA (RSA-2048)") in trust
    assert not any("private key" in d for _q, _p, d in trust)                  # `-nokeys`: no key in it


@pytest.mark.parametrize("name", ["openssl_default.p12", "keytool.p12"])
def test_encrypted_contents_are_named_and_marked_unread_not_safe(name):
    got = _read(name)
    container = [g for g in got if g[2].startswith("PKCS#12 encrypted container (PBES2, PBKDF2, AES-256-CBC)")]
    key = [g for g in got if g[2].startswith("PKCS#12 encrypted private key (PBES2, PBKDF2, AES-256-CBC)")]
    assert len(container) == 1 and len(key) == 1
    assert container[0][0] == key[0][0] == "REVIEW"           # an unread RSA key inside cannot be called safe
    assert ("SAFE", "HMAC-SHA-256", "PKCS#12 integrity MAC over the keystore, the PKCS#12 MAC with HMAC-SHA-256") in got
    assert not any(g[2].startswith("PKCS#12 certificate bag") for g in got)   # nothing invented from inside


def test_the_legacy_algorithms_are_broken():
    got = _read("openssl_legacy.pfx")
    assert ("BROKEN", "pbeWithSHAAnd40BitRC2-CBC") in [(q, p) for q, p, _d in got]
    assert ("BROKEN", "pbeWithSHAAnd3-KeyTripleDES-CBC") in [(q, p) for q, p, _d in got]
    assert ("REVIEW", "HMAC-SHA-1") in [(q, p) for q, p, _d in got]


def test_a_jks_store_gives_every_certificate_and_names_the_key_entry():
    got = _read("keytool.jks")
    assert ("VULNERABLE", "RSA", "JKS key entry certificate, certificate key: RSA (RSA-3072)") in got
    assert ("VULNERABLE", "sha256WithRSA", "JKS key entry certificate, certificate signature: sha256WithRSA") in got
    assert ("VULNERABLE", "ECDSA/EC", "JKS trusted certificate, certificate key: EC (P-384)") in got
    assert [(q, p) for q, p, _d in got if p == "JKS key protection"] == [("REVIEW", "JKS key protection")]
    assert any(p == "JKS integrity check (SHA-1)" for _q, p, _d in got)


def test_a_jceks_store_grades_its_key_protection_and_stops_at_a_secret_key():
    got = _read("keytool.jceks")
    assert ("BROKEN", "PBEWithMD5AndTripleDES") in [(q, p) for q, p, _d in got]
    assert ("VULNERABLE", "ECDSA/EC", "JCEKS key entry certificate, certificate key: EC (P-384)") in got
    assert ("VULNERABLE", "ecdsa-with-SHA384") in [(q, p) for q, p, _d in got]       # keytool: SHA384withECDSA
    assert ("REVIEW", "JCEKS integrity check (SHA-1)") in [(q, p) for q, p, _d in got]
    assert got[-1][1] == "JCEKS secret key entry"


def test_single_des_and_pbmac1_are_read_as_outside_tools_print_them():
    des = [(q, p) for q, p, _d in _read("openssl_des.p12")]
    assert des.count(("BROKEN", "pbeWithSHA1AndDES-CBC")) == 2             # the container and the key
    pbmac1 = _read("openssl_pbmac1.p12")
    assert ("SAFE", "HMAC-SHA-256", "PKCS#12 integrity MAC over the keystore, PBMAC1 (RFC 9579) with HMAC-SHA-256") \
        in pbmac1


def test_what_was_read_before_damage_is_kept():
    """A cut keystore keeps every row read before the cut, plus one row naming the rest unread, so a damaged file
    cannot lower a verdict below what its readable part shows."""
    raw = (KS / "keytool.jks").read_bytes()
    got = [c["primitive"] for c in D._keystore(raw[:-30], "cut.jks")]
    assert got[-1] == "unparsed keystore" and "RSA" in got and "sha256WithRSA" in got


def test_an_overlong_object_identifier_is_refused_quickly():
    with pytest.raises(ValueError):
        D._oid(b"\x2a" + b"\xff" * 100_000)


def test_a_content_type_that_is_not_signed_data_is_not_called_public_key_mode():
    raw = bytearray((KS / "openssl_trust_only.p12").read_bytes())
    data_oid = bytes.fromhex("06092a864886f70d010701")
    at = raw.find(data_oid)                                  # the authSafe's contentType, the first id-data
    raw[at + len(data_oid) - 1] = 0x09                       # 1.2.840.113549.1.7.9: not data, not signedData
    got = D._keystore(bytes(raw), "x.p12")
    assert [c["primitive"] for c in got] == ["unparsed keystore"]


def test_a_key_bag_is_read_for_its_algorithm_only():
    """An unencrypted PrivateKeyInfo: version and algorithm are read, and parsing stops there, so a key after them
    that does not even parse changes nothing."""
    alg = bytes.fromhex("300d06092a864886f70d0101010500")             # rsaEncryption, NULL
    damaged = b"\x02\x01\x00" + alg + b"\x04\x82\xff\xff"             # a key OCTET STRING claiming 65,535 bytes
    assert D._key_bag_algorithm(damaged) == "1.2.840.113549.1.1.1"   # the bag's value: the PrivateKeyInfo body


def test_a_damaged_keystore_is_reported_unparsed_not_dropped():
    for name in ("openssl_certs_clear.p12", "keytool.jks"):
        raw = (KS / name).read_bytes()
        for cut in (5, len(raw) // 2, len(raw) - 30):
            got = D._keystore(raw[:cut], name)
            assert got and all(isinstance(c["quantum"], str) for c in got)
    assert D._keystore(b"not a keystore", "x.p12")[0]["primitive"] == "unparsed keystore"


def test_scan_finds_keystores_by_extension(tmp_path):
    for name in ("keytool.jks", "openssl_trust_only.p12", "openssl_legacy.pfx"):
        (tmp_path / name).write_bytes((KS / name).read_bytes())
    (tmp_path / "app.keystore").write_bytes((KS / "keytool.jks").read_bytes())
    rep = D.scan(tmp_path)
    assert rep["files_scanned"] == 4 and rep["verdict"] == "BROKEN-CRYPTO"
    assert {c["file"] for c in rep["components"]} == {"keytool.jks", "openssl_trust_only.p12", "openssl_legacy.pfx",
                                                      "app.keystore"}
    assert "keystores" in rep["scope_statement"]

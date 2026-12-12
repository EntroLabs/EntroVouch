"""`entrovouch.tsa_verify` against tokens OpenSSL signed (1.1.7, 2026-12-05).

Every token and certificate here was made by OpenSSL's `ts -reply` with throwaway keys (the two MANIFEST.md files),
so the verifier is held to another implementation of RFC 3161 and RFC 5652: what OpenSSL signs and verifies with
`openssl ts -verify`, this accepts; one changed byte, a different certificate, or a certificate that is not a TSA's,
it refuses.
"""
from __future__ import annotations

import dataclasses
import hashlib
import re
from pathlib import Path

import pytest

from entrovouch import timestamp, tsa_verify as tv

VEC = Path(__file__).resolve().parent / "vectors"
TSA = VEC / "openssl_rfc3161_tsa"
OLD = VEC / "openssl_rfc3161"
DATA = hashlib.sha256((TSA / "data.txt").read_bytes()).digest()

GOOD = [  # token, certificate, the signature it must report
    ("response_p256.tsr", "p256.crt", "ECDSA P-256 / sha256"),
    ("response_p384.tsr", "p384.crt", "ECDSA P-384 / sha384"),
    ("response_other.tsr", "other.crt", "RSA PKCS#1 v1.5 / sha256"),
    ("response_p256_esscertid_v1.tsr", "p256.crt", "ECDSA P-256 / sha256"),
    ("response_p256_esscertid_sha384.tsr", "p256.crt", "ECDSA P-256 / sha256"),
]
OLD_GOOD = ["response_sha256.tsr", "token_sha256.tst", "response_sha256_no_nonce.tsr", "response_sha512.tsr"]


def _cert(folder: Path, name: str) -> tv.Certificate:
    return tv.load_certificate((folder / name).read_bytes())


def _manifest() -> dict:
    block = re.search(r"```\n(.*?)```", (TSA / "MANIFEST.md").read_text(encoding="utf-8"), re.S).group(1)
    return {line[66:]: line[:64] for line in block.splitlines() if line}


def test_the_vendored_files_are_the_pinned_ones():
    listed = _manifest()
    present = {p.name for p in TSA.iterdir() if p.is_file() and p.name != "MANIFEST.md"}
    assert present == set(listed)
    for rel, digest in listed.items():
        assert hashlib.sha256((TSA / rel).read_bytes()).hexdigest() == digest, rel


@pytest.mark.parametrize("token,cert,label", GOOD)
def test_a_token_openssl_signed_verifies_under_its_certificate(token, cert, label):
    v = tv.verify_token((TSA / token).read_bytes(), _cert(TSA, cert), report_digest=DATA)
    assert v.signature == label
    assert (v.imprint, v.imprint_hash) == (DATA, "sha256")
    # OpenSSL's printout (`openssl ts -reply -in <token> -text`): "Time stamp: Dec  5 10:16:58 2026 GMT", and
    # 10:32:13 for the SHA-384 signing-certificate token, made later the same day
    assert v.gen_time == ("20261205103213" if "sha384" in token else "20261205101658")


def test_the_v1_vector_carries_only_the_v1_signing_certificate_attribute():
    raw = (TSA / "response_p256_esscertid_v1.tsr").read_bytes()
    v2 = bytes.fromhex("060b2a864886f70d010910022f")     # OID 1.2.840.113549.1.9.16.2.47
    v1 = bytes.fromhex("060b2a864886f70d010910020c")     # OID 1.2.840.113549.1.9.16.2.12
    assert v1 in raw and v2 not in raw
    assert v2 in (TSA / "response_p256.tsr").read_bytes()


@pytest.mark.parametrize("token", OLD_GOOD)
def test_the_earlier_rsa_vectors_verify_too(token):
    """The 2026-11-20 tokens; their certificate has since expired, which is fine: genTime fell inside it."""
    v = tv.verify_token((OLD / token).read_bytes(), _cert(OLD, "tsa.crt"))
    assert v.signature.startswith("RSA PKCS#1 v1.5 / ")


def test_a_refused_response_is_refused():
    with pytest.raises(tv.Refused, match="not granted"):
        tv.verify_token((OLD / "response_refused.tsr").read_bytes(), _cert(OLD, "tsa.crt"))


@pytest.mark.parametrize("token,cert", [("response_p256.tsr", "other.crt"), ("response_other.tsr", "p256.crt"),
                                        ("response_p384.tsr", "p256.crt"), ("response_other.tsr", "noncrit.crt")])
def test_a_token_is_refused_under_any_other_certificate(token, cert):
    with pytest.raises(tv.Refused, match="different signer"):
        tv.verify_token((TSA / token).read_bytes(), _cert(TSA, cert))


def test_another_reports_digest_is_refused():
    with pytest.raises(tv.Refused, match="message imprint"):
        tv.verify_token((TSA / "response_p256.tsr").read_bytes(), _cert(TSA, "p256.crt"),
                        report_digest=hashlib.sha256(b"another report").digest())


def test_a_certificate_whose_timestamping_usage_is_not_critical_is_refused():
    """OpenSSL will not sign with `noncrit.crt`, so its usage is set on the pinned certificate the token names."""
    noncrit = _cert(TSA, "noncrit.crt")
    assert noncrit.eku == [(False, [tv.KP_TIME_STAMPING])]
    pinned = dataclasses.replace(_cert(TSA, "p256.crt"), eku=noncrit.eku)
    with pytest.raises(tv.Refused, match="extended key usage"):
        tv.verify_token((TSA / "response_p256.tsr").read_bytes(), pinned)
    for eku in ([], [(True, [tv.KP_TIME_STAMPING]), (True, [tv.KP_TIME_STAMPING])],
                [(True, [tv.KP_TIME_STAMPING, (1, 3, 6, 1, 5, 5, 7, 3, 1)])]):
        with pytest.raises(tv.Refused, match="extended key usage"):
            tv.verify_token((TSA / "response_p256.tsr").read_bytes(),
                            dataclasses.replace(_cert(TSA, "p256.crt"), eku=eku))


def test_a_gen_time_outside_the_certificates_validity_is_refused():
    late = dataclasses.replace(_cert(TSA, "p256.crt"), not_before="20270101000000")
    with pytest.raises(tv.Refused, match="validity"):
        tv.verify_token((TSA / "response_p256.tsr").read_bytes(), late)


@pytest.mark.parametrize("offset,new,match", [
    (34, 1, "version must be 3"),                 # SignedData version
    (612, 3, "SignerInfo version"),               # SignerInfo version, issuerAndSerial needs 1
])
def test_the_unsigned_version_fields_are_checked(offset, new, match):
    raw = bytearray((TSA / "response_p256.tsr").read_bytes())
    assert raw[offset - 2:offset] == b"\x02\x01"
    raw[offset] = new
    with pytest.raises(tv.Refused, match=match):
        tv.verify_token(bytes(raw), _cert(TSA, "p256.crt"))


@pytest.mark.parametrize("token,cert", [(t, c) for t, c, _ in GOOD])
def test_every_single_byte_change_is_refused(token, cert):
    """Flip each byte of the token in turn: none of the changed tokens verifies, and none raises anything but
    Refused. Every byte is covered, the TSTInfo, the signed attributes, the signature and the certificates alike."""
    raw = (TSA / token).read_bytes()
    pinned = _cert(TSA, cert)
    assert raw[_STATUS_VALUE - 2:_STATUS_VALUE + 1] == b"\x02\x01\x00"      # the status INTEGER, value 0
    for i in range(len(raw)):
        bad = raw[:i] + bytes([raw[i] ^ 0x01]) + raw[i + 1:]
        try:
            tv.verify_token(bad, pinned, report_digest=DATA)
        except tv.Refused:
            continue
        # two places carry nothing the verifier relies on: a certificate the response merely carries (the pinned one
        # is used, never the token's), and the response's unsigned PKIStatus, where 0 flips to 1 (granted, and
        # granted with modifications: both carry a token, RFC 3161 section 2.4.2). Anything else is a defect.
        assert i == _STATUS_VALUE or _inside_embedded_certificates(raw, i), \
            f"byte {i} of {token} changed and the token still verified"


_STATUS_VALUE = 8   # TimeStampResp SEQUENCE (4-byte header) > PKIStatusInfo SEQUENCE (2) > INTEGER (2) > its one byte


def _inside_embedded_certificates(raw: bytes, i: int) -> bool:
    """True if offset i lies in the SignedData `certificates [0]` field, which RFC 5652 makes optional and this
    verifier does not read (the certificate is pinned, never taken from the token)."""
    ci = tv.kids(raw, tv._token(raw))
    sd = tv.kids(raw, tv.one(raw, ci[1], 0x30))
    return any(n.tag == 0xA0 and n.start <= i < n.end for n in sd[3:-1])


def test_truncations_and_junk_are_refused_cleanly():
    raw = (TSA / "response_other.tsr").read_bytes()
    pinned = _cert(TSA, "other.crt")
    for bad in (b"", b"\x30", raw[:-1], raw[:100], raw + b"\x00", b"\x30\x80" + raw[2:], b"not a token at all"):
        with pytest.raises(tv.Refused):
            tv.verify_token(bad, pinned)


def test_an_rsa_pss_signature_is_refused_not_verified():
    raw = bytearray((TSA / "response_other.tsr").read_bytes())
    sha256_rsa = bytes.fromhex("06092a864886f70d01010b")
    rsa_enc = bytes.fromhex("06092a864886f70d010101")
    pss = bytes.fromhex("06092a864886f70d01010a")
    # the SignerInfo's signatureAlgorithm is the last RSA algorithm identifier in the token
    at = max(raw.rfind(sha256_rsa), raw.rfind(rsa_enc))
    raw[at:at + len(pss)] = pss
    with pytest.raises(tv.Refused, match="RSASSA-PSS"):
        tv.verify_token(bytes(raw), _cert(TSA, "other.crt"))


def test_the_ecdsa_arithmetic_refuses_out_of_range_values():
    _, curve, x, y = _cert(TSA, "p256.crt").key
    key = ("ec", curve, x, y)
    for r, s in ((0, 1), (1, 0), (curve.n, 1), (1, curve.n)):
        der = _ecdsa_der(r, s)
        assert tv.ecdsa_verify(key, "sha256", b"m", der) is False
    assert tv.ecdsa_verify(("ec", curve, x, (y + 1) % curve.p), "sha256", b"m", _ecdsa_der(1, 1)) is False


@pytest.mark.parametrize("tag,text,ok", [
    (0x18, "20261205101658Z", "20261205101658"), (0x18, "20261205101658.25Z", "20261205101658"),
    (0x17, "261205101658Z", "20261205101658"), (0x17, "991205101658Z", "19991205101658"),
    (0x18, "2026120510165XZ", None), (0x18, "20261205101658", None), (0x18, "20261205101658.Z", None),
    (0x18, "20261205101658,5Z", None), (0x17, "26120510165+Z", None), (0x17, "2612051016Z", None),
])
def test_times_are_read_only_in_rfc_5280_form(tag, text, ok):
    der = bytes([tag, len(text)]) + text.encode("ascii")
    node = tv.kids(der)[0]
    if ok:
        assert tv._time(der, node) == ok
    else:
        with pytest.raises(tv.Refused):
            tv._time(der, node)


def _ecdsa_der(r: int, s: int) -> bytes:
    def i(v):
        b = v.to_bytes(max(1, (v.bit_length() + 8) // 8), "big")
        return b"\x02" + bytes([len(b)]) + b
    body = i(r) + i(s)
    return b"\x30" + bytes([len(body)]) + body


@pytest.mark.parametrize("token,cert,code", [("response_p256.tsr", "p256.crt", 0),
                                             ("response_p384.tsr", "p384.crt", 0),
                                             ("response_p256.tsr", "other.crt", 1)])
def test_timestamp_check_with_a_pinned_certificate(token, cert, code, capsys):
    rc = timestamp.main(["check", str(TSA / "data.txt"), "--token", str(TSA / token), "--tsa-cert", str(TSA / cert)])
    out = capsys.readouterr().out
    assert rc == code
    assert ("signature        : VERIFIED" in out) == (code == 0)
    assert ("signature        : REFUSED" in out) == (code == 1)


def test_timestamp_check_names_a_missing_certificate(capsys, tmp_path):
    rc = timestamp.main(["check", str(TSA / "data.txt"), "--token", str(TSA / "response_p256.tsr"),
                         "--tsa-cert", str(tmp_path / "absent.crt")])
    assert rc == 2 and "no such TSA certificate" in capsys.readouterr().err


def test_timestamp_check_calls_a_file_that_is_not_a_certificate_a_usage_error(capsys):
    """Not one readable certificate is the caller's mistake (exit 2), never a failed signature (exit 1)."""
    rc = timestamp.main(["check", str(TSA / "data.txt"), "--token", str(TSA / "response_p256.tsr"),
                         "--tsa-cert", str(TSA / "data.txt")])
    out, err = capsys.readouterr()
    assert rc == 2 and "not a usable TSA certificate" in err and "signature" not in out


def test_timestamp_check_with_the_nonce_and_a_der_certificate(capsys, tmp_path):
    der = tmp_path / "p256.der"
    der.write_bytes(_der_of(TSA / "p256.crt"))
    nonce = _query_nonce(TSA / "query.tsq")
    rc = timestamp.main(["check", str(TSA / "data.txt"), "--token", str(TSA / "response_p256.tsr"),
                         "--nonce", str(nonce), "--tsa-cert", str(der)])
    out = capsys.readouterr().out
    assert rc == 0 and "nonce echoed     : YES" in out and "signature        : VERIFIED" in out


def _der_of(pem_path: Path) -> bytes:
    import base64
    text = pem_path.read_text(encoding="ascii")
    return base64.b64decode("".join(text.split("-----BEGIN CERTIFICATE-----")[1].split("-----END")[0].split()))


def _query_nonce(path: Path) -> int:
    """The nonce of OpenSSL's query: TimeStampReq > the INTEGER after the messageImprint and any policy."""
    q = path.read_bytes()
    fields = tv.kids(q, tv.one(q, None, 0x30))
    return next(tv.integer(q, n) for n in fields[2:] if n.tag == 0x02)


def test_a_certificate_is_read_as_der_or_as_pem_inside_other_text():
    pem = (TSA / "p256.crt").read_bytes()
    want = tv.load_certificate(pem)
    for blob in (_der_of(TSA / "p256.crt"), b"\xef\xbb\xbf" + pem,
                 b"subject=CN=throwaway P-256 TSA\nissuer=CN=throwaway P-256 TSA\n" + pem, pem + b"\ntrailing note\n"):
        assert tv.load_certificate(blob) == want


@pytest.mark.parametrize("blob", [
    (TSA / "other.crt").read_bytes() + (TSA / "p256.crt").read_bytes(),          # a bundle: which one is pinned?
    (TSA / "p256.crt").read_bytes().replace(b"-----END CERTIFICATE-----", b""),
    b"-----BEGIN CERTIFICATE-----\n!!!!\n-----END CERTIFICATE-----\n",
    b"not a certificate",
])
def test_a_file_that_is_not_exactly_one_certificate_is_refused(blob):
    with pytest.raises(tv.Refused):
        tv.load_certificate(blob)


def test_the_explicit_hash_in_a_signing_certificate_v2_attribute_is_read():
    raw = (TSA / "response_p256_esscertid_sha384.tsr").read_bytes()
    assert bytes.fromhex("0609608648016503040202") in raw          # id-sha384 inside the token
    pinned = _cert(TSA, "p256.crt")
    tv.verify_token(raw, pinned)
    # the hash it names is the one used: under a certificate with the same key and other DER, it fails at the binding
    other_der = dataclasses.replace(pinned, der=pinned.der + b"\x00")
    with pytest.raises(tv.Refused, match="signing-certificate-v2"):
        tv.verify_token(raw, other_der)


def test_a_signer_named_by_its_key_identifier_is_accepted_only_for_the_pinned_key():
    """RFC 5652 lets a SignerInfo name its certificate by subject key identifier ([0], version 3) instead of issuer
    and serial. The identifier is outside the signed attributes, so it can be rewritten without the key: the token
    still verifies when the identifier is the pinned certificate's, and is refused when it is anything else."""
    raw = (TSA / "response_p256.tsr").read_bytes()
    pinned = _cert(TSA, "p256.crt")
    assert pinned.subject_key_id
    good = _with_sid(raw, b"\x80" + bytes([len(pinned.subject_key_id)]) + pinned.subject_key_id)
    assert tv.verify_token(good, pinned).signature == "ECDSA P-256 / sha256"
    wrong = bytes([pinned.subject_key_id[0] ^ 1]) + pinned.subject_key_id[1:]
    with pytest.raises(tv.Refused, match="key identifier"):
        tv.verify_token(_with_sid(raw, b"\x80" + bytes([len(wrong)]) + wrong), pinned)
    with pytest.raises(tv.Refused, match="SignerInfo version"):
        tv.verify_token(_with_sid(raw, b"\x80" + bytes([len(pinned.subject_key_id)]) + pinned.subject_key_id,
                                  version=1), pinned)


def _len(n: int) -> bytes:
    if n < 0x80:
        return bytes([n])
    b = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(b)]) + b


def _rebuild(raw: bytes, path: list, replace) -> bytes:
    """Re-encode the element at `path` (child indexes from the top) with `replace(old_children_bytes)`, fixing every
    ancestor's length."""
    def walk(node, depth):
        children = tv.kids(raw, node)
        parts = [tv.raw(raw, c) for c in children]
        if depth == len(path):
            body = replace(children, parts)
        else:
            parts[path[depth]] = walk(children[path[depth]], depth + 1)
            body = b"".join(parts)
        return bytes([node.tag]) + _len(len(body)) + body
    return walk(tv.one(raw, None, 0x30), 0)


def _with_sid(raw: bytes, sid: bytes, version: int = 3) -> bytes:
    # TimeStampResp > [1] token > ContentInfo [1] content > SignedData [-1] signerInfos > [0] SignerInfo
    resp = tv.kids(raw, tv.one(raw, None, 0x30))
    sd = tv.kids(raw, tv.one(raw, tv.kids(raw, resp[1])[1], 0x30))

    def swap(children, parts):
        return bytes([0x02, 0x01, version]) + sid + b"".join(parts[2:])

    return _rebuild(raw, [1, 1, 0, len(sd) - 1, 0], swap)


def test_the_signature_hash_must_be_the_signers_digest_algorithm():
    raw = bytearray((TSA / "response_p256.tsr").read_bytes())
    ecdsa_sha256 = bytes.fromhex("06082a8648ce3d040302")
    at = raw.rfind(ecdsa_sha256)
    raw[at + len(ecdsa_sha256) - 1] = 0x03                         # ecdsa-with-SHA384 over a SHA-256 digest
    with pytest.raises(tv.Refused, match="digest algorithm"):
        tv.verify_token(bytes(raw), _cert(TSA, "p256.crt"))


def test_an_element_after_the_signature_in_the_signer_info_is_refused():
    raw = (TSA / "response_p256.tsr").read_bytes()
    resp = tv.kids(raw, tv.one(raw, None, 0x30))
    sd = tv.kids(raw, tv.one(raw, tv.kids(raw, resp[1])[1], 0x30))
    for junk in (b"\x05\x00", b"\xa1\x00\x05\x00"):
        bad = _rebuild(raw, [1, 1, 0, len(sd) - 1, 0], lambda children, parts, j=junk: b"".join(parts) + j)
        with pytest.raises(tv.Refused, match="SignerInfo out of shape"):
            tv.verify_token(bad, _cert(TSA, "p256.crt"))


def test_a_fraction_of_a_second_past_the_validity_is_outside_it():
    cert = dataclasses.replace(_cert(TSA, "p256.crt"), not_before="20260101000000", not_after="20261205101658")
    assert tv._within_validity(cert, "20261205101658", b"20261205101658Z")
    assert tv._within_validity(cert, "20261205101658", b"20261205101658.000Z")
    assert not tv._within_validity(cert, "20261205101658", b"20261205101658.5Z")
    assert not tv._within_validity(cert, "20261205101659", b"20261205101659Z")
    assert not tv._within_validity(cert, "20251231235959", b"20251231235959Z")

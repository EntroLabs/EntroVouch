"""RFC 3161: verify the Timestamp Authority's signature on a token, against a TSA certificate you pin. Offline.

`timestamp check` proves a token CARRIES a report's digest. This proves the token was SIGNED by the authority whose
certificate you give it, over that digest and a time. It is close to `openssl ts -verify` with the TSA's certificate
as the trust anchor, with these differences: the certificate is checked at the token's genTime, not at the current
time, so a token from a since-expired TSA certificate verifies here and OpenSSL refuses it; the certificate's own
signature and its keyUsage are not read.

WHAT IS CHECKED, IN ORDER (RFC 3161 sections 2.3, 2.4.1, 2.4.2; RFC 5652 sections 5.3 to 5.6; RFC 2634 and RFC 5035
for the signing-certificate attributes; RFC 5816 for v2 of it):

1. The file is a granted TimeStampResp (status 0 or 1) or a bare TimeStampToken; strict DER throughout (no
   indefinite or non-minimal lengths, every element tiles its parent exactly).
2. ContentInfo of type signedData; encapsulated content of type id-ct-TSTInfo, present; exactly one SignerInfo.
3. The signed attributes hold exactly one content-type attribute (id-ct-TSTInfo) and exactly one message-digest
   attribute equal to the hash of the encapsulated TSTInfo under the SignerInfo's digest algorithm.
4. They hold a signing-certificate (ESSCertID, SHA-1) or signing-certificate-v2 (ESSCertIDv2) attribute whose first
   certificate hash is the hash of the PINNED certificate; and the SignerInfo's identifier (issuer and serial, or
   subject key identifier) names the pinned certificate.
5. The pinned certificate carries exactly one extended-key-usage extension, critical, holding id-kp-timeStamping
   only (RFC 3161 section 2.3).
6. The signature verifies under the pinned certificate's key over the DER of the signed attributes (as a SET):
   RSA PKCS #1 v1.5 (RFC 8017) or ECDSA on P-256 or P-384 (FIPS 186-5). RSASSA-PSS is refused, not verified:
   OpenSSL's `ts -reply` cannot make a PSS token, so no outside-made PSS vector exists here to test a verifier against.
   Hashes: SHA-256, SHA-384, SHA-512. SHA-1 and MD5 are refused as the signature's or the message digest's hash.
7. The TSTInfo's genTime lies inside the pinned certificate's validity.
8. When a report digest is given: the TSTInfo's message imprint is that SHA-256 digest (`timestamp.token_contains_digest`).

WHAT IS NOT CHECKED, STATED PLAINLY: a chain. The certificate you pin is trusted as given; this does not build a path
from it to a root, read a CRL or OCSP, or check the certificate's own signature. Pin the TSA's own certificate,
taken from a source you trust (the TSA's published certificate, your engagement letter). A token signed by a
different certificate of the same authority fails, by design. RSA and ECDSA here are verification only: no secret
is ever handled, so the arithmetic is not constant time and need not be.

No network operation, no dependency: the DER reader, RSA and ECDSA below are stdlib Python.
"""
from __future__ import annotations

import hashlib
from dataclasses import dataclass

# ------------------------------------------------------------------------------------------------- strict DER
class DerError(ValueError):
    pass


@dataclass(frozen=True)
class Node:
    tag: int
    start: int      # first byte of the header
    body: int       # first byte of the content
    end: int        # one past the last content byte


def _node(data: bytes, pos: int, limit: int) -> Node:
    if pos + 2 > limit:
        raise DerError("truncated element")
    tag, first = data[pos], data[pos + 1]
    if tag & 0x1F == 0x1F:
        raise DerError("multi-byte tags are not used in these structures")
    if first < 0x80:
        head, length = 2, first
    else:
        width = first & 0x7F
        if width == 0:
            raise DerError("indefinite length is not DER")
        if width > 4 or pos + 2 + width > limit:
            raise DerError("length too long")
        raw = data[pos + 2:pos + 2 + width]
        length = int.from_bytes(raw, "big")
        if raw[0] == 0 or length < 0x80:
            raise DerError("non-minimal length is not DER")
        head = 2 + width
    if pos + head + length > limit:
        raise DerError("element runs past its parent")
    return Node(tag, pos, pos + head, pos + head + length)


def kids(data: bytes, parent: Node | None = None) -> list[Node]:
    start, end = (0, len(data)) if parent is None else (parent.body, parent.end)
    out, pos = [], start
    while pos < end:
        n = _node(data, pos, end)
        out.append(n)
        pos = n.end
    return out


def one(data: bytes, parent: Node | None, tag: int) -> Node:
    k = kids(data, parent)
    if len(k) != 1 or k[0].tag != tag:
        raise DerError(f"expected exactly one element of tag {tag:#04x}")
    return k[0]


def raw(data: bytes, n: Node) -> bytes:
    return data[n.start:n.end]


def content(data: bytes, n: Node) -> bytes:
    return data[n.body:n.end]


def oid(data: bytes, n: Node) -> tuple[int, ...]:
    if n.tag != 0x06 or n.end == n.body:
        raise DerError("expected an OBJECT IDENTIFIER")
    b = content(data, n)
    out, v = [], 0
    for i, byte in enumerate(b):
        if v == 0 and byte == 0x80:
            raise DerError("non-minimal OID arc")
        v = (v << 7) | (byte & 0x7F)
        if not byte & 0x80:
            out.append(v)
            v = 0
        elif i == len(b) - 1:
            raise DerError("truncated OID")
    first = out[0]
    head = (0, first) if first < 40 else (1, first - 40) if first < 80 else (2, first - 80)
    return head + tuple(out[1:])


def integer(data: bytes, n: Node) -> int:
    if n.tag != 0x02 or n.end == n.body:
        raise DerError("expected an INTEGER")
    b = content(data, n)
    if len(b) > 1 and ((b[0] == 0 and b[1] < 0x80) or (b[0] == 0xFF and b[1] >= 0x80)):
        raise DerError("non-minimal INTEGER")
    return int.from_bytes(b, "big", signed=True)


# ------------------------------------------------------------------------------------------------- names
SIGNED_DATA = (1, 2, 840, 113549, 1, 7, 2)
TST_INFO = (1, 2, 840, 113549, 1, 9, 16, 1, 4)
ATTR_CONTENT_TYPE = (1, 2, 840, 113549, 1, 9, 3)
ATTR_MESSAGE_DIGEST = (1, 2, 840, 113549, 1, 9, 4)
ATTR_SIGNING_CERT = (1, 2, 840, 113549, 1, 9, 16, 2, 12)
ATTR_SIGNING_CERT_V2 = (1, 2, 840, 113549, 1, 9, 16, 2, 47)
EXT_KEY_USAGE = (2, 5, 29, 37)
EXT_SUBJECT_KEY_ID = (2, 5, 29, 14)
KP_TIME_STAMPING = (1, 3, 6, 1, 5, 5, 7, 3, 8)

HASHES = {
    (2, 16, 840, 1, 101, 3, 4, 2, 1): "sha256",
    (2, 16, 840, 1, 101, 3, 4, 2, 2): "sha384",
    (2, 16, 840, 1, 101, 3, 4, 2, 3): "sha512",
}
SHA1 = (1, 3, 14, 3, 2, 26)
RSA_ENCRYPTION = (1, 2, 840, 113549, 1, 1, 1)
RSA_PSS = (1, 2, 840, 113549, 1, 1, 10)
RSA_WITH = {(1, 2, 840, 113549, 1, 1, 11): "sha256", (1, 2, 840, 113549, 1, 1, 12): "sha384",
            (1, 2, 840, 113549, 1, 1, 13): "sha512"}
ECDSA_WITH = {(1, 2, 840, 10045, 4, 3, 2): "sha256", (1, 2, 840, 10045, 4, 3, 3): "sha384",
              (1, 2, 840, 10045, 4, 3, 4): "sha512"}
EC_PUBLIC_KEY = (1, 2, 840, 10045, 2, 1)
DIGEST_INFO_PREFIX = {   # RFC 8017 section 9.2, note 1
    "sha256": bytes.fromhex("3031300d060960864801650304020105000420"),
    "sha384": bytes.fromhex("3041300d060960864801650304020205000430"),
    "sha512": bytes.fromhex("3051300d060960864801650304020305000440"),
}


class Refused(Exception):
    """The token does not verify; the message says which check failed."""


def _hash_alg(data: bytes, alg: Node) -> str:
    parts = kids(data, alg)
    if not parts:
        raise Refused("empty algorithm identifier")
    o = oid(data, parts[0])
    if o not in HASHES:
        raise Refused("hash algorithm not accepted (SHA-256, SHA-384 or SHA-512 only)")
    if len(parts) > 2 or (len(parts) == 2 and raw(data, parts[1]) != b"\x05\x00"):
        raise Refused("hash algorithm parameters must be absent or NULL")
    return HASHES[o]


# ------------------------------------------------------------------------------------------------- certificate
@dataclass
class Certificate:
    der: bytes
    issuer: bytes            # DER of the issuer Name
    serial: int
    subject_key_id: bytes | None
    not_before: str          # YYYYMMDDHHMMSS, UTC
    not_after: str
    key: tuple               # ("rsa", n, e) or ("ec", curve, x, y)
    eku: list                # [(critical, [OIDs])] for every extendedKeyUsage extension


def _time(data: bytes, n: Node) -> str:
    s = content(data, n).decode("ascii")
    if n.tag == 0x17:                          # UTCTime YYMMDDHHMMSSZ (RFC 5280 section 4.1.2.5.1)
        if len(s) != 13 or not s.endswith("Z") or not s[:12].isdigit():
            raise Refused("UTCTime not in RFC 5280 form")
        return ("19" if int(s[:2]) >= 50 else "20") + s[:12]
    if n.tag == 0x18:                          # GeneralizedTime YYYYMMDDHHMMSS[.f]Z
        if not s.endswith("Z") or len(s) < 15 or not s[:14].isdigit() \
                or (len(s) > 15 and (s[14] != "." or not s[15:-1].isdigit())):
            raise Refused("GeneralizedTime not in UTC form")
        return s[:14]
    raise Refused("expected a time")


def parse_certificate(der: bytes) -> Certificate:
    try:
        cert = one(der, None, 0x30)
        tbs = kids(der, cert)[0]
        f = kids(der, tbs)
        if f and f[0].tag == 0xA0:
            f = f[1:]
        serial, issuer, validity, spki = integer(der, f[0]), raw(der, f[2]), kids(der, f[3]), f[5]
        not_before, not_after = _time(der, validity[0]), _time(der, validity[1])
        alg, bits = kids(der, spki)
        alg_parts = kids(der, alg)
        key_oid = oid(der, alg_parts[0])
        bitstr = content(der, bits)
        if bits.tag != 0x03 or not bitstr or bitstr[0] != 0:
            raise Refused("public key bit string malformed")
        if key_oid == RSA_ENCRYPTION:
            pk = bitstr[1:]
            n_, e_ = kids(pk, one(pk, None, 0x30))
            key = ("rsa", integer(pk, n_), integer(pk, e_))
        elif key_oid == EC_PUBLIC_KEY:
            curve = CURVES_BY_OID.get(oid(der, alg_parts[1]))
            if curve is None:
                raise Refused("EC curve not accepted (P-256 or P-384 only)")
            point = bitstr[1:]
            size = (curve.p.bit_length() + 7) // 8
            if len(point) != 1 + 2 * size or point[0] != 4:
                raise Refused("EC public key must be an uncompressed point")
            x, y = int.from_bytes(point[1:1 + size], "big"), int.from_bytes(point[1 + size:], "big")
            if not curve.on_curve(x, y):
                raise Refused("EC public key is not on its curve")
            key = ("ec", curve, x, y)
        else:
            raise Refused("TSA key type not accepted (RSA or EC only)")
        ski, eku = None, []
        for ext_block in (n for n in f[6:] if n.tag == 0xA3):
            for ext in kids(der, one(der, ext_block, 0x30)):
                e = kids(der, ext)
                e_oid = oid(der, e[0])
                if len(e) == 3 and e[1].tag != 0x01:
                    raise Refused("extension critical flag is not a BOOLEAN")
                critical = len(e) == 3 and content(der, e[1]) == b"\xff"
                value = content(der, e[-1])
                if e_oid == EXT_SUBJECT_KEY_ID:
                    ski = content(value, one(value, None, 0x04))
                elif e_oid == EXT_KEY_USAGE:
                    eku.append((critical, [oid(value, k) for k in kids(value, one(value, None, 0x30))]))
        return Certificate(der, issuer, serial, ski, not_before, not_after, key, eku)
    except (DerError, IndexError, ValueError) as exc:
        if isinstance(exc, Refused):
            raise
        raise Refused(f"the pinned certificate is not a readable X.509 certificate ({exc})") from None


def load_certificate(blob: bytes) -> Certificate:
    """A certificate in DER, or in PEM with exactly one CERTIFICATE block (text before or after it, such as
    `openssl x509 -text` output or a byte-order mark, is ignored, as OpenSSL's PEM reader ignores it). A file with
    several CERTIFICATE blocks is refused: which one is the TSA's is the thing being pinned, so it is not guessed."""
    begin, end = b"-----BEGIN CERTIFICATE-----", b"-----END CERTIFICATE-----"
    if begin in blob:
        import base64
        import binascii
        if blob.count(begin) != 1 or blob.count(end) != 1:
            raise Refused("the file holds more than one certificate; pin the TSA's own certificate alone")
        body = blob.split(begin, 1)[1].split(end, 1)[0]
        if end not in blob.split(begin, 1)[1]:
            raise Refused("PEM certificate without its END line")
        try:
            text = b"".join(body.split())
            if len(text) % 4:                        # (Python 3.11 takes one `=` too many, and later versions do not)
                raise ValueError("not whole groups of four")
            blob = base64.b64decode(text, validate=True)
        except (binascii.Error, ValueError):
            raise Refused("the PEM certificate is not valid base64") from None
    return parse_certificate(blob)


# ------------------------------------------------------------------------------------------------- RSA
def _rsa_em(key, sig: bytes) -> bytes:
    _, n, e = key
    k = (n.bit_length() + 7) // 8
    if n.bit_length() < 2048:
        raise Refused("RSA key below 2048 bits not accepted")
    if len(sig) != k:
        raise Refused("RSA signature has the wrong length")
    s = int.from_bytes(sig, "big")
    if s >= n:
        raise Refused("RSA signature out of range")
    return pow(s, e, n).to_bytes(k, "big")


def rsa_pkcs1_v15_verify(key, hash_name: str, message: bytes, sig: bytes) -> bool:
    em = _rsa_em(key, sig)
    t = DIGEST_INFO_PREFIX[hash_name] + hashlib.new(hash_name, message).digest()
    pad = len(em) - len(t) - 3
    return pad >= 8 and em == b"\x00\x01" + b"\xff" * pad + b"\x00" + t


# ------------------------------------------------------------------------------------------------- ECDSA
@dataclass(frozen=True)
class Curve:
    name: str
    p: int
    a: int
    b: int
    gx: int
    gy: int
    n: int

    def on_curve(self, x, y):
        return 0 <= x < self.p and 0 <= y < self.p and (y * y - x * x * x - self.a * x - self.b) % self.p == 0


P256 = Curve("P-256", 2**256 - 2**224 + 2**192 + 2**96 - 1, -3,
             0x5AC635D8AA3A93E7B3EBBD55769886BC651D06B0CC53B0F63BCE3C3E27D2604B,
             0x6B17D1F2E12C4247F8BCE6E563A440F277037D812DEB33A0F4A13945D898C296,
             0x4FE342E2FE1A7F9B8EE7EB4A7C0F9E162BCE33576B315ECECBB6406837BF51F5,
             0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551)
P384 = Curve("P-384", 2**384 - 2**128 - 2**96 + 2**32 - 1, -3,
             0xB3312FA7E23EE7E4988E056BE3F82D19181D9C6EFE8141120314088F5013875AC656398D8A2ED19D2A85C8EDD3EC2AEF,
             0xAA87CA22BE8B05378EB1C71EF320AD746E1D3B628BA79B9859F741E082542A385502F25DBF55296C3A545E3872760AB7,
             0x3617DE4A96262C6F5D9E98BF9292DC29F8F41DBD289A147CE9DA3113B5F0B8C00A60B1CE1D7E819D7A431D7C90EA0E5F,
             0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFC7634D81F4372DDF581A0DB248B0A77AECEC196ACCC52973)
CURVES_BY_OID = {(1, 2, 840, 10045, 3, 1, 7): P256, (1, 3, 132, 0, 34): P384}


def _ec_add(c: Curve, P, Q):
    if P is None:
        return Q
    if Q is None:
        return P
    (x1, y1), (x2, y2) = P, Q
    if x1 == x2 and (y1 + y2) % c.p == 0:
        return None
    if P == Q:
        lam = (3 * x1 * x1 + c.a) * pow(2 * y1, -1, c.p) % c.p
    else:
        lam = (y2 - y1) * pow(x2 - x1, -1, c.p) % c.p
    x3 = (lam * lam - x1 - x2) % c.p
    return x3, (lam * (x1 - x3) - y1) % c.p


def _ec_mul(c: Curve, k: int, P):
    R = None
    while k:
        if k & 1:
            R = _ec_add(c, R, P)
        P = _ec_add(c, P, P)
        k >>= 1
    return R


def ecdsa_verify(key, hash_name: str, message: bytes, sig_der: bytes) -> bool:
    """FIPS 186-5 section 6.4.2: (r, s) in [1, n-1], e = leftmost bits of the hash, R = u1 G + u2 Q, r == R.x mod n."""
    _, c, qx, qy = key
    try:
        r_, s_ = kids(sig_der, one(sig_der, None, 0x30))
        r, s = integer(sig_der, r_), integer(sig_der, s_)
    except (DerError, ValueError):
        return False
    if not (1 <= r < c.n and 1 <= s < c.n):
        return False
    digest = hashlib.new(hash_name, message).digest()
    e = int.from_bytes(digest, "big")
    excess = 8 * len(digest) - c.n.bit_length()
    if excess > 0:
        e >>= excess
    w = pow(s, -1, c.n)
    R = _ec_add(c, _ec_mul(c, e * w % c.n, (c.gx, c.gy)), _ec_mul(c, r * w % c.n, (qx, qy)))
    return R is not None and R[0] % c.n == r


# ------------------------------------------------------------------------------------------------- the token
@dataclass
class Verified:
    gen_time: str            # YYYYMMDDHHMMSS UTC, from the signed TSTInfo
    imprint: bytes           # the TSTInfo's message imprint
    imprint_hash: str
    signature: str           # e.g. "RSA PKCS#1 v1.5 / sha256"


def _token(data: bytes) -> Node:
    """The ContentInfo of a granted TimeStampResp, or of a bare token."""
    top = one(data, None, 0x30)
    inner = kids(data, top)
    if len(inner) == 2 and inner[0].tag == 0x06:
        return top                                        # a bare TimeStampToken
    if not inner or inner[0].tag != 0x30:
        raise Refused("not a timestamp response or token")
    status = kids(data, inner[0])
    if not status or integer(data, status[0]) not in (0, 1):
        raise Refused("the response was not granted")
    if len(inner) != 2 or inner[1].tag != 0x30:
        raise Refused("a granted response with no token")
    return inner[1]


def verify_token(data: bytes, cert: Certificate, *, report_digest: bytes | None = None) -> Verified:
    """Verify `data` (a TimeStampResp or a bare TimeStampToken) against the pinned `cert`. Raises Refused with the
    failing check; returns what the signature covers when every check passes."""
    try:
        return _verify(data, cert, report_digest)
    except (DerError, IndexError, ValueError) as exc:     # UnicodeDecodeError is a ValueError
        raise Refused(f"malformed token ({exc})") from None


def _verify(data: bytes, cert: Certificate, report_digest: bytes | None) -> Verified:
    ci = kids(data, _token(data))
    if len(ci) != 2 or oid(data, ci[0]) != SIGNED_DATA or ci[1].tag != 0xA0:
        raise Refused("the token is not CMS signedData")
    sd = kids(data, one(data, ci[1], 0x30))
    if len(sd) < 4 or sd[0].tag != 0x02 or sd[1].tag != 0x31 or sd[2].tag != 0x30 or sd[-1].tag != 0x31:
        raise Refused("SignedData fields out of shape")
    if any(n.tag not in (0xA0, 0xA1) for n in sd[3:-1]):
        raise Refused("unexpected field in SignedData")
    if integer(data, sd[0]) != 3:
        raise Refused("SignedData version must be 3 for a TSTInfo (RFC 5652 section 5.1)")
    encap = kids(data, sd[2])
    if len(encap) != 2 or oid(data, encap[0]) != TST_INFO or encap[1].tag != 0xA0:
        raise Refused("encapsulated content is not a TSTInfo")
    tst_der = content(data, one(data, encap[1], 0x04))
    signers = kids(data, sd[-1])
    if len(signers) != 1 or signers[0].tag != 0x30:
        raise Refused("exactly one SignerInfo is required (RFC 3161 section 2.4.2)")
    si = kids(data, signers[0])
    if len(si) not in (6, 7) or si[0].tag != 0x02 or si[2].tag != 0x30 or si[3].tag != 0xA0 or si[4].tag != 0x30 \
            or si[5].tag != 0x04 or (len(si) == 7 and si[6].tag != 0xA1):
        raise Refused("SignerInfo out of shape, or without signed attributes")

    # the signer is the pinned certificate
    sid = si[1]
    if integer(data, si[0]) != {0x30: 1, 0x80: 3}.get(sid.tag):
        raise Refused("SignerInfo version does not match its signer identifier (RFC 5652 section 5.3)")
    if sid.tag == 0x30:
        iss, ser = kids(data, sid)
        if raw(data, iss) != cert.issuer or integer(data, ser) != cert.serial:
            raise Refused("the token names a different signer certificate (issuer and serial)")
    elif sid.tag == 0x80:
        if cert.subject_key_id is None or content(data, sid) != cert.subject_key_id:
            raise Refused("the token names a different signer certificate (key identifier)")
    else:
        raise Refused("unreadable signer identifier")

    digest_name = _hash_alg(data, si[2])
    if not any(n.tag == 0x30 and raw(data, n) == raw(data, si[2]) for n in kids(data, sd[1])):
        raise Refused("SignedData digestAlgorithms does not list the signer's digest algorithm")
    attrs = {}
    for a in kids(data, si[3]):
        parts = kids(data, a)
        if len(parts) != 2 or parts[1].tag != 0x31:
            raise Refused("malformed signed attribute")
        key = oid(data, parts[0])
        if key in attrs:
            raise Refused("a signed attribute appears twice")
        values = kids(data, parts[1])
        if len(values) != 1:
            raise Refused("a signed attribute must hold exactly one value")
        attrs[key] = values[0]
    if ATTR_CONTENT_TYPE not in attrs or oid(data, attrs[ATTR_CONTENT_TYPE]) != TST_INFO:
        raise Refused("the content-type attribute does not name TSTInfo")
    md = attrs.get(ATTR_MESSAGE_DIGEST)
    if md is None or md.tag != 0x04 or content(data, md) != hashlib.new(digest_name, tst_der).digest():
        raise Refused("the message-digest attribute does not match the TSTInfo")

    # the signing-certificate attribute binds the pinned certificate (RFC 2634 section 5.4; RFC 5035)
    if ATTR_SIGNING_CERT_V2 in attrs:
        ids = kids(data, attrs[ATTR_SIGNING_CERT_V2])
        first = kids(data, kids(data, ids[0])[0])
        if first[0].tag == 0x30:
            cert_hash_name, h = _hash_alg(data, first[0]), first[1]
        else:
            cert_hash_name, h = "sha256", first[0]
        if h.tag != 0x04 or content(data, h) != hashlib.new(cert_hash_name, cert.der).digest():
            raise Refused("the signing-certificate-v2 attribute names a different certificate")
    elif ATTR_SIGNING_CERT in attrs:
        ids = kids(data, attrs[ATTR_SIGNING_CERT])
        h = kids(data, kids(data, ids[0])[0])[0]
        if h.tag != 0x04 or content(data, h) != hashlib.sha1(cert.der, usedforsecurity=False).digest():
            raise Refused("the signing-certificate attribute names a different certificate")
    else:
        raise Refused("no signing-certificate attribute (RFC 3161 section 2.4.1 requires one)")

    # the pinned certificate is a TSA certificate
    if len(cert.eku) != 1 or not cert.eku[0][0] or cert.eku[0][1] != [KP_TIME_STAMPING]:
        raise Refused("the pinned certificate's extended key usage is not exactly one critical id-kp-timeStamping")

    # the signature, over the signed attributes as a SET OF
    signed = b"\x31" + data[si[3].start + 1:si[3].end]
    sig_parts = kids(data, si[4])
    sig_oid, sig = oid(data, sig_parts[0]), content(data, si[5])
    kind = cert.key[0]
    if sig_oid == RSA_ENCRYPTION or sig_oid in RSA_WITH:
        if kind != "rsa":
            raise Refused("an RSA signature with a non-RSA certificate")
        if len(sig_parts) > 2 or (len(sig_parts) == 2 and raw(data, sig_parts[1]) != b"\x05\x00"):
            raise Refused("RSA algorithm identifier parameters must be absent or NULL")
        h = RSA_WITH.get(sig_oid, digest_name)
        if h != digest_name:
            raise Refused("the signature algorithm's hash is not the SignerInfo's digest algorithm (RFC 5754)")
        ok, label = rsa_pkcs1_v15_verify(cert.key, h, signed, sig), f"RSA PKCS#1 v1.5 / {h}"
    elif sig_oid == RSA_PSS:
        raise Refused("RSASSA-PSS is not verified by this tool (no outside-made test vector); use openssl ts -verify")
    elif sig_oid in ECDSA_WITH:
        if kind != "ec":
            raise Refused("an ECDSA signature with a non-EC certificate")
        if len(sig_parts) != 1:
            raise Refused("ECDSA algorithm identifier must have no parameters")
        h = ECDSA_WITH[sig_oid]
        if h != digest_name:
            raise Refused("the signature algorithm's hash is not the SignerInfo's digest algorithm (RFC 5753)")
        ok, label = ecdsa_verify(cert.key, h, signed, sig), f"ECDSA {cert.key[1].name} / {h}"
    else:
        raise Refused("signature algorithm not accepted")
    if not ok:
        raise Refused("the signature does not verify under the pinned certificate")

    # the TSTInfo
    tst = kids(tst_der, one(tst_der, None, 0x30))
    if len(tst) < 5 or [n.tag for n in tst[:5]] != [0x02, 0x06, 0x30, 0x02, 0x18]:
        raise Refused("TSTInfo out of shape")
    if integer(tst_der, tst[0]) != 1:
        raise Refused("TSTInfo version must be 1 (RFC 3161 section 2.4.2)")
    gen_time = _time(tst_der, tst[4])
    if not _within_validity(cert, gen_time, content(tst_der, tst[4])):
        raise Refused("genTime is outside the pinned certificate's validity")
    imprint = kids(tst_der, tst[2])
    imprint_hash = _hash_alg(tst_der, imprint[0])
    imprint_value = content(tst_der, imprint[1])
    if report_digest is not None and (imprint_hash != "sha256" or imprint_value != report_digest):
        raise Refused("the token's message imprint is not this report's SHA-256 digest")
    return Verified(gen_time, imprint_value, imprint_hash, label)


def _within_validity(cert: Certificate, whole_seconds: str, generalized: bytes) -> bool:
    """genTime inside [notBefore, notAfter]; a fraction of a second past notAfter's last whole second is outside."""
    past_whole_second = generalized.rstrip(b"Z").partition(b".")[2].strip(b"0") != b""
    if whole_seconds == cert.not_after and past_whole_second:
        return False
    return cert.not_before <= whole_seconds <= cert.not_after


def format_time(t: str) -> str:
    return f"{t[:4]}-{t[4:6]}-{t[6:8]}T{t[8:10]}:{t[10:12]}:{t[12:14]}Z"

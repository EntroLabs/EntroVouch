"""Two properties and their neighbours.

1. pq_triage fails closed: a row is PASS only when the policy allows its class, or when it is neither key
   establishment nor a signature and its status says what it is. Nothing a report holds makes `build` raise.
2. pq_discover gives NOTHING-VULNERABLE-FOUND only when every file in scope was read and every part of it is
   accounted for: a row, or a name in `files_not_read` or `files_not_parsed`.

Every certificate and key here is built from bytes in this file; none is a real key.
"""
from __future__ import annotations

import base64
import datetime as dt
import json
import os
import random
import re
import time
import unicodedata
from pathlib import Path

import pytest

from _speed import SLOW
from entrovouch import pq_discover as D
from entrovouch import pq_triage as T

D0 = dt.date(2026, 12, 8)
TOP, TRANS = T.POLICIES["top-level-2026-12"], T.POLICIES["transitional-ir8547"]
VECTORS = Path(__file__).resolve().parent / "vectors" / "keystores"
PRIV = "PRIV" + "ATE KEY"                                # a PEM label, written in parts


def _write(root, files):
    for rel, body in files.items():
        p = root / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(body if isinstance(body, bytes) else body.encode())
    return root


def _der(tag, body):
    n = len(body)
    if n < 0x80:
        return bytes([tag, n]) + body
    ln = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([tag, 0x80 | len(ln)]) + ln + body


def _oid(dotted):
    parts = [int(x) for x in dotted.split(".")]
    out = bytes([parts[0] * 40 + parts[1]])
    for p in parts[2:]:
        chunk = [p & 0x7F]
        p >>= 7
        while p:
            chunk.append(0x80 | (p & 0x7F))
            p >>= 7
        out += bytes(reversed(chunk))
    return _der(0x06, out)


def _seq(*parts):
    return _der(0x30, b"".join(parts))


RSA_OID, PSS_OID = "1.2.840.113549.1.1.1", "1.2.840.113549.1.1.10"


def _rsa_pub(bits):
    return _seq(_der(0x02, b"\x00" + ((1 << (bits - 1)) | 1).to_bytes(bits // 8, "big")), _der(0x02, b"\x01\x00\x01"))


def _rsa_spki(bits=2048, oid=RSA_OID):
    return _seq(_seq(_oid(oid), _der(0x05, b"")), _der(0x03, b"\x00" + _rsa_pub(bits)))


# the size in bytes of the public key each of these identifiers names (FIPS 203 and 204, RFC 8410)
KEY_BYTES = {"2.16.840.1.101.3.4.4.1": 800, "2.16.840.1.101.3.4.4.2": 1184, "2.16.840.1.101.3.4.4.3": 1568,
             "2.16.840.1.101.3.4.3.17": 1312, "2.16.840.1.101.3.4.3.18": 1952, "2.16.840.1.101.3.4.3.19": 2592,
             "1.3.101.113": 57, "1.3.101.111": 56}
# SLH-DSA (FIPS 205): twelve identifiers from .20, a key of 32, 48 or 64 bytes for 128, 192 or 256 bits
KEY_BYTES.update({f"2.16.840.1.101.3.4.3.{20 + i}": (32, 32, 48, 48, 64, 64)[i % 6] for i in range(12)})


def _bare_spki(oid):
    return _seq(_seq(_oid(oid)), _der(0x03, b"\x00" + bytes(KEY_BYTES.get(oid, 32))))


def _cert(spki, sigalg="1.2.840.113549.1.1.11"):
    name, sa = _seq(), _seq(_oid(sigalg))
    validity = _seq(_der(0x17, b"260101000000Z"), _der(0x17, b"270101000000Z"))
    return _seq(_seq(_der(0xA0, _der(0x02, b"\x02")), _der(0x02, b"\x01"), sa, name, validity, name, spki), sa,
                _der(0x03, b"\x00\x01"))


def _pem(label, der):
    return (f"-----BEGIN {label}-----\n".encode() + base64.encodebytes(der) + f"-----END {label}-----\n".encode())


def _ssh_blob(*fields):
    return base64.b64encode(b"".join(len(f).to_bytes(4, "big") + f for f in fields)).decode()


ED = _ssh_blob(b"ssh-ed25519", bytes(32))
ML_CERT = _cert(_bare_spki("2.16.840.1.101.3.4.3.19"), "2.16.840.1.101.3.4.3.19")      # ML-DSA-87: SAFE


# ================================================================ property 1: pq_triage fails closed

PRIMITIVES = ["RSA", "ECDSA/EC", "ECC P-256", "ECC P-384", "X25519", "Ed25519", "ML-KEM", "ML-DSA", "SLH-DSA",
              "LMS/XMSS (stateful hash-based)", "X25519MLKEM768 (RFC 10024)", "SecP384r1MLKEM1024 (RFC 10024)",
              "private key block (RSA " + PRIV + ")", "AES-256-CBC", "HMAC-SHA-256", "unparsed CERTIFICATE",
              "PEM block PKCS7", "ring (RSA/ECDSA/Ed25519/X25519)", "MD5", "SHA-1", "Diffie-Hellman", "DSA",
              "JCEKS secret key entry", "random-MersenneTwister", "", "???", None, 7, ["RSA"]]
CATEGORIES = ["kem", "signature", "signature/kem", "kem/signature", "hash", "cipher", "key", "symmetric", "library",
              "mac", "rng", "", None, 5, {"a": 1}]
STATUSES = list(T.STATUSES) + ["", "safe", "UNKNOWN", None, 3]
DETAILS = ["", 'token "rsa" key_size=1024', "ML-KEM-1024", "SLH-DSA-SHA2-256s", "P-384", "ES256", "key_size=4096",
           "private key present; contents not read", None, 12]
KEYS = [None, "RSA (RSA-3072)", "EC (P-256)", "ML-DSA-87 (ML-DSA-87)", "SLH-DSA-SHA2-128s (SLH-DSA-SHA2-128s)", "?"]
LINES = [1, 2, 0, -1, "3", None, True, 10 ** 12, 2.5]
MISSING = object()


def _random_row(rng):
    row = {}
    for field, pool in (("primitive", PRIMITIVES), ("category", CATEGORIES), ("quantum", STATUSES),
                        ("detail", DETAILS), ("key", KEYS), ("line", LINES), ("file", ["a.go", "x/b.rs", "", 4])):
        value = rng.choice(pool + [MISSING])
        if value is not MISSING:
            row[field] = value
    if rng.random() < 0.3:
        row["ca"] = rng.choice([True, False, None])
    return row


def _allowed(row, policy, day):
    """Is a PASS for this graded row explained by the policy, by the fail-closed rule?"""
    if T._incomplete(row) or row.get("quantum") == "REVIEW":     # a status of REVIEW: what the row is was not established
        return False
    cls, purpose = row["triage"], T._purpose(row.get("category"))
    until = policy.get("allow_until", {}).get(cls)
    if until:
        return day <= dt.date.fromisoformat(until)
    if purpose is None:
        return row.get("quantum") in ("SAFE", "112-BIT", "WEAK-RNG")
    ok = set()
    for p in (("kem", "signature") if purpose == "either" else (purpose,)):
        ok |= set(policy.get(p, []))
    return cls in ok


@pytest.mark.parametrize("seed", range(3))
def test_no_row_passes_unless_the_policy_or_its_status_allows_it(tmp_path, seed):
    rng = random.Random(seed)
    _write(tmp_path, {"a.go": "k, _ := rsa.GenerateKey(rand.Reader, 4096)\n", "x/b.rs": "use p384;\n"})
    report = {"components": [_random_row(rng) for _ in range(1200)] + ["not a row", 5, None, ["x"]]}
    for policy in (TOP, TRANS):
        for day in (D0, dt.date(2030, 12, 31), dt.date(2031, 1, 1), dt.date(2036, 1, 1)):
            for root in (None, tmp_path):
                rows = T.build([("r.json", report)], root, policy, day)["rows"]     # never raises
                assert len(rows) == len(report["components"])
                for r in rows:
                    if r["policy_verdict"] == "PASS":
                        assert _allowed(r, policy, day), r
                    if r.get("quantum") not in ("SAFE", "112-BIT", "WEAK-RNG") and r["policy_verdict"] == "PASS":
                        assert _allowed(r, policy, day) and T._purpose(r.get("category")) is not None \
                            or r["triage"] in policy.get("allow_until", {}), r
    T.render_markdown(T.build([("r.json", report)], tmp_path, TOP, D0))


def test_rows_whose_contents_were_not_read_are_review_and_their_neighbours_keep_their_verdict(tmp_path):
    files = {n: (VECTORS / n).read_bytes() for n in ("openssl_default.p12", "keytool.jceks")}
    files["k.pem"] = "-----BEGIN RSA " + PRIV + "-----\nAAAA\n-----END RSA " + PRIV + "-----\n"
    files["Cargo.toml"] = '[package]\nname = "x"\nversion = "0.1.0"\n[dependencies]\nring = "0.17"\n'
    files["p.pem"] = _pem("PUBLIC KEY", _rsa_spki(4096))
    rep = D.scan(_write(tmp_path, files))
    rows = T.build([("r.json", rep)], tmp_path, TOP, D0)["rows"]
    got = {(r["file"], r["primitive"]): r["policy_verdict"] for r in rows}
    for key, verdict in got.items():
        if key[1] in ("AES-256-CBC", "JCEKS secret key entry", "JCEKS integrity check (SHA-1)",
                      "private key block (RSA " + PRIV + ")", "ring (RSA/ECDSA/Ed25519/X25519)"):
            assert verdict == "REVIEW", key
    assert got[("openssl_default.p12", "HMAC-SHA-256")] == "PASS"                    # SAFE and read: still PASS
    assert got[("keytool.jceks", "PBEWithMD5AndTripleDES")] == "FAIL"                # BROKEN: still FAIL
    assert got[("p.pem", "RSA")] == "PASS"                                            # RSA-4096: allowed until 2031
    assert "PASS" not in {v for (f, _p), v in got.items() if f == "openssl_default.p12" and _p != "HMAC-SHA-256"}


def test_a_row_missing_a_field_or_with_a_line_that_is_not_a_number_is_review(tmp_path):
    _write(tmp_path, {"a": "ML-KEM-1024\n"})
    good = {"primitive": "ML-KEM", "category": "kem", "quantum": "SAFE", "detail": "ML-KEM-1024", "file": "a",
            "line": 1}
    assert T.build([("r", {"components": [good]})], tmp_path, TOP, D0)["rows"][0]["policy_verdict"] == "PASS"
    # the same row with its cited line not read (no --root) is not PASS
    unread = T.build([("r", {"components": [good]})], None, TOP, D0)["rows"][0]
    assert (unread["hint"], unread["policy_verdict"]) == ("cited line not read", "REVIEW")
    for broken in ({**good, "line": "1"}, {**good, "line": None}, {**good, "line": True},
                   {k: v for k, v in good.items() if k != "category"}, {**good, "quantum": None}, {}):
        row = T.build([("r", {"components": [broken]})], None, TOP, D0)["rows"][0]
        assert row["policy_verdict"] == "REVIEW", broken
    # a status the policy denies is FAIL even on an incomplete row
    row = T.build([("r", {"components": [{"quantum": "BROKEN"}]})], None, TOP, D0)["rows"][0]
    assert row["policy_verdict"] == "FAIL"
    # a row that is no key establishment or signature passes only with a status that says what it is
    for q, want in (("SAFE", "PASS"), ("112-BIT", "PASS"), ("WEAK-RNG", "PASS"), ("REVIEW", "REVIEW"),
                    ("VULNERABLE", "REVIEW"), ("PQ-PENDING", "REVIEW"), ("UNKNOWN", "REVIEW")):
        r = {"primitive": "x", "category": "hash", "quantum": q, "file": "a", "line": 1, "triage": "OTHER"}
        assert T.check_row(r, TOP, D0)[0] == want, q


# ================================================================ property 2: never clean when not all was read

def _artefacts():
    """(name, files) for each kind of thing a scan must account for; the first file is the artefact."""
    rsa_line = "var a=1;" * 700 + "crypto.generateKeyPairSync('rsa',{modulusLength:1024});\n"
    bad_ssh = f"ssh-ed25519 {ED} ok\nssh-unknown-type AAAA bad\n"
    return {
        "too_big": {"big.go": "// x\n" * 500_001},
        "binary": {"bin.go": b"package main\x00\x01"},
        "unknown_pem_label": {"bundle.pem": _pem("PKCS7", b"\x30\x00")},
        "unterminated_pem": {"cut.pem": b"-----BEGIN CERTIFICATE-----\nMIIB\n"},
        "der_as_pem": {"c.pem": _cert(_rsa_spki(2048))},
        "der_as_key": {"c.key": _cert(_rsa_spki(2048))},
        "text_key_file": {"notes.key": "this is not a key\n"},
        "utf16_pem": {"u.pem": b"\xff\xfe" + _pem("CERTIFICATE", _cert(_rsa_spki(2048))).decode().encode("utf-16-le")},
        "long_line_rsa": {"app.min.js": rsa_line},
        "bad_ssh_line": {"authorized_keys": bad_ssh},
        "unterminated_ssh2": {"id.pub": f"ssh-ed25519 {ED} a\n---- BEGIN SSH2 PUBLIC KEY ----\nAAAA\n"},
        "x509v3_ssh": {"known_hosts": "h x509v3-sign-rsa AAAA\n"},
        "bad_package_json": {"package.json": "{"},
        "bad_cargo": {"Cargo.toml": "[[[\n"},
        "private_key": {"k.pem": "-----BEGIN EC " + PRIV + "-----\nAAAA\n-----END EC " + PRIV + "-----\n"},
    }


CLEAN = {"a.go": "package main\n", "b.rs": "fn main() {}\n", "c.ts": "export const x = 1;\n",
         "ok.pem": _pem("CERTIFICATE", ML_CERT), ".ssh/authorized_keys": "# none yet\n",
         "Cargo.toml": '[package]\nname = "x"\nversion = "0.1.0"\n[dependencies]\nml-kem = "0.2"\n'}


def _accounted(rep, rel):
    return (rel in rep["files_not_read"] or rel in {d["file"] for d in rep["files_not_parsed"]}
            or rel in {c["file"] for c in rep["components"]})


def test_a_tree_of_clean_files_that_were_all_read_is_the_clean_verdict(tmp_path):
    rep = D.scan(_write(tmp_path, CLEAN))
    assert (rep["verdict"], rep["files_scanned"], rep["files_not_read"], rep["files_not_parsed"]) == \
        ("NOTHING-VULNERABLE-FOUND", len(CLEAN), [], [])


@pytest.mark.parametrize("seed", range(4))
def test_one_thing_not_accounted_for_keeps_any_tree_from_the_clean_verdict(tmp_path, seed):
    rng = random.Random(seed)
    kinds = _artefacts()
    names = sorted(kinds)
    for i in range(60):
        kind = names[(i + seed) % len(names)] if i < len(names) else rng.choice(names)
        root = tmp_path / f"t{i}"
        clean = {k: v for k, v in CLEAN.items() if rng.random() < 0.7 or k == "a.go"}
        sub = rng.choice(["", "src/", "deep/er/"])
        art = {sub + k: v for k, v in kinds[kind].items()}
        if kind in ("bad_cargo", "bad_package_json"):
            clean.pop("Cargo.toml", None)
        rep = D.scan(_write(root, {**clean, **art}))
        assert rep["verdict"] != "NOTHING-VULNERABLE-FOUND", (kind, rep)
        assert _accounted(rep, next(iter(art))), (kind, rep)
    # the same artefacts, one each, are named in the report where it says what was not read
    for kind, files in kinds.items():
        rep = D.scan(_write(tmp_path / f"one_{kind}", files))
        assert rep["verdict"] != "NOTHING-VULNERABLE-FOUND", kind


def test_every_pem_block_is_a_row_and_no_block_is_dropped(tmp_path):
    trusted = _cert(_rsa_spki(2048)) + _seq(_seq(_oid("1.3.6.1.5.5.7.3.1")))     # OpenSSL's trust data after it
    csr = _seq(_seq(_der(0x02, b"\x00"), _seq(), _rsa_spki(1024), _der(0xA0, b"")),
               _seq(_oid("1.2.840.113549.1.1.11")), _der(0x03, b"\x00\x01"))
    pkcs1 = _rsa_pub(2048)
    data = b"".join([_pem("TRUSTED CERTIFICATE", trusted), _pem("X509 CERTIFICATE", _cert(_rsa_spki(3072))),
                     _pem("RSA PUBLIC KEY", pkcs1), _pem("CERTIFICATE REQUEST", csr),
                     _pem("NEW CERTIFICATE REQUEST", csr), _pem("X509 CRL", b"\x30\x00"), _pem("CMS", b"\x30\x00"),
                     _pem("X9.42 DH PARAMETERS", b"\x30\x00"), _pem("CERTIFICATE", b"\x01\x02")])
    rep = D.scan(_write(tmp_path, {"all.pem": data}))
    got = [(c["line"], c["primitive"], c.get("key")) for c in rep["components"]]
    keys = {k for _l, _p, k in got if k}
    assert {"RSA (RSA-2048)", "RSA (RSA-3072)", "RSA (RSA-1024)"} <= keys
    prims = {p for _l, p, _k in got}
    assert {"PEM block X509 CRL", "PEM block CMS", "PEM block X9.42 DH PARAMETERS", "unparsed CERTIFICATE"} <= prims
    assert [d["file"] for d in rep["files_not_parsed"]] == ["all.pem"]
    # one BEGIN line per block, each with its own row
    begins = data.count(b"-----BEGIN ")
    assert len({ln for ln, _p, _k in got}) == begins
    # a BEGIN line with no END line in source is text, not a block
    rep = D.scan(_write(tmp_path / "src", {"p.go": 'if strings.HasPrefix(l, "-----BEGIN CERTIFICATE-----") {}\n'}))
    assert rep["verdict"] == "NOTHING-VULNERABLE-FOUND" and rep["components"] == []


_OLD_PEM = re.compile(rb"-----BEGIN ([A-Z0-9 ]+)-----\s*(.*?)-----END \1-----", re.S)


def test_the_pem_scan_is_linear_and_reads_ordinary_files_as_the_regular_expression_did():
    data = b"-----BEGIN CERTIFICATE-----\n" * 16_000
    t = time.process_time()
    D._pem_blocks(data)
    D._keyfile(data, "x.pem")
    assert time.process_time() - t < 2.0 * SLOW
    fixtures = [_pem("CERTIFICATE", _cert(_rsa_spki(2048))) * 3,
                b"junk\r\n" + _pem("PUBLIC KEY", _rsa_spki(4096)).replace(b"\n", b"\r\n") + b"tail\n",
                b"x = '''\n" + _pem("CERTIFICATE", ML_CERT) + b"'''\n" + _pem("PUBLIC KEY", _rsa_spki(3072))]
    for data in fixtures:
        old = [(m.group(1).decode(), b"".join(m.group(2).split()), m.start()) for m in _OLD_PEM.finditer(data)]
        new = [(label, b"".join(body.split()), start) for label, body, start, _end in D._pem_blocks(data)]
        assert new == old


# ================================================================ the rest, each with its true neighbour

def test_an_rsa_size_is_the_smallest_on_its_line(tmp_path):
    root = _write(tmp_path, {"a.c": "int bits = 4096; RSA_generate_key_ex(rsa, 1024, e, NULL);\n",
                             "b.go": "k, _ := rsa.GenerateKey(rand.Reader, 1024) // keysize: 4096 for the CA\n",
                             "c.go": "k, _ := rsa.GenerateKey(rand.Reader, 4096) // keysize: 4096\n",
                             "d.c": "EVP_PKEY_CTX_set_rsa_keygen_bits(ctx, 2048);\n"})
    rep = D.scan(root)
    det = {c["file"]: c["detail"] for c in rep["components"] if c["primitive"] == "RSA"}
    assert det["a.c"].endswith("key_size=1024") and det["b.go"].endswith("key_size=1024")
    assert det["c.go"].endswith("key_size=4096") and det["d.c"].endswith("key_size=2048")
    rows = {r["file"]: r["triage"] for r in T.build([("r", rep)], root, TOP, D0)["rows"] if r["primitive"] == "RSA"}
    assert rows == {"a.c": "RSA-LT-3072", "b.go": "RSA-LT-3072", "c.go": "RSA-SIZE-STATED", "d.c": "RSA-LT-3072"}
    # triage takes the smallest of a report's key_size and the line's call literal; a parsed key keeps its own
    c = {"primitive": "RSA", "detail": 'token "rsa" key_size=4096', "quantum": "VULNERABLE", "category": "signature"}
    assert T.classify(c, "", "rsa.GenerateKey(rand.Reader, 1024)") == "RSA-LT-3072"
    assert T.classify({**c, "key": "RSA (RSA-4096)"}, "", "rsa.GenerateKey(rand.Reader, 1024)") == \
        "CLASSICAL-ROOT-SIZE"


def test_triage_reads_the_file_discover_read_under_a_decomposed_name(tmp_path):
    nfd = unicodedata.normalize("NFD", "café.go")
    root = _write(tmp_path, {nfd: "package main\nk, _ := rsa.GenerateKey(rand.Reader, 1024)\n"})
    rep = D.scan(root)
    assert [c["file"] for c in rep["components"]] == ["café.go"]
    row = T.build([("r", rep)], root, TOP, D0)["rows"][0]
    assert (row["triage"], row["policy_verdict"], row.get("hint")) == ("RSA-LT-3072", "FAIL", None)


@pytest.mark.skipif(os.name != "nt", reason="a name ending in a dot is a Windows path case")
def test_triage_reads_a_folder_whose_name_ends_in_a_dot_not_its_namesake(tmp_path):
    long = "\\\\?\\" + str(tmp_path)
    os.makedirs(long + "\\pkg.")
    os.makedirs(long + "\\pkg")
    with open(long + "\\pkg.\\k.go", "w") as fh:
        fh.write("// one\nk, _ := rsa.GenerateKey(rand.Reader, 1024)\n")
    with open(long + "\\pkg\\k.go", "w") as fh:
        fh.write("// one\nk, _ := rsa.GenerateKey(rand.Reader, 4096)\n")
    rep = D.scan(tmp_path)
    rows = {r["file"]: (r["triage"], r.get("hint")) for r in T.build([("r", rep)], tmp_path, TOP, D0)["rows"]}
    assert rows == {"pkg./k.go": ("RSA-LT-3072", None), "pkg/k.go": ("RSA-SIZE-STATED", None)}


def test_a_cited_line_that_cannot_be_read_is_named_and_the_row_is_graded_from_itself(tmp_path):
    _write(tmp_path, {"here.go": "x\n"})
    report = {"components": [
        {"file": "gone.go", "line": 2, "primitive": "RSA", "category": "signature/kem", "quantum": "VULNERABLE",
         "detail": 'go: token "rsa"'},
        {"file": "here.go", "line": 9, "primitive": "RSA", "category": "signature/kem", "quantum": "VULNERABLE",
         "detail": 'go: token "rsa"'},
        {"file": "here.go", "line": 1, "primitive": "ECC P-384", "category": "signature/kem",
         "quantum": "VULNERABLE", "detail": 'go: token "P384"'}]}
    rows = {(r["file"], r["line"]): r for r in T.build([("r", report)], tmp_path, TOP, D0)["rows"]}
    for k in (("gone.go", 2), ("here.go", 9)):
        assert (rows[k]["hint"], rows[k]["triage"], rows[k]["policy_verdict"]) == \
            ("cited line not read", "RSA-SIZE-UNKNOWN", "REVIEW")
    assert "hint" not in rows[("here.go", 1)] and rows[("here.go", 1)]["policy_verdict"] == "PASS"


SLH = {20: "SHA2-128s", 21: "SHA2-128f", 22: "SHA2-192s", 23: "SHA2-192f", 24: "SHA2-256s", 25: "SHA2-256f",
       26: "SHAKE-128s", 27: "SHAKE-128f", 28: "SHAKE-192s", 29: "SHAKE-192f", 30: "SHAKE-256s", 31: "SHAKE-256f"}


def test_an_slh_dsa_key_carries_its_parameter_set_and_an_unstated_level_is_review(tmp_path):
    files = {f"s{i}.der": _cert(_bare_spki(f"2.16.840.1.101.3.4.3.{i}"), f"2.16.840.1.101.3.4.3.{i}") for i in SLH}
    rep = D.scan(_write(tmp_path, files))
    keys = {c["file"]: c["key"] for c in rep["components"] if c["detail"].startswith("certificate key")}
    assert keys == {f"s{i}.der": f"SLH-DSA-{v} (SLH-DSA-{v})" for i, v in SLH.items()}
    late = dt.date(2031, 6, 1)
    got = {r["file"]: (r["triage"], r["policy_verdict"]) for r in T.build([("r", rep)], tmp_path, TOP, late)["rows"]}
    for i, v in SLH.items():
        assert got[f"s{i}.der"] == (("PQ-TOP", "PASS") if "256" in v else ("PQ-BELOW-TOP", "FAIL")), v
    sig = {"quantum": "SAFE", "category": "signature"}
    assert T.classify({"primitive": "SLH-DSA", "detail": 'token "slh_dsa"', **sig}, "", "slh_dsa_sha256_128f") == \
        "PQ-BELOW-TOP"
    assert T.classify({"primitive": "SLH-DSA", "detail": "", **sig}, "", "use slh_dsa::Shake256s;") == "PQ-TOP"
    unstated = {"primitive": "SLH-DSA", "detail": 'token "SLH-DSA"', **sig}
    assert T.classify(unstated, "", "SLH-DSA") == "PQ-LEVEL-UNSTATED"
    assert T.check_row({**unstated, "triage": "PQ-LEVEL-UNSTATED"}, TOP, D0)[0] == "REVIEW"
    assert T.classify({"primitive": "LMS/XMSS (stateful hash-based)", "detail": "", **sig}, "", "lms") == \
        "HASH-BASED-SIG"


def test_cargo_dependencies_are_read_in_every_form(tmp_path):
    toml = ('[package]\nname = "x"\nversion = "0.1.0"\n'
            '[dependencies.rsa]\nversion = "0.9"\n'
            '[dependencies]\np256.workspace = true\nmine = { package = "ed25519-dalek", version = "2" }\n'
            '[workspace.dependencies]\nk256 = "0.13"\n'
            '[target.\'cfg(unix)\'.build-dependencies]\nx25519-dalek = "2"\n'
            '[dev-dependencies]\nserde = "1"\n')
    rep = D.scan(_write(tmp_path, {"Cargo.toml": toml}))
    got = sorted((c["line"], c["primitive"], c["detail"]) for c in rep["components"])
    assert got == [(4, "RSA", "Cargo dependency rsa"), (7, "ECC P-256", "Cargo dependency p256"),
                   (8, "Ed25519", "Cargo dependency mine (package ed25519-dalek)"),
                   (10, "secp256k1", "Cargo dependency k256"), (12, "X25519", "Cargo dependency x25519-dalek")]


API_LINES = [
    ("a.c", "ECDSA_SIG *s = ECDSA_do_sign(dg, 32, key);", "ECDSA/EC"),
    ("a.c", "ok = ECDSA_verify(0, dg, 32, sig, n, key);", "ECDSA/EC"),
    ("a.c", "c = EVP_PKEY_CTX_new_id(EVP_PKEY_EC, NULL);", "ECDSA/EC"),
    ("a.c", "c = EVP_PKEY_CTX_new_id(EVP_PKEY_DH, NULL);", "Diffie-Hellman"),
    ("a.c", "c = EVP_PKEY_CTX_new_id(EVP_PKEY_DHX, NULL);", "Diffie-Hellman"),
    ("a.c", "c = EVP_PKEY_CTX_new_id(EVP_PKEY_X448, NULL);", "X448"),
    ("a.c", "c = EVP_PKEY_CTX_new_id(EVP_PKEY_DSA, NULL);", "DSA"),
    ("a.c", "DSA *d = DSA_new();", "DSA"),
    ("a.c", "DH *dh = DH_new();", "Diffie-Hellman"),
    ("A.java", 'KeyPairGenerator.getInstance("EdDSA");', "EdDSA"),
    ("A.java", 'KeyAgreement.getInstance("XDH");', "XDH"),
    ("A.java", 'KeyPairGenerator.getInstance("DH");', "Diffie-Hellman"),
    ("A.java", 'KeyFactory.getInstance("EC");', "ECDSA/EC"),
    ("A.java", 'Signature.getInstance("SHA256withECDSA");', "ECDSA/EC"),
    ("A.java", "ECPublicKey pub = (ECPublicKey) k;", "ECDSA/EC"),
    ("A.java", "RSAPrivateCrtKey priv = (RSAPrivateCrtKey) k;", "RSA"),
    ("a.ts", "crypto.generateKeyPairSync('ec', { namedCurve: curveName });", "ECDSA/EC"),
    ("a.ts", "crypto.generateKeyPair('dh', { prime }, cb);", "Diffie-Hellman"),
    ("a.ts", "const e = crypto.createECDH(curve);", "ECDH"),
    ("a.go", "priv, _ := ecdsa.GenerateKey(c, rand.Reader)", "ECDSA/EC"),
    ("a.go", "alg := x509.ECDSAWithSHA256", "ECDSA/EC"),
    ("a.go", "alg := x509.PureEd25519", "Ed25519"),
    ("a.go", "s := tls.PSSWithSHA256", "RSA"),
    ("a.rs", "let alg = &ring::signature::ECDSA_P256_SHA256_ASN1_SIGNING;", "ECDSA/EC"),
    ("a.rs", "let alg = &ring::signature::RSA_PKCS1_SHA256;", "RSA"),
    ("a.rs", "let k = openssl::ec::EcKey::generate(&g)?;", "ECDSA/EC"),
]


@pytest.mark.parametrize("rel,line,want", API_LINES)
def test_common_api_names_are_rows(tmp_path, rel, line, want):
    rep = D.scan(_write(tmp_path, {rel: line + "\n"}))
    assert want in {c["primitive"] for c in rep["components"]}, rep["components"]


@pytest.mark.parametrize("line,not_want", [("use fips204::ml_dsa_65;", "DSA"), ("let dh_out = x25519(a, b);",
                                                                                "Diffie-Hellman"),
                                           ("ECDiffieHellman e = ECDiffieHellman.Create();", "Diffie-Hellman"),
                                           ("use slh_dsa::Sha2_128s;", "DSA")])
def test_neighbouring_names_are_not_read_as_another_family(tmp_path, line, not_want):
    rep = D.scan(_write(tmp_path, {"a.rs": line + "\n"}))
    assert not_want not in {c["primitive"] for c in rep["components"]}


def test_rsa_keys_under_any_rsa_identifier_are_sized_and_signature_algorithms_are_named(tmp_path):
    files = {"pss.der": _cert(_rsa_spki(2048, PSS_OID), PSS_OID),
             "sha1ec.der": _cert(_rsa_spki(3072), "1.2.840.10045.4.1"),
             "md2.der": _cert(_rsa_spki(3072), "1.2.840.113549.1.1.2"),
             "dsa1.der": _cert(_rsa_spki(3072), "1.2.840.10040.4.3"),
             "s224.der": _cert(_rsa_spki(3072), "1.2.840.113549.1.1.14"),
             "odd.der": _cert(_rsa_spki(3072), "1.2.3.4.5")}
    rep = D.scan(_write(tmp_path, files))
    sig = {c["file"]: (c["primitive"], c["quantum"]) for c in rep["components"] if "signature" in c["detail"]}
    assert sig == {"pss.der": ("RSASSA-PSS", "VULNERABLE"), "sha1ec.der": ("ecdsa-with-SHA1", "BROKEN"),
                   "md2.der": ("md2WithRSA", "BROKEN"), "dsa1.der": ("dsa-with-sha1", "BROKEN"),
                   "s224.der": ("sha224WithRSA", "VULNERABLE"),
                   "odd.der": ("signature algorithm 1.2.3.4.5", "REVIEW")}
    pss = [c for c in rep["components"] if c["file"] == "pss.der" and c["detail"].startswith("certificate key")][0]
    assert (pss["primitive"], pss["quantum"], pss["key"]) == ("RSA", "VULNERABLE", "RSA (RSA-2048, RSASSA-PSS)")
    rows = {r["file"]: r["triage"] for r in T.build([("r", rep)], tmp_path, TOP, D0)["rows"]
            if r.get("ca") is not None or r["detail"].startswith("certificate key")}
    assert rows["pss.der"] == "RSA-LT-3072"


@pytest.mark.parametrize("line,want", [("alg: 'ES256'", "CURVE-256"), ("Algorithm::ES256K", "CURVE-256"),
                                       ("alg: 'ES384'", "CLASSICAL-ROOT-SIZE"), ("alg: 'ES512'", "CLASSICAL-ROOT-SIZE"),
                                       ("ES384 or ES256", "CURVE-256"), ("ecdsa P-384", "CLASSICAL-ROOT-SIZE")])
def test_a_jws_name_fixes_the_curve_of_an_elliptic_curve_row(line, want):
    c = {"primitive": "ECDSA/EC", "detail": 'token "x"', "quantum": "VULNERABLE", "category": "signature"}
    assert T.classify(c, "", line) == want


def test_brainpool_names_are_brainpool_and_never_p256(tmp_path):
    c = {"primitive": "ECDSA/EC", "detail": 'token "ECDSA"', "quantum": "VULNERABLE", "category": "signature"}
    assert T.classify(c, "", "ECDSA brainpool_p256r1") == "CURVE-256"
    assert T.classify(c, "", "ECDSA brainpool384r1") == "CURVE-OTHER"
    assert T.classify(c, "", "ECDSA brainpool_p512r1") == "CURVE-OTHER"
    assert T.classify(c, "", "ECDSA brainpool_p384r1") == "CURVE-OTHER"            # not P-384
    key = {"primitive": "ECDSA/EC", "key": "EC (brainpool_p256r1)", "quantum": "VULNERABLE",
           "category": "signature/kem", "ca": True}
    assert T.classify(key) == "CURVE-256"                                             # never CURVE-256-CA
    assert T.classify({**key, "key": "EC (P-256)"}) == "CURVE-256-CA"


def test_archive_folders_are_skipped_by_name_and_archiver_is_read(tmp_path):
    files = {f"{d}/k.go": 'import "crypto/rsa"\n' for d in ("archive", "Archives", "archived", "_archive",
                                                             "archive_2024", "archive-old", "archive.bak",
                                                             "archive 2", "archive7", "archiver", "archivebox")}
    rep = D.scan(_write(tmp_path, files))
    assert rep["not_scanned"] == ["Archives", "_archive", "archive", "archive 2", "archive-old", "archive.bak",
                                  "archive7", "archive_2024", "archived"]
    assert sorted({c["file"] for c in rep["components"]}) == ["archivebox/k.go", "archiver/k.go"]


@pytest.mark.parametrize("policy,message", [
    ({"allow_until": ["CURVE-256"]}, "allow_until must be an object"),
    ({"allow_until": {"CURVE-256": 20301231}}, "allow_until.CURVE-256 must be a date written YYYY-MM-DD"),
    ({"allow_until": {"CURVE-256": "20301231"}}, "allow_until.CURVE-256 must be a date written YYYY-MM-DD"),
    ({"allow_until": {"CURVE-256": "2030-02-30"}}, "allow_until.CURVE-256 is not a date"),
    ({"deny_quantum": ["broken"]}, "deny_quantum names statuses no report carries"),
    ({"deny": "CURVE-256"}, "deny must be a list of strings"),
    ({"kem": [1]}, "kem must be a list of strings"),
    ({"name": 3}, "name must be a string")])
def test_a_policy_file_of_the_wrong_shape_is_refused_by_name(tmp_path, capsys, policy, message):
    rep = tmp_path / "r.json"
    rep.write_text(json.dumps({"components": []}), encoding="utf-8")
    pol = tmp_path / "p.json"
    pol.write_text(json.dumps(policy), encoding="utf-8")
    assert T.main([str(rep), "--policy", str(pol), "--date", "2026-12-08"]) == 2
    err = capsys.readouterr().err
    assert message in err and "did not complete" not in err
    good = tmp_path / "g.json"
    good.write_text(json.dumps({"deny_quantum": ["BROKEN", "WEAK-RNG"], "allow_until": {"CURVE-256": "2030-12-31"}}),
                    encoding="utf-8")
    assert T.main([str(rep), "--policy", str(good), "--date", "2026-12-08"]) == 0
    assert T.main([str(rep), "--date", "20261208"]) == 2


def test_the_target_of_a_scan_of_the_current_folder_is_its_name(tmp_path, monkeypatch):
    _write(tmp_path, {"a.go": "package main\n"})
    monkeypatch.chdir(tmp_path)
    assert D.scan(Path(".")) ["target"] == tmp_path.name
    assert D.scan(tmp_path)["target"] == tmp_path.name

"""pq_discover and pq_triage: a classical group beside a hybrid has its own row; OpenSSH and RFC 4716 key files are
read or listed as not parsed; an RSA size is the modulus's bit length; a row parsed from a key is classed by that key
alone; curve names are matched as whole names; round-3 names are their own rows; the walk enters every folder it can
and records the ones it cannot; a named pipe is never opened.

Every certificate, key and keystore here is built from bytes in this file; none is a real key.
"""
from __future__ import annotations

import base64
import datetime as dt
import os
import sys

import pytest

from entrovouch import pq_discover as D
from entrovouch import pq_triage as T
from test_pq_rows_links_keystores_and_keys import (D0, ED, EC, RSA2048, TOP, TRANS, _der, _oid, _rsa_blob, _seq,
                                                   _ssh_blob, _write, comp)


def _graded(root, policy=TOP, day=D0):
    rep = D.scan(root)
    return rep, T.build([("r.json", rep)], root, policy, day)["rows"]


def _by(rows, *keys):
    return {tuple(r[k] for k in keys): (r["triage"], r.get("policy_verdict")) for r in rows}


# ---------------------------------------------------------------- a bare classical group beside a hybrid

def test_a_bare_classical_group_beside_a_hybrid_has_its_own_row(tmp_path):
    root = _write(tmp_path, {
        "a.c": 'SSL_CTX_set1_groups_list(ctx, "X25519MLKEM768:X25519");\n',
        "nginx.conf": "ssl_ecdh_curve X25519MLKEM768:X25519:prime256v1;\n",
        "sshd_config": "KexAlgorithms mlkem768x25519-sha256,curve25519-sha256\n"})
    rep, rows = _graded(root)
    got = _by(rows, "file", "primitive")
    assert got[("a.c", "X25519MLKEM768 (RFC 10024)")] == ("HYBRID-RFC10024", "PASS")
    assert got[("a.c", "X25519")] == ("CURVE-256", "FAIL")              # the classical fallback is its own row
    assert got[("nginx.conf", "X25519")][0] == got[("nginx.conf", "ECC P-256")][0] == "CURVE-256"
    assert got[("nginx.conf", "X25519MLKEM768 (RFC 10024)")][0] == "HYBRID-RFC10024"
    assert got[("sshd_config", "X25519")][0] == "CURVE-256"
    assert got[("sshd_config", "mlkem768x25519 (OpenSSH hybrid)")][0] == "PQ-BELOW-TOP"
    assert ("nginx.conf", "ECDH") not in got                            # the directive's name is not a use
    assert rep["verdict"] == "MIGRATION-NEEDED"


def test_a_half_written_only_inside_a_hybrid_name_has_no_row_of_its_own(tmp_path):
    root = _write(tmp_path, {"d.c": 'SSL_CTX_set1_groups_list(ctx, "X25519MLKEM768");\n',
                             "e.c": 'SSL_CTX_set1_groups_list(ctx, "SecP384r1MLKEM1024:SecP256r1MLKEM768");\n',
                             "sshd_config": "KexAlgorithms mlkem768x25519-sha256\n"})
    rep = D.scan(root)
    assert not [c for c in rep["components"] if c["quantum"] == "VULNERABLE"]
    assert rep["verdict"] != "MIGRATION-NEEDED"
    assert {c["primitive"] for c in rep["components"]} >= {"X25519MLKEM768 (RFC 10024)",
                                                           "SecP384r1MLKEM1024 (RFC 10024)",
                                                           "SecP256r1MLKEM768 (RFC 10024)",
                                                           "mlkem768x25519 (OpenSSH hybrid)"}


def test_the_nginx_ecdh_directive_is_not_a_use_and_the_groups_it_names_are(tmp_path):
    root = _write(tmp_path, {"pq/nginx.conf": "ssl_ecdh_curve X25519MLKEM768;\n",
                             "p256/nginx.conf": "ssl_ecdh_curve prime256v1;\n",
                             "a.c": "SSL_CTX_set_ecdh_auto(ctx, 1);\n"})
    comps = D.scan(root)["components"]
    assert not [c for c in comps if c["file"] == "pq/nginx.conf" and c["quantum"] == "VULNERABLE"]
    assert {c["primitive"] for c in comps if c["file"] == "p256/nginx.conf"} == {"ECC P-256"}
    assert ("a.c", "ECDH") in {(c["file"], c["primitive"]) for c in comps}  # an OpenSSL ECDH call still is one


# ---------------------------------------------------------------- OpenSSH and RFC 4716 key files

def _ssh2(b64: str) -> str:
    """An RFC 4716 public key file, with a header continued over two lines."""
    body = "\n".join(b64[i:i + 70] for i in range(0, len(b64), 70))
    return ("---- BEGIN SSH2 PUBLIC KEY ----\nComment: \"a long comment that goes on \\\nand ends here\"\n"
            "x-tag: value\n" + body + "\n---- END SSH2 PUBLIC KEY ----\n")


def test_rfc_4716_and_utf_16_key_files_are_read(tmp_path):
    line = f"ssh-rsa {RSA2048} admin@host\r\n"
    root = _write(tmp_path, {
        "ssh2_rsa.pub": _ssh2(RSA2048),
        "ssh2_ed.pub": _ssh2(ED),
        "utf16.pub": b"\xff\xfe" + line.encode("utf-16-le"),
        "home/.ssh/authorized_keys": b"\xff\xfe" + line.encode("utf-16-le"),
        "ProgramData/ssh/administrators_authorized_keys": f"ssh-ed25519 {ED} admin\n"})
    rep, rows = _graded(root)
    got = {(r["file"], r["line"]): (r["detail"], r["triage"]) for r in rows}
    assert got[("ssh2_rsa.pub", 1)] == ("SSH2 public key (RFC 4716): ssh-rsa (RSA-2048)", "RSA-LT-3072")
    assert got[("ssh2_ed.pub", 1)] == ("SSH2 public key (RFC 4716): ssh-ed25519 (Ed25519)", "CURVE-256")
    assert got[("utf16.pub", 1)][1] == got[("home/.ssh/authorized_keys", 1)][1] == "RSA-LT-3072"
    assert got[("ProgramData/ssh/administrators_authorized_keys", 1)][1] == "CURVE-256"
    assert rep["files_not_parsed"] == [] and rep["files_scanned"] == 5


def test_a_key_file_with_text_and_no_key_is_listed_not_parsed_and_an_empty_one_is_clean(tmp_path):
    damaged = _write(tmp_path / "damaged", {
        "id.pub": "this is not a key\n",
        "ssh2.pub": "---- BEGIN SSH2 PUBLIC KEY ----\n!!!!\n---- END SSH2 PUBLIC KEY ----\n",
        "lib.rs": "pub fn f() {}\n"})
    rep = D.scan(damaged)
    assert [d["file"] for d in rep["files_not_parsed"]] == ["id.pub", "ssh2.pub"]
    assert rep["verdict"] == "REVIEW-NEEDED"                             # never the clean verdict
    empty = _write(tmp_path / "empty", {".ssh/authorized_keys": "# no keys yet\n\n", ".ssh/known_hosts": ""})
    rep = D.scan(empty)
    assert (rep["verdict"], rep["files_scanned"], rep["files_not_parsed"]) == ("NOTHING-VULNERABLE-FOUND", 2, [])
    for nothing in (b"", b" ", b"\r\n\t", b"\xff\xfe", b"\xfe\xff"):
        for name in ("k.der", "k.crt", "k.cer", "k.pem", "k.key", "k.pub"):
            (empty / name).write_bytes(nothing)
            rep = D.scan(empty)
            assert (rep["verdict"], rep["files_not_parsed"]) == ("NOTHING-VULNERABLE-FOUND", []), (name, nothing)
    for something in (b" \x00", b"0", b"\xff\xfe0\x00"):
        for name in ("k.der", "k.crt", "k.cer", "k.pem", "k.key", "k.pub"):
            alone = _write(tmp_path / f"something_{something.hex()}_{name}", {name: something, "lib.rs": "\n"})
            rep = D.scan(alone)
            assert rep["verdict"] != "NOTHING-VULNERABLE-FOUND", (name, something)
    binary = _write(tmp_path / "binary", {"doc.pub": b"\xd0\xcf\x11\xe0\x00\x00 not a key", "lib.rs": "\n"})
    rep = D.scan(binary)
    assert rep["files_not_read"] == ["doc.pub"] and rep["files_not_parsed"] == []


def test_a_quoted_option_or_a_blob_of_another_type_does_not_name_the_key(tmp_path):
    dss = _ssh_blob(b"ssh-dss", b"\x01" * 129, b"\x02" * 21, b"\x03" * 128, b"\x04" * 128)
    root = _write(tmp_path, {".ssh/authorized_keys": "\n".join([
        f'command="echo \\"ssh-rsa\\" denied",no-pty ssh-ed25519 {ED} a',
        f'command="/usr/bin/x --type ssh-ed25519" ssh-rsa {RSA2048} b',
        f"ssh-dss {ED} c",
        f"ssh-dss {dss} d"]) + "\n"})
    rep = D.scan(root)
    got = {c["line"]: c["detail"] for c in rep["components"]}
    assert got[1] == "OpenSSH public key: ssh-ed25519 (Ed25519)"
    assert got[2] == "OpenSSH public key: ssh-rsa (RSA-2048)"
    # an Ed25519 blob after `ssh-dss` is no key of either type: the line is named as one not read
    assert got[3] == "1 line(s) with text and no key this tool reads (line 3)"
    assert [d["file"] for d in rep["files_not_parsed"]] == [".ssh/authorized_keys"]
    assert got[4] == "OpenSSH public key: ssh-dss (DSA)"


# ---------------------------------------------------------------- an RSA size is the modulus's bit length

def test_an_rsa_size_is_the_bit_length_of_the_modulus(tmp_path):
    m3065 = b"\x01" + b"\xc5" * 383                                    # 384 bytes, 3065 bits
    m3072 = b"\x00" + b"\xc5" * 384                                    # 3072 bits
    root = _write(tmp_path, {"a.pub": f"ssh-rsa {_rsa_blob(m3065)} a\n", "b.pub": f"ssh-rsa {_rsa_blob(m3072)} b\n",
                             "c3065.der": _cert(_rsa_spki(m3065), "c"), "c3072.der": _cert(_rsa_spki(m3072), "c")})
    rep, rows = _graded(root)
    got = {r["file"]: (r["key"], r["triage"], r["policy_verdict"]) for r in rows if r["primitive"] == "RSA"}
    assert got["a.pub"] == ("ssh-rsa (RSA-3065)", "RSA-LT-3072", "FAIL")
    assert got["c3065.der"] == ("RSA (RSA-3065)", "RSA-LT-3072", "FAIL")
    assert got["b.pub"] == ("ssh-rsa (RSA-3072)", "CLASSICAL-ROOT-SIZE", "PASS")
    assert got["c3072.der"] == ("RSA (RSA-3072)", "CLASSICAL-ROOT-SIZE", "PASS")


# ---------------------------------------------------------------- a row parsed from a key is classed by that key

P256, P384, K1 = "1.2.840.10045.3.1.7", "1.3.132.0.34", "1.3.132.0.10"
BP256, BP384 = "1.3.36.3.3.2.8.1.1.7", "1.3.36.3.3.2.8.1.1.11"
BC_CA = _seq(_oid("2.5.29.19"), _der(0x01, b"\xff"), _der(0x04, _seq(_der(0x01, b"\xff"))))


def _name(cn: str) -> bytes:
    return _seq(_der(0x31, _seq(_oid("2.5.4.3"), _der(0x13, cn.encode()))))


def _ec_spki(curve: str) -> bytes:
    point = b"\x04" + bytes(range(1, 97 if curve in (P384, BP384) else 65))
    return _seq(_seq(_oid("1.2.840.10045.2.1"), _oid(curve)), _der(0x03, b"\x00" + point))


def _rsa_spki(modulus: bytes) -> bytes:
    key = _seq(_der(0x02, modulus), _der(0x02, b"\x01\x00\x01"))
    return _seq(_seq(_oid("1.2.840.113549.1.1.1"), _der(0x05, b"")), _der(0x03, b"\x00" + key))


def _cert(spki: bytes, cn: str, exts: list | None = None) -> bytes:
    validity = _seq(_der(0x17, b"260101000000Z"), _der(0x17, b"270101000000Z"))
    sigalg = _seq(_oid("1.2.840.10045.4.3.2"))
    fields = [_der(0xA0, _der(0x02, b"\x02")), _der(0x02, b"\x01"), sigalg, _name(cn), validity, _name(cn), spki]
    if exts is not None:
        fields.append(_der(0xA3, _seq(*exts)))
    return _seq(_seq(*fields), sigalg, _der(0x03, b"\x00\x01"))


def _pem(der: bytes) -> bytes:
    return b"-----BEGIN CERTIFICATE-----\n" + base64.encodebytes(der) + b"-----END CERTIFICATE-----\n"


def _jks(entries: list[tuple[bytes, bytes]]) -> bytes:
    """A JKS keystore of trusted-certificate entries (alias, certificate)."""
    out = b"\xfe\xed\xfe\xed" + (2).to_bytes(4, "big") + len(entries).to_bytes(4, "big")
    for alias, cert in entries:
        out += (2).to_bytes(4, "big") + len(alias).to_bytes(2, "big") + alias + b"\x00" * 8
        out += (5).to_bytes(2, "big") + b"X.509" + len(cert).to_bytes(4, "big") + cert
    return out


def test_an_rsa_key_is_not_resized_by_the_comment_of_the_next_key(tmp_path):
    rsa4096 = _rsa_blob(b"\x00" + b"\xc5" * 512)
    root = _write(tmp_path, {".ssh/authorized_keys": f"ssh-rsa {rsa4096} ops\nssh-rsa {RSA2048} legacy-rsa-2048\n"})
    _rep, rows = _graded(root)
    got = {r["line"]: (r["triage"], r["policy_verdict"]) for r in rows}
    assert got == {1: ("CLASSICAL-ROOT-SIZE", "PASS"), 2: ("RSA-LT-3072", "FAIL")}


def test_a_certificate_is_not_regraded_by_its_subject_or_its_variable_name(tmp_path):
    rsa4096, rsa2048 = b"\x00" + b"\xc5" * 512, b"\x00" + b"\xc5" * 256
    p384_ca = _cert(_ec_spki(P384), "Root", [BC_CA])
    root = _write(tmp_path, {
        "rsa4096.der": _cert(_rsa_spki(rsa4096), "Legacy RSA 2048 CA"),
        "rsa2048.der": _cert(_rsa_spki(rsa2048), "Current RSA 4096 CA"),
        "certs.go": b"var legacyP256Bundle = `" + _pem(p384_ca) + b"`\n"
                    b"k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)\n"})
    _rep, rows = _graded(root)
    keys = {r["file"]: r["triage"] for r in rows if r.get("key", "").startswith(("RSA", "EC"))}
    assert keys == {"rsa4096.der": "CLASSICAL-ROOT-SIZE", "rsa2048.der": "RSA-LT-3072",
                    "certs.go": "CLASSICAL-ROOT-SIZE"}
    source = {r["primitive"]: r["triage"] for r in rows if r["file"] == "certs.go" and "key" not in r}
    assert source["ECDSA/EC"] == source["ECC P-256"] == "CURVE-256"    # the source line beside it keeps its own


def test_a_keystore_entry_is_not_regraded_by_another_entry_s_alias(tmp_path):
    root = _write(tmp_path, {"store.jks": _jks([(b"p256-old-intermediate", _cert(_ec_spki(P256), "a")),
                                                (b"root", _cert(_ec_spki(P384), "Root", [BC_CA]))])})
    _rep, rows = _graded(root)
    got = {r["key"]: r["triage"] for r in rows if r.get("key", "").startswith("EC")}
    assert got == {"EC (P-256)": "CURVE-256", "EC (P-384)": "CLASSICAL-ROOT-SIZE"}


def test_a_brainpool_row_beside_p256_keeps_its_curve(tmp_path):
    root = _write(tmp_path, {"c.c": "use_ecc(brainpoolP512r1); other(P-256);\n"})
    _rep, rows = _graded(root)
    got = {r["primitive"]: r["triage"] for r in rows}
    assert got == {"ECC Brainpool": "CURVE-OTHER", "ECC P-256": "CURVE-256"}


def test_every_row_parsed_from_a_key_carries_the_key_and_a_line_row_does_not(tmp_path):
    root = _write(tmp_path, {"a.pub": f"ssh-ed25519 {ED} a\n", "c.der": _cert(_ec_spki(P256), "c"),
                             "a.go": 'import "crypto/rsa"\n'})
    comps = D.scan(root)["components"]
    assert {c["file"]: c.get("key") for c in comps if c["file"] != "c.der"} == {"a.pub": "ssh-ed25519 (Ed25519)",
                                                                                "a.go": None}
    assert {c["key"] for c in comps if c["file"] == "c.der"} == {"EC (P-256)", "ecdsa-with-SHA256"}


def test_a_cbom_report_has_no_key_field_and_reads_its_line():
    """`cbom` rows carry no `key`: they are classed from the primitive, the detail and the cited line, as before."""
    row = comp("ECDSA/EC", "ec.generate_private_key(...)")
    assert "key" not in row
    assert T.classify(row, "", "k = ec.generate_private_key(ec.SECP384R1())") == "CLASSICAL-ROOT-SIZE"
    assert T.classify(comp("RSA", "rsa.generate_private_key(...)"), "", "rsa.generate_private_key(65537, 2048)") \
        == "RSA-SIZE-UNKNOWN"
    assert T.classify(comp("RSA", ""), "", "key_size=2048") == "RSA-LT-3072"


def test_a_cbom_token_cut_short_keeps_its_size_class():
    """`cbom` reports `SECP256k1` imported on a later line as the token `SECP256`, on a line that names no curve."""
    line = "from .curves import ("
    assert T.classify(comp("ECDSA/EC", 'token "SECP256" in an imported name'), "", line) == "CURVE-256"
    assert T.classify(comp("ECDSA/EC", 'token "SECP384" in an imported name'), "", line) == "CLASSICAL-ROOT-SIZE"
    assert T.classify(comp("ECDSA/EC", 'token "SECP2560" in an imported name'), "", line) == "OTHER"
    row = comp("ECDSA/EC", 'token "SECP256" in an imported name')
    row["ca"] = True
    assert T.classify(row, "", line) == "CURVE-256"          # not known to be P-256, so never CURVE-256-CA


# ---------------------------------------------------------------- curve names are matched as whole names

@pytest.mark.parametrize("line", ["k, _ := ecdsa.GenerateKey(elliptic.P256(), r)", "ecdsa with tls.CurveP256",
                                  "ECDSA_P256 key", "ecdsa EcdsaP256Sha256", "ecdsa-sha2-nistp256",
                                  "ecdsa secp256r1", "ecdsa prime256v1", "ecdsa P-256"])
def test_a_p256_name_is_read(line):
    assert T.classify(comp("ECDSA/EC", 'token "ecdsa"'), "", line) == "CURVE-256"


@pytest.mark.parametrize("line", ["ecdsa.Sign(r, k, h) // https://example.com/app-256/docs",
                                  'getInstance("EC"); // ecdsa, gp256 profile', "ecdsa with sha256",
                                  "ecdsa p2560", "ecdsa SECP256K", "ecdsa ECP256"])
def test_text_that_only_contains_p256_is_not_p256(line):
    assert T.classify(comp("ECDSA/EC", 'token "ecdsa"'), "", line) == "OTHER"


def test_p384_and_p521_names_are_read_and_their_lookalikes_are_not():
    assert T.classify(comp("ECDSA/EC", ""), "", "elliptic.P384()") == "CLASSICAL-ROOT-SIZE"
    assert T.classify(comp("ECDSA/EC", ""), "", "ecdsa-sha2-nistp521") == "CLASSICAL-ROOT-SIZE"
    assert T.classify(comp("ECDSA/EC", ""), "", "ecdsa.curve_brainpoolp384r1") == "CURVE-OTHER"
    assert T.classify(comp("ECDSA/EC", ""), "", "ecdsa mp3840 sp521x") == "OTHER"


# ---------------------------------------------------------------- round-3 names

def test_round_3_names_are_their_own_rows_and_never_clean(tmp_path):
    root = _write(tmp_path, {
        "a.rs": "use pqcrypto_kyber::kyber_768;\n",
        "b.c": "OQS_KEM *k = OQS_KEM_new(OQS_KEM_alg_kyber_768);\n",
        "c.c": "OQS_SIG *s = OQS_SIG_new(OQS_SIG_alg_dilithium_3);\n",
        "s.rs": "use sphincsplus::sign;\n",
        "m.rs": "use libcrux_ml_kem::mlkem768; // ML-KEM-768\n",
        "k.js": 'import { MlKem768 } from "kyber-py";\n'})
    _rep, rows = _graded(root)
    pre = {(r["file"], r["primitive"]) for r in rows if r["triage"] == "PQ-PRE-STANDARD"}
    assert pre == {("a.rs", "CRYSTALS-Kyber (round-3 name, not FIPS 203 ML-KEM)"),
                   ("b.c", "CRYSTALS-Kyber (round-3 name, not FIPS 203 ML-KEM)"),
                   ("c.c", "CRYSTALS-Dilithium (round-3 name, not FIPS 204 ML-DSA)"),
                   ("s.rs", "SPHINCS+ (round-3 name, not FIPS 205 SLH-DSA)")}
    assert {r["triage"] for r in rows if r["file"] == "m.rs"} == {"PQ-BELOW-TOP"}   # the FIPS name keeps its level
    assert {r["triage"] for r in rows if r["file"] == "k.js"} == {"PQ-BELOW-TOP"}  # kyber-py implements ML-KEM
    only = _write(tmp_path / "only", {"s.rs": "use sphincsplus::sign;\n"})
    rep = D.scan(only)
    assert rep["verdict"] == "REVIEW-NEEDED" and D.main([str(only)]) == 0


def test_slh_dsa_is_still_slh_dsa(tmp_path):
    root = _write(tmp_path, {"s.go": 'alg := "SLH-DSA-SHA2-128s"\n'})
    assert [(c["primitive"], c["quantum"]) for c in D.scan(root)["components"]] == [("SLH-DSA", "SAFE")]


# ---------------------------------------------------------------- RSA sizes

def test_rsa_sizes_from_call_literals_and_keywords(tmp_path):
    root = _write(tmp_path, {"a.rs": "let k = Rsa::generate(512)?;\n",
                             "b.c": "RSA *r = RSA_generate_key(512, 65537, NULL, NULL);\n",
                             "c.go": "rsa.GenerateKey(rand.Reader, 1536)\n",
                             "d.c": "RSA_generate_key_ex(r, 4096, e, NULL);\n"})
    _rep, rows = _graded(root)
    got = {r["file"]: (r["triage"], r["detail"]) for r in rows if r["primitive"] == "RSA"}
    assert got["b.c"] == ("RSA-LT-3072", 'c: token "RSA" key_size=512')                 # never the exponent
    assert got["a.rs"][0] == got["c.go"][0] == "RSA-LT-3072"
    assert got["d.c"][0] == "RSA-SIZE-STATED"
    webcrypto = comp("RSA", 'js: token "RSA-OAEP"', category="signature/kem")
    assert T.classify(webcrypto, "", "subtle.generateKey({name: 'RSA-OAEP', modulusLength: 1024})") == "RSA-LT-3072"
    assert T.classify(webcrypto, "", "subtle.generateKey({name: 'RSA-OAEP', modulusLength: 4096})") \
        == "RSA-SIZE-STATED"


# ---------------------------------------------------------------- manifests that do not parse

def test_a_manifest_that_does_not_parse_is_listed_not_parsed(tmp_path):
    root = _write(tmp_path, {
        "bad/package.json": '{"dependencies": {"elliptic": "6.5.4", "node-forge": "1.3.1",}}\n',
        "list/package.json": '["not", "an", "object"]\n',
        "bad/Cargo.toml": '[dependencies]\nrsa = "0.9\n',
        "good/package.json": '{"dependencies": {"elliptic": "6.5.4"}}\n',
        "good/Cargo.toml": '[dependencies]\nrsa = "0.9"\n'})
    rep = D.scan(root)
    assert [d["file"] for d in rep["files_not_parsed"]] == ["bad/Cargo.toml", "bad/package.json", "list/package.json"]
    assert {(c["file"], c["primitive"]) for c in rep["components"]} == {
        ("good/package.json", "elliptic (ECDSA/EdDSA)"), ("good/Cargo.toml", "RSA")}


# ---------------------------------------------------------------- the walk

@pytest.mark.skipif(os.name != "nt", reason="a folder name ending in a dot is a Windows path case")
def test_a_folder_whose_name_ends_in_a_dot_is_read_on_windows(tmp_path):
    from entrovouch.manifests import _extended_path
    os.mkdir(_extended_path(str(tmp_path), "conf."))
    with open(_extended_path(str(tmp_path), "conf.") + "\\a.go", "wb") as fh:
        fh.write(b'import "crypto/rsa"\n')
    _write(tmp_path, {"b.rs": "// nothing\n", "node_modules/x/i.js": "crypto.createSign('RSA-SHA256')\n"})
    rep = D.scan(tmp_path)
    assert {(c["file"], c["primitive"]) for c in rep["components"]} == {("conf./a.go", "RSA")}
    assert rep["not_scanned"] == ["node_modules"] and rep["files_scanned"] == 2
    from entrovouch.manifests import tree_files
    assert "conf./a.go" in {rel for rel, _ in tree_files(tmp_path).files}    # the walk cbom uses agrees


@pytest.mark.skipif(os.name == "nt" or not hasattr(os, "geteuid") or os.geteuid() == 0,
                    reason="needs a POSIX account that permissions apply to")
def test_a_folder_that_cannot_be_listed_is_named_and_never_clean(tmp_path):
    _write(tmp_path, {"locked/a.go": 'import "crypto/rsa"\n', "ok.rs": "// nothing\n"})
    os.chmod(tmp_path / "locked", 0)
    try:
        rep = D.scan(tmp_path)
    finally:
        os.chmod(tmp_path / "locked", 0o755)
    assert [d["file"] for d in rep["files_not_parsed"]] == ["locked/"]
    assert rep["verdict"] == "REVIEW-NEEDED"


@pytest.mark.skipif(not hasattr(os, "mkfifo"), reason="named pipes are a POSIX feature")
def test_a_named_pipe_is_listed_not_read_and_never_opened(tmp_path):
    _write(tmp_path, {"a.go": 'import "crypto/rsa"\n'})
    os.mkfifo(tmp_path / "key.pem")                                    # opening it would wait for a writer
    rep = D.scan(tmp_path)
    assert rep["files_not_read"] == ["key.pem"]
    assert ("a.go", "RSA") in {(c["file"], c["primitive"]) for c in rep["components"]}


# ---------------------------------------------------------------- P-256 CA keys

def test_only_a_p256_ca_key_is_curve_256_ca(tmp_path):
    root = _write(tmp_path, {"p256.der": _cert(_ec_spki(P256), "a", [BC_CA]),
                             "k1.der": _cert(_ec_spki(K1), "a", [BC_CA]),
                             "bp256.der": _cert(_ec_spki(BP256), "a", [BC_CA]),
                             "bp384.der": _cert(_ec_spki(BP384), "a", [BC_CA])})
    _rep, rows = _graded(root, TRANS, dt.date(2027, 3, 15))
    got = {r["file"]: (r["key"], r["triage"], r["policy_verdict"]) for r in rows if "ca" in r}
    assert got == {"p256.der": ("EC (P-256)", "CURVE-256-CA", "FAIL"),
                   "k1.der": ("EC (secp256k1)", "CURVE-256", "PASS"),
                   "bp256.der": ("EC (brainpoolP256r1)", "CURVE-256", "PASS"),
                   "bp384.der": ("EC (brainpoolP384r1)", "CURVE-OTHER", "PASS")}


def test_a_ca_flag_that_cannot_be_read_is_null_and_graded_as_an_end_entity_key(tmp_path):
    broken = _seq(_oid("2.5.29.19"), _der(0x01, b"\xff"), _der(0x04, b"\x30\x05\x01\x01"))
    root = _write(tmp_path, {"broken.der": _cert(_ec_spki(P256), "a", [broken]),
                             "ca.der": _cert(_ec_spki(P256), "a", [BC_CA])})
    _rep, rows = _graded(root)
    got = {r["file"]: (r["ca"], r["triage"]) for r in rows if "ca" in r}
    assert got == {"broken.der": (None, "CURVE-256"), "ca.der": (True, "CURVE-256-CA")}

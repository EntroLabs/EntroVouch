"""An algorithm named inside an identifier is a row; a group list is graded by every member; a dependency is a
library and never a key size; a PEM block is read by its label in any case or named; two files of one Unicode form
are not read for each other.

Every key here is built from bytes in this file; none is a real key.
"""
from __future__ import annotations

import datetime as dt
import os

import pytest

from entrovouch import pq_discover as D
from entrovouch import pq_triage as T
from test_pq_unread_is_never_clean_or_pass import _der, _oid, _pem, _rsa_spki, _seq, _ssh_blob, _write

D0 = dt.date(2026, 12, 8)
TOP, TRANS = T.POLICIES["top-level-2026-12"], T.POLICIES["transitional-ir8547"]


def _graded(tree, policy=TOP):
    rep = D.scan(tree)
    return rep, T.build([("r", rep)], tree, policy, D0)["rows"]


def _ec_spki(curve):
    # an uncompressed point of the curve's own size: 0x04, x, y
    size = {"1.3.132.0.33": 28, "1.2.840.10045.3.1.1": 24}.get(curve, 48)
    return _seq(_seq(_oid("1.2.840.10045.2.1"), _oid(curve)), _der(0x03, b"\x00\x04" + b"\x11" * (2 * size)))


def _got(rows):
    return sorted((r["primitive"], r["triage"], r["policy_verdict"]) for r in rows)


# ------------------------------------------------------------------ curves below 256 bits, and binary curves

@pytest.mark.parametrize("name,text,primitives", [
    ("b.conf", "ssl_ecdh_curve secp224r1;\n", ["ECC P-224"]),
    ("c.conf", "Curves = P-224:sect571r1:prime192v1\n", ["ECC (small or binary curve)", "ECC P-192", "ECC P-224"]),
    ("d.go", "package x\nvar c = elliptic.P224()\n", ["ECC P-224"]),
    ("e.c", "int nid = NID_secp160r1; /* c2pnb163v1 */\n", ["ECC (small or binary curve)"]),
    ("f.conf", "KexAlgorithms ecdh-sha2-nistp192\n", ["ECC P-192", "ECDH"]),
])
def test_a_small_or_binary_curve_is_a_row_and_fails_the_top_policy(tmp_path, name, text, primitives):
    rep, rows = _graded(_write(tmp_path, {name: text}))
    assert rep["verdict"] == "MIGRATION-NEEDED"
    assert sorted(r["primitive"] for r in rows) == primitives
    small = [r for r in rows if r["primitive"].startswith("ECC")]
    assert {(r["triage"], r["policy_verdict"]) for r in small} == {("CURVE-OTHER", "FAIL")}
    # P-256, P-384 and P-521 are not read as small curves, and a longer number is no curve
    rep, rows = _graded(_write(tmp_path / "n", {"n.conf": "ssl_ecdh_curve secp384r1:P-521:prime256v1;\nx = P-2240\n"}))
    assert sorted(r["triage"] for r in rows) == ["CLASSICAL-ROOT-SIZE", "CLASSICAL-ROOT-SIZE", "CURVE-256"]


def test_a_parsed_p224_or_p192_key_is_named_by_its_curve(tmp_path):
    _write(tmp_path, {"a.pem": _pem("PUBLIC KEY", _ec_spki("1.3.132.0.33")),
                      "b.pem": _pem("PUBLIC KEY", _ec_spki("1.2.840.10045.3.1.1")),
                      "c.pem": _pem("PUBLIC KEY", _ec_spki("1.3.132.0.34"))})
    _rep, rows = _graded(tmp_path)
    assert {r["file"]: (r["key"], r["triage"], r["policy_verdict"]) for r in rows} == {
        "a.pem": ("EC (P-224)", "CURVE-OTHER", "FAIL"), "b.pem": ("EC (P-192)", "CURVE-OTHER", "FAIL"),
        "c.pem": ("EC (P-384)", "CLASSICAL-ROOT-SIZE", "PASS")}


# ------------------------------------------------------------------ a group list is graded by every member

def test_a_group_list_with_a_weak_or_unknown_member_is_not_all_pass(tmp_path):
    for name, text, want in [
        ("o.conf", "Groups = SecP384r1MLKEM1024:secp224r1:P-224\n", ("ECC P-224", "CURVE-OTHER", "FAIL")),
        ("n.conf", "ssl_ecdh_curve secp384r1:secp224r1;\n", ("ECC P-224", "CURVE-OTHER", "FAIL")),
        ("u.conf", "Groups = SecP384r1MLKEM1024:GC512A:frodo640aes\n", ("group not named by this tool", "OTHER", "REVIEW")),
        ("w.conf", "SSLOpenSSLConfCmd Curves brainpoolP512r1:numsp256d1\n",
         ("group not named by this tool", "OTHER", "REVIEW")),
        ("x.conf", "ssl_conf_command Groups ?*X25519MLKEM768 / ?mystery1;\n",
         ("group not named by this tool", "OTHER", "REVIEW")),
        ("haproxy.cfg", "  ssl-default-bind-curves SecP384r1MLKEM1024:unknown-curve\n",
         ("group not named by this tool", "OTHER", "REVIEW")),
    ]:
        rep, rows = _graded(_write(tmp_path / name, {name: text}))
        assert want in _got(rows), (name, _got(rows))
        assert rep["verdict"] != "NOTHING-VULNERABLE-FOUND", name
        assert {r["policy_verdict"] for r in rows} != {"PASS"}, name
    # the row names the members, once a line, whatever their number
    rep = D.scan(_write(tmp_path / "many", {"m.conf": "Curves = " + ":".join(f"g{i}" for i in range(500)) + "\n"}))
    assert [(c["primitive"], c["line"]) for c in rep["components"]] == [("group not named by this tool", 1)]
    assert "500 group list member(s)" in rep["components"][0]["detail"] and '"g0"' in rep["components"][0]["detail"]


def test_a_group_list_of_known_members_gives_no_extra_row(tmp_path):
    text = ("ssl_conf_command Groups ?*X25519MLKEM768 / ?SecP384r1MLKEM1024:-X25519:-bogus;\n"
            "Groups = \"SecP384r1MLKEM1024\"\n"
            "ssl_ecdh_curve X25519:prime256v1:secp384r1:ffdhe3072:brainpoolP384r1;  # groups: none\n"
            "Curves = brainpoolP256r1tls13:X25519Kyber768Draft00:kyber768:x25519_kyber768:secp256k1:sect571r1\n")
    rep, rows = _graded(_write(tmp_path, {"t.conf": text}))
    assert not [r for r in rows if r["primitive"] == "group not named by this tool"]
    # the directive's own name is not a use of ECDH, in a list or alone
    assert not [r for r in rows if r["primitive"] == "ECDH"]
    # a group list is read in configuration files; source code that holds the same words gets no such row
    rep = D.scan(_write(tmp_path / "src", {"a.go": "// Groups = alpha:beta\nvar Curves = load()\n"}))
    assert rep["components"] == [] and rep["verdict"] == "NOTHING-VULNERABLE-FOUND"


# ------------------------------------------------------------------ a name inside an identifier

NAMED_INSIDE = {
    "nginx.conf": ("ssl_ciphers 'EECDH+AESGCM:EDH+AESGCM';\n", {"ECDH", "Diffie-Hellman"}),
    "a.conf": ("SSLCipherSuite kEECDH+aRSA:kEDH:DHE\n", {"ECDH", "Diffie-Hellman", "RSA"}),
    "anon.conf": ("ssl_ciphers AECDH-AES256-SHA;\n", {"ECDH"}),
    "anon2.conf": ("ssl_ciphers ADH-AES256-GCM-SHA384;\n", {"Diffie-Hellman"}),
    "fixed.conf": ("SSLCipherSuite aDH:kDHr:kDHd\n", {"Diffie-Hellman"}),
    "dss.conf": ("SSLCipherSuite aDSS+AES256\n", {"DSA"}),
    "auth.conf": ("SSLCipherSuite kRSA:aECDSA:kECDHE\n", {"RSA", "ECDSA/EC", "ECDH"}),
    "e.c": ("EVP_PKEY *k = EVP_EC_gen(curve_name);\n", {"ECDSA/EC"}),
    "f.c": ('EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_from_name(NULL, "EC", NULL);\n', {"ECDSA/EC"}),
    "g.c": ('EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_from_name(NULL, "DH", NULL);\n', {"Diffie-Hellman"}),
    "h.rs": ("let k = PKey::generate_ed25519()?;\nlet x = PKey::generate_x25519()?;\n", {"Ed25519", "X25519"}),
    "i.rs": ("let kp = Ed25519KeyPair::generate_pkcs8(&rng)?;\n", {"Ed25519"}),
    "j.rs": ("let kp = RsaKeyPair::from_pkcs8(&der)?;\nlet e = EcdsaKeyPair::from_pkcs8(alg, &der, &rng)?;\n",
             {"RSA", "ECDSA/EC"}),
    "k.java": ("g = new RSAKeyPairGenerator();\nnew Ed25519KeyPairGenerator(); new X25519KeyPairGenerator(); "
               "new ECDSASigner(); new EdDSAParameterSpec(x);\n", {"RSA", "Ed25519", "X25519", "ECDSA/EC", "EdDSA"}),
    "a.kt": ('val g = KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_EC, "AndroidKeyStore")\n',
             {"ECDSA/EC"}),
    "b.java": ("g = KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_RSA, store);\n", {"RSA"}),
    "c.go": ("if k.Type() == ssh.KeyAlgoRSA || k.Type() == ssh.KeyAlgoED25519 {\n", {"RSA", "Ed25519"}),
    "d.cpp": ("Botan::Ed25519_PrivateKey k(rng); Botan::X25519_PrivateKey x(rng);\n", {"Ed25519", "X25519"}),
    "e.cpp": ("CryptoPP::DH dh(params);\n", {"Diffie-Hellman"}),
    "m.c": ("mbedtls_rsa_gen_key(mbedtls_pk_rsa(pk), f_rng, p, bits, 65537); mbedtls_dhm_init(&dhm);\n",
            {"RSA", "Diffie-Hellman"}),
    "w.c": ("wc_MakeRsaKey(&key, n, 65537, &rng); wc_ecc_make_key(&rng, 32, &ek); wc_ed25519_make_key(&rng, 32, &e);\n",
            {"RSA", "ECDSA/EC", "Ed25519"}),
    "l.conf": ("ssl_dhparam /etc/nginx/dhparam.pem;\n", {"Diffie-Hellman"}),
    "s.java": ('String s = "TLS_DHE_RSA_WITH_AES_256_GCM_SHA384";\n', {"Diffie-Hellman", "RSA"}),
    "t.java": ('String s = "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384";\n', {"ECDH", "ECDSA/EC"}),
    "sshd_config": ("GSSAPIKexAlgorithms gss-group14-sha256-,gss-gex-sha256-\n", {"Diffie-Hellman"}),
}


@pytest.mark.parametrize("name", sorted(NAMED_INSIDE))
def test_an_algorithm_named_inside_an_identifier_is_a_row(tmp_path, name):
    text, primitives = NAMED_INSIDE[name]
    rep, rows = _graded(_write(tmp_path, {name: text}))
    assert {r["primitive"] for r in rows} == primitives
    assert rep["verdict"] == "MIGRATION-NEEDED"
    assert not [r for r in rows if r["policy_verdict"] == "PASS"]


def test_a_name_that_only_holds_the_letters_of_an_algorithm_is_not_a_row(tmp_path):
    text = ("int universal = versa + ecdhx + persa_count; char *edhx, *dherr; // Hydrogen, EDHOC, dhe, edh\n"
            "struct sw *ds = net_dsa(dev); int x448k, rsax, ecdsax, Bursa, Rsab;\n"
            "ssl_ecdh_curve_list = 0; overdsa(); ed25519x(); the_x25519z = 1; dhparameters2();\n"
            "int adh = adhoc + ADHOC_MODE + kdhr + adss + Adh + aecdhx + AECDHX;\n")
    rep = D.scan(_write(tmp_path, {"a.c": text}))
    assert rep["components"] == [] and rep["verdict"] == "NOTHING-VULNERABLE-FOUND"


def test_the_req_section_default_size_is_an_rsa_row_with_its_size(tmp_path):
    for bits, want in [(2048, ("RSA-LT-3072", "FAIL")), (4096, ("RSA-SIZE-STATED", "REVIEW"))]:
        rep, rows = _graded(_write(tmp_path / str(bits), {"req.cnf": f"[ req ]\ndefault_bits = {bits}\nprompt = no\n"}))
        assert [(r["primitive"], r["line"], r["triage"], r["policy_verdict"]) for r in rows] == [("RSA", 2) + want]


# ------------------------------------------------------------------ a dependency is a library, not a key

CARGO = {
    "renamed": '[package]\nname = "x"\nversion = "0.1.0"\n\n[dependencies]\nrsa4096 = { package = "rsa", version = "1" }\n',
    "other key": '[package]\nname = "x"\n\n[package.metadata.defaults]\nrsa = 4096\n\n[dependencies]\nrsa = "0.9"\n',
    "dotted": '# signing service; RSA-4096 keys only\ndependencies.rsa = "0.9"\n\n[package]\nname = "x"\n',
    "comment": '[dependencies]\nrsa = "0.9" # key_size = 4096, bits = 8192\n',
}


@pytest.mark.parametrize("case", sorted(CARGO))
def test_a_cargo_dependency_is_never_sized_by_its_name_or_its_line(tmp_path, case):
    rep, rows = _graded(_write(tmp_path, {"Cargo.toml": CARGO[case]}))
    assert [(r["primitive"], r["dependency"], r["triage"], r["policy_verdict"]) for r in rows] == \
        [("RSA", "rsa", "RSA-SIZE-UNKNOWN", "REVIEW")]
    assert "key_size" not in rows[0]["detail"]


def test_a_dependency_row_is_graded_from_its_primitive_with_or_without_the_tree(tmp_path):
    cargo = 'dependencies.p256 = "0.13"\n[dev-dependencies]\np384 = "0.13"\nml-kem = "0.2" # ML-KEM-1024 only\n'
    npm = '{"name": "x", "modulusLength": 4096,\n "dependencies": {"node-forge": "1", "elliptic": "6"}}\n'
    rep = D.scan(_write(tmp_path, {"Cargo.toml": cargo, "package.json": npm}))
    assert {c["dependency"]: c["line"] for c in rep["components"] if c["file"] == "Cargo.toml"} == \
        {"p256": 1, "p384": 3, "ml-kem": 4}                      # the dotted form is found on its own line
    for root in (tmp_path, None):
        rows = T.build([("r", rep)], root, TOP, D0)["rows"]
        assert {r["dependency"]: (r["triage"], r["policy_verdict"], r.get("hint")) for r in rows} == {
            "p384": ("CLASSICAL-ROOT-SIZE", "PASS", None), "p256": ("CURVE-256", "FAIL", None),
            "ml-kem": ("PQ-LEVEL-UNSTATED", "REVIEW", None),     # the level in the comment is not the crate's
            "node-forge": ("OTHER", "REVIEW", None), "elliptic": ("EDDSA", "FAIL", None)}, root


# ------------------------------------------------------------------ PEM labels

def test_a_pem_label_is_read_in_any_case_and_no_block_is_passed_over(tmp_path):
    p384, rsa1024 = _ec_spki("1.3.132.0.34"), _rsa_spki(1024)
    _write(tmp_path / "a", {"k.pem": _pem("PUBLIC KEY", p384) + _pem("Public Key", rsa1024)})
    rep, rows = _graded(tmp_path / "a")
    assert _got(rows) == [("ECDSA/EC", "CLASSICAL-ROOT-SIZE", "PASS"), ("RSA", "RSA-LT-3072", "FAIL")]
    assert [r["line"] for r in rows if r["primitive"] == "RSA"] == [_pem("PUBLIC KEY", p384).count(b"\n") + 1]
    # a private key block is reported by its label as written, and never decoded
    priv = "Private" + " Key"
    _write(tmp_path / "p", {"k.pem": _pem(priv, b"\x30\x00")})
    rep, rows = _graded(tmp_path / "p")
    assert [(r["primitive"], r["policy_verdict"]) for r in rows] == [(f"private key block ({priv})", "REVIEW")]


@pytest.mark.parametrize("label", ["A" * 81 + " KEY", "", "PUBLIC  KEY", "PUBLIC KEY ", "PUBLIC--KEY", "CLÉ"])
def test_a_begin_line_whose_label_is_not_read_is_named_and_keeps_the_file_from_all_pass(tmp_path, label):
    block = (f"-----BEGIN {label}-----\n".encode("utf-8") + b"MCowBQYDK2VwAyEA\n"
             + f"-----END {label}-----\n".encode("utf-8"))
    _write(tmp_path / "both", {"k.pem": _pem("PUBLIC KEY", _ec_spki("1.3.132.0.34")) + block})
    rep, rows = _graded(tmp_path / "both")
    assert _got(rows) == [("ECDSA/EC", "CLASSICAL-ROOT-SIZE", "PASS"), ("unparsed PEM block", "OTHER", "REVIEW")]
    assert [d["file"] for d in rep["files_not_parsed"]] == ["k.pem"] and rep["verdict"] != "NOTHING-VULNERABLE-FOUND"
    after_first = _pem("PUBLIC KEY", _ec_spki("1.3.132.0.34")).count(b"\n") + 1
    assert [r["line"] for r in rows if r["primitive"] == "unparsed PEM block"] == [after_first]
    # alone in a key file it is named too, and many of them are one row that gives their number
    rep = D.scan(_write(tmp_path / "alone", {"k.pem": block * 300}))
    assert [(c["primitive"], c["line"]) for c in rep["components"]] == [("unparsed PEM block", 1)]
    assert rep["components"][0]["detail"].startswith("300 BEGIN line(s)")
    assert rep["verdict"] == "REVIEW-NEEDED"
    # in a source file such a line is text
    rep = D.scan(_write(tmp_path / "src", {"a.c": 'puts("' + f"-----BEGIN {label}-----" + '");\n'}))
    assert rep["components"] == [] and rep["files_not_parsed"] == []


# ------------------------------------------------------------------ encodings and line numbers

def test_a_utf16_file_that_starts_with_a_nul_character_is_read(tmp_path):
    line = "RSA_generate_key(1024, 3, 0, 0);\n"
    _write(tmp_path, {"a.c": ("﻿\x00" + line).encode("utf-16-le"),            # its first bytes are FF FE 00 00
                      "b.c": ("﻿" + line).encode("utf-32-le")})               # and so are a UTF-32 file's
    assert (tmp_path / "a.c").read_bytes()[:4] == (tmp_path / "b.c").read_bytes()[:4] == b"\xff\xfe\x00\x00"
    rep, rows = _graded(tmp_path)
    assert [(r["file"], r["line"], r["triage"], r["policy_verdict"]) for r in rows] == \
        [("a.c", 1, "RSA-LT-3072", "FAIL"), ("b.c", 1, "RSA-LT-3072", "FAIL")]


@pytest.mark.parametrize("sep", ["\n", "\r\n", "\r"])
def test_a_pub_file_numbers_the_keys_after_a_pem_block_as_an_editor_does(tmp_path, sep):
    ed = "ssh-ed25519 " + _ssh_blob(b"ssh-ed25519", bytes(32))
    rsa = "ssh-rsa " + _ssh_blob(b"ssh-rsa", b"\x01\x00\x01", b"\x00" + b"\xc5" * 256)
    block = _pem("PUBLIC KEY", _ec_spki("1.3.132.0.34")).decode()
    text = "\n".join([ed, block.rstrip("\n"), rsa, "not a key", ""])
    lines = text.split("\n")
    _write(tmp_path, {"k.pub": text.replace("\n", sep).encode()})
    rep = D.scan(tmp_path)
    at = {c["primitive"]: c["line"] for c in rep["components"]}
    assert at == {"Ed25519": 1, "ECDSA/EC": 2, "RSA": lines.index(rsa) + 1,
                  "unparsed OpenSSH key lines": lines.index("not a key") + 1}


# ------------------------------------------------------------------ two files of one Unicode form

def test_two_files_whose_names_share_one_unicode_form_are_not_read_for_each_other(tmp_path):
    files = {"Å.c": "RSA_generate_key_ex(rsa, 4096, e, cb);\n",
             "Å.c": "int b = n; RSA_generate_key_ex(rsa, b, e, cb);\n"}     # U+212B has the NFC form U+00C5
    try:
        _write(tmp_path, files)
    except OSError:
        pytest.skip("this file system does not take these names")
    if len(os.listdir(tmp_path)) != 2:
        pytest.skip("this file system keeps one file for the two names")
    rep, rows = _graded(tmp_path)
    assert [r["file"] for r in rows] == ["Å.c", "Å.c"]
    # neither row is graded with a line that may be the other file's
    assert {(r.get("hint"), r["policy_verdict"]) for r in rows} == {("cited line not read", "REVIEW")}
    # a single file stored under either name is read
    for name in files:
        rep, rows = _graded(_write(tmp_path / "one" / name.encode("unicode_escape").decode(), {name: files[name]}))
        assert [r.get("hint") for r in rows] == [None], name


# ------------------------------------------------------------------ rows the gate is handed

def test_the_gate_reviews_a_row_with_a_class_it_does_not_have_or_a_negative_line():
    row = {"file": "a.c", "line": 1, "primitive": "RSA", "category": "signature", "quantum": "VULNERABLE"}
    for cls in (["x"], {"a": 1}, "NO-SUCH-CLASS", 7, None):
        assert T.check_row({**row, "triage": cls}, TOP, D0)[0] == "REVIEW", cls
    for line in (-1, -10 ** 9):
        comp = {"file": "a.c", "line": line, "primitive": "ML-KEM-1024", "category": "kem", "quantum": "SAFE"}
        out = T.build([("r", {"components": [comp]})], None, TOP, D0)
        assert [(r["triage"], r["policy_verdict"]) for r in out["rows"]] == [("PQ-TOP", "REVIEW")], line
    # a row with no line (a parsed key) is still graded
    key = {"file": "k.pem", "line": 0, "primitive": "ML-KEM-1024", "category": "kem", "quantum": "SAFE",
           "key": "ML-KEM-1024 (ML-KEM-1024)"}
    assert T.build([("r", {"components": [key]})], None, TOP, D0)["rows"][0]["policy_verdict"] == "PASS"

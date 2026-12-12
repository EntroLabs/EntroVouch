"""The policy gate sees what a report left unread; a size or a level is never read from text that belongs to
something else; a file is read whole or named; and the time a line takes grows with its length and no faster.

Every certificate and key here is built from bytes in this file; none is a real key.
"""
from __future__ import annotations

import base64
import datetime as dt
import time

import pytest

from _speed import SLOW
from entrovouch import pq_discover as D
from entrovouch import pq_triage as T
from test_pq_unread_is_never_clean_or_pass import (ML_CERT, PRIV, _bare_spki, _cert, _der, _oid, _pem, _rsa_spki,
                                                    _seq, _ssh_blob, _write)

D0 = dt.date(2026, 12, 8)
TOP, TRANS = T.POLICIES["top-level-2026-12"], T.POLICIES["transitional-ir8547"]
RSA_CERT = _cert(_rsa_spki(2048))


def _graded(tree, policy=TOP, root="tree"):
    rep = D.scan(tree)
    out = T.build([("r", rep)], tree if root == "tree" else root, policy, D0)
    return rep, out["rows"]


# ------------------------------------------------------------------ the gate sees what the report left unread

def test_a_file_the_report_did_not_read_or_parse_is_a_review_row_in_the_gate(tmp_path):
    _write(tmp_path, {"big.go": b"// " + b"x" * D.MAX_BYTES + b"\nrsa.GenerateKey(rand.Reader, 1024)\n",
                      "k.p12": b"\x30\x03\x02\x01\x03", "ok.go": "x := mlkem1024.GenerateKey()\n"})
    rep, rows = _graded(tmp_path)
    assert rep["files_not_read"] == ["big.go"] and [d["file"] for d in rep["files_not_parsed"]] == ["k.p12"]
    by_file = {}
    for r in rows:
        by_file.setdefault(r["file"], []).append((r["primitive"], r["policy_verdict"]))
    assert by_file["big.go"] == [("file not read", "REVIEW")]
    assert by_file["k.p12"] == [("unparsed keystore", "REVIEW")]          # its own row: not named a second time
    assert by_file["ok.go"] == [("ML-KEM", "PASS")]                        # the neighbour that was read still passes


def test_a_file_that_raised_and_a_not_analysed_report_are_review_rows(tmp_path):
    _write(tmp_path, {"package.json": "{ not json"})
    rep, rows = _graded(tmp_path)
    assert [(r["file"], r["primitive"], r["policy_verdict"]) for r in rows] == \
        [("package.json", "file not parsed", "REVIEW")]
    empty = {"tool": "ENTROVOUCH pq_discover", "verdict": "NOT-ANALYSED", "components": []}
    out = T.build([("r", empty)], None, TOP, D0)
    assert [(r["primitive"], r["policy_verdict"]) for r in out["rows"]] == [("nothing analysed", "REVIEW")]
    assert out["policy_counts"] == {"REVIEW": 1}
    # a report that read everything adds no row
    done = {"verdict": "NOTHING-VULNERABLE-FOUND", "components": [], "files_not_read": [], "files_not_parsed": []}
    assert T.build([("r", done)], None, TOP, D0)["rows"] == []
    # --skip-tests leaves out a test folder's rows and never a file the report did not read or parse
    listed = {"components": [{"file": "tests/a.go", "line": 1, "primitive": "RSA", "category": "signature/kem",
                              "quantum": "VULNERABLE", "detail": 'token "RSA"'},
                             {"file": "tests/k.pem", "line": 1, "primitive": "unparsed CERTIFICATE",
                              "category": "key", "quantum": "REVIEW", "detail": "could not parse"}],
              "files_not_read": ["tests/big.go", "src/big.go", "etc/test_server.conf"],
              "files_not_parsed": [{"file": "tests/k.pem", "detail": "could not parse"}]}
    assert [(r["file"], r["primitive"]) for r in T.triage(listed, None, skip_tests=True)] == [
        ("etc/test_server.conf", "file not read"), ("src/big.go", "file not read"),
        ("tests/big.go", "file not read"), ("tests/k.pem", "file not parsed")]
    out = T.build([("r", listed)], None, TOP, D0, skip_tests=True)
    assert out["policy_counts"] == {"REVIEW": 4} and out["skip_tests"] is True
    assert len(T.triage(listed, None)) == 5


def test_without_the_cited_line_no_row_is_pass_and_a_parsed_key_needs_no_line(tmp_path):
    _write(tmp_path, {"a.rs": "let k = (ML_KEM_1024, ML_KEM_512);\n", "b.rs": "use ml_kem_1024;\n",
                      "c.pem": _pem("CERTIFICATE", ML_CERT)})
    rep = D.scan(tmp_path)
    with_root = {r["file"]: (r["triage"], r["policy_verdict"]) for r in T.build([("r", rep)], tmp_path, TOP, D0)["rows"]}
    assert with_root["a.rs"] == ("PQ-BELOW-TOP", "PASS") and with_root["b.rs"] == ("PQ-TOP", "PASS")
    for root in (None, tmp_path / "elsewhere"):
        rows = {r["file"]: r for r in T.build([("r", rep)], root, TOP, D0)["rows"]}
        for f in ("a.rs", "b.rs"):
            assert (rows[f].get("hint"), rows[f]["policy_verdict"]) == ("cited line not read", "REVIEW"), (root, f)
        assert {r["policy_verdict"] for r in rows.values() if r["file"] == "c.pem"} == {"PASS"}
    # a denied class is FAIL with or without its line
    x = {"file": "a.go", "line": 3, "primitive": "X25519", "category": "kem", "quantum": "VULNERABLE", "detail": ""}
    assert T.build([("r", {"components": [x]})], None, TOP, D0)["rows"][0]["policy_verdict"] == "FAIL"


# ------------------------------------------------------------------ an RSA size belongs to the key

@pytest.mark.parametrize("name,text", [
    ("a.go", "var hashbits = 4096\nk, _ := rsa.GenerateKey(rand.Reader, n)\n"),
    ("a.rs", "let aes_key_size = 4096;\nlet k = RsaPrivateKey::new(&mut rng, bits_from_config)?;\n"),
    ("A.java", "KeyPairGenerator kpg = KeyPairGenerator.getInstance(\"RSA\");\nkpg.initialize(size);\n"
               "int poolbits = 8192;\n"),
    ("b.go", "k, _ := rsa.GenerateKey(rand.Reader, n) // hashbits = 4096\n"),
    ("E.java", "KeyPairGenerator.getInstance(\"RSA\").initialize(size); // let aes_key_size = 8192;\n"),
    ("e.go", "k, _ := rsa.GenerateKey(rand.Reader, n) // hmac_bits = 4096, pool.aes_keysize = 4096\n"),
    ("e.rs", "let k = RsaPrivateKey::new(&mut rng, n)?; let aesKeySize = 4096; let iv_bits = 8192;\n"),
    ("f.go", "k, _ := rsa.GenerateKey(rand.Reader, n); aes.key_size = 8192; ctx->bits = 4096\n"),
    ("f.rs", "let k = RsaPrivateKey::new(&mut rng, n)?; // --tag-bits=8192 Cipher::BITS = 4096 aes-key-size 4096\n"),
    ("c.c", "RSA_generate_key_ex(r, 123456, e, cb);\n"),
    ("d.c", "RSA *r; int bits = 40960000;\n"),
])
def test_a_key_sized_by_a_variable_is_not_given_a_size_by_another_number(tmp_path, name, text):
    _write(tmp_path, {name: text})
    rows = [r for r in _graded(tmp_path)[1] if r["primitive"] == "RSA"]
    assert rows and {(r["triage"], r["policy_verdict"]) for r in rows} == {("RSA-SIZE-UNKNOWN", "REVIEW")}, rows


def test_a_nearby_small_number_lowers_a_size_and_a_stated_size_is_still_read(tmp_path):
    _write(tmp_path, {
        "low.go": "var nbits = 1024\nk, _ := rsa.GenerateKey(rand.Reader, nbits)\n",
        "same.go": "k, _ := rsa.GenerateKey(rand.Reader, 4096) // keybits = 1024 in the old build\n",
        "word.c": "int bits = 4096; RSA *r = make_rsa(bits);\n",
        "call.go": "k, _ := rsa.GenerateKey(rand.Reader, 4096)\n",
        "named.go": "rsa_key_bits := 4096; k, _ := rsa.GenerateKey(rand.Reader, rsa_key_bits)\n",
        "camel.rs": "let rsaKeySize = 3072; let k = RsaPrivateKey::new(&mut rng, rsaKeySize)?;\n",
        "flag.go": "k, _ := rsa.GenerateKey(rand.Reader, n) // run with --rsa-key-size 4096\n",
        "dash.go": "k, _ := rsa.GenerateKey(rand.Reader, n) // run with --bits=3072\n",
        "mixed.go": "key_size := 4096; k, _ := rsa.GenerateKey(rand.Reader, key_size) // aes_key_size = 1024\n",
        "java/A.java": "KeyPairGenerator kpg = KeyPairGenerator.getInstance(\"RSA\");\nkpg.initialize(3072);\n"})
    got = {r["file"]: r["triage"] for r in _graded(tmp_path)[1] if r["primitive"] == "RSA"}
    assert got == {"low.go": "RSA-LT-3072", "same.go": "RSA-LT-3072", "word.c": "RSA-SIZE-STATED",
                   "call.go": "RSA-SIZE-STATED", "java/A.java": "RSA-SIZE-STATED",
                   "named.go": "RSA-SIZE-STATED", "camel.rs": "RSA-SIZE-STATED", "mixed.go": "RSA-LT-3072",
                   "flag.go": "RSA-SIZE-STATED", "dash.go": "RSA-SIZE-STATED"}


def test_a_number_of_thousands_of_digits_is_not_a_size_and_stops_nothing(tmp_path):
    digits = "1" * 5000
    _write(tmp_path, {"A.java": f'KeyPairGenerator.getInstance("RSA").initialize({digits});\n',
                      "a.go": f"rsa.GenerateKey(rand.Reader, {digits})\n",
                      "a.js": "generateKeyPairSync('rsa', { modulusLength: " + digits + " })\n"})
    rep, rows = _graded(tmp_path)
    assert rep["files_not_parsed"] == []
    assert {(r["file"], r["triage"]) for r in rows if r["primitive"] == "RSA"} == \
        {("A.java", "RSA-SIZE-UNKNOWN"), ("a.go", "RSA-SIZE-UNKNOWN"), ("a.js", "RSA-SIZE-UNKNOWN")}


# ------------------------------------------------------------------ a classical row stays classical

def test_a_post_quantum_name_inside_a_classical_token_does_not_grade_the_row(tmp_path):
    _write(tmp_path, {"a.c": "RSA_MLKEM1024_select(ctx);\nDH_MLDSA87_bridge(x);\nDSA_SLHDSA_SHA2_256f_x(y);\n"})
    rows = _graded(tmp_path)[1]
    classical = {r["primitive"]: (r["triage"], r["policy_verdict"]) for r in rows
                 if r["quantum"] == "VULNERABLE"}
    assert classical == {"RSA": ("RSA-SIZE-UNKNOWN", "REVIEW"), "Diffie-Hellman": ("DH-OR-DSA", "FAIL"),
                         "DSA": ("DH-OR-DSA", "FAIL")}
    assert not [r for r in rows if r["quantum"] in ("VULNERABLE", "BROKEN") and r["policy_verdict"] == "PASS"]


def _p12_with_key_bag(alg_oid):
    key = _seq(_der(0x02, b"\x00"), _seq(_oid(alg_oid)), _der(0x04, b"\x00" * 8))            # PrivateKeyInfo
    bag = _seq(_oid("1.2.840.113549.1.12.10.1.1"), _der(0xA0, key))
    data = _seq(_oid("1.2.840.113549.1.7.1"), _der(0xA0, _der(0x04, _seq(bag))))
    auth = _seq(_oid("1.2.840.113549.1.7.1"), _der(0xA0, _der(0x04, _seq(data))))
    return _seq(_der(0x02, b"\x03"), auth)


@pytest.mark.parametrize("oid,name", [("2.16.840.1.101.3.4.3.19", "ML-DSA-87"), ("1.3.101.112", "Ed25519"),
                                      ("1.2.840.113549.1.1.1", "RSA")])
def test_an_unencrypted_key_bag_and_an_x509v3_ssh_key_are_named_and_never_pass(tmp_path, oid, name):
    _write(tmp_path, {"k.p12": _p12_with_key_bag(oid),
                      "authorized_keys": "x509v3-ecdsa-sha2-nistp384 " + _ssh_blob(b"x509v3-ecdsa-sha2-nistp384")
                                         + "\n"})
    for policy in (TOP, TRANS):
        rep, rows = _graded(tmp_path, policy)
        bag = [r for r in rows if r["file"] == "k.p12"]
        assert [(r["primitive"], r["policy_verdict"]) for r in bag] == \
            [("private key block (PKCS#12 key bag)", "REVIEW")] and name in bag[0]["detail"]
        ssh = [r for r in rows if r["file"] == "authorized_keys"]
        assert [(r["quantum"], r["policy_verdict"]) for r in ssh] == [("REVIEW", "REVIEW")]
        assert rep["verdict"] == "REVIEW-NEEDED"


# ------------------------------------------------------------------ a file is read whole, or named

def test_utf16_source_with_a_byte_order_mark_is_read_and_a_nul_byte_without_one_is_named(tmp_path):
    code = "// " + "中" * 3000 + "\nk, _ := rsa.GenerateKey(rand.Reader, 1024)\n"
    _write(tmp_path, {"le.go": b"\xff\xfe" + code.encode("utf-16-le"), "be.go": b"\xfe\xff" + code.encode("utf-16-be"),
                      "bare.go": code.encode("utf-16-le"),
                      "late.go": b"// " + b"x" * 5000 + b"\n" + "rsa.GenerateKey".encode("utf-16-le"),
                      "utf8.go": b"\xef\xbb\xbf" + code.encode("utf-8")})
    rep, rows = _graded(tmp_path)
    assert rep["files_not_read"] == ["bare.go", "late.go"] and rep["verdict"] == "MIGRATION-NEEDED"
    read = {r["file"]: (r["line"], r["triage"], r.get("hint")) for r in rows if r["primitive"] == "RSA"}
    assert read == {f: (2, "RSA-LT-3072", None) for f in ("le.go", "be.go", "utf8.go")}       # triage reads line 2 back
    _write(tmp_path / "alone", {"bare.go": code.encode("utf-16-le")})
    assert D.scan(tmp_path / "alone")["verdict"] == "NOT-ANALYSED"


def test_every_certificate_in_a_der_file_or_a_pem_block_is_read(tmp_path):
    _write(tmp_path, {"chain.der": ML_CERT + RSA_CERT, "chain.cer": ML_CERT + RSA_CERT + b"\r\n",
                      "two.pem": _pem("CERTIFICATE", ML_CERT + RSA_CERT), "one.der": ML_CERT + b"\n",
                      "tail.crt": ML_CERT + b"\x00garbage", "trusted.pem": _pem("TRUSTED CERTIFICATE", ML_CERT + _seq())})
    rep = D.scan(tmp_path)
    keys = {}
    for c in rep["components"]:
        keys.setdefault(c["file"], []).append(c["primitive"])
    for f in ("chain.der", "chain.cer", "two.pem"):
        assert keys[f].count("RSA") == 1 and keys[f].count("ML-DSA-87") >= 1, (f, keys[f])
    assert "RSA" not in keys["one.der"] and not [p for p in keys["one.der"] + keys["trusted.pem"] if "unparsed" in p]
    assert "unparsed DER" in keys["tail.crt"] and "ML-DSA-87" in keys["tail.crt"]
    assert [d["file"] for d in rep["files_not_parsed"]] == ["tail.crt"]
    _write(tmp_path / "clean", {"one.der": ML_CERT, "trusted.pem": _pem("TRUSTED CERTIFICATE", ML_CERT + _seq())})
    assert D.scan(tmp_path / "clean")["verdict"] == "NOTHING-VULNERABLE-FOUND"
    _write(tmp_path / "chain", {"chain.der": ML_CERT + RSA_CERT})
    assert D.scan(tmp_path / "chain")["verdict"] == "MIGRATION-NEEDED"


def test_openssh_lines_beside_a_pem_block_in_a_pub_file_are_read(tmp_path):
    mlkem = _pem("PUBLIC KEY", _bare_spki("2.16.840.1.101.3.4.4.3"))
    ed = "ssh-ed25519 " + _ssh_blob(b"ssh-ed25519", bytes(32)) + " me@host\n"
    _write(tmp_path, {"mixed.pub": mlkem + ed.encode(), "pem_only.pub": mlkem,
                      "notes.pub": mlkem + b"this key is for the build host\n"})
    rep = D.scan(tmp_path)
    rows = {}
    for c in rep["components"]:
        rows.setdefault(c["file"], []).append((c["primitive"], c["line"]))
    lines_in_block = mlkem.count(b"\n")
    assert sorted(rows["mixed.pub"]) == [("Ed25519", lines_in_block + 1), ("ML-KEM-1024", 1)]
    assert rows["pem_only.pub"] == [("ML-KEM-1024", 1)]
    assert ("unparsed OpenSSH key lines", 1) in rows["notes.pub"]
    assert [d["file"] for d in rep["files_not_parsed"]] == ["notes.pub"]


@pytest.mark.parametrize("name", ["a.mts", "a.cts", "a.hxx", "a.h++", "a.c++", "a.ipp", "a.inl", "a.kts", "a.sc",
                                  "req.cnf", "my.cnf", "conf.d/tls.conf", "a.ts", "a.cpp", "a.kt"])
def test_each_extension_the_scope_names_is_read(tmp_path, name):
    _write(tmp_path, {name: "use_rsa = RSA_generate_key(1024, e, cb, arg)\n"})
    rep = D.scan(tmp_path)
    assert rep["files_scanned"] == 1 and rep["verdict"] == "MIGRATION-NEEDED"
    assert [(c["file"], c["primitive"]) for c in rep["components"]] == [(name, "RSA")]


def test_an_x448_key_is_a_448_bit_curve(tmp_path):
    _write(tmp_path, {"x.pem": _pem("PUBLIC KEY", _bare_spki("1.3.101.111"))})
    rep, rows = _graded(tmp_path)
    assert [(r["primitive"], r["quantum"], r["triage"], r["policy_verdict"]) for r in rows] == \
        [("X448", "VULNERABLE", "CURVE-OTHER", "FAIL")] and rep["verdict"] == "MIGRATION-NEEDED"


# ------------------------------------------------------------------ one way to number lines

def test_lines_are_numbered_as_an_editor_numbers_them_in_both_tools(tmp_path):
    cert = _pem("CERTIFICATE", RSA_CERT).decode()
    for sep in ("\n", "\r\n", "\r"):
        body = sep.join(["x := 1 \f y := 2   z := 3 \v w \x1c v \x85 u", "k := ed25519.Sign(p, m)", "s := `"])
        _write(tmp_path / repr(sep), {"a.go": (body + sep + cert.replace("\n", sep) + "`" + sep).encode("utf-8")})
        rep, rows = _graded(tmp_path / repr(sep))
        got = {r["primitive"]: r["line"] for r in rows}
        # a form feed, U+2028, a vertical tab and the like end no line; LF, CR and CRLF each end one
        assert got["Ed25519"] == 2 and got["RSA"] == 4 and got["sha256WithRSA"] == 4, (sep, got)
        assert not [r for r in rows if r.get("hint") == "cited line not read"]


# ------------------------------------------------------------------ time grows with length, no faster

def _long_lines(n):
    """(file name, about n characters, most of them one long line): shapes that repeat the start of a pattern, a
    line that holds many blocks, and lists that go on to the next line."""
    return {
        "bits.c": "RSA_generate_key bits" + " " * n + "x",
        "rsa_spaces.go": "rsa " + " " * n + "x",
        "indent.c": "rsa\n" + " " * n + "rsa",
        "keysize.js": "'rsa' key_size" + " " * n,
        "nocomma.c": "RSA_generate_key_ex(" * (n // 20),
        "nobrace.js": "generateKeyPairSync('rsa',{" * (n // 27),
        "slhdsa.rs": "slhdsa" * (n // 6),
        "slh_dsa.rs": "slh-dsa-" * (n // 8),
        "digits.rs": "rsa public_exponent=" + "1" * n,
        "initialize.java": "RSA .initialize(" + "1" * n,
        "newrsa.rs": "RsaPrivateKey::new(" * (n // 19),
        "getinstance.java": ("getInstance(" + " " * 60) * (n // 72),
        "p256.go": "ecdsa.Sign " + "p256 " * (n // 5),
        "authorized_keys": 'ssh-rsa "' + '\\"' * (n // 2),
        "quotes.pub": '"a\\"' * (n // 4),
        "escapes.pub": 'ssh-ed25519 "' + "a\\" * (n // 2),
        "begin.pem": "-----BEGIN A-----\n" * (n // 18),
        "nolabel.pem": "-----BEGIN -----\n" * (n // 17),
        "groups.conf": "Groups = " + "nogroup:" * (n // 8),
        "groups_again.conf": "Curves = a:b ; " * (n // 15),
        "directive.conf": "ssl_conf_command " * (n // 17),
        "names.java": "aB" * (n // 2),
        "underscores.c": "_" * n,
        "fromname.c": "EVP_PKEY_CTX_new_from_name(" * (n // 27),
        "blocks.pem": "-----BEGIN FOO-----QUFB-----END FOO-----" * (n // 40),
        "blocks.c": ("-----BEGIN " + PRIV + "-----QUFB-----END " + PRIV + "-----") * (n // 56),
        "labels.pem": "".join(f"-----BEGIN L{i}-----QUFB-----END L{i}-----" for i in range(n // 40)),
        "wide.conf": "ssl_conf_command" + " " * n + "x",
        "wide_equals.conf": "Groups" + " " * n + "x",
        "wide_again.conf": "SSLOpenSSLConfCmd  " * (n // 19),
        "continued.conf": "Groups = \\\n" * (n // 11),
        "argument.conf": "ssl_conf_command Groups\n" * (n // 24),
    }


def _seconds(tmp_path, tag, name, text):
    tree = _write(tmp_path / tag, {name: text + "\n"})
    t = time.process_time()
    rep = D.scan(tree)
    T.build([("r", rep)], tree, TOP, D0)
    return time.process_time() - t


def test_a_file_of_many_small_keys_takes_time_in_proportion_to_their_number(tmp_path):
    spki = bytes.fromhex("302a300506032b6570032100") + bytes(32)        # an Ed25519 SubjectPublicKeyInfo, 44 bytes
    def seconds(tag, n):
        tree = _write(tmp_path / tag, {"keys.der": spki * n})
        t = time.process_time()
        rep = D.scan(tree)
        took = time.process_time() - t
        assert len(rep["components"]) == n and rep["files_not_parsed"] == []
        return took
    small = min(seconds(f"s{i}", 5_000) for i in range(2))
    large = min(seconds(f"l{i}", 40_000) for i in range(2))             # eight times the keys
    assert large < 16 * small + 0.5 * SLOW, (small, large)


def test_a_manifest_of_many_dependency_tables_takes_time_in_proportion_to_their_number(tmp_path):
    def seconds(tag, n):
        text = "".join(f'[dependencies.rsa{i}]\nversion = "1"\npackage = "rsa"\n' for i in range(n))
        tree = _write(tmp_path / tag, {"Cargo.toml": text})
        t = time.process_time()
        rep = D.scan(tree)
        took = time.process_time() - t
        # every table is a row, and each row cites its own table's line
        assert sorted(r["line"] for r in rep["components"]) == [3 * i + 1 for i in range(n)]
        return took
    small = min(seconds(f"s{i}", 1_000) for i in range(2))
    large = min(seconds(f"l{i}", 4_000) for i in range(2))
    assert large < 8 * small + 0.5 * SLOW, (small, large)


def test_a_manifest_built_to_exhaust_the_line_search_still_gives_every_row(tmp_path):
    # sixty dependencies whose names hold no word (only dots), declared after two thousand comment lines: finding
    # each one's line means reading every line before it, which is more work than the search allows itself
    names = ["." * k for k in range(1, 61)]
    text = ("[dependencies]\n" + "# filler\n" * 2000
            + "".join(f'"{n}" = {{ package = "rsa", version = "1" }}\n' for n in names))
    rep = D.scan(_write(tmp_path, {"Cargo.toml": text}))
    rows = [r for r in rep["components"] if r["primitive"] == "RSA"]
    assert len(rows) == 60 and rep["files_not_parsed"] == []
    lines = [r["line"] for r in rows]
    assert 2002 in lines and 1 in lines                   # the first is found; a later one cites line 1
    assert rep["verdict"] == "MIGRATION-NEEDED"


@pytest.mark.parametrize("name", sorted(_long_lines(8)))
def test_a_long_line_takes_time_in_proportion_to_its_length(tmp_path, name):
    # four times the length: a linear scan takes about four times as long, a quadratic one sixteen
    small = min(_seconds(tmp_path, f"s{i}", name, _long_lines(40_000)[name]) for i in range(2))
    large = min(_seconds(tmp_path, f"l{i}", name, _long_lines(160_000)[name]) for i in range(2))
    assert large < 8 * small + 0.5 * SLOW, (name, small, large)
    assert large < 10 * SLOW, (name, large)

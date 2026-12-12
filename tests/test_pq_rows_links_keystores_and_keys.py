"""pq_triage classes a row by its own primitive; pq_discover does not follow links, says NOT-ANALYSED when it read
nothing, contains a keystore it cannot parse to that file, reads RSA sizes given as call literals, flags P-256 CA
certificates, and reads OpenSSH public keys.

Every certificate and key here is built from bytes in this file; none is a real key.
"""
from __future__ import annotations

import base64
import datetime as dt
import os
import sys

import pytest

from entrovouch import pq_discover as D
from entrovouch import pq_triage as T

D0 = dt.date(2026, 12, 5)
TOP, TRANS = T.POLICIES["top-level-2026-12"], T.POLICIES["transitional-ir8547"]


def _write(root, files):
    for rel, body in files.items():
        p = root / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(body if isinstance(body, bytes) else body.encode())
    return root


def _graded(root, policy=TOP):
    rep = D.scan(root)
    rows = T.build([("r.json", rep)], root, policy, D0)["rows"]
    return rep, rows


def comp(primitive, detail="", quantum="VULNERABLE", category="signature"):
    return {"primitive": primitive, "detail": detail, "quantum": quantum, "category": category, "file": "a.c",
            "line": 1}


# ---------------------------------------------------------------- a row's class is its own primitive's

def test_a_classical_row_beside_an_unrelated_pq_name_stays_classical(tmp_path):
    root = _write(tmp_path, {"a.c": 'SSL_CTX_set1_groups_list(ctx, "X25519:ML-KEM-1024");\n',
                             "b.c": 'SSL_CTX_set1_groups_list(ctx, "X25519MLKEM768");\n'})
    _rep, rows = _graded(root)
    got = {(r["file"], r["primitive"]): (r["triage"], r["policy_verdict"]) for r in rows}
    assert got[("a.c", "X25519")] == ("CURVE-256", "FAIL")             # the classical use is not graded PQ
    assert got[("a.c", "ML-KEM")] == ("PQ-TOP", "PASS")                # its neighbour keeps its own level
    assert got[("b.c", "X25519MLKEM768 (RFC 10024)")][0] == "HYBRID-RFC10024"
    assert got[("b.c", "ML-KEM")][0] == "HYBRID-RFC10024"              # the ML-KEM half of the one hybrid token


def test_a_brainpool_row_is_graded_by_the_brainpool_curve_not_by_another_curve_on_its_line(tmp_path):
    root = _write(tmp_path, {"a.rs": "let curves = [brainpoolP384r1, secp256r1, secp256k1];\n",
                             "b.rs": "let curves = [brainpoolP256r1, secp384r1];\n"})
    _rep, rows = _graded(root)
    got = {(r["file"], r["primitive"]): r["triage"] for r in rows}
    assert got[("a.rs", "ECC Brainpool")] == "CURVE-OTHER"             # not a 256-bit curve because P-256 is beside it
    assert got[("a.rs", "ECC P-256")] == got[("a.rs", "secp256k1")] == "CURVE-256"     # the neighbours keep theirs
    assert got[("b.rs", "ECC Brainpool")] == "CURVE-256"               # brainpoolP256r1 is a 256-bit curve
    assert got[("b.rs", "ECC P-384")] == "CLASSICAL-ROOT-SIZE"


def test_classify_reads_the_row_first_and_the_line_for_that_row_only():
    line = 'groups = "X25519:ML-KEM-1024"'
    assert T.classify(comp("X25519/Curve25519", 'token "X25519"', category="kem"), line) == "CURVE-256"
    assert T.classify(comp("ML-KEM (FIPS 203)", 'token "ML-KEM"', "SAFE", "kem"), line) == "PQ-TOP"
    # one token naming the hybrid: the X25519 row is its half
    assert T.classify(comp("X25519/Curve25519", 'token "X25519"', category="kem"), '"X25519MLKEM768"') \
        == "HYBRID-RFC10024"
    # the hybrid and a bare X25519 on one line: the bare one is accepted too, and the weaker class applies
    assert T.classify(comp("X25519/Curve25519", 'token "X25519"', category="kem"), '"X25519MLKEM768:X25519"') \
        == "CURVE-256"
    # parameter sets of the row's own family still refine it, weakest first
    assert T.classify(comp("ML-KEM", 'token "ML-KEM-1024"', "SAFE", "kem"), "ML-KEM-1024, ML-KEM-512") \
        == "PQ-BELOW-TOP"
    # an Ed25519 name does not set the curve of an ECDSA row; a P-256 name does
    assert T.classify(comp("ECDSA/EC", 'token "ECDSA"'), "ECDSA with P-384; ssh-ed25519") == "CLASSICAL-ROOT-SIZE"
    assert T.classify(comp("ECDSA/EC", 'token "ECDSA"'), "ECDSA with P-256") == "CURVE-256"


# ---------------------------------------------------------------- pre-standard Kyber is its own class

@pytest.mark.parametrize("primitive,detail,category", [
    ("X25519Kyber768Draft00 (pre-standard)", 'c: token "X25519Kyber768Draft00"', "kem"),
    ("SecP256r1Kyber768Draft00 (pre-standard)", 'c: token "SecP256r1Kyber768Draft00"', "kem"),
    ("PQ (pre-standard or draft name)", 'rust: token "kyber768"', "kem/signature"),
    ("PQ (pre-standard or draft name)", 'rust: token "Kyber1024"', "kem/signature"),
    ("CRYSTALS-Kyber (round-3 name, not FIPS 203 ML-KEM)", 'token "kyber" in a name', "kem"),
])
def test_pre_standard_kyber_is_never_a_pass(primitive, detail, category):
    c = comp(primitive, detail, "REVIEW", category)
    assert T.classify(c) == "PQ-PRE-STANDARD"
    for policy in (TOP, TRANS):
        assert T.check_row({**c, "triage": "PQ-PRE-STANDARD"}, policy, D0)[0] == "REVIEW"


def test_the_fips_203_names_keep_their_classes():
    assert T.classify(comp("X25519MLKEM768 (RFC 10024)", 'c: token "X25519MLKEM768"', "SAFE", "kem")) \
        == "HYBRID-RFC10024"
    assert T.classify(comp("SecP384r1MLKEM1024 (RFC 10024)", 'c: token "SecP384r1MLKEM1024"', "SAFE", "kem")) \
        == "HYBRID-TOP"
    assert T.classify(comp("ML-KEM", 'c: token "ML-KEM-768"', "SAFE", "kem")) == "PQ-BELOW-TOP"
    assert T.classify(comp("ML-KEM", 'c: token "ML-KEM-1024"', "SAFE", "kem")) == "PQ-TOP"
    assert T.classify(comp("kyber-py (ML-KEM)", "import kyber_py", "SAFE", "kem")) == "PQ-LEVEL-UNSTATED"
    assert T.check_row({**comp("x", category="kem"), "triage": "HYBRID-RFC10024"}, TOP, D0)[0] == "PASS"


def test_the_openssh_hybrids_and_their_x25519_half():
    x = comp("X25519/Curve25519", 'token "x25519"', category="kem")
    assert T.classify(x, "KexAlgorithms mlkem768x25519-sha256") == "PQ-BELOW-TOP"
    assert T.classify(x, "KexAlgorithms sntrup761x25519-sha512") == "PQ-PRE-STANDARD"
    assert T.classify(x, "KexAlgorithms mlkem768x25519-sha256,curve25519-sha256") == "CURVE-256"
    assert T.classify(comp("mlkem768x25519 (OpenSSH hybrid)", 'config: token "mlkem768x25519-sha256"', "SAFE",
                           "kem")) == "PQ-BELOW-TOP"
    assert T.classify(comp("sntrup761x25519 (OpenSSH hybrid, pre-standard)", 'config: token "sntrup761x25519"',
                           "REVIEW", "kem")) == "PQ-PRE-STANDARD"


def test_a_draft_hybrid_line_in_a_tree_is_pre_standard(tmp_path):
    root = _write(tmp_path, {"t.go": "prefs := []string{\"X25519Kyber768Draft00\", \"SecP256r1Kyber768Draft00\"}\n"})
    _rep, rows = _graded(root)
    assert {r["triage"] for r in rows if "Kyber" in r["primitive"]} == {"PQ-PRE-STANDARD"}
    assert all(r["policy_verdict"] != "PASS" for r in rows)


# ---------------------------------------------------------------- links are not followed, and counted as cbom counts

def _outside_and_tree(tmp_path):
    outside = _write(tmp_path / "outside", {"secret.go": 'import "crypto/rsa"\n'})
    tree = _write(tmp_path / "tree", {"ok.rs": "// no algorithm here\n"})
    return outside, tree


@pytest.mark.skipif(sys.platform != "win32", reason="junctions are a Windows feature")
def test_a_junction_out_of_the_tree_is_not_followed_and_is_counted(tmp_path):
    from _junction import make_junction
    outside, tree = _outside_and_tree(tmp_path)
    if not make_junction(tree / "j", outside):
        pytest.skip("could not create a junction here")
    rep = D.scan(tree)
    assert not any("secret" in c["file"] for c in rep["components"])      # the target is not read
    assert (rep["symbolic_links"], rep["files_scanned"], rep["verdict"]) == (1, 1, "NOTHING-VULNERABLE-FOUND")
    assert "1 link(s) not followed" in D.render_markdown(rep)
    from entrovouch.cbom import build_cbom
    assert build_cbom(tree).not_scanned["symbolic_links"] == 1            # the two tools agree


def test_a_symbolic_link_out_of_the_tree_is_not_followed_and_is_counted(tmp_path):
    outside, tree = _outside_and_tree(tmp_path)
    try:
        os.symlink(outside, tree / "s", target_is_directory=True)
        os.symlink(outside / "secret.go", tree / "f.go")
    except (OSError, NotImplementedError):
        pytest.skip("this platform or account cannot create symbolic links")
    rep = D.scan(tree)
    assert not any("secret" in c["file"] or c["file"] == "f.go" for c in rep["components"])
    assert rep["symbolic_links"] == 2 and rep["files_scanned"] == 1
    from entrovouch.cbom import build_cbom
    assert build_cbom(tree).not_scanned["symbolic_links"] == 2


# ---------------------------------------------------------------- nothing read is NOT-ANALYSED

def test_a_tree_with_nothing_in_scope_is_not_analysed_and_exits_2(tmp_path, capsys):
    empty = tmp_path / "empty"
    empty.mkdir()
    py_only = _write(tmp_path / "py", {"k.py": "from cryptography.hazmat.primitives.asymmetric import rsa\n"})
    for root in (empty, py_only):
        rep = D.scan(root)
        assert (rep["verdict"], rep["files_scanned"]) == ("NOT-ANALYSED", 0)
        assert D.main([str(root)]) == 2
        assert "NOT-ANALYSED** (no file in scope was read). Files read: 0" in capsys.readouterr().out


def test_one_clean_file_read_is_the_clean_verdict(tmp_path, capsys):
    root = _write(tmp_path, {"lib.rs": "pub fn add(a: u32, b: u32) -> u32 { a + b }\n"})
    rep = D.scan(root)
    assert (rep["verdict"], rep["files_scanned"]) == ("NOTHING-VULNERABLE-FOUND", 1)
    assert D.main([str(root)]) == 0
    assert "Files read: 1" in capsys.readouterr().out


# ---------------------------------------------------------------- one damaged file stays that file's

def _der(tag: int, body: bytes) -> bytes:
    n = len(body)
    if n < 0x80:
        return bytes([tag, n]) + body
    ln = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([tag, 0x80 | len(ln)]) + ln + body


def _oid(dotted: str) -> bytes:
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


def _seq(*parts: bytes) -> bytes:
    return _der(0x30, b"".join(parts))


def _nested_p12(depth: int) -> bytes:
    """A PKCS #12 file whose one SafeContents holds a SafeContents bag `depth` levels deep."""
    data = "1.2.840.113549.1.7.1"
    sc = _seq()
    for _ in range(depth):
        sc = _seq(_seq(_oid("1.2.840.113549.1.12.10.1.6"), _der(0xA0, sc)))
    ci = _seq(_oid(data), _der(0xA0, _der(0x04, sc)))
    return _seq(_der(0x02, b"\x03"), _seq(_oid(data), _der(0xA0, _der(0x04, _seq(ci)))))


def test_a_keystore_nested_too_deep_is_listed_unparsed_and_the_scan_goes_on(tmp_path):
    root = _write(tmp_path, {"deep.p12": _nested_p12(3000), "shallow.p12": _nested_p12(2),
                             "k.rs": "use rsa::RsaPrivateKey;\n"})
    rep = D.scan(root)                                                   # completes: no RecursionError
    assert [d["file"] for d in rep["files_not_parsed"]] == ["deep.p12"]
    assert ("k.rs", "RSA") in {(c["file"], c["primitive"]) for c in rep["components"]}
    assert rep["verdict"] == "MIGRATION-NEEDED" and rep["files_scanned"] == 3
    assert not any(c["file"] == "shallow.p12" for c in rep["components"])  # two levels deep reads, empty
    assert "deep.p12" in D.render_markdown(rep)


def test_any_failure_parsing_one_file_is_reported_for_that_file(tmp_path, monkeypatch):
    root = _write(tmp_path, {"a.pem": "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n",
                             "k.rs": "use rsa::RsaPrivateKey;\n"})
    real = D._keyfile

    def boom(data, rel):
        if rel == "a.pem":
            raise RuntimeError("parser failure")
        return real(data, rel)

    monkeypatch.setattr(D, "_keyfile", boom)
    rep = D.scan(root)
    assert rep["files_not_parsed"] == [{"file": "a.pem", "detail": "could not be parsed (RuntimeError); its "
                                                                    "cryptography was not inventoried"}]
    assert ("k.rs", "RSA") in {(c["file"], c["primitive"]) for c in rep["components"]}


# ---------------------------------------------------------------- RSA sizes given as call literals

CALLS = {
    "a.rs": "let k = Rsa::generate({n})?;\n",
    "b.go": "k, err := rsa.GenerateKey(rand.Reader, {n})\n",
    "C.java": 'KeyPairGenerator g = KeyPairGenerator.getInstance("RSA");\ng.initialize({n});\n',
    "d.ts": "crypto.generateKeyPairSync('rsa', {{ modulusLength: {n} }});\n",
    "e.c": "RSA_generate_key_ex(r, {n}, e, NULL);\n",
    "f.c": "EVP_PKEY *k = EVP_RSA_gen({n});\n",
}


@pytest.mark.parametrize("n,want", [(2048, "RSA-LT-3072"), (4096, "RSA-SIZE-STATED")])
def test_an_rsa_size_given_as_a_literal_of_the_generating_call_is_read(tmp_path, n, want):
    root = _write(tmp_path, {rel: body.format(n=n) for rel, body in CALLS.items()})
    _rep, rows = _graded(root)
    got = {r["file"]: r["triage"] for r in rows if r["primitive"] == "RSA"}
    assert got == {rel: want for rel in CALLS}


def test_the_call_literal_is_read_from_the_row_itself_not_from_its_report_detail():
    for line in ("let k = Rsa::generate(2048)?;", "k, _ := rsa.GenerateKey(rand.Reader, 2048)",
                 "crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });",
                 "RSA_generate_key_ex(r, 2048, e, NULL);", "EVP_RSA_gen(2048)"):
        assert T.classify(comp("RSA", 'token "rsa"'), "", line) == "RSA-LT-3072", line
    assert T.classify(comp("RSA", 'token "RSA"'), "", 'KeyPairGenerator.getInstance("RSA");', "g.initialize(2048);") \
        == "RSA-LT-3072"


def test_a_variable_size_or_an_unrelated_number_is_not_a_size():
    assert T.classify(comp("RSA", 'token "Rsa"'), "", "let k = Rsa::generate(bits)?; // listen on port 2048") \
        == "RSA-SIZE-UNKNOWN"
    assert T.classify(comp("RSA", 'token "rsa"'), "", "k, _ := rsa.GenerateKey(rand.Reader, bits) // port 2048") \
        == "RSA-SIZE-UNKNOWN"
    # a literal outside 512 to 16384 is not a modulus; one inside is, whatever its value
    assert T.classify(comp("RSA", 'token "Rsa"'), "", "let k = Rsa::generate(65537)?;") == "RSA-SIZE-UNKNOWN"
    assert T.classify(comp("RSA", 'token "Rsa"'), "", "let k = Rsa::generate(2047)?;") == "RSA-LT-3072"
    # Java: initialize on the next line counts only when this line names RSA
    assert T.classify(comp("ECDSA/EC", 'token "EC"'), "", 'KeyPairGenerator.getInstance("EC");',
                      "g.initialize(2048);") == "OTHER"


# ---------------------------------------------------------------- P-256 CA certificates

P256, P384 = "1.2.840.10045.3.1.7", "1.3.132.0.34"


def _cert(curve: str, ca: bool | None) -> bytes:
    """A minimal X.509 v3 certificate: an EC key on `curve`, basicConstraints with cA TRUE, or with cA absent
    (`ca=False`), or no extensions at all (`ca=None`). The signature is not a signature; nothing here checks it."""
    point = b"\x04" + bytes(range(1, 97 if curve == P384 else 65))
    spki = _seq(_seq(_oid("1.2.840.10045.2.1"), _oid(curve)), _der(0x03, b"\x00" + point))
    name = _seq()
    validity = _seq(_der(0x17, b"260101000000Z"), _der(0x17, b"270101000000Z"))
    sigalg = _seq(_oid("1.2.840.10045.4.3.2"))
    fields = [_der(0xA0, _der(0x02, b"\x02")), _der(0x02, b"\x01"), sigalg, name, validity, name, spki]
    if ca is not None:
        bc = _seq(_der(0x01, b"\xff")) if ca else _seq()
        ext = _seq(_oid("2.5.29.19"), _der(0x01, b"\xff"), _der(0x04, bc))
        fields.append(_der(0xA3, _seq(ext)))
    return _seq(_seq(*fields), sigalg, _der(0x03, b"\x00\x01"))


def test_a_p256_ca_certificate_has_its_own_class_denied_at_the_top_and_dated_in_the_transitional(tmp_path):
    root = _write(tmp_path, {"ca256.der": _cert(P256, True), "leaf256.der": _cert(P256, False),
                             "v1_256.der": _cert(P256, None), "ca384.der": _cert(P384, True),
                             "ca256.pem": b"-----BEGIN CERTIFICATE-----\n"
                                          + base64.encodebytes(_cert(P256, True))
                                          + b"-----END CERTIFICATE-----\n"})
    rep = D.scan(root)
    keys = {c["file"]: c for c in rep["components"] if c["detail"].startswith("certificate key")}
    assert {f: (c["detail"], c["ca"]) for f, c in keys.items()} == {
        "ca256.der": ("certificate key: EC (P-256)", True), "leaf256.der": ("certificate key: EC (P-256)", False),
        "v1_256.der": ("certificate key: EC (P-256)", False), "ca384.der": ("certificate key: EC (P-384)", True),
        "ca256.pem": ("certificate key: EC (P-256)", True)}
    # the top level denies it now; the transitional policy passes it to 2027-03-14 and fails it from 2027-03-15
    for policy, day, verdict in ((TOP, D0, "FAIL"), (TRANS, D0, "PASS"), (TRANS, dt.date(2027, 3, 14), "PASS"),
                                 (TRANS, dt.date(2027, 3, 15), "FAIL")):
        rows = T.build([("r.json", rep)], root, policy, day)["rows"]
        got = {r["file"]: (r["triage"], r["policy_verdict"]) for r in rows if r.get("ca") is not None}
        assert got["ca256.der"] == got["ca256.pem"] == ("CURVE-256-CA", verdict)
        assert got["leaf256.der"][0] == got["v1_256.der"][0] == "CURVE-256"
        assert got["ca384.der"][0] == "CLASSICAL-ROOT-SIZE"
    late = {r["file"]: r["policy_verdict"] for r in T.build([("r.json", rep)], root, TRANS, dt.date(2027, 3, 15))["rows"]
            if r.get("ca") is not None}
    assert (late["leaf256.der"], late["ca384.der"]) == ("PASS", "PASS")    # only the P-256 CA key turns on that day
    trans = {r["file"]: r["policy_verdict"] for r in T.build([("r.json", rep)], root, TRANS, D0)["rows"]
             if r.get("ca") is not None}
    assert trans["leaf256.der"] == "PASS"                                 # a P-256 leaf is allowed until 2030


def test_the_ca_flag_matches_an_openssl_made_ca_certificate():
    from test_pq_triage_and_discover import FX
    der = base64.b64decode("".join(FX["p384.crt"].splitlines()[1:-1]))
    rows = D._keyfile(der, "p384.der")
    assert [(r["detail"], r["ca"]) for r in rows if "ca" in r] == [("certificate key: EC (P-384)", True)]


# ---------------------------------------------------------------- OpenSSH public keys

def _ssh_blob(*fields: bytes) -> str:
    return base64.b64encode(b"".join(len(f).to_bytes(4, "big") + f for f in fields)).decode()


def _rsa_blob(modulus: bytes) -> str:
    return _ssh_blob(b"ssh-rsa", b"\x01\x00\x01", modulus)


RSA2048 = _rsa_blob(b"\x00" + b"\xc5" * 256)
ED = _ssh_blob(b"ssh-ed25519", b"\x11" * 32)
EC = {c: _ssh_blob(b"ecdsa-sha2-" + c.encode(), c.encode(), b"\x04" + b"\x22" * n) for c, n in
      (("nistp256", 64), ("nistp384", 96), ("nistp521", 132))}        # a point of the curve's own size
SK_ED = _ssh_blob(b"sk-ssh-ed25519@openssh.com", b"\x11" * 32, b"ssh:")
SK_EC = _ssh_blob(b"sk-ecdsa-sha2-nistp256@openssh.com", b"nistp256", b"\x04" + b"\x22" * 64, b"ssh:")
DSS = _ssh_blob(b"ssh-dss", b"\x01" * 129, b"\x02" * 21, b"\x03" * 128, b"\x04" * 128)


def test_openssh_public_keys_in_pub_files_authorized_keys_and_known_hosts(tmp_path):
    root = _write(tmp_path, {
        "id_ed25519.pub": f"ssh-ed25519 {ED} user@host\n",
        "id_rsa.pub": f"ssh-rsa {RSA2048} user@host\n",
        ".ssh/authorized_keys": "\n".join([
            "# keys",
            f"ecdsa-sha2-nistp256 {EC['nistp256']} a",
            f"ecdsa-sha2-nistp384 {EC['nistp384']} b",
            f"ecdsa-sha2-nistp521 {EC['nistp521']} c",
            f"sk-ssh-ed25519@openssh.com {SK_ED} d",
            f"sk-ecdsa-sha2-nistp256@openssh.com {SK_EC} e",
            f'from="10.0.0.1",no-pty ssh-rsa {RSA2048} f',
            "ssh-rsa not-base64 g",
            f"ssh-dss {DSS} h"]) + "\n",
        ".ssh/known_hosts": f"host.example ecdsa-sha2-nistp384 {EC['nistp384']}\n",
    })
    _rep, rows = _graded(root)
    got = sorted((r["file"], r["line"], r["triage"]) for r in rows)
    assert got == [
        (".ssh/authorized_keys", 2, "CURVE-256"), (".ssh/authorized_keys", 3, "CLASSICAL-ROOT-SIZE"),
        (".ssh/authorized_keys", 4, "CLASSICAL-ROOT-SIZE"), (".ssh/authorized_keys", 5, "CURVE-256"),
        (".ssh/authorized_keys", 6, "CURVE-256"), (".ssh/authorized_keys", 7, "RSA-LT-3072"),
        (".ssh/authorized_keys", 8, "OTHER"), (".ssh/authorized_keys", 9, "DH-OR-DSA"),
        (".ssh/known_hosts", 1, "CLASSICAL-ROOT-SIZE"),
        ("id_ed25519.pub", 1, "CURVE-256"), ("id_rsa.pub", 1, "RSA-LT-3072")]
    details = {r["detail"] for r in rows}
    assert "OpenSSH public key: ssh-rsa (RSA-2048)" in details
    # a type with no key blob after it is a line with no key: named, and the file listed
    assert {r["primitive"] for r in rows if r["line"] == 8} == {"unparsed OpenSSH key lines"}
    assert [d["file"] for d in _rep["files_not_parsed"]] == [".ssh/authorized_keys"]


def test_ssh_server_and_client_configuration(tmp_path):
    root = _write(tmp_path, {
        "etc/ssh/sshd_config": "HostKey /etc/ssh/ssh_host_ed25519_key\nHostKey /etc/ssh/ssh_host_rsa_key\n"
                               "HostKey /etc/ssh/ssh_host_ecdsa_key\n"
                               "HostKeyAlgorithms ecdsa-sha2-nistp384,ecdsa-sha2-nistp256\n"
                               "PubkeyAcceptedAlgorithms ssh-dss\n",
        "home/.ssh/ssh_config": "Host *\n  HostKeyAlgorithms ecdsa-sha2-nistp521\n"})
    _rep, rows = _graded(root)
    got = {(r["file"].rsplit("/", 1)[-1], r["line"], r["primitive"]): r["triage"] for r in rows}
    assert got[("sshd_config", 1, "Ed25519")] == "CURVE-256"
    assert got[("sshd_config", 2, "RSA")] == "RSA-SIZE-UNKNOWN"
    assert got[("sshd_config", 3, "ECDSA/EC")] == "OTHER"                # the host key's curve is not in the file
    assert got[("sshd_config", 4, "ECDSA/EC")] == "CURVE-256"            # the line accepts nistp256 as well
    assert got[("sshd_config", 5, "DSA")] == "DH-OR-DSA"
    assert got[("ssh_config", 2, "ECDSA/EC")] == "CLASSICAL-ROOT-SIZE"

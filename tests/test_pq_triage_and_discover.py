"""pq_discover and pq_triage (1.1.7).

Certificate and key fixtures: throwaway public material made with OpenSSL 3.0 on 2026-12-05 (the private halves were
discarded); no secret is in this file.
"""
import datetime as dt
import json
import subprocess
import sys
from pathlib import Path

import pytest

from entrovouch import pq_discover as D
from entrovouch import pq_triage as T

FX = {
 "rsa2048.crt": "-----BEGIN CERTIFICATE-----\nMIIC+TCCAeGgAwIBAgIULFl71yufG0nMbLw896zI0tI2vrkwDQYJKoZIhvcNAQEL\nBQAwDDEKMAgGA1UEAwwBdDAeFw0yNjEyMDUwNzA5MDdaFw0yNjEyMDYwNzA5MDda\nMAwxCjAIBgNVBAMMAXQwggEiMA0GCSqGSIb3DQEBAQUAA4IBDwAwggEKAoIBAQC2\nbjn6xjdrGlh88tgvqCZTTXO0y8b/tkGEUd54i516fU+xJUhLmXobkDUOGV3QF70R\nzuc9miFz3QHvVAxCzsflKWtKsCrxNkxFyACIb8S+75sZQlKNqzgeEtFAjhj2Lj3q\nY/WzTfiFx+8iMtjNVRJi+1SVCONKlw/jWh0PWKPKLb2Z05OEFlW2O7Ep7CgLZDxK\njC1Nl3GN6jMgPmke/UYEdz2DARMsUgn32nr46KiaI6HAtgv6t3CE00aLNWT8mIot\nzii36f6TiP7pJS2TkeznVByfqX9w/J2SesojOshKzfSh+8deJmkVNKJH+/kDA3AB\nu1OU+vwsnsaU70SQXcALAgMBAAGjUzBRMB0GA1UdDgQWBBR2mHlGvnDY3ABHC1F0\nBkmL+4kqQzAfBgNVHSMEGDAWgBR2mHlGvnDY3ABHC1F0BkmL+4kqQzAPBgNVHRMB\nAf8EBTADAQH/MA0GCSqGSIb3DQEBCwUAA4IBAQBKbnx5pCkVjIBAVNqfIJzzdFhF\ngkbh5Bsu2x5Uyiqkubawyy7NEJuGkIz5t93dPnSccxDpGXtWA5LF7Z0YidCwzQJ9\nGvwDVkU7JcsD8+fXv7Jnw1WExT+Tqd/lr6sodI3MYM8NKJJMWWNNXAeQWQlxseJ2\nbwjj1+Uf0Q1WCkf6nn4IHFUOHiZ94q3LwEe9qtog5hBmkuDYb73uGvYcf/gTK5NU\nm/1mTLjMV7GTfXR5v16X+YY2iEQoFZY49fI2s9PnNArv9tTPulToN1sx4ifyPIHv\nzIqoJOFpq/pYPaqKpAC5LPPl+xfUhWFuts8QxDB5LiayWEKc2Xk86i13gTtS\n-----END CERTIFICATE-----\n",
 "p384.pub": "-----BEGIN PUBLIC KEY-----\nMHYwEAYHKoZIzj0CAQYFK4EEACIDYgAEdWqTy4ZfrrSC0ICQ32P7njHwg2D2YiuR\nZXG3VcK9LVJ8ydrYXwl9rBgkXEue9COHvQBnK3kDSVYenevAW3nXLOy+pwfi/GHr\n+yJq4g7xLpPzH0TOceT635+v6NE8K6vL\n-----END PUBLIC KEY-----\n",
 "ed.pub": "-----BEGIN PUBLIC KEY-----\nMCowBQYDK2VwAyEAaAAqTLgCmcPzdPfz9f0anZ0inlsBGpYwH61JkiPnEko=\n-----END PUBLIC KEY-----\n",
 "p384.crt": "-----BEGIN CERTIFICATE-----\nMIIBqzCCATCgAwIBAgIUf1oppHOHBNwUoAroYOyKRAvzxjIwCgYIKoZIzj0EAwMw\nDDEKMAgGA1UEAwwBdDAeFw0yNjEyMDUwNzA5MDdaFw0yNjEyMDYwNzA5MDdaMAwx\nCjAIBgNVBAMMAXQwdjAQBgcqhkjOPQIBBgUrgQQAIgNiAAR1apPLhl+utILQgJDf\nY/ueMfCDYPZiK5FlcbdVwr0tUnzJ2thfCX2sGCRcS570I4e9AGcreQNJVh6d68Bb\nedcs7L6nB+L8Yev7ImriDvEuk/MfRM5x5Prfn6/o0Twrq8ujUzBRMB0GA1UdDgQW\nBBQS5Z/8ZO0DyPhDH1/pyc1tXIkKXDAfBgNVHSMEGDAWgBQS5Z/8ZO0DyPhDH1/p\nyc1tXIkKXDAPBgNVHRMBAf8EBTADAQH/MAoGCCqGSM49BAMDA2kAMGYCMQDnDamz\nR5JO1TErRYO71YNnhCn4V0HaPqSbmwK7rW4zEldVzDulyLvH3sdZm0+S94QCMQDg\n1pktCg2FRbf6nmpNya9NZcmyF6brQ9uvLgvdPuaKcTqTWEcbwazOiDCY7Zcs0xU=\n-----END CERTIFICATE-----\n"
}


@pytest.fixture
def tree(tmp_path):
    def make(files):
        for rel, body in files.items():
            p = tmp_path / rel
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_bytes(body if isinstance(body, bytes) else body.encode())
        return tmp_path
    return make


def prims(rep):
    return {(c["file"], c["primitive"]) for c in rep["components"]}


def comp(primitive, detail="", quantum="VULNERABLE", category="signature", file="a.py", line=1):
    return {"primitive": primitive, "detail": detail, "quantum": quantum, "category": category,
            "file": file, "line": line}


# ---------------------------------------------------------------- pq_triage.classify

def test_hybrids_beat_their_classical_half():
    # the hybrid is read from the cited line, where the classical half is not named on its own
    x = comp("X25519/Curve25519", 'token "X25519" in a string literal', category="kem")
    assert T.classify(x, line_text='ctx.set_ecdh_curve("X25519MLKEM768")') == "HYBRID-RFC10024"
    p384 = comp("ECC P-384", 'token "SecP384r1"', category="kem")
    assert T.classify(p384, line_text='groups = "SecP384r1MLKEM1024"') == "HYBRID-TOP"
    # a hybrid or post-quantum name inside a classical row's own detail does not make the row post-quantum
    assert T.classify(comp("X25519/Curve25519", 'token "X25519MLKEM768"', category="kem")) == "CURVE-256"
    assert T.classify(comp("RSA", 'c: token "RSA_MLKEM1024_select"', category="signature/kem")) == "RSA-SIZE-UNKNOWN"
    assert T.classify(comp("DSA", 'c: token "DSA_SLHDSA_SHA2_256f_x"')) == "DH-OR-DSA"


def test_256_bit_curves_and_root_sizes():
    for p in ("Ed25519", "X25519/Curve25519", "secp256k1"):
        assert T.classify(comp(p)) == "CURVE-256", p
    assert T.classify(comp("ECDSA/EC", "ec.SECP256R1()")) == "CURVE-256"
    assert T.classify(comp("ECDSA/EC", "ec.SECP384R1()")) == "CLASSICAL-ROOT-SIZE"
    assert T.classify(comp("ECDSA/EC", ""), "curve = 'P-521'") == "CLASSICAL-ROOT-SIZE"


def test_rsa_sizes():
    assert T.classify(comp("RSA", "rsa.generate_private_key(...)"),
                      "rsa.generate_private_key(public_exponent=65537, key_size=2048)") == "RSA-LT-3072"
    assert T.classify(comp("RSA", ""), "key_size=4096") == "RSA-SIZE-STATED"
    assert T.classify(comp("RSA", "from rsa import ...")) == "RSA-SIZE-UNKNOWN"


def test_eddsa_dh_dsa_and_pq_levels():
    assert T.classify(comp("Ed448")) == "EDDSA"
    assert T.classify(comp("Diffie-Hellman", category="kem")) == "DH-OR-DSA"
    assert T.classify(comp("ML-DSA", "ML-DSA-65", quantum="SAFE")) == "PQ-BELOW-TOP"
    assert T.classify(comp("ML-KEM", "ML-KEM-1024", quantum="SAFE", category="kem")) == "PQ-TOP"
    assert T.classify(comp("SLH-DSA", "SLH-DSA-SHAKE-128s", quantum="SAFE")) == "PQ-BELOW-TOP"
    assert T.classify(comp("LMS", "lms.verify(...)", quantum="SAFE")) == "HASH-BASED-SIG"
    assert T.classify(comp("SHA-256", "hashlib.sha256(...)", quantum="SAFE", category="hash")) == "OTHER"


def test_ml_dsa_is_never_classical_dsa():
    for d in ('token "ML-DSA" in a string literal', 'token "ml_dsa" in a name', 'token "mldsa" in a name'):
        assert T.classify(comp("ML-DSA (FIPS 204)", d, quantum="SAFE")) == "PQ-LEVEL-UNSTATED", d
    assert T.classify(comp("DSA", "dsa.generate_private_key(...)")) == "DH-OR-DSA"


def test_lines_are_read_from_the_tree_a_neighbour_cannot_move_a_call_and_tests_can_be_skipped(tree):
    root = tree({"svc.py": "from cryptography.hazmat.primitives.asymmetric import rsa\n"
                           "k = rsa.generate_private_key(public_exponent=65537, key_size=2048)\n",
                 "tests/test_x.py": "ed25519\n",
                 "m.py": "SUITE = 'ML-KEM-1024'\nfrom nacl.signing import SigningKey  # ed25519\n",
                 "c.py": "# uses X25519 here\n"})
    report = {"components": [comp("RSA", "rsa.generate_private_key(...)", file="svc.py", line=2),
                             comp("Ed25519", file="tests/test_x.py", line=1),
                             comp("Ed25519", "import", file="m.py", line=2),
                             comp("X25519", file="c.py", line=1, category="kem")]}
    rows = T.triage(report, root)
    got = {(r["file"], r["triage"]) for r in rows}
    assert got == {("svc.py", "RSA-LT-3072"), ("tests/test_x.py", "CURVE-256"), ("m.py", "CURVE-256"),
                   ("c.py", "CURVE-256")}
    assert [r.get("hint") for r in rows if r["file"] == "c.py"] == ["comment line"]
    assert "tests/test_x.py" not in {r["file"] for r in T.triage(report, root, skip_tests=True)}
    # without a tree, classes come from the report only
    assert T.triage({"components": [comp("RSA", "from rsa import ...")]}, None)[0]["triage"] == "RSA-SIZE-UNKNOWN"


# ---------------------------------------------------------------- policies

D0 = dt.date(2026, 12, 5)
TOP, TRANS = T.POLICIES["top-level-2026-12"], T.POLICIES["transitional-ir8547"]


def row(triage, category="signature", quantum="VULNERABLE", file="a.go"):
    return {"triage": triage, "category": category, "quantum": quantum, "file": file, "line": 1, "primitive": "x"}


def test_the_nsa_list_is_refused_by_the_top_policy_and_broken_whatever_the_class():
    for c in ("CURVE-256", "EDDSA", "RSA-LT-3072", "DH-OR-DSA"):
        assert T.check_row(row(c), TOP, D0)[0] == "FAIL", c
    assert T.check_row(row("OTHER", "hash", "BROKEN"), TOP, D0)[0] == "FAIL"
    assert T.check_row(row("OTHER", "hash", "SAFE"), TOP, D0)[0] == "PASS"


def test_allowances_expire_and_purpose_matters():
    assert T.check_row(row("CLASSICAL-ROOT-SIZE"), TOP, D0)[0] == "PASS"
    assert T.check_row(row("CLASSICAL-ROOT-SIZE"), TOP, dt.date(2032, 1, 1))[0] == "FAIL"
    assert T.check_row(row("HYBRID-TOP", "kem", "SAFE"), TOP, D0)[0] == "PASS"
    assert T.check_row(row("HASH-BASED-SIG", "kem", "SAFE"), TOP, D0)[0] == "REVIEW"
    assert T.check_row(row("PQ-LEVEL-UNSTATED", "kem", "SAFE"), TOP, D0)[0] == "REVIEW"
    assert T.check_row(row("CURVE-256"), TRANS, D0)[0] == "PASS"
    assert T.check_row(row("CURVE-256"), TRANS, dt.date(2031, 1, 1))[0] == "FAIL"


def test_the_built_in_policies_are_the_prototype_files_plus_curve_other():
    """The two drafts were written as JSON files beside the prototype on 2026-12-05; the built-ins say the same, plus
    CURVE-OTHER, added after the held-out read of set 54 found brainpoolP384r1 graded as a classical root size."""
    assert TOP["deny"] == ["CURVE-256-CA", "CURVE-256", "EDDSA", "CURVE-OTHER", "RSA-LT-3072", "DH-OR-DSA"]
    assert TRANS["deny"] == []                # a P-256 CA key: denied at the top level, dated in the transitional
    assert TOP["allow_until"] == {"CLASSICAL-ROOT-SIZE": "2031-12-31", "HYBRID-RFC10024": "2030-12-31",
                                  "PQ-BELOW-TOP": "2030-12-31"}
    assert TRANS["allow_until"] == {"CURVE-256-CA": "2027-03-14",
                                    "CURVE-256": "2030-12-31", "EDDSA": "2030-12-31", "CURVE-OTHER": "2030-12-31",
                                    "RSA-LT-3072": "2030-12-31",
                                    "DH-OR-DSA": "2030-12-31", "CLASSICAL-ROOT-SIZE": "2035-12-31"}


def test_a_policy_file_naming_an_unknown_class_or_a_bad_date_is_refused(tmp_path):
    p = tmp_path / "p.json"
    p.write_text(json.dumps({"deny": ["CURVE-255"]}))
    with pytest.raises(ValueError, match="CURVE-255"):
        T.load_policy(str(p))
    p.write_text(json.dumps({"allow_until": {"CURVE-256": "soon"}}))
    with pytest.raises(ValueError):
        T.load_policy(str(p))


# ---------------------------------------------------------------- pq_discover

def test_go_java_js_c_rust_and_dependencies(tree):
    root = tree({
        "a.go": 'import "crypto/ecdsa"\nk, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)\n'
                'cfg.CurvePreferences = []tls.CurveID{tls.X25519MLKEM768}\n',
        "B.java": 'KeyPairGenerator g = KeyPairGenerator.getInstance("RSA");\ng.initialize(2048);\n'
                  'Signature.getInstance("SHA256withECDSA");\n',
        "c.ts": "crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });\njwt.sign(p, k, {algorithm: 'ES256'});\n",
        "d.c": 'EC_KEY *k = EC_KEY_new_by_curve_name(NID_secp384r1);\nSSL_CTX_set1_groups_list(ctx, "X25519MLKEM768:X25519");\n',
        "Cargo.toml": '[package]\nname="x"\n[dependencies]\ned25519-dalek = "2"\nlibcrux-ml-kem = "0.0.12"\n',
        "package.json": json.dumps({"dependencies": {"tweetnacl": "1", "@noble/post-quantum": "0.2"}}),
    })
    p = prims(D.scan(root))
    for want in [("a.go", "ECDSA/EC"), ("a.go", "ECC P-256"), ("a.go", "X25519MLKEM768 (RFC 10024)"),
                 ("B.java", "RSA"), ("B.java", "ECDSA/EC"), ("c.ts", "RSA"), ("c.ts", "ECDSA/EC"),
                 ("d.c", "ECC P-384"), ("Cargo.toml", "Ed25519"), ("Cargo.toml", "ML-KEM"),
                 ("package.json", "NaCl (Curve25519/Ed25519)"),
                 ("package.json", "noble post-quantum (ML-KEM/ML-DSA/SLH-DSA)")]:
        assert want in p


def test_a_hybrid_line_does_not_also_report_its_classical_half_and_ml_dsa_is_not_dsa(tree):
    root = tree({"d.c": 'SSL_CTX_set1_groups_list(ctx, "X25519MLKEM768");\n',
                 "s.rs": "use libcrux_ml_dsa::ml_dsa_65; // ML-DSA-65\n// SLH-DSA-SHAKE-128s\nlet a = \"ML-DSA\";\n",
                 "k.java": 'KeyPairGenerator.getInstance("DSA");\n'})
    p = prims(D.scan(root))
    assert ("d.c", "X25519MLKEM768 (RFC 10024)") in p and ("d.c", "X25519") not in p
    assert ("s.rs", "DSA") not in p and ("s.rs", "ML-DSA") in p
    assert ("k.java", "DSA") in p


def test_vendored_folders_are_skipped_and_listed(tree):
    root = tree({"node_modules/x/i.js": "crypto.createSign('RSA-SHA256')\n", "src/ok.js": "// nothing\n"})
    rep = D.scan(root)
    assert rep["components"] == [] and rep["not_scanned"] == ["node_modules"]
    assert rep["verdict"] == "NOTHING-VULNERABLE-FOUND"


def test_nginx_and_sshd(tree):
    root = tree({"etc/nginx/nginx.conf": "ssl_ecdh_curve X25519:prime256v1;\nssl_protocols TLSv1.2 TLSv1.3;\n",
                 "etc/ssh/sshd_config": "HostKeyAlgorithms ssh-ed25519,rsa-sha2-512\nKexAlgorithms mlkem768x25519-sha256\n"})
    p = prims(D.scan(root))
    for want in [("etc/nginx/nginx.conf", "X25519"), ("etc/nginx/nginx.conf", "ECC P-256"),
                 ("etc/ssh/sshd_config", "Ed25519"), ("etc/ssh/sshd_config", "RSA"),
                 ("etc/ssh/sshd_config", "mlkem768x25519 (OpenSSH hybrid)")]:
        assert want in p


def test_certificates_and_public_keys_are_parsed_and_triaged(tree):
    root = tree({"certs/rsa.crt": FX["rsa2048.crt"], "keys/p384.pub": FX["p384.pub"],
                 "keys/ed.pub": FX["ed.pub"], "certs/p384.crt": FX["p384.crt"]})
    rep = D.scan(root)
    d = {(c["file"], c["detail"]) for c in rep["components"]}
    for want in [("certs/rsa.crt", "certificate key: RSA (RSA-2048)"),
                 ("certs/rsa.crt", "certificate signature: sha256WithRSA"),
                 ("keys/p384.pub", "public key: EC (P-384)"), ("keys/ed.pub", "public key: Ed25519 (Ed25519)"),
                 ("certs/p384.crt", "certificate signature: ecdsa-with-SHA384")]:
        assert want in d
    got = {(r["file"], r["triage"]) for r in T.triage(rep, root)}
    assert ("certs/rsa.crt", "RSA-LT-3072") in got and ("keys/p384.pub", "CLASSICAL-ROOT-SIZE") in got


def test_a_private_key_is_reported_never_decoded_and_garbage_is_review(tree):
    root = tree({"k.key": "-----BEGIN " + "PRIVATE KEY-----\nTk9UIEEgUkVBTCBLRVk=\n-----END " + "PRIVATE KEY-----\n",
                 "bad.crt": "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n"})
    c = {x["file"]: x for x in D.scan(root)["components"]}
    assert c["k.key"]["detail"] == "private key present; contents not read"
    assert c["bad.crt"]["quantum"] == "REVIEW"


# ---------------------------------------------------------------- the command lines

def _cli(module, *args, cwd):
    return subprocess.run([sys.executable, "-m", f"entrovouch.{module}", *map(str, args)], cwd=cwd,
                          capture_output=True, text=True, encoding="utf-8")


def test_the_command_lines_keep_the_exit_code_contract(tree):
    repo = Path(__file__).resolve().parents[1]
    root = tree({"svc/a.go": 'k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)\n',
                 "svc/b.rs": "use libcrux_ml_kem::mlkem1024; // ML-KEM-1024\n"})
    out = root / "out"
    out.mkdir()
    r = _cli("pq_discover", root / "svc", "--json", out / "d.json", "--md", out / "d.md", cwd=repo)
    assert r.returncode == 1, r.stderr                    # something quantum-vulnerable was found
    assert (out / "d.md").read_text(encoding="utf-8").startswith("# ENTROVOUCH pq_discover")
    rep = json.loads((out / "d.json").read_text(encoding="utf-8"))
    assert rep["tool"] == "ENTROVOUCH pq_discover" and rep["verdict"] == "MIGRATION-NEEDED"
    r = _cli("pq_triage", out / "d.json", "--root", root / "svc", "--policy", "top-level-2026-12",
             "--date", "2026-12-05", "--json", out / "t.json", cwd=repo)
    assert r.returncode == 1, r.stderr                    # the P-256 rows FAIL the top-level policy
    t = json.loads((out / "t.json").read_text(encoding="utf-8"))
    assert t["policy_counts"] == {"FAIL": 2, "PASS": 1}    # ecdsa.GenerateKey and elliptic.P256 on one line
    assert {x["triage"] for x in t["rows"]} == {"CURVE-256", "PQ-TOP"}
    r = _cli("pq_triage", out / "d.json", "--root", root / "svc", cwd=repo)
    assert r.returncode == 0, r.stderr                    # no policy: a triage, not a verdict
    (out / "bad.json").write_text("{")
    assert _cli("pq_triage", out / "bad.json", cwd=repo).returncode == 2
    assert _cli("pq_triage", out / "d.json", "--policy", "no-such-policy", cwd=repo).returncode == 2
    assert _cli("pq_discover", root / "missing", cwd=repo).returncode == 2


def test_cbom_reports_are_triaged_too(tree):
    """The point of the fold: a `cbom` JSON report goes through the same triage as a pq_discover one."""
    from entrovouch.cbom import build_cbom
    from dataclasses import asdict
    root = tree({"k.py": "from cryptography.hazmat.primitives.asymmetric import rsa\n"
                         "key = rsa.generate_private_key(public_exponent=65537, key_size=2048)\n"})
    rep = asdict(build_cbom(root))
    rows = T.triage(rep, root)
    assert "RSA-LT-3072" in {r["triage"] for r in rows}


def test_the_three_misgradings_the_held_out_read_found_stay_fixed():
    """Set 54 (PRECISION_CORPUS.md), read 2026-12-05: each line below is the shape of a row graded wrong before the fix."""
    # python-ecdsa curves.py: brainpoolP384r1 is not P-384, though its name contains "p384"
    assert T.classify(comp("ECDSA/EC", ""), "ecdsa.curve_brainpoolp384r1,") == "CURVE-OTHER"
    assert T.classify(comp("X448", "")) == "CURVE-OTHER"
    assert T.classify(comp("ECDSA/EC", ""), "ec.SECP384R1,") == "CLASSICAL-ROOT-SIZE"
    # python-jose: an ECDSA row whose import line also names rsa is not an RSA row
    assert T.classify(comp("ECDSA/EC", ""), "from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa")         == "OTHER"
    assert T.classify(comp("RSA", ""), "from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa")         == "RSA-SIZE-UNKNOWN"
    # fips205 benches: a line listing 128f ... 256f accepts the lower levels
    line = "slh_dsa_sha2_128f, slh_dsa_sha2_128s, slh_dsa_sha2_192f, slh_dsa_sha2_192s, slh_dsa_sha2_256f,"
    assert T.classify(comp("SLH-DSA", "", quantum="SAFE", category="signature"), line) == "PQ-BELOW-TOP"
    assert T.classify(comp("X25519/Curve25519", "", category="kem"), '"SecP384r1MLKEM1024", "X25519MLKEM768"')         == "HYBRID-RFC10024"


def test_a_report_path_outside_the_root_is_not_read(tmp_path):
    """The report is input: a path in it that leaves --root (`../`, absolute) is never opened."""
    (tmp_path / "root").mkdir()
    (tmp_path / "root" / "x.py").write_text("inside\n", encoding="utf-8")
    (tmp_path / "secret.txt").write_text("outside\n", encoding="utf-8")
    cache = {}
    root = tmp_path / "root"
    assert T._lines(root, "x.py", cache) == ["inside"]
    assert T._lines(root, "../secret.txt", cache) is None                 # not read
    assert T._lines(root, str(tmp_path / "secret.txt"), cache) is None
    assert T._lines(root, (tmp_path / "secret.txt").as_posix(), cache) is None

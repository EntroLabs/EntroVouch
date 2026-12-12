"""Text can fail an RSA row and never pass one: a size a line states is RSA-SIZE-STATED, and CLASSICAL-ROOT-SIZE is
a parsed key's modulus. The weakest of several classes is taken by an order of its own. A status a report does not
give is REVIEW. A modulus is a positive number, an EC key is a point of its curve, a key of a fixed size is that
size, a certificate names one signature algorithm, and the values a keystore or OpenSSL's trust data keep beside
their entries are labels and identifiers of a bounded size.

Every key, certificate and keystore here is built from bytes in this file; none is a real key.
"""
from __future__ import annotations

import datetime as dt

import pytest

from entrovouch import pq_discover as D
from entrovouch import pq_triage as T
from test_pq_key_rows_hybrid_lines_and_walk import _jks
from test_pq_review_status_file_rows_and_group_list_forms import _graded
from test_pq_split_directives_strict_structures_and_spellings import (FRIENDLY_NAME, LOCAL_KEY_ID, ML_CERT, ML_DSA_87,
                                                                      _attribute, _container, _mac, _ml_bag, _plain,
                                                                      _request, _store)
from test_pq_swept_parts_expression_sizes_and_list_ends import EC, ML_SPKI, _certificate, _named, _scan
from test_pq_unread_is_never_clean_or_pass import KEY_BYTES, _der, _oid, _pem, _seq, _ssh_blob, _write

D0 = dt.date(2026, 12, 8)
TOP, TRANS = T.POLICIES["top-level-2026-12"], T.POLICIES["transitional-ir8547"]
P256, P384, ED25519 = "1.2.840.10045.3.1.7", "1.3.132.0.34", "1.3.101.112"
ML_ROWS = [("ML-DSA-87", "PASS"), ("ML-DSA-87", "PASS")]
EXPONENT = _der(0x02, b"\x01\x00\x01")
UNPARSED_STORE = ("unparsed keystore", "REVIEW")
UNPARSED_TRUST = ("unparsed TRUSTED CERTIFICATE", "REVIEW")


def _rsa_public_key(modulus: bytes) -> bytes:
    return _seq(_der(0x02, modulus), EXPONENT)


def _rsa_classes(tmp_path, files, policy=TOP):
    _rep, rows = _graded(_write(tmp_path, files), policy)
    return [(r["triage"], r["policy_verdict"]) for r in rows if r["primitive"] == "RSA"]


# ------------------------------------------------------------------ text states a size, a key measures one

STATES_A_LARGE_SIZE = {
    "a.c": "int rsa_bits = 4096;\n",
    "b.cnf": "[ req ]\ndefault_bits = 4096\n",
    "c.rs": "let k = Rsa::generate(4096)?;\n",
    "d.go": "k, _ := rsa.GenerateKey(rand.Reader, 4096)\n",
    "e.conf": "ssh-keygen -t rsa -b 4096 -f key\n",
    "f.js": "generateKeyPairSync('rsa', { modulusLength: 8192 })\n",
    # each of these is a smaller key than the number on its line
    "g.c": "int rsa_bits = 4096\n\n    / 2;\n",
    "h.c": "#define RSA_KEY_BITS 4096 \\\n        / 2\n",
    "i.c": "void g(int *rsa_bits) {\n    *rsa_bits = 4096\n        / 2;\n}\n",
    "j.js": "generateKeyPairSync('rsa', {modulusLength:4096 >> shift})\n",
    "k.c": "int rsa_bits = 4096;\nrsa_bits >>= 1;\n",
}


@pytest.mark.parametrize("policy", [TOP, TRANS], ids=["top", "transitional"])
def test_no_rsa_row_passes_on_a_size_that_text_states(tmp_path, policy):
    _rep, rows = _graded(_write(tmp_path, STATES_A_LARGE_SIZE), policy)
    rsa = [r for r in rows if r["primitive"] == "RSA"]
    assert {r["file"] for r in rsa} == set(STATES_A_LARGE_SIZE)
    assert {r["triage"] for r in rsa} <= {"RSA-SIZE-STATED", "RSA-SIZE-UNKNOWN"}
    assert {r["policy_verdict"] for r in rsa} == {"REVIEW"}
    by_file = {r["file"]: r["triage"] for r in rsa if r["line"] == 1 or r["file"] == "b.cnf"}
    for name in ("a.c", "b.cnf", "c.rs", "d.go", "e.conf", "f.js"):
        assert by_file[name] == "RSA-SIZE-STATED", name


def test_a_report_row_that_states_a_size_is_stated_and_not_measured():
    row = {"primitive": "RSA", "category": "signature", "quantum": "VULNERABLE", "file": "gen.py", "line": 1}
    assert T.classify({**row, "detail": "rsa.generate_private_key key_size=4096"}) == "RSA-SIZE-STATED"
    assert T.classify({**row, "detail": "rsa.generate_private_key"}, "", "key_size=4096)") == "RSA-SIZE-STATED"
    assert T.classify({**row, "detail": "rsa.generate_private_key"}, "", "key_size=bits)") == "RSA-SIZE-UNKNOWN"
    # text still fails a row: a size below 3072 beside a large one is the row's size
    stated = {**row, "detail": "rsa.generate_private_key key_size=4096"}
    assert T.classify(stated, "", "key_size=2048)") == "RSA-LT-3072"
    assert T.classify({**row, "detail": "rsa.generate_private_key key_size=2048"}) == "RSA-LT-3072"
    # and a parsed key has the length of its modulus
    assert T.classify({**row, "detail": "", "key": "RSA (RSA-4096)"}) == "CLASSICAL-ROOT-SIZE"
    assert T.classify({**row, "detail": "", "key": "RSA (RSA-2048)"}) == "RSA-LT-3072"


def test_a_parsed_key_of_3072_bits_or_more_is_the_classical_root_size(tmp_path):
    files = {"big.pem": _pem("RSA PUBLIC KEY", _rsa_public_key(b"\x00" + b"\xc5" * 512)),
             "small.pem": _pem("RSA PUBLIC KEY", _rsa_public_key(b"\x00" + b"\xc5" * 256)),
             "text.c": "int rsa_bits = 4096;\n"}
    _rep, rows = _graded(_write(tmp_path, files))
    assert {r["file"]: (r["triage"], r["policy_verdict"]) for r in rows} == {
        "big.pem": ("CLASSICAL-ROOT-SIZE", "PASS"), "small.pem": ("RSA-LT-3072", "FAIL"),
        "text.c": ("RSA-SIZE-STATED", "REVIEW")}


def test_a_policy_of_ones_own_can_allow_a_stated_size():
    row = {"triage": "RSA-SIZE-STATED", "primitive": "RSA", "category": "signature", "quantum": "VULNERABLE",
           "file": "a.c", "line": 1}
    own = {"deny": [], "allow_until": {"RSA-SIZE-STATED": "2031-12-31"}, "kem": [], "signature": []}
    assert T.check_row(row, own, D0)[0] == "PASS"
    assert T.check_row(row, own, dt.date(2032, 1, 1))[0] == "FAIL"
    assert T.check_row(row, TOP, D0)[0] == T.check_row(row, TRANS, D0)[0] == "REVIEW"
    assert "RSA-SIZE-STATED" in T.ORDER and len(T.ORDER) == 17


@pytest.mark.parametrize("text,stated", [
    ("int rsa_bits = 4096 // strong\n    / 2;\n", False),
    ("int rsa_bits = 4096 // strong\n    * n;\n", False),
    ("int rsa_bits = 4096 // strong\n", True),
    ("int rsa_bits = 4096 // strong\nint next = 1;\n", True),
    ("#define RSA_KEY_BITS 4096 ## U\n", False),
    ("rsa_bits = 4096 # strong\n", True),
], ids=["then_a_division", "then_a_product", "then_nothing", "then_a_statement", "token_pasting", "a_hash_comment"])
def test_a_comment_ends_a_line_and_the_next_line_is_asked_what_a_line_end_asks(tmp_path, text, stated):
    rep = D.scan(_write(tmp_path, {"a.c": text}))
    detail = [c["detail"] for c in rep["components"] if c["primitive"] == "RSA"][0]
    assert ("key_size=4096" in detail) is stated, detail
    assert _rsa_classes(tmp_path / "t", {"a.c": text}) == [
        ("RSA-SIZE-STATED" if stated else "RSA-SIZE-UNKNOWN", "REVIEW")]


def test_a_python_comment_ends_a_line_too(tmp_path):
    row = {"primitive": "RSA", "category": "signature", "quantum": "VULNERABLE", "detail": "rsa.generate_private_key"}
    assert T.rsa_size("RSA", "key = generate(65537, key_size=4096  # strong", "    // 2)", "", True) is None
    assert T.rsa_size("RSA", "key = generate(65537, key_size=4096  # strong", "    )", "", True) == 4096
    assert T.classify(row, "", "key = generate(65537, key_size=4096  # strong", "    // 2)") == "RSA-SIZE-UNKNOWN"


@pytest.mark.parametrize("digits", ["4٠٩٦", "4０９６", "٤٠٩٦"],
                         ids=["arabic_indic_after_4", "fullwidth_after_4", "arabic_indic"])
def test_a_size_is_written_in_the_digits_0_to_9(tmp_path, digits):
    rep = D.scan(_write(tmp_path, {"a.cnf": f"[ req ]\ndefault_bits = {digits}\n",
                                   "b.cnf": "[ req ]\ndefault_bits = 4096\n"}))
    details = {c["file"]: c["detail"] for c in rep["components"] if c["primitive"] == "RSA"}
    assert "key_size" not in details["a.cnf"] and "key_size=4096" in details["b.cnf"]
    assert T.rsa_size("RSA", f"default_bits = {digits}") is None
    # a small number in another script lowers nothing either, and a policy date is in these digits
    assert T.rsa_size("RSA", "default_bits = 2٠٤٨") is None
    assert T.rsa_size("RSA", "default_bits = 2048") == 2048


# ------------------------------------------------------------------ the weakest class

def test_the_weakest_of_several_classes_is_by_its_own_order():
    assert sorted(T.WEAKEST_FIRST) == sorted(T.ORDER) and T.WEAKEST_FIRST != T.ORDER
    for weaker, stronger in [("PQ-BELOW-TOP", "HYBRID-TOP"), ("PQ-LEVEL-UNSTATED", "PQ-TOP"),
                             ("PQ-LEVEL-UNSTATED", "HYBRID-TOP"), ("DH-OR-DSA", "RSA-SIZE-UNKNOWN"),
                             ("PQ-PRE-STANDARD", "CLASSICAL-ROOT-SIZE"), ("RSA-SIZE-STATED", "CLASSICAL-ROOT-SIZE"),
                             ("OTHER", "PQ-TOP"), ("HYBRID-RFC10024", "HYBRID-TOP"), ("CURVE-256", "PQ-TOP")]:
        assert T._weakest([stronger, weaker]) == T._weakest([weaker, stronger]) == weaker
    # every class the top-level policy denies comes before every class it does not
    assert TOP["deny"] and set(TOP["deny"]) == set(T.WEAKEST_FIRST[:len(TOP["deny"])])


def test_a_top_hybrid_on_the_line_does_not_hide_a_lower_level(tmp_path):
    late = dt.date(2031, 6, 1)
    files = {"a.conf": "Groups = SecP384r1MLKEM1024:mlkem768x25519\n",
             "b.conf": "Groups = SecP384r1MLKEM1024:MLKEM768\n",
             "c.conf": "Groups = SecP384r1MLKEM1024\n"}
    rep = D.scan(_write(tmp_path, files))
    rows = T.build([("r", rep)], tmp_path, TOP, late)["rows"]
    got = {(r["file"], r["primitive"]): (r["triage"], r["policy_verdict"]) for r in rows}
    assert {v for (f, _p), v in got.items() if f == "a.conf"} == {("PQ-BELOW-TOP", "FAIL")}
    assert got[("b.conf", "ML-KEM")] == ("PQ-BELOW-TOP", "FAIL")
    assert {v for (f, _p), v in got.items() if f == "c.conf"} == {("HYBRID-TOP", "PASS")}


# ------------------------------------------------------------------ a status a report does not give

@pytest.mark.parametrize("status", ["review", "safe", "Safe", "", "SAFE ", "MADE-UP", None, 1, ["SAFE"]])
def test_a_status_this_version_does_not_have_is_review(status):
    row = {"triage": "PQ-TOP", "primitive": "ML-KEM-1024", "category": "kem", "quantum": status, "file": "a.go",
           "line": 1, "detail": "ML-KEM-1024"}
    assert T.check_row(row, TOP, D0)[0] == "REVIEW"
    assert T.check_row({**row, "quantum": "SAFE"}, TOP, D0)[0] == "PASS"
    assert T.check_row({**row, "quantum": "PQ-PENDING"}, TOP, D0)[0] == "PASS"


# ------------------------------------------------------------------ a modulus is a positive number

NEGATIVE = b"\xff" * 383 + b"\x01"                    # the top bit set and no zero byte before it: a negative number
POSITIVE = b"\x00" + NEGATIVE                         # 3072 bits


def test_a_negative_or_padded_modulus_is_not_a_key(tmp_path):
    rsa = _seq(_oid("1.2.840.113549.1.1.1"), _der(0x05, b""))
    for i, modulus in enumerate([NEGATIVE, b"\x00" + b"\x7f" * 384, b"", b"\x00"]):
        key = _rsa_public_key(modulus)
        for name, body in (("a.pem", _pem("RSA PUBLIC KEY", key)),
                           ("b.pem", _pem("PUBLIC KEY", _seq(rsa, _der(0x03, b"\x00" + key))))):
            rep, rows, not_parsed = _scan(tmp_path / f"n{i}{name[0]}", name, body)
            assert [(p, v) for p, v in _named(rows)] == [(f"unparsed {name == 'a.pem' and 'RSA ' or ''}PUBLIC KEY",
                                                          "REVIEW")], (modulus[:2], rows)
            assert not_parsed == [name] and rep["verdict"] == "REVIEW-NEEDED"
    rep, rows, not_parsed = _scan(tmp_path / "ok", "a.pem", _pem("RSA PUBLIC KEY", _rsa_public_key(POSITIVE)))
    assert [(r["key"], r["triage"], r["policy_verdict"]) for r in rows] == [
        ("RSA (RSA-3072)", "CLASSICAL-ROOT-SIZE", "PASS")] and not not_parsed
    # the exponent is a positive number too
    bad_exponent = _seq(_der(0x02, POSITIVE), _der(0x02, b"\xff\x00\x01"))
    rep, rows, not_parsed = _scan(tmp_path / "e", "a.pem", _pem("RSA PUBLIC KEY", bad_exponent))
    assert not_parsed == ["a.pem"]


def test_an_openssh_rsa_key_with_a_negative_modulus_is_not_a_key(tmp_path):
    def line(modulus):
        return "ssh-rsa " + _ssh_blob(b"ssh-rsa", b"\x01\x00\x01", modulus) + " me\n"

    rep, rows = _graded(_write(tmp_path / "neg", {"id.pub": line(NEGATIVE)}))
    assert [(r["primitive"], r["policy_verdict"]) for r in rows] == [("file not parsed", "REVIEW")]
    assert [d["file"] for d in rep["files_not_parsed"]] == ["id.pub"]
    _rep, rows = _graded(_write(tmp_path / "pos", {"id.pub": line(POSITIVE)}))
    assert [(r["key"], r["triage"], r["policy_verdict"]) for r in rows] == [
        ("ssh-rsa (RSA-3072)", "CLASSICAL-ROOT-SIZE", "PASS")]


# ------------------------------------------------------------------ an EC key is a point of its curve

def _ec_key(curve, point):
    return _seq(_seq(_oid(EC), _oid(curve)), _der(0x03, b"\x00" + point))


@pytest.mark.parametrize("point,fits", [
    (b"\x04" + bytes(range(1, 97)), True),             # uncompressed, 2 * 48 bytes
    (b"\x02" + bytes(range(1, 49)), True),             # compressed
    (b"\x03" + bytes(range(1, 49)), True),
    (b"\x04" + bytes(range(1, 65)), False),            # a P-256 point under P-384's name
    (b"\x04", False), (b"", False),
    (b"\x05" + bytes(range(1, 97)), False),            # not a point's first byte
    (b"\x04" + bytes(range(1, 98)), False),
], ids=["uncompressed", "compressed_02", "compressed_03", "of_p256", "one_byte", "empty", "first_byte_05",
        "one_byte_more"])
def test_an_ec_key_is_a_point_of_the_curve_it_names(tmp_path, point, fits):
    for name, body in (("k.pem", _pem("PUBLIC KEY", _ec_key(P384, point))),
                       ("c.crt", _pem("CERTIFICATE", _certificate(_ec_key(P384, point), "1.2.840.10045.4.3.3")))):
        rep, rows, not_parsed = _scan(tmp_path / name[0], name, body)
        if fits:
            assert ("ECDSA/EC", "PASS") in _named(rows) and not not_parsed, rows
            assert "EC (P-384)" in [r.get("key") for r in rows]
        else:
            assert [v for _p, v in _named(rows)] == ["REVIEW"] and not_parsed == [name], rows
    assert D._point_fits("P-521", b"\x00\x04" + bytes(132)) and not D._point_fits("P-521", b"\x00\x04" + bytes(130))
    assert D._point_fits("P-256", b"\x00\x04" + bytes(64)) and not D._point_fits("P-256", b"\x01\x04" + bytes(64))


# ------------------------------------------------------------------ a key of a fixed size, and no parameters

def _fixed(oid, size, *parameters):
    return _seq(_seq(_oid(oid), *parameters), _der(0x03, b"\x00" + bytes(size)))


@pytest.mark.parametrize("oid,name", [(ML_DSA_87, "ML-DSA-87"), ("2.16.840.1.101.3.4.4.3", "ML-KEM-1024"),
                                      (ED25519, "Ed25519"), ("1.3.101.111", "X448"),
                                      ("2.16.840.1.101.3.4.3.20", "SLH-DSA-SHA2-128s")])
def test_a_key_of_a_fixed_size_is_that_size_and_carries_no_parameters(tmp_path, oid, name):
    size = KEY_BYTES.get(oid, 32)
    rep, rows, not_parsed = _scan(tmp_path / "ok", "k.pem", _pem("PUBLIC KEY", _fixed(oid, size)))
    assert [r["key"] for r in rows] == [f"{name} ({name})"] and not not_parsed
    for i, bad in enumerate([_fixed(oid, size + 1), _fixed(oid, size - 1), _fixed(oid, 0),
                             _fixed(oid, size, _der(0x05, b"")),
                             _fixed(oid, size, _rsa_public_key(POSITIVE))]):
        rep, rows, not_parsed = _scan(tmp_path / f"bad{i}", "k.pem", _pem("PUBLIC KEY", bad))
        assert _named(rows) == [("unparsed PUBLIC KEY", "REVIEW")] and not_parsed == ["k.pem"], (i, rows)


def test_an_rsa_key_under_a_post_quantum_identifier_is_not_that_key(tmp_path):
    hidden = _seq(_seq(_oid(ML_DSA_87)), _der(0x03, b"\x00" + _rsa_public_key(POSITIVE)))
    rep, rows, not_parsed = _scan(tmp_path, "k.pem", _pem("PUBLIC KEY", hidden))
    assert _named(rows) == [("unparsed PUBLIC KEY", "REVIEW")] and rep["verdict"] == "REVIEW-NEEDED"


# ------------------------------------------------------------------ one signature algorithm, named twice

def test_a_certificate_that_names_two_signature_algorithms_is_not_read(tmp_path):
    for i, inner in enumerate([ED25519, "1.2.840.113549.1.1.11"]):
        two = _certificate(ML_SPKI, inner, outer=_seq(_oid(ML_DSA_87)))
        rep, rows, not_parsed = _scan(tmp_path / f"two{i}", "a.crt", _pem("CERTIFICATE", two))
        assert _named(rows) == [("unparsed CERTIFICATE", "REVIEW")] and not_parsed == ["a.crt"], rows
    # the same identifier with and without a parameter is two names as well
    null = _certificate(ML_SPKI, "1.2.840.113549.1.1.11",
                        outer=_seq(_oid("1.2.840.113549.1.1.11"), _der(0x05, b"")))
    rep, rows, not_parsed = _scan(tmp_path / "null", "a.crt", _pem("CERTIFICATE", null))
    assert not_parsed == ["a.crt"]
    rep, rows, not_parsed = _scan(tmp_path / "one", "a.crt", _pem("CERTIFICATE", _certificate(ML_SPKI, ML_DSA_87)))
    assert _named(rows) == ML_ROWS and rep["verdict"] == "NOTHING-VULNERABLE-FOUND" and not not_parsed


# ------------------------------------------------------------------ an OpenSSH line beside a PEM block

def _ecdsa_line(kind, curve, point_bytes):
    return f"{kind} " + _ssh_blob(kind.encode(), curve.encode(), b"\x04" + bytes(point_bytes)) + " host\n"


@pytest.mark.parametrize("ext", ["pem", "crt", "key"])
def test_an_ecdsa_line_beside_a_pem_block_holds_the_curve_of_its_type(tmp_path, ext):
    block = _pem("CERTIFICATE", ML_CERT).decode()
    name = f"k.{ext}"
    wrong = block + _ecdsa_line("ecdsa-sha2-nistp521", "nistp256", 64)
    rep, rows, not_parsed = _scan(tmp_path / "wrong", name, wrong)
    assert sorted(_named(rows)) == sorted(ML_ROWS + [("unparsed OpenSSH key lines", "REVIEW")]), rows
    assert not_parsed == [name] and rep["verdict"] == "REVIEW-NEEDED"
    assert [r["line"] for r in rows if r["primitive"].startswith("unparsed")] == [block.count("\n") + 1]
    other = block + "ssh-rsa " + _ssh_blob(b"ssh-ed25519", bytes(32)) + " host\n"
    rep, rows, not_parsed = _scan(tmp_path / "other", name, other)
    assert ("unparsed OpenSSH key lines", "REVIEW") in _named(rows) and not_parsed == [name]
    right = block + _ecdsa_line("ecdsa-sha2-nistp521", "nistp521", 132)
    rep, rows, not_parsed = _scan(tmp_path / "right", name, right)
    assert [r["key"] for r in rows if r["primitive"] == "ECDSA/EC"] == ["ecdsa-sha2-nistp521 (P-521)"]
    assert not not_parsed
    # words around a block that are no key blob stay the text they are
    words = block + "ssh-rsa keys are listed in the next section\necdsa-sha2-nistp256 is the old default\n"
    rep, rows, not_parsed = _scan(tmp_path / "words", name, words)
    assert _named(rows) == ML_ROWS and rep["verdict"] == "NOTHING-VULNERABLE-FOUND" and not not_parsed


# ------------------------------------------------------------------ Cargo's other spellings, a request in DER

@pytest.mark.parametrize("table", ["dev-dependencies", "dev_dependencies", "build_dependencies",
                                   "target.'cfg(unix)'.dev_dependencies", "target.'cfg(unix)'.build-dependencies"])
def test_cargo_tables_are_read_in_both_spellings(tmp_path, table):
    rep = D.scan(_write(tmp_path, {"Cargo.toml": f'[package]\nname = "x"\n\n[{table}]\nrsa = "0.9"\n'}))
    assert [(c["primitive"], c.get("dependency")) for c in rep["components"]] == [("RSA", "rsa")]
    assert rep["verdict"] == "MIGRATION-NEEDED"
    rep = D.scan(_write(tmp_path / "none", {"Cargo.toml": '[package]\nname = "x"\n\n[features]\nrsa = []\n'}))
    assert rep["components"] == []


def test_a_certificate_request_in_a_der_file_is_read(tmp_path):
    rsa_spki = _seq(_seq(_oid("1.2.840.113549.1.1.1"), _der(0x05, b"")),
                    _der(0x03, b"\x00" + _rsa_public_key(b"\x00" + b"\xc5" * 256)))
    info = _seq(_der(0x02, b"\x00"), _seq(), rsa_spki, _der(0xA0, b""))
    request = _seq(info, _seq(_oid("1.2.840.113549.1.1.11"), _der(0x05, b"")), _der(0x03, b"\x00\x01"))
    for name in ("req.der", "req.pem"):
        rep, rows, not_parsed = _scan(tmp_path / name[4:], name, request)
        assert [r["detail"].split(":")[0] for r in rows] == ["certificate request key",
                                                             "certificate request signature"], rows
        assert rows[0]["key"] == "RSA (RSA-2048)" and rows[0]["triage"] == "RSA-LT-3072" and not not_parsed
    rep, rows, not_parsed = _scan(tmp_path / "ml", "req.der", _request())
    assert _named(rows) == ML_ROWS and not not_parsed
    # an element beside the ones a request holds is still not passed over, and a certificate is still a certificate
    rep, rows, not_parsed = _scan(tmp_path / "more", "req.der", _request(_der(0x04, b"more")))
    assert not_parsed == ["req.der"]
    rep, rows, not_parsed = _scan(tmp_path / "cert", "c.der", ML_CERT)
    assert [r["detail"].split(":")[0] for r in rows] == ["certificate key", "certificate signature"]


# ------------------------------------------------------------------ labels and identifiers are bounded

def test_what_a_label_and_a_plain_value_are():
    assert D._is_label("example alias".encode("utf-16-be"), "utf-16-be") and D._is_label(b"", "utf-8")
    assert D._is_label(("a" * 256).encode(), "utf-8") and not D._is_label(("a" * 257).encode(), "utf-8")
    for raw in (b"tab\there", b"nul\x00", b"\x7f", "c1\u0085".encode(), b"\xff\xfe not utf-8"):
        assert not D._is_label(raw, "utf-8"), raw
    assert not D._is_label(b"\xd8\x00", "utf-16-be")              # half of a surrogate pair
    plain = [_der(0x06, b"\x2a\x03"), _der(0x05, b""), _der(0x01, b"\xff"), _der(0x02, b"\x08\x00"),
             _der(0x04, bytes(64)), _der(0x0C, b"label"), _der(0x1E, "label".encode("utf-16-be")),
             _seq(_der(0x31, _der(0x13, b"label"))), _der(0xA0, _seq(_der(0x06, b"\x2a\x03")))]
    assert D._plain_values(b"".join(plain)) and D._plain_values(b"")
    for other in [_der(0x04, bytes(65)), _der(0x02, bytes(9)), _der(0x03, b"\x00"), _der(0x19, b"label"),
                  _der(0x12, b"123"), _der(0x15, b"label"), _der(0x80, b"x"), _der(0x0C, b"a\x01"),
                  _der(0x1E, b"\x00"), _der(0x0C, b"a" * 257), b"\x04\x81\x01x", b"\x04\x05x",
                  _seq(_seq(_der(0x04, bytes(65)))), _der(0x24, _der(0x04, b"part")), _der(0x2C, _der(0x0C, b"part")),
                  _der(0x60, _der(0x04, b"x"))]:
        assert not D._plain_values(other), other[:4]
    deep = _der(0x05, b"")
    for _n in range(D._SWEEP_DEPTH + 2):
        deep = _seq(deep)
    assert not D._plain_values(deep)


def _named_bag(value):
    return _plain(_ml_bag(_der(0x31, _attribute(FRIENDLY_NAME, value))))


KEY = _rsa_public_key(b"\x00" + b"\xc5" * 128)        # a PKCS #1 RSA public key: it carries no identifier
NOT_A_LABEL_OR_AN_IDENTIFIER = {
    "a key in a GraphicString": _named_bag(_der(0x19, KEY)),
    "a key in a NumericString": _named_bag(_der(0x12, KEY)),
    "a key in a VideotexString": _named_bag(_der(0x15, KEY)),
    "a key in a BIT STRING": _named_bag(_der(0x03, b"\x00" + KEY)),
    "a key in a context tag": _named_bag(_der(0x80, KEY)),
    "a byte and a key in a BMPString": _named_bag(_der(0x1E, b"A" + KEY)),
    "a byte and a key in a UTF8String": _named_bag(_der(0x0C, b"A" + KEY)),
    "text in a string type no label is written in": _named_bag(_der(0x19, b"example")),
    "a label of 257 characters": _named_bag(_der(0x1E, ("a" * 257).encode("utf-16-be"))),
    "a label with a control character": _named_bag(_der(0x1E, "a\x07b".encode("utf-16-be"))),
    "a key identifier of 65 bytes": _plain(_ml_bag(_der(0x31, _attribute(LOCAL_KEY_ID, _der(0x04, bytes(65)))))),
    "a byte and a key as the key identifier": _plain(_ml_bag(_der(0x31, _attribute(LOCAL_KEY_ID,
                                                                                    _der(0x04, b"A" + KEY))))),
    "a byte and a key as the MAC's salt": _store(
        _container(_seq(_container(_seq(_ml_bag())))),
        _seq(_seq(_seq(_oid("2.16.840.1.101.3.4.2.1"), _der(0x05, b"")), _der(0x04, bytes(32))),
             _der(0x04, b"A" + KEY), _der(0x02, b"\x08\x00"))),
    "a salt of 65 bytes": _store(
        _container(_seq(_container(_seq(_ml_bag())))),
        _seq(_seq(_seq(_oid("2.16.840.1.101.3.4.2.1"), _der(0x05, b"")), _der(0x04, bytes(32))),
             _der(0x04, bytes(65)), _der(0x02, b"\x08\x00"))),
    "a count of nine bytes": _store(
        _container(_seq(_container(_seq(_ml_bag())))),
        _seq(_seq(_seq(_oid("2.16.840.1.101.3.4.2.1"), _der(0x05, b"")), _der(0x04, bytes(32))),
             _der(0x04, b"salt"), _der(0x02, b"\x01" + bytes(8)))),
}


@pytest.mark.parametrize("what", sorted(NOT_A_LABEL_OR_AN_IDENTIFIER))
def test_a_pkcs12_value_that_is_no_label_and_no_identifier_is_named(tmp_path, what):
    rep, rows, not_parsed = _scan(tmp_path, "s.p12", NOT_A_LABEL_OR_AN_IDENTIFIER[what])
    assert UNPARSED_STORE in _named(rows) and not_parsed == ["s.p12"], (what, rows)
    assert rep["verdict"] == "REVIEW-NEEDED"


def test_labels_and_identifiers_at_their_bounds_are_what_a_keystore_holds(tmp_path):
    attributes = _der(0x31, _attribute(FRIENDLY_NAME, _der(0x1E, ("a" * 256).encode("utf-16-be")))
                      + _attribute(LOCAL_KEY_ID, _der(0x04, bytes(range(64))))
                      + _attribute("2.16.840.1.113894.746875.1.1", _der(0x06, b"\x55\x1d\x25\x00"))
                      + _attribute("1.3.6.1.4.1.311.17.1", _der(0x1E, "Microsoft Software".encode("utf-16-be")))
                      + _attribute("1.3.6.1.4.1.311.17.2", _der(0x05, b"")))
    mac = _seq(_seq(_seq(_oid("2.16.840.1.101.3.4.2.3"), _der(0x05, b"")), _der(0x04, bytes(64))),
               _der(0x04, bytes(range(64))), _der(0x02, b"\x00\x80\x00\x00"))
    store = _store(_container(_seq(_container(_seq(_ml_bag(attributes))))), mac)
    rep, rows, not_parsed = _scan(tmp_path, "s.p12", store)
    assert UNPARSED_STORE not in _named(rows) and not not_parsed, rows
    assert rep["verdict"] == "NOTHING-VULNERABLE-FOUND"
    assert _mac() and rep["components"]


@pytest.mark.parametrize("alias,named", [
    (b"example alias", False), ("café 鍵".encode(), False), (b"a" * 256, False), (b"", False),
    (b"a" * 257, True), (b"A" + KEY, True), (_der(0x19, KEY), True), (b"tab\there", True), (b"\xff\xfe", True),
], ids=["words", "other_scripts", "256_characters", "empty", "257_characters", "a_byte_and_a_key",
        "a_key_in_a_string", "a_tab", "not_utf_8"])
def test_a_jks_alias_is_a_label(tmp_path, alias, named):
    rep, rows, not_parsed = _scan(tmp_path, "s.jks", _jks([(alias, ML_CERT)]) + bytes(20))
    assert (UNPARSED_STORE in _named(rows)) is named and (not_parsed == ["s.jks"]) is named, rows


TRUST = _seq(_oid("1.3.6.1.5.5.7.3.1"))


@pytest.mark.parametrize("aux,named", [
    (_seq(TRUST, _der(0x0C, b"example"), _der(0x04, bytes(20))), False),
    (_seq(TRUST, _der(0xA0, _seq(_oid("1.3.6.1.5.5.7.3.2"))), _der(0x0C, b"example"), _der(0x04, bytes(64)),
          _der(0xA1, _seq(_seq(_oid("1.2.840.113549.2.5"), _der(0x05, b""))))), False),
    (_seq(TRUST, _der(0x04, b"A" + KEY)), True),
    (_seq(TRUST, _der(0x04, bytes(65))), True),
    (_seq(TRUST, _der(0x0C, b"A" + KEY)), True),
    (_seq(TRUST, _der(0x0C, b"a" * 257)), True),
    (_seq(TRUST, _der(0xA1, _der(0x03, b"\x00" + KEY))), True),
    (_seq(TRUST, _der(0xA1, _seq(_der(0x19, b"example")))), True),
], ids=["alias_and_key_id", "every_field", "a_byte_and_a_key_as_the_key_id", "a_key_id_of_65_bytes",
        "a_byte_and_a_key_as_the_alias", "an_alias_of_257_characters", "a_bit_string", "another_string_type"])
def test_openssl_trust_data_holds_labels_identifiers_and_lists(tmp_path, aux, named):
    rep, rows, not_parsed = _scan(tmp_path, "t.pem", _pem("TRUSTED CERTIFICATE", ML_CERT + aux))
    if named:
        assert sorted(_named(rows)) == sorted(ML_ROWS + [UNPARSED_TRUST]) and not_parsed == ["t.pem"], rows
        assert rep["verdict"] == "REVIEW-NEEDED"
    else:
        assert _named(rows) == ML_ROWS and rep["verdict"] == "NOTHING-VULNERABLE-FOUND" and not not_parsed, rows

"""An RSA size of 3072 or more is taken only where the number is seen to end; a length and an object identifier
are read in DER only; a certificate's extensions are read in the shape RFC 5280 gives them; a key standing in a
character string or a keystore alias is not passed over; an EC key's parameter is a curve; an OpenSSH ECDSA key
holds the curve of its type; a hybrid row takes the weakest level its line names; a cited line is read a fixed
number of times; and a file whose whole name is an extension is read.

Every key, certificate and keystore here is built from bytes in this file; none is a real key.
"""
from __future__ import annotations

import codecs

import pytest

from _speed import SLOW
from entrovouch import pq_discover as D
from entrovouch import pq_triage as T
from test_pq_key_rows_hybrid_lines_and_walk import _jks
from test_pq_review_status_file_rows_and_group_list_forms import GROUP_ROW, _graded
from test_pq_split_directives_strict_structures_and_spellings import (FRIENDLY_NAME, ML_CERT, ML_DSA_87, _attribute,
                                                                      _ml_bag, _plain)
from test_pq_swept_parts_expression_sizes_and_list_ends import (BASIC_CONSTRAINTS, CA_TRUE, EC, _certificate,
                                                                _extensions, _named, _scan)
from test_pq_unread_is_never_clean_or_pass import _der, _oid, _pem, _rsa_spki, _seq, _ssh_blob, _write

P256, ML_KEM_1024 = "1.2.840.10045.3.1.7", "2.16.840.1.101.3.4.4.3"
ML_ROWS = [("ML-DSA-87", "PASS"), ("ML-DSA-87", "PASS")]
# a PKCS #1 RSAPublicKey of 1024 bits: it names no algorithm, so no identifier gives it away
RSA_PUB = _seq(_der(0x02, b"\x00" + b"\xc5" * 128), _der(0x02, b"\x01\x00\x01"))
UNKNOWN, STATED = [("RSA-SIZE-UNKNOWN", "REVIEW")], [("RSA-SIZE-STATED", "REVIEW")]


def _ec_key(curve):
    return _seq(_seq(_oid(EC), _oid(curve)), _der(0x03, b"\x00\x04" + bytes(range(1, 65))))


def _classes(tmp_path, files):
    _rep, rows = _graded(_write(tmp_path, files))
    return [(r["triage"], r["policy_verdict"]) for r in rows if r["primitive"] == "RSA"]


# ------------------------------------------------------------------ a size of 3072 or more is seen to end

NOT_SEEN_TO_END = [
    "let key_size = 4096         * n; // RSA", "let key_size = 4096 *         n; // RSA",
    "key_size = 4096 -         n  # RSA", "rsa_bits = 4096\t\t\t\t\t\t\t\t\t\t* n",
    "rsa_bits = 4096u32 * n;", "rsa_bits = 4096_u32 * n;", "rsa_bits = 4096_u;", "rsa_bits = 4096UL * n;", "rsa_bits = 4096L * n", "rsa_bits = 4096usize / 2;",
    "rsa_bits = 4096.e3;", "rsa_bits = 4096.E3", "rsa_bits = 4096.", "rsa_bits = 4096. min(n)",
    "rsa_bits = 4096 -n;", "rsa_bits = 4096 /n", "rsa_bits = 4096 >> n", "rsa_bits = 4096 ^ n", "rsa_bits = 4096 | n",
    "rsa_bits = 4096 & n", "rsa_bits = 4096 ? a : b", "rsa_bits = 4096 if strong else n", "rsa_bits = 4096 and n",
    "rsa_bits = 4096 .min(n)", "rsa_bits = 4096 as u8", "rsa_bits: 4096 -n", "rsa_bits = 4096 /tmp/key",
    "rsa_bits = 4096 /* base */ * n;", "rsa_bits = 4096 /* a */ * n /* b */;", "rsa_bits = 4096 /* never closed",
]
SEEN_TO_END = [
    "rsa_bits = 4096", "rsa_bits = 4096;", "rsa_bits = 4096u32;", "rsa_bits = 4096_u32;", "rsa_bits = 4096_usize,",
    "f(rsa_bits=4096)", "rsa_bits: 4096,",
    "rsa_bits = 4096 // RSA", "rsa_bits = 4096 # RSA", "rsa_bits = 4096 /* RSA */;", "rsa_bits = 4096; /* RSA */",
    "{% set rsa_bits = 4096 %}", "rsa_bits = 4096 \\",
]
ON_A_COMMAND_LINE = [
    "ssh-keygen -t rsa -b 4096 -f /tmp/key", "ssh-keygen -t rsa -b 4096 && chmod 600 key",
    "openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:4096 -out key.pem",
    "openssl req -newkey rsa:4096 -nodes | tee log", "certbot --rsa-key-size 4096 --agree-tos",
    "certbot --rsa-key-size=4096 --agree-tos", "openssl genpkey -pkeyopt rsa_keygen_bits:3072 >> log",
]
ANOTHER_COMMANDS_OPTION = ["keygen = ssh-keygen -t rsa -f $(mktemp -b 4096)",
                           "keygen = ssh-keygen -t rsa -f `mktemp -b 4096`"]


def test_a_number_of_3072_or_more_is_a_size_only_where_it_is_seen_to_end(tmp_path):
    for i, text in enumerate(NOT_SEEN_TO_END):
        assert T.rsa_size("", text) is None and D._rsa_size(text) is None, text
        assert _classes(tmp_path / f"n{i}", {"a.c": text + "\n"}) == UNKNOWN, text
    for i, text in enumerate(SEEN_TO_END):
        assert T.rsa_size("", text) == 4096 and D._rsa_size(text) == 4096, text
        assert _classes(tmp_path / f"y{i}", {"a.c": text + "\n"}) == STATED, text
    for text in ON_A_COMMAND_LINE:
        assert D._rsa_size(text) in (3072, 4096), text
    for i, text in enumerate(ANOTHER_COMMANDS_OPTION):
        assert D._rsa_size(text) is None, text
        assert _classes(tmp_path / f"c{i}", {"gen.conf": text + "\n"}) == UNKNOWN, text


def test_a_number_below_3072_lowers_a_size_in_every_one_of_those_forms():
    for text in NOT_SEEN_TO_END:
        low = text.replace("4096", "2048")
        if any(op in low for op in ("2048 /* base */ *", "2048 /* a */ *")):
            continue                          # a comment between the number and its operator: not read either way
        assert T.rsa_size("", low) in (2048, None), low
    for text in ("rsa_bits = 2048 in the old build", "rsa_bits = 2048.", "rsa_bits = 2048 /tmp/key",
                 "rsa_bits = 2048 if weak else n", "rsa_bits = 2048u32 * n"):
        assert T.rsa_size("", text) == 2048, text


def test_a_number_at_the_end_of_its_line_is_part_of_an_expression_the_next_line_goes_on_with(tmp_path):
    for nxt in ("    * n;", "  / 2", "    .min(n);", "  << n", "  ? a : b", "  - 1024"):
        assert D._rsa_size("rsa_bits = 4096", nxt) is None and T.rsa_size("", "rsa_bits = 4096", nxt) is None, nxt
        assert D._rsa_size("rsa_bits = 4096 \\", nxt) is None, nxt
    # a list item, an option, a statement, and the next line of a comment are not the rest of an expression
    for nxt in ("- name: next", "  -f key", "  e = 65537", "", "}"):
        assert D._rsa_size("rsa_bits: 4096", nxt) == 4096 and T.rsa_size("", "rsa_bits: 4096", nxt) == 4096, nxt
    assert D._rsa_size(" * rsa_bits = 4096", " * and the exponent") == 4096
    assert _classes(tmp_path / "n", {"a.c": "int rsa_bits = 4096\n    * n;\n"}) == UNKNOWN
    assert _classes(tmp_path / "y", {"a.c": "int rsa_bits = 4096\n    ;\n"}) == STATED


def test_two_slashes_are_an_operator_in_the_languages_where_they_divide(tmp_path):
    line = "k = rsa.generate_private_key(public_exponent=65537, key_size=4096 // n)"
    assert T.rsa_size("", line, floor_division=True) is None and T.rsa_size("", line) == 4096
    row = {"file": "gen.py", "line": 1, "primitive": "RSA", "category": "signature/kem", "quantum": "VULNERABLE",
           "detail": "RSA key generation"}
    tree = _write(tmp_path, {"gen.py": line + "\n", "gen.c": "int rsa_bits = 4096; // n\n"})
    report = {"components": [row, {**row, "file": "gen.c"}], "files_not_read": [], "files_not_parsed": []}
    got = {r["file"]: r["triage"] for r in T.triage(report, tree)}
    assert got == {"gen.py": "RSA-SIZE-UNKNOWN", "gen.c": "RSA-SIZE-STATED"}


def test_a_literal_of_the_generating_call_keeps_its_type_suffix():
    for call, size in (("Rsa::generate(4096_u32)", 4096), ("Rsa::generate(2048_usize)", 2048),
                       ("Rsa::generate(4096usize)", 4096), ("EVP_RSA_gen(4096UL)", 4096),
                       ("Rsa::generate(4096_u32 * n)", None), ("Rsa::generate(4096_000)", None),
                       ("Rsa::generate(4096_x)", None)):
        assert T.rsa_size("", call) == size, call


def test_a_sentence_states_a_size_where_code_does_not():
    for own, size in (("uses RSA 4096.", 4096), ("an RSA-4096 key", 4096), ("RSA 4096 bits", 4096),
                      ("RSA-4096-bit key", 4096), ("RSA 4096 * n", None), ("RSA 4096/2", None)):
        assert T.rsa_size(own) == size, own


# ------------------------------------------------------------------ a cited line is read a fixed number of times

def test_rows_that_say_the_same_of_a_line_are_graded_once_and_its_neighbours_are_read_once(tmp_path, monkeypatch):
    tree = _write(tmp_path, {"a.c": "int hashbits = 1024;\n\nRSA *r = make_rsa(n);\n\nx\n"})
    row = {"file": "a.c", "line": 3, "primitive": "RSA", "category": "signature/kem", "quantum": "VULNERABLE",
           "detail": 'c: token "RSA"'}
    other = {**row, "detail": 'c: token "rsa"'}
    calls = {"classify": 0, "low": 0}
    classify, low_sizes = T.classify, T.low_sizes

    def counted_classify(*a, **k):
        calls["classify"] += 1
        return classify(*a, **k)

    def counted_low(*a, **k):
        calls["low"] += 1
        return low_sizes(*a, **k)

    monkeypatch.setattr(T, "classify", counted_classify)
    monkeypatch.setattr(T, "low_sizes", counted_low)
    rows = T.triage({"components": [row] * 40 + [other] * 40, "files_not_read": [], "files_not_parsed": []}, tree)
    assert calls == {"classify": 2, "low": 1}
    # and each row still has the class its line and the lines either side give it
    assert [r["triage"] for r in rows] == ["RSA-LT-3072"] * 80


def test_a_report_of_distinct_rows_on_one_long_line_reads_it_a_fixed_number_of_times(tmp_path, monkeypatch):
    tree = _write(tmp_path, {"a.c": "RSA " * 2000 + "\n"})
    rows = [{"file": "a.c", "line": 1, "primitive": "RSA", "category": "signature/kem", "quantum": "VULNERABLE",
             "detail": f'c: token "RSA" {i}'} for i in range(3 * T.ROWS_A_LINE)]
    calls, classify = [], T.classify
    monkeypatch.setattr(T, "classify", lambda c, context="", line=None, *a, **k: (
        calls.append(bool(line)), classify(c, context, line, *a, **k))[1])
    out = T.triage({"components": rows, "files_not_read": [], "files_not_parsed": []}, tree)
    assert sum(calls) == T.ROWS_A_LINE and len(calls) == len(rows)
    assert sum(r.get("hint") == T.NOT_READ for r in out) == 2 * T.ROWS_A_LINE


# ------------------------------------------------------------------ a hybrid row and the levels its line names

def test_a_hybrid_row_takes_the_weakest_level_its_line_names(tmp_path):
    def classes(text):
        _rep, rows = _graded(_write(tmp_path / str(len(text)), {"n.conf": text}))
        return {r["primitive"].split(" ")[0]: r["triage"] for r in rows}

    both = classes("ssl_ecdh_curve X25519MLKEM768:SecP384r1MLKEM1024;\n")
    assert both == {"X25519MLKEM768": "HYBRID-RFC10024", "SecP384r1MLKEM1024": "HYBRID-RFC10024",
                    "ML-KEM": "HYBRID-RFC10024"}
    alone = classes("ssl_ecdh_curve SecP384r1MLKEM1024;\n")
    assert alone == {"SecP384r1MLKEM1024": "HYBRID-TOP", "ML-KEM": "HYBRID-TOP"}


# ------------------------------------------------------------------ a quoted group keyword, a name that is an extension

@pytest.mark.parametrize("keyword", ['"Groups"', "'Curves'", '"Groups', "Groups"])
def test_a_quoted_group_keyword_before_its_equals_sign_is_a_group_list(tmp_path, keyword):
    _rep, rows = _graded(_write(tmp_path / "bad", {"tls.conf": f"{keyword} = X25519MLKEM768:kex9000\n"}))
    assert [r["detail"] for r in rows if r["primitive"] == GROUP_ROW] == [
        'config: 1 group list member(s) this tool does not name ("kex9000")']
    rep, rows = _graded(_write(tmp_path / "good", {"tls.conf": f"{keyword} = X25519MLKEM768\n"}))
    assert not [r for r in rows if r["primitive"] == GROUP_ROW] and rep["verdict"] == "NOTHING-VULNERABLE-FOUND"


@pytest.mark.parametrize("name", [".rs", ".c", ".go", ".js", ".java"])
def test_a_source_file_whose_whole_name_is_an_extension_is_read(tmp_path, name):
    rep, rows = _graded(_write(tmp_path, {name: "rsa_bits = 1024; // RSA\n", ".gitignore": "RSA 1024\n"}))
    assert [(r["file"], r["primitive"], r["triage"]) for r in rows] == [(name, "RSA", "RSA-LT-3072")]
    assert rep["files_scanned"] == 1


@pytest.mark.parametrize("name", [".pem", ".key", ".crt"])
def test_a_key_file_whose_whole_name_is_an_extension_is_read(tmp_path, name):
    rep, rows, not_parsed = _scan(tmp_path, name, _pem("CERTIFICATE", ML_CERT))
    assert _named(rows) == ML_ROWS and rep["files_scanned"] == 1 and not not_parsed


# ------------------------------------------------------------------ DER only

def _ml_certificate(algorithm, after_the_key=b""):
    spki = _seq(_seq(algorithm), _der(0x03, b"\x00" + bytes(2592)))        # an ML-DSA-87 key's size
    return _pem("CERTIFICATE", _certificate(spki, ML_DSA_87, after_the_key))


def test_an_identifier_or_a_length_that_is_not_in_der_is_not_read(tmp_path):
    body = _oid(ML_DSA_87)[2:]
    padded = _der(0x06, body[:1] + b"\x80" + body[1:])               # one number written with a leading zero
    long_form = bytes([0x06, 0x81, len(body)]) + body                # a short length written in the long form
    rsa_in_an_extension = _extensions(("2.5.29.99", _rsa_spki(1024)))
    for what, algorithm in (("padded", padded), ("long", long_form)):
        for extra in (rsa_in_an_extension, b""):
            rep, rows, not_parsed = _scan(tmp_path / what / str(len(extra)), "c.pem",
                                          _ml_certificate(algorithm, extra))
            assert _named(rows) == [("unparsed CERTIFICATE", "REVIEW")], (what, rows)
            assert rep["verdict"] == "REVIEW-NEEDED" and not_parsed == ["c.pem"]
    # the same certificate in DER: read, and the key in its extension is a row
    rep, rows, not_parsed = _scan(tmp_path / "der", "c.pem", _ml_certificate(_oid(ML_DSA_87), rsa_in_an_extension))
    assert _named(rows) == ML_ROWS + [("unparsed part of a certificate", "REVIEW")] and not_parsed == ["c.pem"]
    rep, rows, not_parsed = _scan(tmp_path / "plain", "c.pem", _ml_certificate(_oid(ML_DSA_87)))
    assert _named(rows) == ML_ROWS and rep["verdict"] == "NOTHING-VULNERABLE-FOUND" and not not_parsed


def test_the_der_reader_refuses_what_der_does_not_write():
    body = _oid(ML_DSA_87)[2:]
    assert D._oid(body) == ML_DSA_87
    for bad in (body[:1] + b"\x80" + body[1:], body + b"\x81", b""):
        with pytest.raises(ValueError):
            D._oid(bad)
    assert D._tlv(b"\x04\x03abc", 0) == (0x04, b"abc", 5)
    assert D._tlv(b"\x04\x81\x80" + bytes(128), 0)[2] == 131
    for bad in (b"\x04\x81\x03abc", b"\x04\x82\x00\x80" + bytes(128)):
        with pytest.raises(ValueError):
            D._tlv(bad, 0)
        assert D._tlv(bad, 0, strict=False)[0] == 0x04
    # where the tool looks for a key it does not read, a structure in another encoding counts as one
    assert D._key_inside(b"\x30\x81\x03" + b"\x02\x01\x01") and not D._key_inside(_seq(_der(0x02, b"\x01")))


# ------------------------------------------------------------------ the extensions of a certificate

def _ca_rows(tmp_path, name, extensions):
    rep, rows, not_parsed = _scan(tmp_path / name, "c.pem",
                                  _pem("CERTIFICATE", _certificate(_ec_key(P256), ML_DSA_87, extensions)))
    return [r.get("ca") for r in rows if "ca" in r], _named(rows), not_parsed


def test_extensions_in_another_shape_are_not_read_and_the_certificate_says_so(tmp_path):
    bc = _seq(_oid(BASIC_CONSTRAINTS), _der(0x04, CA_TRUE))
    shapes = {
        "a_second_list": _der(0xA3, _seq() + _seq(bc)),
        "a_second_value": _der(0xA3, _seq(_seq(_oid(BASIC_CONSTRAINTS), _der(0x04, _seq()), _der(0x04, CA_TRUE)))),
        "a_value_before_the_flag": _der(0xA3, _seq(_seq(_oid(BASIC_CONSTRAINTS), _der(0x04, CA_TRUE),
                                                        _der(0x01, b"\xff")))),
        "two_structures_in_the_value": _der(0xA3, _seq(_seq(_oid(BASIC_CONSTRAINTS), _der(0x04, _seq() + CA_TRUE)))),
        "a_flag_after_the_path_length": _der(0xA3, _seq(_seq(_oid(BASIC_CONSTRAINTS), _der(0x04, _seq(
            _der(0x02, b"\x00"), _der(0x01, b"\xff")))))),
        "an_extension_that_is_not_a_sequence": _der(0xA3, _seq(bc, _der(0x04, b"x"))),
    }
    for name, extensions in shapes.items():
        ca, named, not_parsed = _ca_rows(tmp_path, name, extensions)
        assert ca == [None] and not_parsed == ["c.pem"], name
        assert named[-1] == ("unparsed extensions of a certificate", "REVIEW"), (name, named)
    # the shape RFC 5280 gives: read, with and without the critical flag, and once or twice
    for name, extensions, want in (
            ("ca", _der(0xA3, _seq(bc)), True),
            ("critical", _der(0xA3, _seq(_seq(_oid(BASIC_CONSTRAINTS), _der(0x01, b"\xff"), _der(0x04, CA_TRUE)))), True),
            ("path_length", _der(0xA3, _seq(_seq(_oid(BASIC_CONSTRAINTS), _der(0x04, _seq(
                _der(0x01, b"\xff"), _der(0x02, b"\x00")))))), True),
            ("not_a_ca", _der(0xA3, _seq(_seq(_oid(BASIC_CONSTRAINTS), _der(0x04, _seq())))), False),
            ("no_extensions", b"", False)):
        ca, named, not_parsed = _ca_rows(tmp_path, name, extensions)
        assert ca == [want] and not not_parsed and len(named) == 2, (name, named)


# ------------------------------------------------------------------ a key in a string, an alias, a file's text

def test_a_key_standing_in_a_character_string_or_an_alias_is_not_passed_over(tmp_path):
    digest = bytes(20)
    rep, rows, not_parsed = _scan(tmp_path / "jks_key", "s.jks", _jks([(RSA_PUB, ML_CERT)]) + digest)
    assert ("unparsed keystore", "REVIEW") in _named(rows) and not_parsed == ["s.jks"]
    rep, rows, not_parsed = _scan(tmp_path / "jks_plain", "s.jks", _jks([(b"example alias", ML_CERT)]) + digest)
    assert ("unparsed keystore", "REVIEW") not in _named(rows) and not not_parsed

    def trusted(alias):
        return _pem("TRUSTED CERTIFICATE", ML_CERT + _seq(_der(0x0C, alias)))

    rep, rows, not_parsed = _scan(tmp_path / "aux_key", "t.pem", trusted(RSA_PUB))
    assert _named(rows) == ML_ROWS + [("unparsed TRUSTED CERTIFICATE", "REVIEW")] and not_parsed == ["t.pem"]
    rep, rows, not_parsed = _scan(tmp_path / "aux_plain", "t.pem", trusted(b"example alias"))
    assert _named(rows) == ML_ROWS and rep["verdict"] == "NOTHING-VULNERABLE-FOUND" and not not_parsed

    def store(name):
        return _plain(_ml_bag(_der(0x31, _attribute(FRIENDLY_NAME, _der(0x1E, name)))))

    rep, rows, not_parsed = _scan(tmp_path / "p12_key", "s.p12", store(RSA_PUB))
    assert ("unparsed keystore", "REVIEW") in _named(rows) and not_parsed == ["s.p12"]
    rep, rows, not_parsed = _scan(tmp_path / "p12_plain", "s.p12", store("example".encode("utf-16-be")))
    assert ("unparsed keystore", "REVIEW") not in _named(rows) and not not_parsed


def test_bytes_beside_the_text_of_a_utf_16_key_file_are_a_row_when_they_name_no_algorithm(tmp_path):
    block = _pem("CERTIFICATE", ML_CERT).decode()
    for bom, enc in ((codecs.BOM_UTF16_LE, "utf-16-le"), (codecs.BOM_UTF16_BE, "utf-16-be")):
        rep, rows, not_parsed = _scan(tmp_path / enc / "key", "k.pem", bom + block.encode(enc) + RSA_PUB)
        assert _named(rows) == ML_ROWS + [("unparsed bytes outside the PEM blocks", "REVIEW")], (enc, rows)
        assert rep["verdict"] == "REVIEW-NEEDED" and not_parsed == ["k.pem"]
        rep, rows, not_parsed = _scan(tmp_path / enc / "text", "k.pem",
                                      bom + (block + "# issued for caf\xe9 example\n").encode(enc))
        assert _named(rows) == ML_ROWS and rep["verdict"] == "NOTHING-VULNERABLE-FOUND" and not not_parsed


# ------------------------------------------------------------------ a curve field holds a curve

def test_an_ec_key_whose_parameter_is_not_a_curve_is_named_by_that_identifier_and_never_post_quantum(tmp_path):
    rep, rows, not_parsed = _scan(tmp_path / "pq", "k.pem", _pem("PUBLIC KEY", _ec_key(ML_KEM_1024)))
    key = [r for r in rows if r.get("key")]
    assert [(r["key"], r["quantum"], r["triage"], r["policy_verdict"]) for r in key] == [
        (f"EC ({ML_KEM_1024})", "VULNERABLE", "OTHER", "REVIEW")]
    rep, rows, not_parsed = _scan(tmp_path / "p256", "k.pem", _pem("PUBLIC KEY", _ec_key(P256)))
    assert [(r["key"], r["triage"]) for r in rows] == [("EC (P-256)", "CURVE-256")] and not not_parsed


def test_a_classical_key_row_is_graded_as_its_primitive_whatever_its_description_names():
    row = {"file": "k.pem", "line": 1, "primitive": "ECDSA/EC", "category": "kem/signature", "quantum": "VULNERABLE",
           "detail": "public key: EC (ML-KEM-1024)", "key": "EC (ML-KEM-1024)"}
    for key in ("EC (ML-KEM-1024)", "EC (ML-DSA-87)", "EC (X25519MLKEM768)", "EC (Kyber768)"):
        assert not T.classify({**row, "key": key}).startswith(("PQ-", "HYBRID-")), key
    assert T.classify({**row, "key": "EC (ML-KEM-1024)"}) == "OTHER"
    # a row the report calls BROKEN keeps its family the same way, in its key field and in its detail
    broken = {**row, "primitive": "Ed25519", "quantum": "BROKEN", "key": "Ed25519 ML-DSA-87"}
    assert T.classify(broken) == T.classify({**broken, "key": "Ed25519"}) == "OTHER"
    named_in_detail = {"file": "a.c", "line": 1, "primitive": "DSA", "category": "signature", "quantum": "BROKEN",
                       "detail": 'c: token "DSA_MLKEM1024_select"'}
    assert T.classify(named_in_detail) == "DH-OR-DSA"
    assert T.classify({**named_in_detail, "primitive": "ML-KEM", "quantum": "REVIEW"}) == "PQ-TOP"
    assert T.classify({**row, "key": "EC (P-384)"}) == "CLASSICAL-ROOT-SIZE"
    safe = {**row, "primitive": "ML-KEM-1024", "quantum": "SAFE", "key": "ML-KEM-1024 (ML-KEM-1024)"}
    assert T.classify(safe) == "PQ-TOP"


def test_an_openssh_ecdsa_key_holds_the_curve_and_the_point_of_its_type(tmp_path):
    def blob(kind, curve, point):
        return _ssh_blob(kind.encode(), curve.encode(), b"\x04" + b"\x22" * (point - 1))

    good = blob("ecdsa-sha2-nistp384", "nistp384", 97)
    wrong = {"another_curve": blob("ecdsa-sha2-nistp384", "nistp256", 65),
             "another_point": blob("ecdsa-sha2-nistp384", "nistp384", 65),
             "a_compressed_point": _ssh_blob(b"ecdsa-sha2-nistp384", b"nistp384", b"\x02" + b"\x22" * 96),
             "no_point": _ssh_blob(b"ecdsa-sha2-nistp384", b"nistp384")}
    for name, bad in wrong.items():
        for form, text in (("line", f"ecdsa-sha2-nistp384 {bad} a\n"),
                           ("block", f"{D._SSH2_BEGIN}\n{bad}\n{D._SSH2_END}\n")):
            rep, rows, not_parsed = _scan(tmp_path / name / form, "id.pub", text.encode())
            assert _named(rows) == [("file not parsed", "REVIEW")] and not_parsed == ["id.pub"], (name, form, rows)
    for form, text in (("line", f"ecdsa-sha2-nistp384 {good} a\n"), ("block", f"{D._SSH2_BEGIN}\n{good}\n{D._SSH2_END}\n")):
        rep, rows, not_parsed = _scan(tmp_path / "good" / form, "id.pub", text.encode())
        assert [(r["key"], r["triage"]) for r in rows] == [("ecdsa-sha2-nistp384 (P-384)", "CLASSICAL-ROOT-SIZE")]
        assert not not_parsed
    # beside a key that is read, the line that is not is named
    rep, rows, not_parsed = _scan(tmp_path / "both", ".ssh/authorized_keys",
                                  f"ecdsa-sha2-nistp384 {good} a\necdsa-sha2-nistp384 {wrong['another_curve']} b\n".encode())
    assert [r["primitive"] for r in rows] == ["ECDSA/EC", "unparsed OpenSSH key lines"]
    assert not_parsed == [".ssh/authorized_keys"]
    sk = _ssh_blob(b"sk-ecdsa-sha2-nistp256@openssh.com", b"nistp256", b"\x04" + b"\x22" * 64, b"ssh:")
    rep, rows, not_parsed = _scan(tmp_path / "sk", "id.pub", f"sk-ecdsa-sha2-nistp256@openssh.com {sk} a\n".encode())
    assert [r["triage"] for r in rows] == ["CURVE-256"] and not not_parsed


def test_what_a_line_holds_is_read_once_for_the_line_and_grades_each_row_as_a_fresh_reading_does(monkeypatch):
    lines = [
        "ssl_ecdh_curve X25519MLKEM768:SecP384r1MLKEM1024:X25519:prime256v1:secp384r1;",
        "KexAlgorithms mlkem768x25519-sha256,curve25519-sha256,ecdh-sha2-nistp384",
        "key = rsa.generate_private_key(public_exponent=65537, key_size=4096)  # ML-KEM-768 and ML-DSA-87 later",
        "int rsa_bits = 4096 * n; int hashbits = 1024; /* ES256 ES384 brainpoolP256r1 ed25519 ed448 x448 */",
        "alg: ES256K, ES512, P-521, slh_dsa_sha2_128s, SLH-DSA-SHAKE-256f, ML-KEM-512, CURVEP256",
        "",
    ]
    primitives = ["RSA", "ECDSA", "ECDH", "EC", "ECDSA (brainpool)", "EdDSA", "Ed25519", "X25519", "X448", "DH",
                  "DSA", "ML-KEM", "ML-DSA", "SLH-DSA", "X25519MLKEM768", "SecP384r1MLKEM1024", "Kyber768", "LMS",
                  "P-256", "secp384r1", "SHA-1", "AES"]
    details = ['c: token "RSA"', 'go: token "CURVEP256"', "config: ES256", "key_size=2048", "", 'c: token "X25519"']
    rows = [{"file": f, "line": 1, "primitive": p, "category": c, "quantum": q, "detail": d}
            for p in primitives for d in details for q in ("VULNERABLE", "BROKEN", "SAFE", "REVIEW")
            for c in ("signature/kem", "kem", "hash") for f in ("a.c", "a.py")]
    for i, line in enumerate(lines):
        nxt = lines[(i + 1) % len(lines)]
        low, facts = T.low_sizes(line, "\n".join(lines)), {}
        for row in rows:
            fresh = T.classify(row, "", line, nxt, low)
            assert T.classify(row, "", line, nxt, low, facts) == fresh, (line, row)
            assert T.classify(row, "", line, nxt) == T.classify(row, "", line, nxt, None, {}), (line, row)
        assert facts
    # a row graded from the row alone does not read the line's memo
    poisoned = {"plain": "ML-KEM-1024", "hybrids": [True] * len(T._HYBRIDS), "sizes": [4096], "lower": ""}
    for row in ({"primitive": "RSA", "category": "kem", "quantum": "VULNERABLE", "key": "RSA-2048"},
                {"primitive": "RSA", "category": "kem", "quantum": "VULNERABLE", "dependency": "rsa"},
                {"primitive": "RSA", "category": "kem", "quantum": "VULNERABLE", "evidence": "file", "detail": ""}):
        assert T.classify(row, "", "rsa_bits = 4096", "", None, dict(poisoned)) == T.classify(row, "", "rsa_bits = 4096")


def test_distinct_rows_on_one_line_do_not_read_it_again(tmp_path, monkeypatch):
    tree = _write(tmp_path, {"a.c": "x\n" + "rsa bits ES256 X25519MLKEM768 " * 500 + "\nx\n"})
    rows = [{"file": "a.c", "line": 2, "primitive": p, "category": "signature/kem", "quantum": "VULNERABLE",
             "detail": f'c: token "{p}" {i}'} for i in range(30) for p in ("RSA", "ECDSA", "X25519")]
    made, fact = [], T._fact

    def counted(facts, key, make):
        if facts is not None and key not in facts:
            made.append(key)
        return fact(facts, key, make)

    monkeypatch.setattr(T, "_fact", counted)
    out = T.triage({"components": rows, "files_not_read": [], "files_not_parsed": []}, tree)
    assert len(out) == 90 and len(made) == len(set(made)) <= 12       # each reading of the line is made once
    assert {r["primitive"]: r["triage"] for r in out} == {"RSA": "RSA-SIZE-UNKNOWN", "ECDSA": "CURVE-256",
                                                          "X25519": "HYBRID-RFC10024"}


def test_a_long_run_of_white_space_after_a_number_takes_time_in_proportion_to_its_length():
    import time
    for run in (" " * 200_000, "\t" * 200_000, " " * 100_000 + "/* c */" + " " * 100_000):
        for tail, want in (("* n;", None), (";", 4096), ("", 4096)):
            text = "int rsa_bits = 4096" + run + tail
            started = time.process_time()
            assert T.rsa_size("", text) == want and D._rsa_size(text) == want
            assert time.process_time() - started < 5 * SLOW      # a reading once a white-space character takes minutes

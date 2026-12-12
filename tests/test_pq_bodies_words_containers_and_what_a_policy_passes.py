"""pq_discover and pq_triage: a PEM body is base64 and nothing else; the words of an OpenSSH line; the elements an
encrypted PKCS #12 container and a JKS private key entry hold; the operators after a number below 3072; a library
of more than one algorithm; a row of both purposes; test file names; what a report leaves out by its rule.

Each test holds both halves: the thing that is not read is named, and its well-formed neighbour is read.
"""
from __future__ import annotations

import base64
import datetime as dt

import pytest

from entrovouch import pq_discover as D
from entrovouch import pq_triage as T
from test_pq_split_directives_strict_structures_and_spellings import (ML_CERT, _container, _ml_bag, _plain, _store)
from test_pq_swept_parts_expression_sizes_and_list_ends import ML_SPKI
from test_pq_unread_is_never_clean_or_pass import _der, _oid, _seq
from test_pq_whole_key_blobs_own_levels_and_measured_sizes import (ED25519, JCEKS, JKS, RSA1024, RSA4096,
                                                                   UNPARSED_LINES, _blob, _entry, _keystore)

TOP, TRANS = T.POLICIES["top-level-2026-12"], T.POLICIES["transitional-ir8547"]
DAY = dt.date(2026, 12, 10)
CLEAN = "NOTHING-VULNERABLE-FOUND"
NULL = _der(0x05, b"")
RSA = "1.2.840.113549.1.1.1"
RSA_KEY = _seq(_der(0x02, b"\x00" + b"\xc5" * 128), _der(0x02, b"\x01\x00\x01"))        # a bare 1024-bit key
RSA_SPKI = _seq(_seq(_oid(RSA), NULL), _der(0x03, b"\x00" + RSA_KEY))


def _run(tmp_path, files, policy=TOP):
    tmp_path.mkdir(parents=True, exist_ok=True)
    for name, body in files.items():
        path = tmp_path / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(body if isinstance(body, bytes) else body.encode("utf-8"))
    rep = D.scan(tmp_path)
    res = T.build([("r", rep)], tmp_path, policy, DAY)
    rows = [(r["primitive"], r["triage"], r["policy_verdict"]) for r in res["rows"]]
    return rep, res, rows, [d["file"] for d in rep["files_not_parsed"]]


# ------------------------------------------------------------------ a PEM body is base64 and white space

def _block(label: bytes, body: bytes) -> bytes:
    return b"-----BEGIN " + label + b"-----\n" + body + b"\n-----END " + label + b"-----\n"


B64 = base64.b64encode(ML_SPKI)
LINES = b"\n".join(B64[i:i + 64] for i in range(0, len(B64), 64))
NOT_BASE64 = {
    "a bare key's bytes after the key": LINES + b"\nC" + RSA_KEY + b"==",
    "bytes that are not text": LINES + b"\n\x00\x01\xff\xfe",
    "a quote and a comma on each line": b"\n".join(b'"' + B64[i:i + 64] + b'",' for i in range(0, len(B64), 64)),
    "a backslash at the end of each line": LINES.replace(b"\n", b"\\\n"),
    "padding and then more": LINES + b"\n" + base64.b64encode(b"more") + base64.b64encode(RSA_KEY),
    "a group cut short": LINES[:-1] if not B64.endswith(b"=") else LINES + b"A",
    "a full stop": LINES + b".",
}


@pytest.mark.parametrize("what", sorted(NOT_BASE64))
def test_a_pem_body_with_a_byte_that_is_not_base64_is_named_and_never_clean(tmp_path, what):
    for name, label in (("k.pem", b"PUBLIC KEY"), ("k.key", b"PUBLIC KEY"), ("k.crt", b"PUBLIC KEY")):
        rep, _res, rows, not_parsed = _run(tmp_path / name.replace(".", "_"), {name: _block(label, NOT_BASE64[what])})
        assert ("unparsed PUBLIC KEY", "OTHER", "REVIEW") in rows, (what, rows)
        assert not_parsed == [name] and rep["verdict"] == "REVIEW-NEEDED"
        assert not any(r[0] == "ML-DSA-87" for r in rows), rows                  # nothing is read from such a body


@pytest.mark.parametrize("body", [
    LINES, B64, LINES.replace(b"\n", b"\r\n"), LINES.replace(b"\n", b"\n\t "), b"\n" + LINES + b"\n\n",
    b" ".join(B64[i:i + 4] for i in range(0, len(B64), 4)),
], ids=["lines", "one_line", "crlf", "indented", "blank_lines", "groups_of_four"])
def test_a_pem_body_of_base64_and_white_space_is_read(tmp_path, body):
    rep, _res, rows, not_parsed = _run(tmp_path, {"k.pem": _block(b"PUBLIC KEY", body)})
    assert rows == [("ML-DSA-87", "PQ-TOP", "PASS")] and not not_parsed and rep["verdict"] == CLEAN


# ------------------------------------------------------------------ the words of an OpenSSH line

R1024, R4096 = "ssh-rsa " + _blob(*RSA1024), "ssh-rsa " + _blob(*RSA4096)
ED = "ssh-ed25519 " + _blob(*ED25519)
WEAK, STRONG, CURVE = ("RSA", "RSA-LT-3072", "FAIL"), ("RSA", "CLASSICAL-ROOT-SIZE", "PASS"), ("Ed25519",
                                                                                              "CURVE-256", "FAIL")
WRAPPED = ['"' + R1024 + '"', "'" + R1024 + "'", '\\"' + R1024 + '\\"', "(" + R1024 + ")", "[" + R1024 + "]",
           "<" + R1024 + ">", "{" + R1024 + "}", "key:" + R1024 + ";", "`" + R1024 + "`", 'note "' + R1024 + '" more',
           "x," + R1024 + ",y", "key=" + R1024, "a=b=" + R1024 + ";"]


@pytest.mark.parametrize("wrapped", WRAPPED)
def test_a_key_inside_quotes_or_brackets_is_read_as_any_key_is(tmp_path, wrapped):
    # in the comment of another key, and on a line of its own
    for name, lead in (("authorized_keys", ""), ("id.pub", ""), ("known_hosts", "host.example ")):
        _rep, _res, rows, not_parsed = _run(tmp_path / name.replace(".", "_"), {name: lead + R4096 + " " + wrapped + "\n"})
        assert sorted(rows) == sorted([STRONG, WEAK]) and not not_parsed, (name, rows)
        _rep, _res, rows, not_parsed = _run(tmp_path / ("own_" + name.replace(".", "_")), {name: lead + wrapped + "\n"})
        assert rows == [WEAK] and not not_parsed, (name, rows)
    # outside the PEM blocks of a key file
    for name in ("bundle.pem", "bundle.key"):
        text = _block(b"PUBLIC KEY", LINES).decode() + wrapped + "\n"
        rep, _res, rows, not_parsed = _run(tmp_path / name.replace(".", "_"), {name: text})
        assert sorted(rows) == sorted([("ML-DSA-87", "PQ-TOP", "PASS"), WEAK]), (name, rows)
        assert rep["verdict"] == "MIGRATION-NEEDED"


def test_only_the_value_of_an_option_in_the_first_word_is_taken_out_of_a_line(tmp_path):
    cases = {
        'command="' + R1024 + '" ' + ED: [CURVE],                              # an option's value: not a key
        'command="echo \\"' + R1024 + '\\"",no-pty ' + ED: [CURVE],            # with escaped quotes in it
        'from="*.example",command="' + R1024 + '" ' + ED: [CURVE],
        ED + ' command="' + R1024 + '"': [CURVE, WEAK],                        # after the key there is no option
        ED + ' x="' + R1024 + '"': [CURVE, WEAK],
        'command="' + R1024 + " " + ED: [WEAK, CURVE],                         # a value never closed is the line
        '"' + R1024 + '" ' + ED: [WEAK, CURVE],                                # a quote that follows no `=`
    }
    for n, (line, want) in enumerate(cases.items()):
        _rep, _res, rows, not_parsed = _run(tmp_path / str(n), {"authorized_keys": line + " me\n"})
        assert sorted(rows) == sorted(want) and not not_parsed, (line[:60], rows)


def test_a_blob_that_is_no_key_inside_quotes_beside_a_key_is_named(tmp_path):
    line = R4096 + ' "ssh-rsa ' + _blob(*RSA1024, tail=b"\x00") + '"\n'
    _rep, _res, rows, not_parsed = _run(tmp_path, {"authorized_keys": line})
    assert sorted(rows) == sorted([STRONG, (UNPARSED_LINES, "OTHER", "REVIEW")]) and not_parsed == ["authorized_keys"]


@pytest.mark.parametrize("name,read", [("authorized_keys", True), ("authorized_keys2", True), ("known_hosts2", True),
                                       ("ssh_known_hosts", True), ("ssh_known_hosts2", True),
                                       ("administrators_authorized_keys", True), ("authorized_keys3", False),
                                       ("known_hosts.old", False), ("my_authorized_keys", False)])
def test_the_openssh_file_names_in_scope(tmp_path, name, read):
    lead = "host.example " if "hosts" in name else ""
    rep, _res, rows, _np = _run(tmp_path, {name: lead + R1024 + "\n"})
    assert (rows == [WEAK]) is read and (rep["verdict"] == "NOT-ANALYSED") is not read, rows


# ------------------------------------------------------------------ what a keystore's structures hold

ENCRYPTED, ENVELOPED, DATA = "1.2.840.113549.1.7.6", "1.2.840.113549.1.7.3", "1.2.840.113549.1.7.1"
KDF = _seq(_oid("1.2.840.113549.1.5.12"), _seq(_der(0x04, b"salt"), _der(0x02, b"\x08\x00")))
SCHEME = _seq(_oid("1.2.840.113549.1.5.13"), _seq(KDF, _seq(_oid("2.16.840.1.101.3.4.1.42"), _der(0x04, bytes(16)))))


def _encrypted(*more, data_more=(), content_more=()):
    content = _seq(_oid(DATA), SCHEME, _der(0x80, bytes(16)), *content_more)
    return _seq(_oid(ENCRYPTED), _der(0xA0, _seq(_der(0x02, b"\x00"), content, *data_more)), *more)


def _safe(*containers):
    return _store(_container(_seq(_container(_seq(_ml_bag())), *containers)))


BESIDE_A_CONTAINER = {
    "a third element in an encrypted container": _safe(_encrypted(RSA_SPKI)),
    "a third element in its EncryptedData": _safe(_encrypted(data_more=(RSA_SPKI,))),
    "a fourth element in its encrypted content": _safe(_encrypted(content_more=(RSA_SPKI,))),
    "a third element in an enveloped container": _safe(_seq(_oid(ENVELOPED), _der(0xA0, _seq()), RSA_SPKI)),
    "a third element in a container of another type": _safe(_seq(_oid("1.2.840.113549.1.7.5"), _der(0xA0, _seq()),
                                                               RSA_SPKI)),
}


@pytest.mark.parametrize("what", sorted(BESIDE_A_CONTAINER))
def test_an_element_beside_the_ones_a_container_of_any_type_holds_is_named(tmp_path, what):
    rep, _res, rows, not_parsed = _run(tmp_path, {"s.p12": BESIDE_A_CONTAINER[what]})
    names = [r[0] for r in rows]
    assert "unparsed keystore" in names and not_parsed == ["s.p12"], (what, rows)
    assert names.count("ML-DSA-87") == 2                                        # what was read stays in the report


def test_containers_as_the_format_holds_them_are_read(tmp_path):
    for n, store in enumerate([_safe(_encrypted()), _safe(_seq(_oid(ENVELOPED), _der(0xA0, _seq()))), _plain(_ml_bag())]):
        _rep, _res, rows, not_parsed = _run(tmp_path / str(n), {"s.p12": store})
        assert "unparsed keystore" not in [r[0] for r in rows] and not not_parsed, rows


PROTECTED = _seq(_seq(_oid("1.3.6.1.4.1.42.2.17.1.1"), NULL), _der(0x04, bytes(40)))


def _key_entry(protected: bytes, alias: bytes = b"mykey") -> bytes:
    cert = (5).to_bytes(2, "big") + b"X.509" + len(ML_CERT).to_bytes(4, "big") + ML_CERT
    return ((1).to_bytes(4, "big") + len(alias).to_bytes(2, "big") + alias + bytes(8)
            + len(protected).to_bytes(4, "big") + protected + (1).to_bytes(4, "big") + cert)


@pytest.mark.parametrize("protected,read", [
    (PROTECTED, True),
    (PROTECTED + RSA_SPKI, False),                                               # a key after the protected key
    (_seq(_seq(_oid("1.3.6.1.4.1.42.2.17.1.1"), NULL), _der(0x04, bytes(40)), RSA_SPKI), False),
    (_seq(_seq(_oid("1.3.6.1.4.1.42.2.17.1.1"), NULL), RSA_SPKI), False),
    (PROTECTED + b"\x00", False),
], ids=["one_protected_key", "a_key_after_it", "a_third_element", "a_key_where_the_bytes_stand", "a_byte_after_it"])
def test_a_private_key_entry_holds_one_protected_key_and_nothing_after_it(tmp_path, protected, read):
    for magic, name in ((JKS, "s.jks"), (JCEKS, "s.jceks")):
        _rep, _res, rows, not_parsed = _run(tmp_path / name.replace(".", "_"),
                                            {name: _keystore(magic, 1, _key_entry(protected))})
        names = [r[0] for r in rows]
        assert ("unparsed keystore" not in names) is read and (not not_parsed) is read, (name, rows)
        if read:
            assert names.count("ML-DSA-87") == 2 and "JKS key protection" in names


@pytest.mark.parametrize("alias,read", [
    ("café".encode(), True),
    (b"key \xed\xa0\xbd\xed\xb4\x91", True),             # a character outside the BMP, as Java writes it: two surrogates
    ("key \U0001F511".encode(), True),
    (b"a\xc0\x80b", False),                              # a NUL as Java writes it is a control character
    (b"\xff\xfe", False),
], ids=["latin", "surrogates", "four_bytes", "nul", "not_text"])
def test_an_alias_is_a_label_as_java_writes_one(tmp_path, alias, read):
    _rep, _res, rows, not_parsed = _run(tmp_path, {"s.jks": _keystore(JKS, 1, _entry(2, alias, ML_CERT))})
    assert ("unparsed keystore" not in [r[0] for r in rows]) is read and (not not_parsed) is read, rows


# ------------------------------------------------------------------ the operators after a number below 3072

ROW = {"primitive": "RSA", "detail": 'token "RSA"', "quantum": "VULNERABLE", "category": "signature/kem"}
ARITHMETIC = ["2048/-2", "2048-+3", "2048/.5", "2048 // .5", "2048 >> .5", "2048 << +1", "2048%-(n)", "2048-.5",
              "2048" + " " * 9 + "* n", "2048" + " " * 200 + "/ 2", "2048" + "\t" * 9 + "* n", "2048 *" + " " * 40 + "n",
              "2048 -" + " " * 40 + "n", "2048 *" + " " * 30 + "-" + " " * 30 + "n", "2048 * 2", "2048 - n"]
NOT_ARITHMETIC = ["2048", "2048;", "2048 -t rsa", "2048-bit", "2048 --bits", "2048/path/key.pem", "2048 > key.pem",
                  "2048 | tee log", "2048 << n", "2048 -- file", "2048 -" + " " * 40, "2048 // two keys",
                  "2048" + " " * 200 + "bits"]


def test_the_operators_looked_for_after_a_number_below_3072_in_any_spacing():
    for after in ARITHMETIC:
        line = "rsa_bits = " + after
        assert T.classify(ROW, "", line) == "RSA-SIZE-UNKNOWN", line
        assert not D.SIZE_WORD_RE.findall(line), line
    for after in NOT_ARITHMETIC:
        line = "rsa_bits = " + after
        assert T.classify(ROW, "", line) == "RSA-LT-3072", line
        assert D.SIZE_WORD_RE.findall(line) == ["2048"], line


# ------------------------------------------------------------------ a library of more than one algorithm

LIBRARIES = [("tweetnacl", "NaCl (Curve25519/Ed25519)", "signature/kem"),
             ("@noble/curves", "noble curves (ECC/EdDSA)", "signature/kem"),
             ("elliptic", "elliptic (ECDSA/EdDSA)", "signature")]


def _dependency(name, primitive, category, quantum="VULNERABLE"):
    return {"file": "package.json", "line": 3, "primitive": primitive, "category": category, "quantum": quantum,
            "detail": f"dependency {name}", "dependency": name}


def _verdicts(components, policy, day=DAY):
    res = T.build([("r", {"components": components})], None, policy, day)
    return [(r["primitive"], r["policy_verdict"]) for r in res["rows"]]


def test_a_library_of_more_than_one_algorithm_is_never_pass(tmp_path):
    rows = [_dependency(*lib) for lib in LIBRARIES]
    assert [v for _p, v in _verdicts(rows, TRANS)] == ["REVIEW"] * 3       # which algorithm is used was not read
    assert [v for _p, v in _verdicts(rows, TOP)] == ["FAIL"] * 3           # a denial comes first
    assert [v for _p, v in _verdicts(rows, TRANS, dt.date(2031, 1, 1))] == ["FAIL"] * 3
    # the manifest itself gives these rows
    package = '{"dependencies": {"tweetnacl": "1", "@noble/curves": "1", "elliptic": "6", "node-forge": "1"}}\n'
    _rep, res, rows, _np = _run(tmp_path, {"package.json": package}, TRANS)
    assert len(rows) == 4 and {r[2] for r in rows} == {"REVIEW"}, rows
    # a package of one algorithm is graded as that algorithm, and a library that is neither key establishment nor
    # a signature by what its status says
    one = [_dependency("ed25519-dalek", "Ed25519", "signature"), _dependency("p384", "ECC P-384", "signature/kem"),
           {"file": "a.py", "line": 0, "primitive": "libsodium/NaCl secret-key (XSalsa20/ChaCha20-Poly1305, AES-GCM)",
            "category": "cipher", "quantum": "SAFE", "detail": "import"}]
    assert [v for _p, v in _verdicts(one, TRANS)] == ["PASS"] * 3


def test_a_library_row_is_no_half_of_a_hybrid_group_named_on_its_line():
    line = "from nacl.public import PrivateKey  # migrate to X25519MLKEM768"
    library = {"primitive": "libsodium/NaCl (Curve25519/Ed25519)", "category": "signature/kem",
               "quantum": "VULNERABLE", "detail": "import nacl.public", "file": "a.py", "line": 1}
    assert T.classify(library, "", line) == "CURVE-256"
    assert T.check_row({**library, "triage": "CURVE-256"}, TOP, DAY)[0] == "FAIL"
    # the half itself, named only inside the group's name, is the group's
    half = {"primitive": "X25519", "category": "kem", "quantum": "VULNERABLE", "detail": "use", "file": "a.go",
            "line": 1}
    assert T.classify(half, "", "groups = [X25519MLKEM768]") == "HYBRID-RFC10024"


# ------------------------------------------------------------------ a row of both purposes

def _row(cls, category, quantum="SAFE"):
    return {"triage": cls, "quantum": quantum, "category": category, "primitive": "x", "detail": "d", "file": "a",
            "line": 1}


def test_a_row_that_may_be_either_purpose_passes_on_a_class_allowed_for_both():
    kem_only = {"deny": [], "kem": ["CLASSICAL-ROOT-SIZE"], "signature": []}
    both = {"deny": [], "kem": ["CLASSICAL-ROOT-SIZE"], "signature": ["CLASSICAL-ROOT-SIZE"]}
    assert T.check_row(_row("CLASSICAL-ROOT-SIZE", "signature/kem"), kem_only, DAY)[0] == "REVIEW"
    assert T.check_row(_row("CLASSICAL-ROOT-SIZE", "kem"), kem_only, DAY)[0] == "PASS"
    assert T.check_row(_row("CLASSICAL-ROOT-SIZE", "signature"), kem_only, DAY)[0] == "REVIEW"
    for category in ("signature/kem", "kem/signature", "kem", "signature"):
        assert T.check_row(_row("CLASSICAL-ROOT-SIZE", category), both, DAY)[0] == "PASS"
    for policy in (TOP, TRANS):
        assert T.check_row(_row("PQ-TOP", "signature/kem"), policy, DAY)[0] == "PASS"            # allowed for both
        assert T.check_row(_row("HASH-BASED-SIG", "signature/kem"), policy, DAY)[0] == "REVIEW"  # signatures only
        assert T.check_row(_row("HASH-BASED-SIG", "signature"), policy, DAY)[0] == "PASS"
        # the class of a hybrid group is key establishment's: the row is the half of a group its line names
        assert T.check_row(_row("HYBRID-TOP", "signature/kem"), policy, DAY)[0] == "PASS"
        assert T.check_row(_row("HYBRID-TOP", "signature"), policy, DAY)[0] == "REVIEW"


# ------------------------------------------------------------------ test file names, and what a report leaves out

def test_conftest_is_a_whole_file_name():
    names = ["conftest.py", "x/conftest.py", "x/CONFTEST.PY", "myconftest.py", "x/not_conftest.py", "x_conftest.py",
             "conftest.pyc"]
    rows = [{"file": n, "line": 0, "primitive": "ML-KEM-1024", "category": "kem", "quantum": "SAFE", "detail": "d",
             "key": "ML-KEM-1024"} for n in names]
    res = T.build([("r", {"components": rows})], None, TOP, DAY, skip_tests=True)
    assert sorted(r["file"] for r in res["rows"]) == sorted(names[3:])


def test_the_folders_a_report_skips_are_named_in_the_result_and_are_not_rows(tmp_path):
    files = {"a.go": "var kem = mlkem1024.New() // ML-KEM-1024\n", "vendor/v.go": "rsa.GenerateKey(r, 1024)\n",
             "node_modules/x/i.js": "const c = 'prime256v1'\n"}
    rep, res, rows, _np = _run(tmp_path, files)
    assert rep["not_scanned"] == ["node_modules", "vendor"]
    assert res["out_of_scope"] == {"folders_not_scanned": ["node_modules", "vendor"], "links_not_followed": 0}
    assert all(r["file"] == "a.go" for r in res["rows"]) and res["rows"]
    md = T.render_markdown(res)
    assert "2 folder(s) skipped by the reports' rule (`node_modules`, `vendor`)" in md
    # a tree with nothing left out says nothing of it
    _rep, res, _rows, _np = _run(tmp_path / "plain", {"a.go": files["a.go"]})
    assert res["out_of_scope"] == {"folders_not_scanned": [], "links_not_followed": 0}
    assert "skipped by the reports' rule" not in T.render_markdown(res)
    # `cbom` keeps both in one object; a value of another type is nothing
    cbom = {"components": [], "not_scanned": {"skipped_directories": {"vendor": 3, "dist": 1}, "symbolic_links": 2}}
    odd = {"components": [], "not_scanned": 7, "symbolic_links": "many"}
    res = T.build([("a", cbom), ("b", odd), ("c", rep)], None, TOP, DAY)
    assert res["out_of_scope"] == {"folders_not_scanned": ["dist", "node_modules", "vendor"], "links_not_followed": 2}
    assert "3 folder(s)" in T.render_markdown(res) and "2 link(s) not followed" in T.render_markdown(res)


def test_a_row_that_cites_no_line_is_graded_from_the_row_alone():
    def row(**line):
        return {"file": "a.go", "primitive": "ML-KEM", "category": "kem", "quantum": "SAFE",
                "detail": 'token "ML-KEM-1024"', **line}

    def graded(component):
        (r,) = T.build([("r", {"components": [component]})], None, TOP, DAY)["rows"]
        return r["triage"], r["policy_verdict"], r.get("hint")
    assert graded(row(line=0)) == graded(row()) == ("PQ-TOP", "PASS", None)
    assert graded(row(line=2)) == ("PQ-TOP", "REVIEW", "cited line not read")      # a cited line, and no tree

"""pq_discover and pq_triage: a control character in an OpenSSH file; `_` between words; the header lines of an
RFC 4716 block; the algorithm that protects a keystore part; the white space after an operator and the brackets
that open an operand; what a report says it did not read, in any shape; a link count; an empty policy name.

Each test holds both halves: the thing that is not read is named, and its well-formed neighbour is read.
"""
from __future__ import annotations

import datetime as dt
import json
import time

import pytest

from _speed import SLOW
from entrovouch import pq_discover as D
from entrovouch import pq_triage as T
from test_pq_bodies_words_containers_and_what_a_policy_passes import (DATA, ENCRYPTED, KDF, LINES, NULL, PROTECTED,
                                                                      R1024, R4096, RSA_KEY, RSA_SPKI, SCHEME, _block,
                                                                      _key_entry, _safe)
from test_pq_split_directives_strict_structures_and_spellings import _container, _ml_bag
from test_pq_unread_is_never_clean_or_pass import _der, _oid, _seq
from test_pq_whole_key_blobs_own_levels_and_measured_sizes import ED25519, JCEKS, JKS, UNPARSED_LINES, _blob, _keystore

TOP, TRANS = T.POLICIES["top-level-2026-12"], T.POLICIES["transitional-ir8547"]
DAY = dt.date(2026, 12, 11)
CLEAN = "NOTHING-VULNERABLE-FOUND"
ED = "ssh-ed25519 " + _blob(*ED25519)
WEAK, STRONG, CURVE = ("RSA", "RSA-LT-3072", "FAIL"), ("RSA", "CLASSICAL-ROOT-SIZE", "PASS"), ("Ed25519",
                                                                                              "CURVE-256", "FAIL")
NOT_READ = (UNPARSED_LINES, "OTHER", "REVIEW")
ML = ("ML-DSA-87", "PQ-TOP", "PASS")


def _run(tmp_path, files, policy=TOP):
    tmp_path.mkdir(parents=True, exist_ok=True)
    for name, body in files.items():
        path = tmp_path / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(body if isinstance(body, bytes) else body.encode("utf-8"))
    rep = D.scan(tmp_path)
    res = T.build([("r", rep)], tmp_path, policy, DAY)
    rows = [(r["primitive"], r["triage"], r["policy_verdict"]) for r in res["rows"]]
    # the files a report names as not inventoried: not parsed, or (bytes no text file holds) not read
    return rep, res, rows, [d["file"] for d in rep["files_not_parsed"]] + [str(f) for f in rep["files_not_read"]]


# ------------------------------------------------------------------ a control character in an OpenSSH file

PEM = _block(b"PUBLIC KEY", LINES)
BARE = RSA_KEY.replace(b"\n", b"\x01").replace(b"\r", b"\x01")           # bytes of a key with no line end in them
CONTROL_LINES = {
    "a key's bytes behind a comment sign": b"#" + BARE + b"\n",
    "a line of one control byte": b"\x1c\n",
    "a control byte in a comment": b"# made by a tool\x00\n",
    "a control byte after a key": R4096.encode() + b" me\x07\n",
}


@pytest.mark.parametrize("what", sorted(CONTROL_LINES))
def test_a_line_with_a_control_character_is_named_in_a_comment_too(tmp_path, what):
    line = CONTROL_LINES[what]
    for name in ("id.pub", "authorized_keys", "known_hosts"):
        rep, _res, rows, not_parsed = _run(tmp_path / name.replace(".", "_"), {name: line})
        assert not_parsed == [name] and rep["verdict"] != CLEAN, (name, rows)
        assert all(r[2] != "PASS" or r == STRONG for r in rows) and any(r[2] == "REVIEW" for r in rows), (name, rows)
        # beside a key, the key is read and the line is named
        lead = "host.example " if name == "known_hosts" else ""
        rep, _res, rows, not_parsed = _run(tmp_path / ("k_" + name.replace(".", "_")),
                                           {name: (lead + R1024 + "\n").encode() + line})
        assert not_parsed == [name] and rep["verdict"] != CLEAN, (name, rows)
        if name not in [str(f) for f in rep["files_not_read"]]:
            assert WEAK in rows and NOT_READ in rows, (name, rows)
            assert (STRONG in rows) is (what == "a control byte after a key")   # what the line holds is read too
    # in a `.pub` file beside a PEM block, as in any key file
    for name in ("id.pub", "id.pem"):
        rep, _res, rows, not_parsed = _run(tmp_path / ("b_" + name.replace(".", "_")), {name: PEM + line})
        assert not_parsed == [name] and rep["verdict"] != CLEAN, (name, rows)
        assert any(r[2] == "REVIEW" for r in rows), (name, rows)


def test_a_file_of_comments_and_text_characters_is_not_named(tmp_path):
    text = "# a comment\n#\tone with a tab\n\n# café 中\n\x0c\n"
    for name in ("id.pub", "authorized_keys"):
        rep, _res, rows, not_parsed = _run(tmp_path / name.replace(".", "_"), {name: text, "k.pem": PEM})
        assert rows == [ML] and not not_parsed and rep["verdict"] == CLEAN, (name, rows)
    rep, _res, rows, not_parsed = _run(tmp_path / "beside", {"id.pub": PEM.decode() + text + R4096 + "\n"})
    assert sorted(rows) == sorted([ML, STRONG]) and not not_parsed


# ------------------------------------------------------------------ `_` is part of neither a key type nor base64

@pytest.mark.parametrize("line,want", [
    ("name_" + R1024, [WEAK]),
    (R1024.replace(" ", "_", 1) + " x", []),                                   # the type and the blob are two words
    (ED + " host_" + R1024, [CURVE, WEAK]),
    ("a_b_c " + ED, [CURVE]),
    (ED + " my_laptop", [CURVE]),                                              # a comment with `_` is a comment
])
def test_an_underscore_parts_two_words(tmp_path, line, want):
    want = want or [WEAK]
    _rep, _res, rows, not_parsed = _run(tmp_path, {"authorized_keys": line + "\n"})
    assert sorted(rows) == sorted(want) and not not_parsed, rows
    rep, _res, rows, _np = _run(tmp_path / "beside", {"bundle.pem": PEM.decode() + line + "\n"})
    assert sorted(rows) == sorted([ML] + want), rows


# ------------------------------------------------------------------ the header lines of an RFC 4716 block

def _ssh2(*head: str, body: str = _blob(*ED25519), middle: str = "") -> str:
    half = len(body) // 2
    lines = ["---- BEGIN SSH2 PUBLIC KEY ----", *head, body[:half], *([middle] if middle else []), body[half:],
             "---- END SSH2 PUBLIC KEY ----"]
    return "\n".join(lines) + "\n"


@pytest.mark.parametrize("block,line", [
    (_ssh2("Comment: " + R1024), 2),
    (_ssh2('Comment: "' + R1024 + '"'), 2),
    (_ssh2("Subject: me", "Comment: a long one \\", R1024), 4),
    (_ssh2("Comment: x", middle="x: " + R1024), 4),
], ids=["a_header", "a_quoted_header", "a_continuation", "a_line_with_a_colon_in_the_body"])
def test_a_key_in_a_header_line_of_an_rfc_4716_block_is_a_row(tmp_path, block, line):
    for name in ("id.pub", "authorized_keys"):
        rep, _res, rows, not_parsed = _run(tmp_path / name.replace(".", "_"), {name: block})
        assert sorted(rows) == sorted([CURVE, WEAK]) and not not_parsed, (name, rows)
        assert sorted((c["line"], c["primitive"]) for c in rep["components"]) == [(1, "Ed25519"), (line, "RSA")]


def test_a_block_with_plain_headers_gives_its_key_alone_and_a_damaged_one_is_named(tmp_path):
    _rep, _res, rows, not_parsed = _run(tmp_path / "a", {"id.pub": _ssh2('Comment: "2048-bit key, me@host"')})
    assert rows == [CURVE] and not not_parsed
    # a block that gives no key is named, whatever its header gives
    damaged = _ssh2("Comment: " + R1024, body="AAAA" + _blob(*ED25519))
    _rep, _res, rows, not_parsed = _run(tmp_path / "b", {"id.pub": damaged})
    assert sorted(rows) == sorted([WEAK, NOT_READ]) and not_parsed == ["id.pub"], rows


# ------------------------------------------------------------------ the algorithm that protects a keystore part

SUN = "1.3.6.1.4.1.42.2.17.1.1"
PBE_3DES = "1.2.840.113549.1.12.1.3"
PBE_PARAMS = _seq(_der(0x04, b"saltsalt"), _der(0x02, b"\x08\x00"))
AES = _seq(_oid("2.16.840.1.101.3.4.1.42"), _der(0x04, bytes(16)))


def _encrypted_with(alg: bytes, version: bytes = _der(0x02, b"\x00"), ctype: bytes = _oid(DATA),
                    content: bytes = _der(0x80, bytes(16))) -> bytes:
    return _safe(_seq(_oid(ENCRYPTED), _der(0xA0, _seq(version, _seq(ctype, alg, content)))))


def _shrouded(*epki: bytes) -> bytes:
    bag = _seq(_oid("1.2.840.113549.1.12.10.1.2"), _der(0xA0, _seq(*epki)))
    return _safe(_seq(_oid(DATA), _der(0xA0, _der(0x04, _seq(bag)))))


NOT_AN_ALGORITHM = {
    "a third element in the algorithm": _encrypted_with(_seq(_oid(PBE_3DES), PBE_PARAMS, RSA_SPKI)),
    "a key as the algorithm's parameter": _encrypted_with(_seq(_oid(PBE_3DES), RSA_SPKI)),
    "a bare key among the parameters": _encrypted_with(_seq(_oid(PBE_3DES), _seq(_der(0x04, b"salt"), RSA_KEY))),
    "a third scheme under PBES2": _encrypted_with(_seq(_oid("1.2.840.113549.1.5.13"), _seq(KDF, AES, RSA_SPKI))),
    "a key where the version stands": _encrypted_with(SCHEME, version=RSA_SPKI),
    "a bare key where the version stands": _encrypted_with(SCHEME, version=RSA_KEY),
    "a key where the content's type stands": _encrypted_with(SCHEME, ctype=RSA_SPKI),
    "content written in parts": _encrypted_with(SCHEME, content=_der(0xA0, RSA_SPKI)),
    "a third element in an encrypted key bag": _shrouded(_seq(_oid(PBE_3DES), PBE_PARAMS), _der(0x04, bytes(24)),
                                                         RSA_SPKI),
    "a key in an encrypted key bag's algorithm": _shrouded(_seq(_oid(PBE_3DES), PBE_PARAMS, RSA_SPKI),
                                                           _der(0x04, bytes(24))),
}


@pytest.mark.parametrize("what", sorted(NOT_AN_ALGORITHM))
def test_a_keystore_part_that_is_not_what_its_format_gives_it_is_named(tmp_path, what):
    _rep, _res, rows, not_parsed = _run(tmp_path, {"s.p12": NOT_AN_ALGORITHM[what]})
    names = [r[0] for r in rows]
    assert "unparsed keystore" in names and not_parsed == ["s.p12"], (what, rows)
    assert names.count("ML-DSA-87") == 2                                        # what was read stays in the report


def test_keystore_parts_as_their_formats_give_them_are_read(tmp_path):
    stores = [_encrypted_with(SCHEME), _encrypted_with(_seq(_oid(PBE_3DES), PBE_PARAMS)),
              _encrypted_with(SCHEME, content=b""),
              _shrouded(_seq(_oid(PBE_3DES), PBE_PARAMS), _der(0x04, bytes(24))), _shrouded(SCHEME, _der(0x04, bytes(24)))]
    for n, store in enumerate(stores):
        _rep, _res, rows, not_parsed = _run(tmp_path / str(n), {"s.p12": store})
        assert "unparsed keystore" not in [r[0] for r in rows] and not not_parsed, (n, rows)
        assert sorted(r[2] for r in rows) == ["PASS", "PASS", "PASS", "REVIEW"] or "FAIL" in [r[2] for r in rows], rows


@pytest.mark.parametrize("alg,read", [
    (_seq(_oid(SUN), NULL), True),
    (_seq(_oid(SUN)), True),
    (_seq(_oid(SUN), NULL, RSA_SPKI), False),
    (_seq(_oid(SUN), RSA_SPKI), False),
    (_seq(_oid(SUN), _seq(_der(0x04, b"salt"), RSA_KEY)), False),
    (_seq(RSA_SPKI, NULL), False),
], ids=["with_null", "alone", "a_third_element", "a_key_as_its_parameter", "a_bare_key_among_them", "no_identifier"])
def test_the_algorithm_of_a_protected_key_is_an_identifier_and_one_parameter(tmp_path, alg, read):
    protected = _seq(alg, _der(0x04, bytes(40)))
    for magic, name in ((JKS, "s.jks"), (JCEKS, "s.jceks")):
        _rep, _res, rows, not_parsed = _run(tmp_path / name.replace(".", "_"),
                                            {name: _keystore(magic, 1, _key_entry(protected))})
        names = [r[0] for r in rows]
        assert ("unparsed keystore" not in names) is read and (not not_parsed) is read, (name, rows)
        if read:
            assert names.count("ML-DSA-87") == 2 and "JKS key protection" in names
    assert PROTECTED == _seq(_seq(_oid(SUN), NULL), _der(0x04, bytes(40)))


# ------------------------------------------------------------------ after an operator

ROW = {"primitive": "RSA", "detail": 'token "RSA"', "quantum": "VULNERABLE", "category": "signature/kem"}


def _class(text: str) -> str:
    return T.classify(dict(ROW), "", "rsa_bits = " + text)


@pytest.mark.parametrize("text", ["2048 * [n, 1][0];", "2048 + {n};", "2048 << [k][0];", "2048 - [n][0]", "2048/{n}",
                                  "2048 % [3][0]", "2048 // {2}", "2048 * -[n][0]", "2048 * (n + 1);"])
def test_a_bracket_of_any_kind_opens_an_operand(text):
    assert _class(text) == "RSA-SIZE-UNKNOWN", text
    assert not D.SIZE_WORD_RE.search("rsa_bits = " + text) or "2048" not in str(D.SIZE_WORD_RE.search(
        "rsa_bits = " + text).groups()), text


@pytest.mark.parametrize("text", ["2048 [n]", "2048 {", "2048]", "2048}", "2048 > [n]", "2048 | {n}", "2048 -t [x]"])
def test_a_bracket_with_no_operator_before_it_states_no_arithmetic(text):
    assert _class(text) == "RSA-LT-3072", text


@pytest.mark.parametrize("operator", ["*", "**", "+", "-", "/", "%", "//", "<<", ">>", "* -", "- -", "// +"])
def test_the_white_space_after_an_operator_is_walked_once(operator):
    def seconds(n: int) -> float:
        line = "rsa_bits = 2048 " + operator + " " * n + ";"
        start = time.process_time()
        for _ in range(3):
            assert T.classify(dict(ROW), "", line) == "RSA-LT-3072"         # no operand follows: the size stands
        return (time.process_time() - start) / 3
    seconds(1000)
    small, large = seconds(20_000), seconds(160_000)
    assert large < small * 24 + 0.25 * SLOW, (operator, small, large)                 # eight times the length, not sixty-four
    assert _class("2048 " + operator + " " * 5000 + "2") == "RSA-SIZE-UNKNOWN"   # and an operand after it is found


# ------------------------------------------------------------------ what a report says it did not read

def _report(**more):
    safe = {"file": "a.go", "line": 0, "primitive": "ML-KEM-1024", "category": "kem", "quantum": "SAFE", "detail": "d"}
    return {"components": [safe], **more}


def _graded(report, policy=TOP):
    res = T.build([("r", report)], None, policy, DAY)
    return sorted((r["primitive"], r["file"], r["policy_verdict"]) for r in res["rows"]), res


@pytest.mark.parametrize("field,primitive", [("files_not_read", "file not read"), ("files_not_parsed", "file not parsed")])
@pytest.mark.parametrize("value,file", [("big.bin", "big.bin"), ({"file": "k.pem", "detail": "x"}, "k.pem"),
                                        (["big.bin"], "big.bin"), ([{"file": "k.pem"}], "k.pem"), (7, "7"),
                                        ({}, ""), ("", "")])
def test_a_file_a_report_did_not_read_is_a_row_in_whatever_shape_the_list_is_written(field, primitive, value, file):
    rows, res = _graded(_report(**{field: value}))
    assert (primitive, file, "REVIEW") in rows and res["policy_counts"].get("REVIEW") == 1, rows


def test_a_report_that_lists_nothing_unread_is_all_pass():
    for more in ({}, {"files_not_read": [], "files_not_parsed": []}, {"files_not_read": None}):
        rows, res = _graded(_report(**more))
        assert rows == [("ML-KEM-1024", "a.go", "PASS")] and res["policy_counts"] == {"PASS": 1}


def test_only_an_unparsed_row_of_review_status_stands_in_for_its_file():
    def unparsed(quantum):
        return {"file": "k.pem", "line": 1, "primitive": "unparsed PEM block", "category": "key", "quantum": quantum,
                "detail": "d", "evidence": "file"}
    listed = [{"file": "k.pem", "detail": "a block that did not parse"}]
    rows, res = _graded({"components": [unparsed("REVIEW")], "files_not_parsed": listed})
    assert rows == [("unparsed PEM block", "k.pem", "REVIEW")]                  # one row for the file, not two
    rows, res = _graded({"components": [unparsed("SAFE")], "files_not_parsed": listed})
    assert ("file not parsed", "k.pem", "REVIEW") in rows and res["policy_counts"].get("REVIEW") == 1, rows


def test_a_link_count_is_a_whole_number_a_report_could_hold(tmp_path):
    huge = int("9" * 4300)
    reports = [("a", _report(symbolic_links=huge)), ("b", _report(symbolic_links=huge)), ("c", _report(symbolic_links=3)),
               ("d", _report(symbolic_links=10 ** 12)), ("e", _report(symbolic_links=-4)),
               ("f", _report(symbolic_links="5")), ("g", _report(not_scanned={"symbolic_links": 2}))]
    res = T.build(reports, None, TOP, DAY)
    assert res["out_of_scope"]["links_not_followed"] == 3 + 10 ** 12 + 2
    assert "link(s) not followed" in T.render_markdown(res) and json.dumps(res)
    paths = []
    for name, rep in reports[:2]:
        paths.append(tmp_path / (name + ".json"))
        paths[-1].write_text(json.dumps(rep), encoding="utf-8")
    assert T.main([str(p) for p in paths] + ["--policy", "top-level-2026-12", "--md", str(tmp_path / "o.md"),
                                             "--json", str(tmp_path / "o.json")]) == 0


def test_a_policy_given_an_empty_name_is_refused_and_no_policy_is_no_check(tmp_path, capsys):
    report = {"components": [{"file": "a.go", "line": 0, "primitive": "Ed25519", "category": "signature",
                              "quantum": "VULNERABLE", "detail": "d"}]}
    path = tmp_path / "r.json"
    path.write_text(json.dumps(report), encoding="utf-8")
    for empty in ("", " ", "\t"):
        assert T.main([str(path), "--policy", empty]) == 2
        assert "--policy needs" in capsys.readouterr().err
    assert T.main([str(path), "--policy", "top-level-2026-12"]) == 1
    assert T.main([str(path)]) == 0


# ------------------------------------------------------------------ a row of both purposes, and a library row

def test_a_hybrid_class_is_key_establishments_and_another_class_needs_both():
    policy = {"deny": [], "kem": ["HYBRID-RFC10024", "PQ-BELOW-TOP"], "signature": []}

    def verdict(cls):
        row = {"triage": cls, "category": "signature/kem", "quantum": "VULNERABLE", "primitive": "X25519",
               "detail": "d", "file": "a", "line": 0}
        return T.check_row(row, policy, DAY)[0]
    assert verdict("HYBRID-RFC10024") == "PASS" and verdict("PQ-BELOW-TOP") == "REVIEW"
    policy["signature"] = ["PQ-BELOW-TOP"]
    assert verdict("PQ-BELOW-TOP") == "PASS"


def test_a_library_row_is_one_that_writes_its_algorithms_with_a_slash():
    def verdict(primitive):
        row = {"primitive": primitive, "category": "signature/kem", "quantum": "VULNERABLE", "detail": "d",
               "file": "a", "line": 0, "dependency": "x"}
        row["triage"] = T.classify(row, "", "")
        return T.check_row(row, TRANS, DAY)[0]
    assert verdict("NaCl (Curve25519/Ed25519)") == "REVIEW" and verdict("elliptic (ECDSA/EdDSA)") == "REVIEW"
    assert verdict("Ed25519") == "PASS"                                          # one algorithm, allowed to a date

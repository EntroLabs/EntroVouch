"""A row whose status is REVIEW never passes; a row that stands for a thing held in a file is graded from the row
alone; a line cited by many rows is read for a fixed number of them; a TLS group list is read in every spelling of
its directive, onto the next line, and by whole members; a block or a keystore that holds nothing this tool reads,
or more than the format's one structure, is named.

Every key and keystore here is built from bytes in this file; none is a real key.
"""
from __future__ import annotations

import base64
import datetime as dt
import time

import pytest

from _speed import SLOW
from entrovouch import pq_discover as D
from entrovouch import pq_triage as T
from test_pq_unread_is_never_clean_or_pass import (ED, PRIV, _bare_spki, _cert, _der, _oid, _pem, _rsa_spki, _seq,
                                                   _write)

D0 = dt.date(2026, 12, 8)
TOP, TRANS = T.POLICIES["top-level-2026-12"], T.POLICIES["transitional-ir8547"]
ML_KEM_1024 = _bare_spki("2.16.840.1.101.3.4.4.3")
GROUP_ROW = "group not named by this tool"


def _graded(tree, policy=TOP):
    rep = D.scan(tree)
    return rep, T.build([("r", rep)], tree, policy, D0)["rows"]


# ------------------------------------------------------------------ a status of REVIEW never passes

@pytest.mark.parametrize("label", ["X25519MLKEM768 PARAMETERS", "ML-KEM-1024 FOO", "SecP384r1MLKEM1024 DATA"])
def test_a_block_that_was_not_read_does_not_pass_on_a_name_in_its_label(tmp_path, label):
    text = f"-----BEGIN {label}-----\nQUFB\n-----END {label}-----\n"
    for tag, policy in (("top", TOP), ("transitional", TRANS)):
        rep, rows = _graded(_write(tmp_path / tag, {"a.pem": text}), policy)
        assert [(r["primitive"], r["policy_verdict"]) for r in rows] == [(f"PEM block {label}", "REVIEW")]
        assert rep["verdict"] == "REVIEW-NEEDED"


def test_a_row_whose_status_is_review_is_review_or_fail_whatever_its_class():
    for cls in T.ORDER:
        for category in ("kem", "signature", "signature/kem", "key", "library", "hash"):
            row = {"file": "a", "line": 0, "primitive": "x", "category": category, "quantum": "REVIEW",
                   "detail": "d", "triage": cls}
            for policy in (TOP, TRANS):
                for day in (D0, dt.date(2040, 1, 1)):
                    assert T.check_row(row, policy, day)[0] in ("REVIEW", "FAIL"), (cls, category)
    row = {"file": "a", "line": 0, "primitive": "x", "category": "kem", "quantum": "SAFE", "detail": "d"}
    # the status is what holds the row: with SAFE the same classes pass where the policy allows them
    assert T.check_row({**row, "triage": "PQ-TOP"}, TOP, D0)[0] == "PASS"
    assert T.check_row({**row, "triage": "HYBRID-RFC10024"}, TOP, D0)[0] == "PASS"
    assert T.check_row({**row, "triage": "PQ-TOP", "quantum": "REVIEW"}, TOP, D0)[0] == "REVIEW"
    assert T.check_row({**row, "triage": "HYBRID-RFC10024", "quantum": "REVIEW"}, TOP, D0)[0] == "REVIEW"
    # a denied class, and an allowance that has run out, still fail
    assert T.check_row({**row, "triage": "CURVE-256", "quantum": "REVIEW"}, TOP, D0)[0] == "FAIL"
    assert T.check_row({**row, "triage": "HYBRID-RFC10024", "quantum": "REVIEW"}, TOP, dt.date(2031, 1, 1))[0] == "FAIL"


HYBRID_NAMES = ["X25519MLKEM768", "x25519_mlkem768", "x25519-mlkem-768", "SecP256r1MLKEM768", "secp256r1_mlkem768",
                "P256MLKEM768", "p256_mlkem768", "SecP384r1MLKEM1024", "secp384r1-mlkem-1024", "P384MLKEM1024",
                "p384_mlkem1024", "mlkem768x25519-sha256", "sntrup761x25519-sha512", "X25519Kyber768Draft00",
                "SecP256r1Kyber768Draft00", "p256_kyber768"]
HALVES_NAMES = ["P-256-MLKEM768", "P-384-MLKEM1024", "X25519-ML-KEM-768", "X25519+MLKEM768", "P-256-Kyber768",
                "X25519.MLKEM768", "mlkem768-x25519"]


def test_both_tools_read_the_same_spellings_as_one_hybrid_group(tmp_path):
    for i, name in enumerate(HYBRID_NAMES):
        rep, rows = _graded(_write(tmp_path / f"h{i}", {"a.go": f'var groups = "{name}"\n'}))
        assert "VULNERABLE" not in {r["quantum"] for r in rows}, (name, rows)      # no classical half of its own
        assert T._HYBRID_ANY.fullmatch(name) or T._HYBRID_ANY.fullmatch(name.rsplit("-sha", 1)[0]), name
    for i, name in enumerate(HALVES_NAMES):
        for tag, policy in (("top", TOP), ("transitional", TRANS)):
            rep, rows = _graded(_write(tmp_path / f"s{i}{tag}", {"a.go": f'var groups = "{name}"\n'}), policy)
            classical = [r for r in rows if r["quantum"] == "VULNERABLE"]
            # read as two halves by the one tool, graded as two halves by the other: the classical half keeps its class
            assert classical and not T._HYBRID_ANY.search(name), (name, rows)
            assert {r["triage"] for r in classical} <= {"CURVE-256", "CLASSICAL-ROOT-SIZE"}, (name, rows)
            assert rep["verdict"] == "MIGRATION-NEEDED"


# ------------------------------------------------------------------ rows held in a file; many rows on one line

def test_a_row_held_in_a_file_is_marked_and_graded_without_the_line_it_cites(tmp_path):
    block = "-----BEGIN RSA " + PRIV + "-----QUFB-----END RSA " + PRIV + "-----"
    tree = _write(tmp_path, {"a.c": "/* bits = 1024 */ " + block + " int rsa_bits = 4096;\n",
                             "k.pem": _pem("PUBLIC KEY", ML_KEM_1024) + b"-----BEGIN FOO-----\nQUFB\n-----END FOO-----\n",
                             "authorized_keys": "ssh-ed25519 " + ED + "\nnot a key line\n"})
    rep = D.scan(tree)
    held = {(c["file"], c["primitive"]) for c in rep["components"] if c.get("evidence") == "file"}
    assert held == {("a.c", "private key block (RSA " + PRIV + ")"), ("k.pem", "ML-KEM-1024"), ("k.pem", "PEM block FOO"),
                    ("authorized_keys", "Ed25519"), ("authorized_keys", "unparsed OpenSSH key lines")}
    named = [c for c in rep["components"] if c.get("evidence") != "file"]
    assert [(c["file"], c["primitive"]) for c in named] == [("a.c", "RSA")]
    with_tree = {(r["file"], r["primitive"]): r for r in T.triage(rep, tree)}
    without = {(r["file"], r["primitive"]): r for r in T.triage(rep, None)}
    for key in held:
        # the same class with the tree and without it, and no word about a line that was never to be read
        assert with_tree[key]["triage"] == without[key]["triage"], key
        assert "hint" not in with_tree[key] and "hint" not in without[key], key
    # the block row is not sized by the numbers beside it on its line; the name on that line is
    assert with_tree["a.c", "private key block (RSA " + PRIV + ")"]["triage"] == "OTHER"
    assert with_tree["a.c", "RSA"]["triage"] == "RSA-LT-3072"
    assert without["a.c", "RSA"]["hint"] == T.NOT_READ


def test_a_line_cited_by_more_rows_than_the_rules_can_give_is_read_for_a_fixed_number(tmp_path):
    tree = _write(tmp_path, {"a.go": "k, _ := rsa.GenerateKey(rand.Reader, 4096)\n"})
    comps = [{"file": "a.go", "line": 1, "primitive": "RSA", "category": "signature/kem", "quantum": "VULNERABLE",
              "detail": f"row {i}"} for i in range(T.ROWS_A_LINE + 50)]
    rows = T.build([("r", {"verdict": "MIGRATION-NEEDED", "components": comps})], tree, TOP, D0)["rows"]
    read = [r for r in rows if r.get("hint") != T.NOT_READ]
    assert len(read) == T.ROWS_A_LINE
    assert {(r["triage"], r["policy_verdict"]) for r in read} == {("RSA-SIZE-STATED", "REVIEW")}
    rest = [r for r in rows if r.get("hint") == T.NOT_READ]
    assert len(rest) == 50 and {(r["triage"], r["policy_verdict"]) for r in rest} == {("RSA-SIZE-UNKNOWN", "REVIEW")}
    # pq_discover gives one line a row a primitive, so its own reports stay far below that number
    assert len({p for _rx, p, _c, _q in D.RULES} | {p for _rx, p, _c, _q in D.PART_RULES}) + 1 < T.ROWS_A_LINE


def test_a_report_that_cites_one_long_line_many_times_takes_time_in_proportion(tmp_path):
    def seconds(tag, n):
        tree = _write(tmp_path / tag, {"a.c": "rsa " * (n * 10) + "\n"})
        comps = [{"file": "a.c", "line": 1, "primitive": f"RSA{i}", "category": "signature", "quantum": "VULNERABLE",
                  "detail": "x"} for i in range(n)]
        t = time.process_time()
        rows = T.build([("r", {"verdict": "MIGRATION-NEEDED", "components": comps})], tree, TOP, D0)["rows"]
        assert len(rows) == n and "PASS" not in {r["policy_verdict"] for r in rows}
        return time.process_time() - t
    small = min(seconds(f"s{i}", 500) for i in range(2))
    large = min(seconds(f"l{i}", 2000) for i in range(2))       # four times the rows on a line four times as long
    assert large < 8 * small + 0.5 * SLOW, (small, large)


# ------------------------------------------------------------------ a TLS group list, in every form of its directive

GROUP_LISTS = {
    "nine_spaces.conf": "ssl_conf_command         Groups X25519MLKEM768:bogus;\n",
    "aligned.cnf": "Groups         = X25519MLKEM768:bogus\n",
    "tabs.cnf": "Curves\t\t=\tX25519MLKEM768:bogus\n",
    "quoted.conf": 'SSLOpenSSLConfCmd "Groups" "X25519MLKEM768:bogus"\n',
    "single_quoted.conf": "SSLOpenSSLConfCmd 'Curves' 'X25519MLKEM768:bogus'\n",
    "proxy.conf": "location / { proxy_ssl_conf_command Groups X25519MLKEM768:bogus; }\n",
    "grpc.conf": "grpc_ssl_conf_command Curves X25519MLKEM768:bogus;\n",
    "uwsgi.conf": "\tuwsgi_ssl_conf_command  Groups  X25519MLKEM768:bogus;\n",
    "next_line.conf": "ssl_conf_command Groups\n    X25519MLKEM768:bogus;\n",
    "next_line_curve.conf": "ssl_ecdh_curve\n\tX25519MLKEM768:bogus;\n",
    "backslash.cnf": "Groups = X25519MLKEM768:\\\n  bogus\n",
    "backslashes.cnf": "Groups = X25519MLKEM768:\\\n  \\\n  \\\n  bogus\n",
    "default.cnf": "Groups = X25519MLKEM768:DEFAULT\n",
    "auto.conf": "ssl_ecdh_curve auto;\n",
    "suffix.cnf": "Groups = X25519MLKEM768:X25519MLKEM768junk\n",
    "prefix.cnf": "Groups = X25519MLKEM768:BogusMLKEM768\n",
    "other_half.cnf": "Groups = curveSM2MLKEM768\n",
    "too_long.cnf": "Groups = X25519MLKEM768:\\\n" + "  \\\n" * 20 + "  bogus\n",
}


@pytest.mark.parametrize("name", sorted(GROUP_LISTS))
def test_a_group_list_member_no_rule_names_is_a_review_row_in_every_form_of_the_directive(tmp_path, name):
    for tag, policy in (("top", TOP), ("transitional", TRANS)):
        rep, rows = _graded(_write(tmp_path / tag, {name: GROUP_LISTS[name]}), policy)
        group = [r for r in rows if r["primitive"] == GROUP_ROW]
        assert [(r["line"], r["policy_verdict"]) for r in group] == [(1, "REVIEW")], (name, rows)
        assert rep["verdict"] == "REVIEW-NEEDED"
        assert {r["policy_verdict"] for r in rows} != {"PASS"}


REAL_GROUPS = """X25519 X448 prime256v1 secp256r1 secp384r1 secp521r1 P-256 P-384 P-521 P-224 P-192 secp224r1
secp224k1 secp192r1 secp192k1 secp160r1 secp160r2 secp160k1 secp256k1 prime192v1 prime192v2 prime192v3 prime239v1
prime239v2 prime239v3 sect163k1 sect163r2 sect233k1 sect233r1 sect283k1 sect283r1 sect409k1 sect409r1 sect571k1
sect571r1 c2pnb163v1 c2pnb163v2 c2pnb176v1 c2tnb191v1 c2pnb208w1 c2tnb239v3 c2pnb272w1 c2tnb359v1 c2pnb368w1
c2tnb431r1 brainpoolP256r1 brainpoolP384r1 brainpoolP512r1 brainpoolP256r1tls13 brainpoolP384r1tls13
brainpoolP512r1tls13 ffdhe2048 ffdhe3072 ffdhe4096 ffdhe6144 ffdhe8192 X25519MLKEM768 SecP256r1MLKEM768
SecP384r1MLKEM1024 MLKEM512 MLKEM768 MLKEM1024 X25519Kyber768Draft00 SecP256r1Kyber768Draft00 x25519_kyber768
p256_kyber768 kyber512 kyber768 kyber1024 x25519_mlkem768 p256_mlkem768 p384_mlkem1024 secp112r1 secp128r1""".split()


def test_a_group_name_a_rule_reads_is_matched_whole_and_gives_no_extra_row(tmp_path):
    for i, name in enumerate(REAL_GROUPS):
        rep = D.scan(_write(tmp_path / str(i), {"o.cnf": f"Groups = {name}\n"}))
        prims = [c["primitive"] for c in rep["components"]]
        assert prims and GROUP_ROW not in prims, (name, prims)
    text = "ssl_ecdh_curve " + ":".join(REAL_GROUPS) + ";\n"
    rep = D.scan(_write(tmp_path / "all", {"n.conf": text}))
    assert GROUP_ROW not in [c["primitive"] for c in rep["components"]]


def test_the_row_says_which_members_and_a_list_that_runs_past_its_lines_says_so(tmp_path):
    rep = D.scan(_write(tmp_path, {n: GROUP_LISTS[n] for n in ("default.cnf", "auto.conf", "suffix.cnf",
                                                               "backslashes.cnf", "too_long.cnf")}))
    detail = {c["file"]: c["detail"] for c in rep["components"] if c["primitive"] == GROUP_ROW}
    assert '"DEFAULT"' in detail["default.cnf"] and '"auto"' in detail["auto.conf"]
    assert '"X25519MLKEM768junk"' in detail["suffix.cnf"] and '"bogus"' in detail["backslashes.cnf"]
    assert "more lines than this tool follows" in detail["too_long.cnf"] and "bogus" not in detail["too_long.cnf"]


def test_a_list_after_an_equals_sign_is_not_followed_onto_a_line_that_is_not_its_own(tmp_path):
    text = "Groups =\nOptions = ServerPreference\nssl_conf_command Groups X25519MLKEM768;\nCurves = P-384  # bogus\n"
    rep, rows = _graded(_write(tmp_path, {"o.cnf": text}))
    assert not [r for r in rows if r["primitive"] == GROUP_ROW]


# ------------------------------------------------------------------ a block with nothing in it

@pytest.mark.parametrize("label,body", [("CERTIFICATE", ""), ("PUBLIC KEY", "ICAg"), ("CERTIFICATE", "="),
                                        ("CERTIFICATE REQUEST", "\n\n"), ("TRUSTED CERTIFICATE", ""),
                                        ("RSA PUBLIC KEY", "  ")])
def test_a_block_this_tool_reads_that_holds_no_element_is_an_unparsed_row(tmp_path, label, body):
    text = f"-----BEGIN {label}-----\n{body}\n-----END {label}-----\n".encode() + _pem("PUBLIC KEY", ML_KEM_1024)
    rep, rows = _graded(_write(tmp_path, {"a.pem": text}))
    got = sorted((r["primitive"], r["policy_verdict"]) for r in rows)
    assert got == [("ML-KEM-1024", "PASS"), (f"unparsed {label}", "REVIEW")]
    assert [d["file"] for d in rep["files_not_parsed"]] == ["a.pem"] and rep["verdict"] == "REVIEW-NEEDED"


# ------------------------------------------------------------------ a PKCS #12 file that holds more than one structure

DATA, CERT_BAG, CRL_BAG = "1.2.840.113549.1.7.1", "1.2.840.113549.1.12.10.1.3", "1.2.840.113549.1.12.10.1.4"
X509, RSA_CERT = "1.2.840.113549.1.9.22.1", _cert(_rsa_spki(2048))


def _bag(bag_id, value):
    return _seq(_oid(bag_id), _der(0xA0, value))


def _cert_bag(cert=RSA_CERT):
    return _bag(CERT_BAG, _seq(_oid(X509), _der(0xA0, _der(0x04, cert))))


def _crl_bag():
    return _bag(CRL_BAG, _seq(_oid("1.2.840.113549.1.9.23.1"), _der(0xA0, _der(0x04, _seq()))))


def _data(content):
    return _seq(_oid(DATA), _der(0xA0, _der(0x04, content)))


def _pfx(auth_safe, *more):
    digest = _seq(_seq(_oid("2.16.840.1.101.3.4.2.1"), _der(0x05, b"")), _der(0x04, bytes(32)))
    return _seq(_der(0x02, b"\x03"), _data(auth_safe), _seq(digest, _der(0x04, b"salt"), _der(0x02, b"\x08\x00")), *more)


BESIDE = {
    "a second SafeContents in a data container": _pfx(_seq(_data(_seq(_crl_bag()) + _seq(_cert_bag())))),
    "a second AuthenticatedSafe": _pfx(_seq(_data(_seq(_crl_bag()))) + _seq(_data(_seq(_cert_bag())))),
    "a second file after the first": _pfx(_seq(_data(_seq(_crl_bag())))) + _pfx(_seq(_data(_seq(_cert_bag())))),
    "a fourth element in the file's sequence": _pfx(_seq(_data(_seq(_crl_bag()))), _seq(_data(_seq(_cert_bag())))),
    "two elements in a certificate's value": _pfx(_seq(_data(_seq(_bag(CERT_BAG, _seq(
        _oid(X509), _der(0xA0, _der(0x04, _seq()) + _der(0x04, RSA_CERT)))))))),
    "two values in a bag": _pfx(_seq(_data(_seq(_seq(_oid(CERT_BAG), _der(0xA0, _seq(
        _oid("1.2.3"), _der(0xA0, _der(0x04, b""))) + _seq(_oid(X509), _der(0xA0, _der(0x04, RSA_CERT))))))))),
}


def test_a_pkcs12_file_read_in_the_clear_is_the_baseline(tmp_path):
    rep, rows = _graded(_write(tmp_path, {"a.p12": _pfx(_seq(_data(_seq(_cert_bag()))))}))
    got = [(r["primitive"], r["policy_verdict"]) for r in rows]
    assert ("RSA", "FAIL") in got and ("HMAC-SHA-256", "PASS") in got and "unparsed keystore" not in dict(got)
    assert rep["files_not_parsed"] == [] and rep["verdict"] == "MIGRATION-NEEDED"
    # a file with no bag and a SHA-256 MAC holds no key
    rep, rows = _graded(_write(tmp_path / "empty", {"a.p12": _pfx(_seq(_data(_seq())))}))
    assert [(r["primitive"], r["policy_verdict"]) for r in rows] == [("HMAC-SHA-256", "PASS")]
    assert rep["verdict"] == "NOTHING-VULNERABLE-FOUND"
    # a certificate revocation list is a signed list this tool does not read: a row, and not the clean verdict
    rep, rows = _graded(_write(tmp_path / "crl", {"a.p12": _pfx(_seq(_data(_seq(_crl_bag()))))}))
    assert [(r["primitive"], r["policy_verdict"]) for r in rows] == [("certificate revocation list", "REVIEW"),
                                                                     ("HMAC-SHA-256", "PASS")]
    assert rep["verdict"] == "REVIEW-NEEDED"


@pytest.mark.parametrize("what", sorted(BESIDE))
def test_a_pkcs12_file_that_holds_a_structure_beside_the_one_read_is_named_not_clean(tmp_path, what):
    rep, rows = _graded(_write(tmp_path, {"a.p12": BESIDE[what]}))
    assert ("unparsed keystore", "REVIEW") in [(r["primitive"], r["policy_verdict"]) for r in rows], what
    assert [d["file"] for d in rep["files_not_parsed"]] == ["a.p12"]
    assert rep["verdict"] in ("REVIEW-NEEDED", "MIGRATION-NEEDED")


def test_a_java_keystore_with_bytes_after_the_entries_it_counts_is_named(tmp_path):
    head = b"\xfe\xed\xfe\xed" + (2).to_bytes(4, "big") + (0).to_bytes(4, "big")
    rep = D.scan(_write(tmp_path / "ok", {"a.jks": head + bytes(20)}))
    assert [c["primitive"] for c in rep["components"]] == ["JKS integrity check (SHA-1)"]
    assert rep["files_not_parsed"] == []
    entry = (2).to_bytes(4, "big") + b"\x00\x01a" + bytes(8) + b"\x00\x05X.509" + len(RSA_CERT).to_bytes(4, "big") + RSA_CERT
    rep = D.scan(_write(tmp_path / "more", {"a.jks": head + entry + bytes(20)}))
    assert "unparsed keystore" in [c["primitive"] for c in rep["components"]]
    assert [d["file"] for d in rep["files_not_parsed"]] == ["a.jks"] and rep["verdict"] == "REVIEW-NEEDED"


# ------------------------------------------------------------------ line numbers beside a block on one line

def test_a_block_on_one_line_between_a_carriage_return_and_a_line_feed_keeps_the_line_numbers(tmp_path):
    key = "ssh-ed25519 " + ED
    block = _pem("PUBLIC KEY", ML_KEM_1024).decode().replace("\n", "")
    for tag, text, want in [
        ("one", key + "\r" + block + "\n" + key + "\n", [(1, "Ed25519"), (2, "ML-KEM-1024"), (3, "Ed25519")]),
        ("two", key + "\r" + block + block + "\n" + key + "\n",
         [(1, "Ed25519"), (2, "ML-KEM-1024"), (2, "ML-KEM-1024"), (3, "Ed25519")]),
        ("lf", key + "\n" + block + "\n" + key + "\n", [(1, "Ed25519"), (2, "ML-KEM-1024"), (3, "Ed25519")]),
        ("crlf", key + "\r\n" + block + "\r\n" + key + "\r\n", [(1, "Ed25519"), (2, "ML-KEM-1024"), (3, "Ed25519")]),
        ("beside", key + "\r" + block + " " + key + "\n", [(1, "Ed25519"), (2, "Ed25519"), (2, "ML-KEM-1024")]),
    ]:
        rep = D.scan(_write(tmp_path / tag, {"k.pub": text}))
        assert sorted((c["line"], c["primitive"]) for c in rep["components"]) == want, tag


# ------------------------------------------------------------------ an RSA size inside another name; an npm line

def test_a_number_inside_a_quoted_token_states_no_rsa_size(tmp_path):
    for text, want in [("int x = RSA_HASHBITS4096;\n", ("RSA-SIZE-UNKNOWN", "REVIEW")),
                       ("int x = RSA_HASHBITS1024;\n", ("RSA-LT-3072", "FAIL")),
                       ("int rsa_bits = 4096;\n", ("RSA-SIZE-STATED", "REVIEW")),
                       ("int x = RSA_HASHBITS4096; int bits = 2048;\n", ("RSA-LT-3072", "FAIL"))]:
        _rep, rows = _graded(_write(tmp_path / str(abs(hash(text))), {"x.c": text}))
        assert [(r["triage"], r["policy_verdict"]) for r in rows if r["primitive"] == "RSA"] == [want], text
    row = {"primitive": "RSA", "category": "signature/kem", "quantum": "VULNERABLE"}
    assert T.classify({**row, "detail": 'c: token "RSA_HASHBITS4096"'}) == "RSA-SIZE-UNKNOWN"
    assert T.classify({**row, "detail": 'c: token "rsa" key_size=4096'}) == "RSA-SIZE-STATED"
    assert T.classify({**row, "detail": "", "key": "RSA (RSA-3072)"}) == "CLASSICAL-ROOT-SIZE"


def test_an_npm_dependency_cites_the_line_where_its_name_is_a_key(tmp_path):
    spread = '{\n "keywords": ["node-forge"],\n "name": "x",\n "dependencies": {\n  "node-forge": "1.0"\n }\n}\n'
    for tag, text, line in [("spread", spread, 5), ("one_line", '{"dependencies": {"node-forge": "1.0"}}\n', 1),
                            ("escaped", '{\n "dependencies": {\n  "\\u006eode-forge": "1.0"}}\n', 1)]:
        rep = D.scan(_write(tmp_path / tag, {"package.json": text}))
        assert [(c["dependency"], c["line"]) for c in rep["components"]] == [("node-forge", line)], tag

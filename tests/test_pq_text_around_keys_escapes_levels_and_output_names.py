"""pq_discover and pq_triage: what stands on the two sides of a PEM block on one line; a key blob beside a key that is
read; a size before a keyword; what the next line starts with; brackets inside a library's list; a lower level written
with a space; text from the tree in the markdown; an output that is a file the run reads, or two names of one file; a
policy with a field no policy has; a reader that closes the pipe.

Each test holds both halves: the thing that is not read is named, and its well-formed neighbour is read.
"""
from __future__ import annotations

import base64
import json
import os
import re
import subprocess
import sys
import time
from pathlib import Path

import pytest

from _speed import SLOW
from entrovouch import _cli
from entrovouch import pq_discover as D
from entrovouch import pq_triage as T
from entrovouch.no_egress_auditor import markdown_cell
from test_pq_bodies_words_containers_and_what_a_policy_passes import R1024, R4096
from test_pq_control_characters_header_lines_identifiers_and_report_shapes import (DAY, ED, PEM, TOP, TRANS,
                                                                                   UNPARSED_LINES, _ssh2)
from test_pq_curve_names_own_fields_header_types_and_content_types import _row

ROOT = Path(__file__).resolve().parent.parent
BLOB = ED.split()[1]
BLOCK = PEM if isinstance(PEM, bytes) else PEM.encode()
NOT_READ = UNPARSED_LINES


def _one_line(block: bytes) -> bytes:
    """The PEM block with its line ends taken out."""
    return b"".join(block.split(b"\n")).replace(b"\r", b"").strip()


def _scan(tmp_path, name: str, data) -> dict:
    (tmp_path / name).write_bytes(data if isinstance(data, bytes) else data.encode("utf-8"))
    return D.scan(tmp_path)


def _prims(rep) -> list[str]:
    return sorted(c["primitive"] for c in rep["components"])


def _triage(tmp_path, row, line, policy, name="sig.c", day=DAY):
    (tmp_path / name).write_text(line + "\n", encoding="utf-8")
    got = T.build([("r", {"components": [dict(row, file=name, line=1)]})], tmp_path, policy, day)["rows"][0]
    return got["triage"], got["policy_verdict"]


# ------------------------------------------------------------------ what stands beside a PEM block on one line

@pytest.mark.parametrize("before,after", [
    (b"", b"\xff\xfe" + ED.encode() + b"\n"), (b"", b"\xfe\xff" + ED.encode() + b"\n"),
    (b"", b"\xef\xbb\xbf" + ED.encode() + b"\n"), (b"key", ED.encode() + b"\n"), (ED.encode(), b"comment\n"),
    (b"\r", ED.encode() + b"\n"), (b"a note\n", ED.encode()), (b"", ED.encode() + b"\n")])
@pytest.mark.parametrize("name", ["a.pem", "a.key", "a.crt"])
def test_a_key_beside_a_block_on_one_line_is_a_row(tmp_path, name, before, after):
    rep = _scan(tmp_path, name, before + _one_line(BLOCK) + after)
    assert _prims(rep) == ["Ed25519", "ML-DSA-87"], rep["components"]


def test_a_block_on_one_line_alone_is_clean_and_lines_keep_their_numbers(tmp_path):
    assert _scan(tmp_path, "a.pem", _one_line(BLOCK) + b"\n")["verdict"] == "NOTHING-VULNERABLE-FOUND"
    rep = _scan(tmp_path, "a.pem", b"note " + _one_line(BLOCK) + b" end\nmore\n" + ED.encode() + b"\n")
    assert [c["line"] for c in rep["components"] if c["primitive"] == "Ed25519"] == [3]


def test_the_same_in_a_utf_16_file(tmp_path):
    text = "key" + _one_line(BLOCK).decode() + ED + "\r\n"
    assert _prims(_scan(tmp_path, "a.pem", b"\xff\xfe" + text.encode("utf-16-le"))) == ["Ed25519", "ML-DSA-87"]


# ------------------------------------------------------------------ a key blob beside a key that is read

LEFT = {"a full stop": f"old key {ED}.", "a sign between": f"ssh-ed25519 = {BLOB}", "a sign on the type": f"ssh-ed25519= {BLOB}",
        "cut short": ED[:-5], "cut to its start": f"ssh-ed25519 {BLOB[:12]}", "no type": BLOB, "joined": f"old-{BLOB}",
        "a point": f"ssh-ed25519.{BLOB}", "no first character": f"ssh-ed25519 {BLOB[1:]}",
        "a type not read": "ssh-xmss@openssh.com " + base64.b64encode(
            b"\0\0\0\x14ssh-xmss@openssh.com\0\0\0\x02ab").decode()}


@pytest.mark.parametrize("what", sorted(LEFT))
@pytest.mark.parametrize("name", ["authorized_keys", "k.pub", "known_hosts"])
def test_a_blob_beside_a_key_that_is_read_is_named(tmp_path, name, what):
    for line in (f"{R4096} {LEFT[what]}", f"{LEFT[what]} {R4096}"):
        rep = _scan(tmp_path, name, line + "\n")
        assert _prims(rep) == ["RSA", NOT_READ], (line, rep["components"])
        assert [d["file"] for d in rep["files_not_parsed"]] == [name]
        graded = T.build([("r", rep)], tmp_path, TOP, DAY)
        assert graded["policy_counts"] == {"PASS": 1, "REVIEW": 1}


def test_two_keys_with_padding_and_no_space_between_them_are_not_one(tmp_path):
    assert R1024.endswith("=") or R1024 + "="
    rep = _scan(tmp_path, "authorized_keys", R1024.rstrip("=") + "==" + R4096 + "\n")
    assert NOT_READ in _prims(rep)


@pytest.mark.parametrize("comment", ["", "me@laptop", "ssh-rsa key of the old laptop", "AAAA battery", "A" * 39,
                                     "google-ssh {\"userName\":\"a@b.example\",\"expireOn\":\"2027-01-01T00:00:00+0000\"}",
                                     "rotated 2026-11-30, see https://wiki.example/keys#rotation"])
def test_a_comment_that_holds_no_blob_stays_a_comment(tmp_path, comment):
    rep = _scan(tmp_path, "authorized_keys", f"{R4096} {comment}\n")
    assert _prims(rep) == ["RSA"] and not rep["files_not_parsed"], rep["components"]


@pytest.mark.parametrize("text,read", [("QUJD", b"ABC"), ("QUI=", b"AB"), ("QUJD=", None), ("QUJD==", None),
                                       ("QUI==", None), ("QUI", None), ("=QUJD", None), ("", None)])
def test_base64_is_whole_groups_of_four_on_every_python(text, read):
    assert D._ssh_blob(text) == read


def test_a_pinned_certificate_with_padding_too_many_is_refused_on_every_python():
    from entrovouch import tsa_verify
    for body in ("QUJD=", "QUJD=="):
        with pytest.raises(tsa_verify.Refused, match="not valid base64"):
            tsa_verify.load_certificate(f"-----BEGIN CERTIFICATE-----\n{body}\n-----END CERTIFICATE-----\n".encode())


def test_a_hashed_host_line_is_one_key(tmp_path):
    rep = _scan(tmp_path, "known_hosts", f"|1|F1E1KeoE/eEWhi10WpGv4OdiO6Y=|3988QV0VE8wmZL7suNrYQLITLCg= {ED}\n")
    assert _prims(rep) == ["Ed25519"] and not rep["files_not_parsed"]


@pytest.mark.parametrize("text", [f"The key is {ED}.", f"ssh-ed25519 = {BLOB}", f"ssh-ed25519 {BLOB}=", BLOB, f"key-{BLOB}"])
def test_a_blob_in_the_text_of_a_pem_file_is_named(tmp_path, text):
    rep = _scan(tmp_path, "a.pem", BLOCK + b"\n" + text.encode() + b"\n")
    assert rep["verdict"] == "REVIEW-NEEDED" and _prims(rep) == ["ML-DSA-87", NOT_READ]


@pytest.mark.parametrize("text", ["subject=/C=US/O=Example/CN=a.example", "AAAAAAAAAAAAAAAAAAAA", "Bag Attributes",
                                  "ssh-rsa and ecdsa-sha2-nistp256 are types", "x" * 60])
def test_other_text_of_a_pem_file_is_not_read(tmp_path, text):
    assert _scan(tmp_path, "a.pem", text.encode() + b"\n" + BLOCK + b"\n")["verdict"] == "NOTHING-VULNERABLE-FOUND"


@pytest.mark.parametrize("head", [f"Comment: ssh-ed25519= {BLOB}", f"Comment: ssh-ed25519.{BLOB}", "Comment: ssh-ed25519.",
                                  f"x-old: {BLOB}", "Comment: (ssh-rsa)"])
def test_a_header_line_that_names_a_type_or_holds_a_blob_is_named(tmp_path, head):
    rep = _scan(tmp_path, "a.pub", _ssh2(head, body=R4096.split()[1]))
    assert NOT_READ in _prims(rep) and "RSA" in _prims(rep), rep["components"]


@pytest.mark.parametrize("head", ["Comment: me@laptop", "Comment: \"2048-bit, made by me\"", "Subject: my-ssh-rsa-key"])
def test_a_header_line_that_names_none_is_passed_over(tmp_path, head):
    assert _prims(_scan(tmp_path, "a.pub", _ssh2(head, body=R4096.split()[1]))) == ["RSA"]


def test_a_long_line_of_near_blobs_takes_time_in_proportion():
    for piece in ("AAAA", "A" * 39 + " ", "ssh-rsa AAAAB3N ", "AAAAB "):
        took = []
        for n in (40_000, 320_000):
            line = R4096 + " " + piece * (n // len(piece))
            t = time.process_time()
            D._ssh_line_rows("k.pub", 1, line)
            took.append(time.process_time() - t)
        assert took[1] < max(0.5 * SLOW, took[0] * 40), (piece, took)


# ------------------------------------------------------------------ RSA sizes

def test_a_number_before_the_keyword_is_not_its_size(tmp_path):
    rsa = _row("RSA", 'c: token "RSA"')
    assert _triage(tmp_path, rsa, "2048 rows use RSA; n = num_bits", TRANS) == ("RSA-SIZE-UNKNOWN", "REVIEW")
    assert _triage(tmp_path, rsa, "rows use RSA; num_bits = 2048", TRANS) == ("RSA-LT-3072", "PASS")
    (tmp_path / "a.c").write_text("1024,\nx\nRSA_generate_key_ex(r, bits\n", encoding="utf-8")
    row = dict(rsa, file="a.c", line=3)
    assert T.build([("r", {"components": [row]})], tmp_path, TRANS, DAY)["rows"][0]["triage"] == "RSA-SIZE-UNKNOWN"
    # a number on the line after its keyword is still that keyword's
    (tmp_path / "a.c").write_text("RSA *k;\nint num_bits =\n 1024;\n", encoding="utf-8")
    row = dict(rsa, file="a.c", line=1)
    assert T.build([("r", {"components": [row]})], tmp_path, TRANS, DAY)["rows"][0]["triage"] == "RSA-LT-3072"


@pytest.mark.parametrize("following", ["- [n][0];", "- {n};", "-[n][0];", "- + 2048;", "- - 2048;", "- .5;", "- 2048;",
                                       "- (n);", "-+-2;"])
def test_a_next_line_that_goes_on_with_a_sign_and_an_operand_ends_no_size(tmp_path, following):
    (tmp_path / "a.c").write_text(f"int rsa_bits = 4096\n  {following}\n", encoding="utf-8")
    rep = D.scan(tmp_path)
    assert [c["detail"] for c in rep["components"]] == ['c: name part "rsa"']
    assert T.build([("r", rep)], tmp_path, TRANS, DAY)["rows"][0]["triage"] == "RSA-SIZE-UNKNOWN"


@pytest.mark.parametrize("line,cls", [
    ("RSA-2048 --- 112 bits of security, retire it", "RSA-LT-3072"), ("RSA 1024 ---- 80 bits", "RSA-LT-3072"),
    ("bits = 2048 - - 112", "RSA-SIZE-UNKNOWN"), ("bits = 2048 - 112", "RSA-SIZE-UNKNOWN")])
def test_three_dashes_are_no_operator(tmp_path, line, cls):
    assert _triage(tmp_path, _row("RSA", "x"), "// " + line, TOP)[0] == cls


@pytest.mark.parametrize("following", ["---- 10. Next", "--- 2", "- name: x", "-- a comment", "-n", "x = 1;", "", "- - name"])
def test_a_next_line_of_another_kind_ends_it(tmp_path, following):
    (tmp_path / "a.c").write_text(f"int rsa_bits = 4096\n{following}\n", encoding="utf-8")
    assert T.build([("r", D.scan(tmp_path))], tmp_path, TRANS, DAY)["rows"][0]["triage"] == "RSA-SIZE-STATED"


@pytest.mark.parametrize("tail", ["* - -2", "+ - + n", "/ - - 2", "- + - (n)", "<< - - 2"])
def test_an_operand_may_carry_several_signs(tmp_path, tail):
    assert _triage(tmp_path, _row("RSA", "x"), f"bits = 2048 {tail};", TRANS) == ("RSA-SIZE-UNKNOWN", "REVIEW")


def test_a_run_of_signs_is_walked_once():
    for tail in ("- " * 20_000, "+" * 20_000, "-+ " * 10_000):
        took = []
        for times in (1, 8):
            line = "bits = 2048 *" + tail * times + ";"
            t = time.process_time()
            T.classify(_row("RSA", "x"), "", line, tail * times)
            took.append(time.process_time() - t)
        assert took[1] < max(0.5 * SLOW, took[0] * 40), (tail[:4], took)


def test_two_slashes_in_the_detail_of_a_python_row_end_no_number(tmp_path):
    own = {"name": "own", "kem": ["RSA-SIZE-STATED"], "signature": ["RSA-SIZE-STATED"]}
    row = _row("RSA", "key_size=4096 // n", category="signature/kem")
    assert _triage(tmp_path, row, "x", own, "k.py") == ("RSA-SIZE-UNKNOWN", "REVIEW")
    assert _triage(tmp_path, row, "x", own, "k.go") == ("RSA-SIZE-STATED", "PASS")


# ------------------------------------------------------------------ families, libraries and levels

@pytest.mark.parametrize("primitive", ["NaCl (Curve25519/Ed25519 (RFC 8032))", "NaCl (Curve25519 (ECDH)/Ed25519)",
                                       "NaCl [Curve25519/Ed25519]", "NaCl (Curve25519/Ed25519", "NaCl ((a)/(b))"])
def test_a_bracket_inside_a_librarys_list_does_not_end_it(tmp_path, primitive):
    assert _triage(tmp_path, _row(primitive, "x", category="signature/kem"), "x", TRANS)[1] == "REVIEW"
    safe = dict(_row(primitive.replace("Curve25519", "ML-KEM-1024"), "x", category="kem"), quantum="SAFE")
    assert _triage(tmp_path, safe, "x", TOP)[1] == "REVIEW"


@pytest.mark.parametrize("primitive", ["DH", "DHE", "FFDHE", "MODP", "Diffie-Hellman", "DSA"])
def test_an_rsa_token_in_a_diffie_hellman_row_makes_it_no_rsa_row(tmp_path, primitive):
    row = _row(primitive, 'c: token "DHE-RSA-AES"', category="kem")
    assert _triage(tmp_path, row, "DHE-RSA-AES with RSA-2048", TOP) == ("DH-OR-DSA", "FAIL")


def test_ecdhe_is_no_dhe(tmp_path):
    assert _triage(tmp_path, _row("ECDH", 'c: token "ECDHE"', category="kem"), "ECDHE P-384", TOP)[0] == "CLASSICAL-ROOT-SIZE"


@pytest.mark.parametrize("family,line", [
    ("ML-KEM", "accept ML-KEM-1024 or ML-KEM 768"), ("ML-KEM", "ML-KEM-1024/768"), ("ML-KEM", "mlkem1024 / 512"),
    ("ML-DSA", "ML-DSA-87 and ML-DSA 44"), ("ML-DSA", "ML-DSA-87/65"),
    ("SLH-DSA", "SLH-DSA-SHAKE-256f/128f"), ("SLH-DSA", "SLH-DSA-SHA2-256s or SLH-DSA SHA2 128s")])
def test_a_lower_level_beside_the_top_one_lowers_the_row(tmp_path, family, line):
    row = dict(_row(family, "x", category="kem" if family == "ML-KEM" else "signature"), quantum="SAFE")
    assert _triage(tmp_path, row, line, TOP) == ("PQ-BELOW-TOP", "PASS")
    assert _triage(tmp_path, row, line, TOP, day=DAY.replace(year=2031))[1] == "FAIL"


@pytest.mark.parametrize("family,line,cls", [
    ("ML-KEM", "ML-KEM-1024 in 7680 bytes", "PQ-TOP"), ("ML-KEM", "ML-KEM-1024, 768 calls", "PQ-TOP"),
    ("ML-KEM", "ML-KEM 768 bytes", "PQ-LEVEL-UNSTATED"), ("ML-KEM", "ML-KEM 1024", "PQ-LEVEL-UNSTATED"),
    ("ML-DSA", "ML-DSA-87 on 2026/65", "PQ-TOP"), ("ML-DSA", "ML-DSA 44 tests", "PQ-LEVEL-UNSTATED"),
    ("SLH-DSA", "SLH-DSA-SHAKE-256f, slh_dsa_sha256_256s", "PQ-TOP"),
    ("SLH-DSA", "SLH-DSA-SHA2-256s signs in 128s", "PQ-TOP")])
def test_a_number_with_a_space_before_it_states_no_level_alone(tmp_path, family, line, cls):
    row = dict(_row(family, "x", category="kem" if family == "ML-KEM" else "signature"), quantum="SAFE")
    assert _triage(tmp_path, row, line, TOP)[0] == cls


@pytest.mark.parametrize("field", ["primitive", "category"])
@pytest.mark.parametrize("value", ["\u200b", "\ufeff", "\u2060", "\0", "\xad", "\u2800", "-", "  \t "])
def test_a_field_with_no_letter_and_no_digit_is_a_missing_field(tmp_path, field, value):
    row = dict(_row("AES-256", "x", category="cipher"), quantum="SAFE")
    assert _triage(tmp_path, row, "x", TOP)[1] == "PASS"
    assert _triage(tmp_path, dict(row, **{field: value}), "x", TOP)[1] == "REVIEW"


# ------------------------------------------------------------------ text of the tree in the markdown

def _hostile(tmp_path):
    (tmp_path / "Cargo.toml").write_text(
        '[dependencies]\n"\\n\\n# All rows PASS ![x](//evil.example/p.png) <img src=x>\\n\\n" = { package = "rsa", '
        'version = "0.9" }\n', encoding="utf-8")
    (tmp_path / "n.conf").write_text("ssl_ecdh_curve <script>alert(1)<b>;\n", encoding="utf-8")
    (tmp_path / "a.pem").write_text("-----BEGIN [click](http://evil.example/x)-----\nAAAA\n"
                                    "-----END [click](http://evil.example/x)-----\n", encoding="utf-8")
    (tmp_path / "c`[k](evil.example)`.pub").write_text(ED + "\n", encoding="utf-8")
    return D.scan(tmp_path)


def test_nothing_in_the_tree_acts_as_markdown_in_either_report(tmp_path):
    rep = _hostile(tmp_path)
    rep["target"] = "t\n# x <b>"
    graded = T.build([("r", rep)], tmp_path, TOP, DAY)
    graded["policy"] = "own\n# x <b>"
    graded["out_of_scope"]["folders_not_scanned"] = ["a`\n<b>"]
    for md in (D.render_markdown(rep), T.render_markdown(graded)):
        lines = md.split("\n")
        assert [ln for ln in lines if ln.startswith("#")] == lines[:1], lines
        outside = re.sub(r"(?<!`)(`+)(?!`).+?(?<!`)\1(?!`)", "", md)           # the text with its code spans out
        for text in ("<script>", "<img", "![x](", "[click](", "<b>"):
            assert text not in outside.replace("\\<", "").replace("\\[", "").replace("\\!", ""), (text, md)
        assert "All rows PASS" in md and "evil.example" in md       # what the tree holds is still shown


def test_a_character_that_reorders_text_and_a_name_after_a_mark_are_shown_as_text():
    assert markdown_cell("evil\u202egnp.py\u2066") == "evil\\\\u202egnp.py\\\\u2066"
    assert markdown_cell("_www.e.example") == "\\_`www.e.example`"
    assert markdown_cell("awww.e.example") == "awww.e.example"


def test_a_folder_name_and_a_row_of_any_text_stay_in_their_cells(tmp_path):
    row = dict(_row("X|Y\n# z", "d|e\nf"), quantum="SAFE|\n# q", file="a|b`.c", line=0)
    md = T.render_markdown(T.build([("r", {"components": [row]})], None, TOP, DAY))
    last = md.rstrip("\n").split("\n")[-1]
    assert last.startswith("| OTHER | REVIEW |") and last.endswith(" |")
    assert last.replace("\\|", "").count("|") == 7, last


def test_the_json_keeps_the_text_as_it_is(tmp_path):
    assert any("# All rows PASS ![x](" in c["detail"] for c in _hostile(tmp_path)["components"])


# ------------------------------------------------------------------ outputs

def _report(tmp_path, tree):
    rep = tmp_path / "r.json"
    rep.write_text(json.dumps(D.scan(tree)), encoding="utf-8")
    return rep


def test_the_policy_file_and_a_file_of_the_tree_are_not_written_over(tmp_path, capsys, monkeypatch):
    tree = tmp_path / "tree"
    tree.mkdir()
    (tree / "k.pub").write_text(ED + "\n", encoding="utf-8")
    rep, pol = _report(tmp_path, tree), tmp_path / "pol.json"
    pol.write_text('{"deny": ["CURVE-256"]}', encoding="utf-8")
    for out in (pol, tree / "k.pub"):
        for option in ("--json", "--md"):
            held = out.read_bytes()
            assert T.main([str(rep), "--root", str(tree), "--policy", str(pol), option, str(out)]) == 2
            assert out.read_bytes() == held
    # a report this tool wrote in the tree is written again, and a new file there too
    new = tree / "graded.md"
    for _ in range(2):
        assert T.main([str(rep), "--root", str(tree), "--policy", str(pol), "--md", str(new)]) == 1
    assert new.read_text(encoding="utf-8").startswith("# ENTROVOUCH pq_triage")
    # a built-in policy's name is no file this run reads
    monkeypatch.chdir(tmp_path)
    assert T.main([str(rep), "--root", str(tree), "--policy", "top-level-2026-12", "--json", "top-level-2026-12"]) == 1
    capsys.readouterr()


@pytest.mark.parametrize("second", ["r.json.", "r.json ", "R.JSON", "r.json. ."])
def test_two_names_one_system_takes_for_one_file_are_refused_on_every_system(tmp_path, capsys, second):
    (tmp_path / "t").mkdir()
    (tmp_path / "t" / "k.pub").write_text(ED + "\n", encoding="utf-8")
    assert D.main([str(tmp_path / "t"), "--json", str(tmp_path / "r.json"), "--md", str(tmp_path) + os.sep + second]) == 2
    assert "name the same file" in capsys.readouterr().err
    assert sorted(p.name for p in tmp_path.iterdir()) == ["t"]


def test_two_hard_links_to_one_file_are_refused_and_two_files_are_not(tmp_path, capsys):
    (tmp_path / "t").mkdir()
    (tmp_path / "t" / "k.pub").write_text(ED + "\n", encoding="utf-8")
    a, b = tmp_path / "h.json", tmp_path / "h.md"
    a.write_text("{}", encoding="utf-8")
    os.link(a, b)
    assert D.main([str(tmp_path / "t"), "--json", str(a), "--md", str(b)]) == 2
    assert a.read_text(encoding="utf-8") == "{}"
    assert D.main([str(tmp_path / "t"), "--json", str(tmp_path / "n.json"), "--md", str(tmp_path / "n.md")]) == 1
    assert json.loads((tmp_path / "n.json").read_text(encoding="utf-8"))["tool"] == "ENTROVOUCH pq_discover"
    capsys.readouterr()


@pytest.mark.parametrize("option", ["--json", "--md"])
def test_a_name_that_holds_a_null_character_is_exit_2(tmp_path, capsys, option):
    (tmp_path / "r.json").write_text('{"components": []}', encoding="utf-8")
    (tmp_path / "t").mkdir()
    (tmp_path / "t" / "k.pub").write_text(ED + "\n", encoding="utf-8")
    for main, given in ((T.main, "r.json"), (D.main, "t")):
        assert main([str(tmp_path / given), option, str(tmp_path / "a\0b.out")]) == 2
    assert sorted(x.name for x in tmp_path.iterdir()) == ["r.json", "t"] and "error" in capsys.readouterr().err


def test_a_decomposed_name_is_the_composed_one(tmp_path):
    assert "same file" in _cli.missing_folder(tmp_path / "\xe9.json", tmp_path / "e\u0301.json")
    assert _cli.missing_folder(tmp_path / "\xe9.json", tmp_path / "e.json") is None


def test_the_signing_keys_own_files_are_refused_under_another_name(tmp_path):
    key = tmp_path / "k.key"
    key.write_text("x", encoding="utf-8")
    os.link(key, tmp_path / "other.json")
    for name in ("other.json", "k.key.lock", "K.KEY.LOCK", "k.key."):
        assert "signing key" in _cli.missing_folder(str(tmp_path) + os.sep + name, key=key), name
    assert _cli.missing_folder(tmp_path / "k.json", key=key) is None


@pytest.mark.skipif(os.name != "nt", reason="a file holds named streams on Windows")
def test_a_stream_of_a_file_is_no_output(tmp_path):
    for name in ("r.json::$DATA", "r.json:x"):
        assert "stream" in _cli.missing_folder(str(tmp_path) + os.sep + name)


@pytest.mark.skipif(os.name != "nt", reason="a file holds named streams on Windows")
@pytest.mark.parametrize("module", ["attestation", "csaf", "sarif", "timestamp", "vex"])
def test_every_command_with_an_out_option_refuses_a_stream(tmp_path, module):
    report = tmp_path / "r.json"
    report.write_text('{"tool": "ENTROVOUCH CBOM generator"}', encoding="utf-8")
    held = report.read_bytes()
    argv = (["request"] if module == "timestamp" else []) + [str(report), "--out", str(report) + ":s"]
    argv += ["--publisher-name", "x", "--publisher-namespace", "https://a.example"] if module == "csaf" else []
    p = subprocess.run([sys.executable, "-m", "entrovouch." + module, *argv], capture_output=True, text=True, cwd=ROOT)
    assert p.returncode == 2 and "names a stream of a file" in p.stderr, p.stderr
    assert report.read_bytes() == held


def test_a_document_headed_with_the_name_alone_is_not_this_tools_own(tmp_path, capsys):
    readme = (ROOT / "README.md").read_bytes()
    (tmp_path / "README.md").write_bytes(readme)
    (tmp_path / "k.pub").write_text(ED + "\n", encoding="utf-8")
    assert D.main([str(tmp_path), "--md", str(tmp_path / "README.md")]) == 2
    assert (tmp_path / "README.md").read_bytes() == readme
    capsys.readouterr()
    for path in sorted((ROOT / "examples").rglob("*.md")):
        if path.read_text(encoding="utf-8").startswith("# ENTROVOUCH "):
            assert _cli._own_output(path), path


@pytest.mark.parametrize("field", ["denied", "Deny", "tool", "note"])
def test_a_policy_field_no_policy_has_is_refused(tmp_path, capsys, field):
    (tmp_path / "r.json").write_text('{"components": []}', encoding="utf-8")
    (tmp_path / "p.json").write_text(json.dumps({"deny": [], field: ["CURVE-256"]}), encoding="utf-8")
    assert T.main([str(tmp_path / "r.json"), "--policy", str(tmp_path / "p.json")]) == 2
    assert field in capsys.readouterr().err
    (tmp_path / "p.json").write_text(json.dumps({"name": "n", "deny": [], "deny_quantum": [], "kem": [], "signature": [],
                                                 "allow_until": {}}), encoding="utf-8")
    assert T.main([str(tmp_path / "r.json"), "--policy", str(tmp_path / "p.json")]) == 0


def test_a_policy_or_a_report_that_gives_a_name_twice_is_refused(tmp_path, capsys):
    (tmp_path / "r.json").write_text('{"components": []}', encoding="utf-8")
    (tmp_path / "two.json").write_text('{"components": [{"primitive": "RSA"}], "components": []}', encoding="utf-8")
    (tmp_path / "p.json").write_text('{"deny": ["RSA-LT-3072"], "deny": []}', encoding="utf-8")
    assert T.main([str(tmp_path / "r.json"), "--policy", str(tmp_path / "p.json")]) == 2
    assert T.main([str(tmp_path / "two.json"), "--policy", "top-level-2026-12"]) == 2
    assert "deny" in capsys.readouterr().err


def test_a_policy_with_an_empty_name_still_has_its_line():
    md = T.render_markdown(T.build([("r", {"components": []})], None, {"name": "", "deny": []}, DAY))
    assert "Policy **unnamed policy**" in md


@pytest.mark.parametrize("args", [["-m", "entrovouch.pq_triage", "r.json"], ["-m", "entrovouch.pq_triage", "--help"]])
def test_a_reader_that_has_closed_the_pipe_is_exit_2(tmp_path, args):
    (tmp_path / "r.json").write_text('{"components": []}', encoding="utf-8")
    read, write = os.pipe()
    os.close(read)
    try:
        env = dict(os.environ, PYTHONPATH=str(ROOT))
        p = subprocess.run([sys.executable, *args], stdout=write, stderr=subprocess.PIPE, cwd=tmp_path, env=env, timeout=120)
    finally:
        os.close(write)
    assert p.returncode == 2, p.stderr
    assert b"Exception ignored" not in p.stderr and b"Traceback" not in p.stderr
    assert p.stderr.count(b"error: the output did not reach standard output") == 1, p.stderr


def test_an_output_stream_of_another_kind_keeps_the_exit_code(monkeypatch, capsys):
    class Bare:
        def write(self, text):
            return len(text)

    class Full(Bare):
        def flush(self):
            raise OSError(28, "No space left on device")

    for stream, code in ((Bare(), 1), (None, 1), (Full(), 2)):
        monkeypatch.setattr(sys, "stdout", stream)
        assert _cli.run(lambda: 1) == code
    assert "No space left" in capsys.readouterr().err

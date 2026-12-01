"""Signing, key state, verifier arguments, command-line refusals and a few output rules.

Each test checks the wrong answer is gone and the neighbour that must keep working still works.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import subprocess
import sys
from dataclasses import asdict
from pathlib import Path

import pytest

from entrovouch import attestation, lms, no_egress_auditor, sarif, sbom, timestamp, verify
from entrovouch._parse import load_json
from entrovouch.cbom import build_cbom, verify_cbom
from entrovouch.lms import LmsKey, hss_verify, lms_verify
from entrovouch.no_egress_auditor import audit, canonical_body, strict_json_loads, verify_any, verify_report
from entrovouch.sbom import build_sbom, verify_sbom
from entrovouch.signer import MerkleSigner, SignerError, verify_signature

REPO = Path(__file__).resolve().parents[1]
_SEEDS = iter(range(1, 10_000))


def _signer(height: int = 3) -> MerkleSigner:
    """An in-memory signer with its own seed, so no two tests sign under one leaf of one key."""
    return MerkleSigner(seed=hashlib.sha3_256(f"complete-audit-{next(_SEEDS)}".encode()).digest(), height=height)


def _tree(tmp_path: Path) -> Path:
    t = tmp_path / "t"
    t.mkdir()
    (t / "a.py").write_text("import socket\nimport hashlib\nh = hashlib.md5(b'x')\n", encoding="utf-8")
    (t / "requirements.txt").write_text("requests==2.31.0\n", encoding="utf-8")
    return t


# ------------------------------------------------------------------ a root that is not a str of 64 hex digits
_BAD_ROOTS = {
    "bytes of the hex": lambda r: r.encode(),
    "raw bytes": lambda r: bytes.fromhex(r),
    "an int": lambda r: 5,
    "a list": lambda r: [r],
    "a bytearray": lambda r: bytearray(r.encode()),
}


@pytest.mark.parametrize("make", list(_BAD_ROOTS.values()), ids=list(_BAD_ROOTS))
def test_a_root_that_is_not_a_str_raises_in_every_verifier_and_a_str_root_still_attests(tmp_path, make):
    signer = _signer()
    root = signer.public_root
    t = _tree(tmp_path)
    egress = asdict(audit(t, label="t", signer=signer))
    cbom = asdict(build_cbom(t, signer=signer, label="t"))
    sb = asdict(build_sbom(t, signer=signer, label="t"))
    statement = attestation.to_statement(egress)
    body, sig = canonical_body(egress), egress["signature"]
    bad = make(root)
    for call in (lambda r: verify_report(egress, expected_root=r), lambda r: verify_cbom(cbom, expected_root=r),
                 lambda r: verify_sbom(sb, expected_root=r), lambda r: verify_statement(statement, r),
                 lambda r: verify_any(body, sig, expected_root=r), lambda r: verify_signature(body, sig, expected_root=r)):
        with pytest.raises(ValueError, match="64 hex digits"):
            call(bad)
        # the same report under the same root as a str is genuine, and under another root it is not
        assert call(root) in ((True, "ATTESTED"), True)
        assert call(" " + root.upper() + "\n") in ((True, "ATTESTED"), True)
        assert call("0" * 64) in ((False, "TAMPERED"), False)


def verify_statement(statement, root):
    return attestation.verify_statement(statement, expected_root=root)


def test_a_malformed_str_root_raises_whatever_the_report_holds(tmp_path):
    unsigned = asdict(audit(_tree(tmp_path), label="t"))
    for bad in ("", "abc", "g" * 64, "0" * 63):
        with pytest.raises(ValueError):
            verify_report(unsigned, expected_root=bad)
        # the signature primitives answer a str that is not a root as a root that matches nothing
        assert verify_signature(b"m", {}, expected_root=bad) is False
        assert verify_any(b"m", {}, expected_root=bad) is False
    assert verify_report(unsigned) == (False, "UNSIGNED")
    assert verify_report(unsigned, expected_root="0" * 64) == (False, "UNSIGNED")


def test_the_verify_command_still_refuses_a_bad_root_with_exit_2(tmp_path, capsys):
    signer = _signer()
    report = tmp_path / "r.json"
    report.write_text(json.dumps(asdict(audit(_tree(tmp_path), label="t", signer=signer))), encoding="utf-8")
    assert verify.main([str(report), "--root", "0" * 63]) == 2
    assert "is not a public root" in capsys.readouterr().err
    assert verify.main([str(report), "--root", signer.public_root]) == 0


# ------------------------------------------------------------------ the signed canonical form, pinned
def test_the_signed_canonical_form_is_these_bytes():
    """sort_keys at every level by code point, separators `,` and `:`, every character outside space to `~` as a
    lower-case `\\uXXXX` escape (a character past U+FFFF as its UTF-16 surrogate pair), `\\"` `\\\\` `\\t` `\\n` `\\r`
    `\\b` `\\f` for those characters, numbers as Python writes them (`1e+16`, `1.0`, `-0.0`, `1.5e-07`), the
    top-level `signature`, `content_hash` and `integrity_tag` left out, and an empty `unlisted_programs` left out."""
    report = {"tool": "x", "target": "café", "findings": [{"file": "src/café.py", "line": 3, "kind": "k",
              "detail": "emoji \U0001f600 tab\t quote\" slash/ back\\ rubout\x7f nul\x00"}],
              "ratio": 0.1, "big": 1e16, "neg0": -0.0, "whole": 1.0, "small": 1.5e-07,
              "nested": {"b": {"d": [1, 2.5, {"z": None, "a": True}]}, "a": "x"}, "": 1, "\U0001f600": 2,
              "signature": {"x": 1}, "content_hash": "abc", "integrity_tag": "", "unlisted_programs": []}
    expected = (b'{"big":1e+16,"findings":[{"detail":"emoji \\ud83d\\ude00 tab\\t quote\\" slash/ back\\\\ '
                b'rubout\\u007f nul\\u0000","file":"src/caf\\u00e9.py","kind":"k","line":3}],"neg0":-0.0,'
                b'"nested":{"a":"x","b":{"d":[1,2.5,{"a":true,"z":null}]}},"ratio":0.1,"small":1.5e-07,'
                b'"target":"caf\\u00e9","tool":"x","whole":1.0,"\\ue000":1,"\\ud83d\\ude00":2}')
    assert canonical_body(report) == expected
    assert hashlib.sha3_256(expected).hexdigest() == "7e24feb7e38fc6af8265c3d64943d4f08fd234156ec93469a77e8e0f99701a7c"
    # a non-empty unlisted_programs is signed
    assert b'"unlisted_programs":["p"]' in canonical_body(dict(report, unlisted_programs=["p"]))


# ------------------------------------------------------------------ the lock file
def test_signing_leaves_an_empty_lock_file_and_a_one_byte_lock_still_locks(tmp_path):
    key = tmp_path / "k.json"
    signer = MerkleSigner.create(key, height=2)
    sig = signer.sign(b"a")
    assert verify_signature(b"a", sig, expected_root=signer.public_root)
    lock = Path(str(key) + ".lock")
    assert lock.read_bytes() == b""
    # a lock file another build left with one byte in it is used as it is
    other = tmp_path / "o.json"
    signer2 = MerkleSigner.create(other, height=2)
    Path(str(other) + ".lock").write_bytes(b"\0")
    assert verify_signature(b"b", signer2.sign(b"b"), expected_root=signer2.public_root)
    assert Path(str(other) + ".lock").read_bytes() == b"\0"


def test_two_processes_signing_with_one_key_never_share_a_leaf(tmp_path):
    key = tmp_path / "k.json"
    signer = MerkleSigner.create(key, height=5)
    code = ("import sys, json; from entrovouch.signer import MerkleSigner\n"
            "s = MerkleSigner.load(sys.argv[1])\n"
            "print(json.dumps([s.sign(bytes([i]))['leaf_index'] for i in range(6)]))\n")
    env_path = str(Path(lms.__file__).resolve().parents[1])     # the build under test
    procs = [subprocess.Popen([sys.executable, "-c", code, str(key)], stdout=subprocess.PIPE, text=True,
                              env={**os.environ, "PYTHONPATH": env_path}) for _ in range(4)]
    leaves = [i for p in procs for i in json.loads(p.communicate(timeout=300)[0])]
    assert all(p.returncode == 0 for p in procs)
    assert sorted(leaves) == list(range(24))
    assert MerkleSigner.load(key).next_index == 24
    assert Path(str(key) + ".lock").read_bytes() == b""
    assert signer.public_root == MerkleSigner.load(key).public_root


# ------------------------------------------------------------------ key-state loaders
_OLD_KEY_FILE = '{\n  "seed": "%s",\n  "height": 2,\n  "next_index": 1\n}' % ("ab" * 32)


def test_a_key_file_in_the_existing_format_loads_and_signs_as_before(tmp_path):
    key = tmp_path / "k.json"
    key.write_text(_OLD_KEY_FILE, encoding="utf-8")
    s = MerkleSigner.load(key)
    assert (s.seed, s.height, s.next_index) == (bytes.fromhex("ab" * 32), 2, 1)
    sig = s.sign(b"m")
    assert sig["leaf_index"] == 1 and verify_signature(b"m", sig, expected_root=s.public_root)
    assert key.read_text(encoding="utf-8") == _OLD_KEY_FILE.replace('"next_index": 1', '"next_index": 2')


@pytest.mark.parametrize("text", [
    '{"seed": "%s", "height": 2, "next_index": 5, "next_index": 0}' % ("ab" * 32),
    '{"seed": "%s", "seed": "%s", "height": 2, "next_index": 0}' % ("ab" * 32, "cd" * 32),
    "[" * 100_000 + "]" * 100_000,
    '{"seed": "%s", "height": 2, "next_index": NaN}' % ("ab" * 32),
], ids=["next_index twice", "seed twice", "nested 100000 deep", "NaN"])
def test_a_key_file_that_is_not_strict_json_is_refused_as_signing_state(tmp_path, text):
    key = tmp_path / "k.json"
    key.write_text(text, encoding="utf-8")
    with pytest.raises(SignerError, match="malformed signing state"):
        MerkleSigner.load(key)


def test_the_auditor_refuses_a_duplicated_index_with_exit_2_and_signs_nothing(tmp_path, capsys):
    key = tmp_path / "k.json"
    key.write_text('{"seed": "%s", "height": 2, "next_index": 3, "next_index": 0}' % ("ab" * 32), encoding="utf-8")
    assert no_egress_auditor.main([str(_tree(tmp_path)), "--key", str(key)]) == 2
    assert "malformed signing state" in capsys.readouterr().err


@pytest.mark.parametrize("kwargs", [dict(seed=b"\x01" * 5, height=2), dict(seed=b"\x01" * 32, height=0),
                                    dict(seed=b"\x01" * 32, height=True), dict(seed=b"\x01" * 32, height=17),
                                    dict(seed=b"\x01" * 32, height=2, next_index=5),
                                    dict(seed=b"\x01" * 32, height=2, next_index=-1),
                                    dict(seed="01" * 32, height=2)])
def test_an_in_memory_signer_is_held_to_the_rules_a_key_file_is(kwargs):
    with pytest.raises(SignerError):
        MerkleSigner(**kwargs)
    s = MerkleSigner(seed=b"\x01" * 32, height=2, next_index=4)       # exhausted, and valid
    assert s.leaf_count == 4


def _lms_state(**over) -> str:
    raw = {"lms_type": 5, "ots_type": 4, "I": "0f" * 16, "seed": "1e" * 32, "next_q": 0}
    raw.update(over)
    return json.dumps(raw, indent=2)


def test_an_lms_key_file_in_the_existing_format_loads_and_signs(tmp_path):
    key = tmp_path / "l.json"
    key.write_text(_lms_state(), encoding="utf-8")
    k = LmsKey.load(key)
    assert (k.lms_type, k.ots_type, k.I, k.next_q) == (5, 4, bytes.fromhex("0f" * 16), 0)
    sig = k.sign(b"m")
    assert lms_verify(k.public_key, b"m", sig)
    assert key.read_text(encoding="utf-8") == _lms_state(next_q=1)


@pytest.mark.parametrize("over", [dict(ots_type=True), dict(lms_type=5.0), dict(ots_type=4.0),
                                  dict(I=("0F" * 16)), dict(I=" " + "0f" * 16), dict(seed="1e" * 31),
                                  dict(I="0f" * 15 + "0"), dict(seed=7)],
                         ids=["ots true", "lms 5.0", "ots 4.0", "I upper", "I spaced", "seed short", "I odd",
                              "seed int"])
def test_an_lms_key_file_with_a_loose_type_code_or_hex_is_refused(tmp_path, over):
    key = tmp_path / "l.json"
    key.write_text(_lms_state(**over), encoding="utf-8")
    with pytest.raises(SignerError):
        LmsKey.load(key)


def test_an_lms_key_file_with_a_key_twice_is_refused(tmp_path):
    key = tmp_path / "l.json"
    key.write_text(_lms_state().replace('"next_q": 0', '"next_q": 3, "next_q": 0'), encoding="utf-8")
    with pytest.raises(SignerError, match="malformed LMS state"):
        LmsKey.load(key)


def test_an_lms_key_in_memory_needs_int_type_codes():
    with pytest.raises(SignerError):
        LmsKey(5, True, b"\x0f" * 16, b"\x1e" * 32)
    with pytest.raises(SignerError):
        LmsKey(5.0, 4, b"\x0f" * 16, b"\x1e" * 32)
    assert LmsKey(5, 4, b"\x0f" * 16, b"\x1e" * 32).height == 5


# ------------------------------------------------------------------ LMS verifiers take bytes-like arguments alike
def test_lms_and_hss_verify_take_a_memoryview_for_every_argument():
    k = LmsKey(5, 4, b"\x0f" * 16, b"\x1e" * 32)
    msg = b"the message"
    sig = k.sign(msg)
    pk = k.public_key
    hpk, hsig = (1).to_bytes(4, "big") + pk, (0).to_bytes(4, "big") + sig
    for verifier, key, s in ((lms_verify, pk, sig), (hss_verify, hpk, hsig)):
        for kind in (bytes, bytearray, memoryview):
            assert verifier(kind(key), kind(msg), kind(s)) is True
            assert verifier(key, kind(msg + b"x"), s) is False
        assert verifier(key, msg.decode(), s) is False
        assert verifier(key.hex(), msg, s) is False
        assert verifier(key, msg, None) is False
    # the report signer takes a memoryview message the same way
    signer = _signer(2)
    assert verify_signature(memoryview(msg), signer.sign(msg), expected_root=signer.public_root)


# ------------------------------------------------------------------ command-line messages name the cause
def test_verify_names_a_folder_as_a_folder(tmp_path, capsys):
    folder = tmp_path / "d.json"
    folder.mkdir()
    assert verify.main([str(folder)]) == 2
    assert "is a folder, not a report" in capsys.readouterr().err
    assert verify.main([str(tmp_path / "missing.json")]) == 2
    assert "no such report" in capsys.readouterr().err


def test_timestamp_check_names_a_missing_or_folder_token_and_a_folder_report(tmp_path, capsys):
    report = tmp_path / "data.txt"
    report.write_bytes(b"hello\n")
    folder = tmp_path / "dir.tsr"
    folder.mkdir()
    assert timestamp.main(["check", str(report), "--token", str(tmp_path / "missing.tsr")]) == 2
    assert "no such token" in capsys.readouterr().err
    assert timestamp.main(["check", str(report), "--token", str(folder)]) == 2
    assert "is a folder, not a timestamp response" in capsys.readouterr().err
    assert timestamp.main(["check", str(folder), "--token", str(report)]) == 2
    assert "is a folder, not a report" in capsys.readouterr().err
    assert timestamp.main(["check", str(tmp_path / "nope.json"), "--token", str(report)]) == 2
    assert "no such report" in capsys.readouterr().err
    # a token that is there is read: this one carries nothing, and the command says so
    token = tmp_path / "t.tsr"
    token.write_bytes(b"\x30\x00")
    assert timestamp.main(["check", str(report), "--token", str(token)]) == 1


def test_advance_key_names_a_folder_as_a_folder(tmp_path, capsys):
    folder = tmp_path / "k.json"
    folder.mkdir()
    assert no_egress_auditor.main(["--key", str(folder), "--advance-key", "1"]) == 2
    assert "is a folder, not a key file" in capsys.readouterr().err
    assert no_egress_auditor.main(["--key", str(tmp_path / "none.json"), "--advance-key", "1"]) == 2
    assert "does not exist" in capsys.readouterr().err
    key = tmp_path / "real.json"
    MerkleSigner.create(key, height=2)
    assert no_egress_auditor.main(["--key", str(key), "--advance-key", "1"]) == 0
    assert MerkleSigner.load(key).next_index == 1


# ------------------------------------------------------------------ an integer longer than Python converts
_HUGE = "9" * 5000


def test_load_json_reports_an_integer_past_the_limit_as_json_it_could_not_parse():
    with pytest.raises(json.JSONDecodeError):
        load_json('{"version": %s}' % _HUGE)
    with pytest.raises(ValueError):
        strict_json_loads('{"version": %s}' % _HUGE)
    assert load_json('{"version": %s}' % ("9" * 100))["version"] == int("9" * 100)


def _huge_tree(tmp_path: Path) -> Path:
    t = tmp_path / "big"
    (t / "sub").mkdir(parents=True)
    (t / "package.json").write_text('{"version": %s}' % _HUGE, encoding="utf-8")
    (t / "sub" / "a.py").write_text("import socket\nimport hashlib\nh = hashlib.md5(b'x')\n", encoding="utf-8")
    (t / "sub" / "requirements.txt").write_text("requests==2.31.0\n", encoding="utf-8")
    (t / "sub" / "n.ipynb").write_text('{"cells": [], "n": %s}' % _HUGE, encoding="utf-8")
    import base64
    (t / "sub" / "server.pem").write_text("---" "--BEGIN PRIVATE KEY-----\n" + base64.encodebytes(bytes(range(256)) * 2)
                                          .decode() + "-----END PRIVATE KEY-----\n", encoding="utf-8")
    return t


def test_every_tool_reads_the_rest_of_a_tree_holding_an_integer_past_the_limit(tmp_path, capsys):
    from entrovouch import cbom, key_provenance
    t = _huge_tree(tmp_path)
    out = tmp_path / "o"
    out.mkdir()
    assert no_egress_auditor.main([str(t), "--json", str(out / "e.json")]) == 1
    e = json.loads((out / "e.json").read_text(encoding="utf-8"))
    got = {(f["file"], f["kind"]) for f in e["findings"]}
    assert ("package.json", "unparseable-source") in got
    assert ("sub/n.ipynb", "unparseable-source") in got
    assert ("sub/a.py", "network-import") in got
    assert ("sub/requirements.txt", "declared-network-dependency") in got

    assert sbom.main([str(t), "--json", str(out / "s.json")]) == 1
    s = json.loads((out / "s.json").read_text(encoding="utf-8"))
    assert s["verdict"] == "INCOMPLETE"
    assert [c["name"] for c in s["components"]] == ["requests"]
    assert any("package.json could not be parsed" in u for u in s["unknown_fields"])

    assert cbom.main([str(t), "--json", str(out / "c.json")]) == 1
    c = json.loads((out / "c.json").read_text(encoding="utf-8"))
    assert any(x["file"] == "sub/a.py" and x["primitive"] == "MD5" for x in c["components"])

    assert key_provenance.main([str(t), "--json", str(out / "k.json")]) == 1
    k = json.loads((out / "k.json").read_text(encoding="utf-8"))
    assert [f["file"] for f in k["findings"]] == ["sub/server.pem"]
    capsys.readouterr()


# ------------------------------------------------------------------ a backslash is part of a file's name
def test_sarif_writes_a_backslash_in_a_name_percent_encoded_never_as_a_folder():
    findings = [{"file": "dir\\evil.py", "line": 1, "kind": "network-import", "detail": "x"},
                {"file": "dir/evil.py", "line": 1, "kind": "network-import", "detail": "x"},
                {"file": "a b/c#d.py", "line": 2, "kind": "network-import", "detail": "x"}]
    results = sarif.to_sarif({"findings": findings})["runs"][0]["results"]
    uris = [r["locations"][0]["physicalLocation"]["artifactLocation"]["uri"] for r in results]
    assert uris == ["dir%5Cevil.py", "dir/evil.py", "a%20b/c%23d.py"]
    prints = [r["partialFingerprints"]["entrovouchFindingV1"] for r in results]
    assert len(set(prints)) == 3


def test_an_sbom_bom_ref_keeps_a_backslash_in_a_manifest_name():
    comps = [{"name": "a", "ecosystem": "pypi", "file": "x\\requirements.txt", "line": 1},
             {"name": "a", "ecosystem": "pypi", "file": "x/requirements.txt", "line": 1}]
    refs = [c["bom-ref"] for c in sbom.to_cyclonedx({"components": comps})["components"]]
    assert refs == ["pkg/pypi/a#x\\requirements.txt:1", "pkg/pypi/a#x/requirements.txt:1"]


# ------------------------------------------------------------------ sbom versions
def test_a_conda_pin_with_a_build_string_has_its_version_and_build(tmp_path):
    (tmp_path / "environment.yml").write_text(
        "name: t\ndependencies:\n  - python==3.11.5=h123_0\n  - conda-forge::zlib==1.2.13=hd590300_5\n"
        "  - numpy=1.26.4=py311h_0\n  - scipy==1.11.0\n  - pandas=2.1\n  - attrs=23.*=py_0\n  - six>=1.0\n",
        encoding="utf-8")
    got = {c["name"]: (c["version"], c["purl"]) for c in asdict(build_sbom(tmp_path, label="t"))["components"]}
    assert got == {
        "python": ("3.11.5", "pkg:conda/python@3.11.5?build=h123_0"),
        "zlib": ("1.2.13", "pkg:conda/zlib@1.2.13?build=hd590300_5&channel=conda-forge"),
        "numpy": ("1.26.4", "pkg:conda/numpy@1.26.4?build=py311h_0"),
        "scipy": ("1.11.0", "pkg:conda/scipy@1.11.0"),
        "pandas": ("", "pkg:conda/pandas"),          # `=2.1` is any 2.1.x: a range
        "attrs": ("", "pkg:conda/attrs"),            # a wildcard version is a range
        "six": ("", "pkg:conda/six"),
    }


def test_a_component_version_is_the_version_its_package_url_carries(tmp_path):
    (tmp_path / "requirements.txt").write_text("ns.pkg-x==01.02\nb==1.0alpha1\nc==2.31.0+local\nd==1.0.0\n",
                                                encoding="utf-8")
    comps = asdict(build_sbom(tmp_path, label="t"))["components"]
    got = {c["name"]: (c["version"], c["purl"], c["spec"]) for c in comps}
    assert got == {"ns.pkg-x": ("1.2", "pkg:pypi/ns-pkg-x@1.2", "ns.pkg-x==01.02"),
                   "b": ("1.0a1", "pkg:pypi/b@1.0a1", "b==1.0alpha1"),
                   "c": ("2.31.0+local", "pkg:pypi/c@2.31.0%2Blocal", "c==2.31.0+local"),
                   "d": ("1.0.0", "pkg:pypi/d@1.0.0", "d==1.0.0")}
    for c in comps:
        assert c["purl"].endswith("@" + c["version"].replace("+", "%2B"))


# ------------------------------------------------------------------ the CI wheel job's digest check
def _ci_digest_check() -> str:
    text = (REPO / ".github" / "workflows" / "tests.yml").read_text(encoding="utf-8")
    m = re.search(r'-c "(import json, re, sys; d = json\.load\(open\(\'report\.json\'\)\).*?)" '
                  r'"\$GITHUB_WORKSPACE/examples/README\.md"', text)
    assert m, "the wheel job's digest check"
    return m.group(1)


@pytest.mark.skipif(not (REPO / ".github" / "workflows" / "tests.yml").is_file(), reason="not a checkout")
def test_the_ci_digest_check_compares_with_the_egress_row_only(tmp_path):
    code = _ci_digest_check()
    readme = (REPO / "examples" / "README.md").read_text(encoding="utf-8")
    rows = dict(re.findall(r"^\| `reports/(\w+)\.json` \| `findings_digest` \| `([0-9a-f]{64})` \|$", readme, re.M))
    assert set(rows) == {"egress", "cbom", "sbom"}

    def run(digest: str) -> int:
        (tmp_path / "report.json").write_text(json.dumps({"findings_digest": digest}), encoding="utf-8")
        return subprocess.run([sys.executable, "-c", code, str(REPO / "examples" / "README.md")], cwd=tmp_path,
                              capture_output=True, text=True).returncode

    assert run(rows["egress"]) == 0
    assert run(rows["cbom"]) != 0               # another value in the same file is not the egress digest
    assert run(rows["sbom"]) != 0
    assert run("0" * 64) != 0


@pytest.mark.skipif(not (REPO / ".github" / "workflows" / "tests.yml").is_file(), reason="not a checkout")
def test_the_ci_wheel_job_imports_every_module_of_the_package():
    text = (REPO / ".github" / "workflows" / "tests.yml").read_text(encoding="utf-8")
    assert 'for f in "$GITHUB_WORKSPACE"/entrovouch/*.py; do' in text
    assert '"$RUNNER_TEMP/venv/bin/python" -c "import entrovouch.$m"' in text

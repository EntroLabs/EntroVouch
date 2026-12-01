"""Coverage, parsing time and the published formats' own rules.

* A folder the run cannot list is reported as not read by every tool, never left out of a clean result.
* The nesting pre-check on JSON and TOML takes time in proportion to the file, whatever quotes it holds.
* RFC 3161: an imprint over another hash algorithm, or a response that was not granted, is not a match; a request
  without `certReq` is DER.
* C2SP tlog-tiles, signed-note and tlog-checkpoint: no file past the signed checkpoint is left to be served; a
  checkpoint is read as stored; duplicated and short signature lines are refused.
* purl-spec: every name is percent-encoded. conda: quoted items and any indentation of `- pip:`.
* CycloneDX 1.6: the primitive by the algorithm, protocols as `protocol` assets, no empty `oid`.
* Line numbers count LF, CR LF and CR only; a quoted spec inside another string is not the declaration.
* SARIF 2.1.0: a relative `uri` names its base. An edited report with impossible values is refused by name.

Each test asserts both halves: the wrong answer is gone and the right neighbour is unchanged.
"""
from __future__ import annotations

import copy
import hashlib
import json
import os
import time
from dataclasses import asdict
from pathlib import Path

import pytest

from entrovouch import _parse, cyclonedx, no_egress_auditor as na, sarif, tlog
from entrovouch import timestamp as ts
from entrovouch.cbom import build_cbom
from entrovouch.key_provenance import scan_key_provenance as kp_scan
from entrovouch.no_egress_auditor import audit, report_problem
from entrovouch.sbom import build_sbom
from entrovouch.signer import MerkleSigner
from entrovouch.tlog import IssuanceLog, TlogError
from _speed import SLOW


# ----------------------------------------------------------------------------------------- a folder not listed
def _tree_with_sub(tmp_path: Path) -> Path:
    t = tmp_path / "tree"
    (t / "sub").mkdir(parents=True)
    (t / "a.py").write_text("x = 1\n", encoding="utf-8")
    (t / "sub" / "b.py").write_text("import hashlib\nhashlib.md5(b'x')\n", encoding="utf-8")
    (t / "sub" / "requirements.txt").write_text("requests==2.31.0\n", encoding="utf-8")
    return t


@pytest.fixture
def unlisted_sub(monkeypatch):
    """`sub` cannot be listed, as a folder whose permissions refuse the reader."""
    real = os.scandir

    def scandir(path="."):
        if os.path.basename(os.fspath(path).rstrip("\\/")) == "sub":
            raise PermissionError(13, "Permission denied", os.fspath(path))
        return real(path)
    monkeypatch.setattr(os, "scandir", scandir)


def test_a_folder_that_lists_is_read_by_every_tool(tmp_path):
    t = _tree_with_sub(tmp_path)
    rep = audit(t)
    assert rep.files_scanned >= 2 and not [f for f in rep.findings if f["kind"] == "unparseable-source"]
    assert any(f["file"] == "sub/requirements.txt" for f in rep.findings)      # read: `requests` is declared there
    assert build_cbom(t).verdict == "BROKEN-CRYPTO"
    assert build_sbom(t).verdict == "DECLARED"
    assert kp_scan(t).verdict == "NOTHING-FOUND"


def test_a_folder_that_cannot_be_listed_is_never_a_clean_result(tmp_path, unlisted_sub):
    t = _tree_with_sub(tmp_path)
    rep = audit(t)
    assert rep.verdict == "FINDINGS"
    assert [(f["file"], f["kind"]) for f in rep.findings] == [("sub/", "unparseable-source")]
    assert "could not be listed (PermissionError)" in rep.findings[0]["detail"]
    assert rep.files_not_read >= 1 and rep.files_scanned == 1
    cb = build_cbom(t)
    assert cb.verdict == "REVIEW-NEEDED"
    assert [d["file"] for d in cb.files_not_parsed] == ["sub/"]
    sb = build_sbom(t)
    assert sb.verdict == "INCOMPLETE"
    assert any("sub/ (PermissionError)" in u for u in sb.unknown_fields)
    kp = kp_scan(t)
    assert kp.verdict == "REVIEW"
    assert [d["file"] for d in kp.files_not_parsed] == ["sub/"]


def test_the_unread_folder_is_in_the_subject_digest(tmp_path, monkeypatch):
    t = _tree_with_sub(tmp_path)
    (t / "sub" / "b.py").unlink()
    (t / "sub" / "requirements.txt").unlink()
    (t / "sub").rmdir()
    smaller = audit(t).subject_digest
    t2 = _tree_with_sub(tmp_path / "two")
    real = os.scandir
    monkeypatch.setattr(os, "scandir", lambda p=".": (_ for _ in ()).throw(PermissionError(13, "denied", os.fspath(p)))
                        if os.path.basename(os.fspath(p).rstrip("\\/")) == "sub" else real(p))
    assert audit(t2).subject_digest != smaller      # a tree is never reported as the smaller tree it was read as


# ----------------------------------------------------------------------------------------- linear pre-checks
@pytest.mark.parametrize("make, check", [
    (lambda n: '{"a": 1, ' + '\\"' * n + "}", lambda t: _parse._json_depth_exceeds(t, 900)),
    (lambda n: "a = 1\nb = " + '\\"' * n + "\n", lambda t: _parse._json_depth_exceeds(_parse._TOML_SKIP.sub('""', t), 100)),
    (lambda n: '"""' + '\\"' * n, lambda t: _parse._json_depth_exceeds(_parse._TOML_SKIP.sub('""', t), 100)),
])
def test_the_nesting_check_takes_time_in_proportion_to_the_file(make, check):
    check(make(10))                                 # warm
    t0 = time.process_time()
    check(make(200_000))                            # 400 KB: seconds per run before, when it was quadratic
    assert time.process_time() - t0 < 2.0 * SLOW


def test_the_nesting_check_still_counts_brackets_outside_strings():
    assert _parse._json_depth_exceeds("[" * 901 + "]" * 901, 900)
    assert not _parse._json_depth_exceeds('["' + "[" * 2000 + '"]', 900)          # inside a string: not counted
    assert not _parse._json_depth_exceeds("[" * 900 + "]" * 900, 900)
    toml = "a = " + "[" * 101 + "]" * 101 + "\n"
    assert _parse._json_depth_exceeds(_parse._TOML_SKIP.sub('""', toml), 100)
    assert not _parse._json_depth_exceeds(_parse._TOML_SKIP.sub('""', 'a = "' + "[" * 200 + '"\n'), 100)


# ----------------------------------------------------------------------------------------- RFC 3161
SHA256 = (2, 16, 840, 1, 101, 3, 4, 2, 1)
SHA512 = (2, 16, 840, 1, 101, 3, 4, 2, 3)
SHA3_256 = (2, 16, 840, 1, 101, 3, 4, 2, 8)
_T, _seq, _oid, _octet, _int = ts._tlv, ts._der_seq, ts._der_oid, ts._der_octet, ts._der_int
_DIGEST = hashlib.sha256(b"a report").digest()


def _response(status=0, alg=SHA256, digest=_DIGEST, nonce=7):
    imprint = _seq(_seq(_oid(alg), _T(0x05, b"")), _octet(digest))
    tst = _seq(_int(1), _oid((1, 2, 3, 4)), imprint, _int(42), _T(0x18, b"20261118120000Z"), _int(nonce))
    encap = _seq(_oid(ts._OID_TST_INFO), _T(0xA0, _octet(tst)))
    sd = _seq(_int(3), _T(0x31, _seq(_oid(SHA256), _T(0x05, b""))), encap, _T(0x31, b""))
    return _seq(_seq(_int(status)), _seq(_oid(ts._OID_SIGNED_DATA), _T(0xA0, sd)))


def test_a_granted_sha256_imprint_matches():
    for status in (0, 1):
        assert ts.token_contains_digest(_response(status), _DIGEST)
    assert ts._tst_nonce(_response(), _DIGEST) == 7


@pytest.mark.parametrize("alg", [SHA512, SHA3_256])
def test_an_imprint_over_another_algorithm_is_not_a_match(alg):
    assert not ts.token_contains_digest(_response(alg=alg), _DIGEST)
    assert ts._tst_nonce(_response(alg=alg), _DIGEST) is ts._NO_TST


@pytest.mark.parametrize("status", [2, 3, 4, 5])
def test_a_response_that_was_not_granted_is_not_a_match(status):
    assert not ts.token_contains_digest(_response(status), _DIGEST)


def test_the_check_command_names_the_status_and_the_algorithm(tmp_path, capsys):
    report = tmp_path / "r.bin"
    report.write_bytes(b"a report")
    for der, says in ((_response(2), "did not grant"), (_response(alg=SHA3_256), "other than SHA-256"),
                      (_response(), "IMPRINT match")):
        tok = tmp_path / "t.tsr"
        tok.write_bytes(der)
        code = ts.main(["check", str(report), "--token", str(tok)])
        assert says in capsys.readouterr().out
        assert code == (0 if says == "IMPRINT match" else 1)


def test_a_request_without_cert_req_leaves_the_default_out():
    no, _ = ts.build_request(_DIGEST, nonce=5, cert_req=False)
    yes, _ = ts.build_request(_DIGEST, nonce=5, cert_req=True)
    assert yes.endswith(b"\x01\x01\xff") and not no.endswith(b"\x01\x01\x00")
    assert yes[:-3][2:] == no[2:] or len(yes) == len(no) + 3     # the same request with the BOOLEAN added
    assert ts._is_der_sequence(no) and ts._is_timestamp_request(no)


# ----------------------------------------------------------------------------------------- the issuance log
@pytest.fixture(scope="module")
def reports(tmp_path_factory):
    base = tmp_path_factory.mktemp("reports")
    (base / "tree").mkdir()
    (base / "tree" / "app.py").write_text("x = 1\n", encoding="utf-8")
    signer = MerkleSigner.create(base / "report.key.json", height=5)
    return signer, [asdict(audit(base / "tree", label=f"s-{i}", signer=signer)) for i in range(30)]


def test_files_past_the_signed_size_are_named(tmp_path):
    for name in ("tile/0/000", "tile/0/000.p/10", "tile/entries/000.p/10", "tile/0/000.p/4", "tile/1/000.p/1",
                 "tile/entries/001.p/3", "tile/0/x001/000"):
        (tmp_path / name).parent.mkdir(parents=True, exist_ok=True)
        (tmp_path / name).write_bytes(b"")
    assert tlog._uncommitted_files(tmp_path, 10) == ["tile/0/000", "tile/0/x001/000", "tile/1/000.p/1",
                                                     "tile/entries/001.p/3"]
    assert tlog._uncommitted_files(tmp_path, 300_000) == []


def test_an_append_that_stops_takes_back_what_it_wrote(tmp_path, reports, monkeypatch):
    signer, reps = reports
    log = IssuanceLog.create(tmp_path / "log", "example.com/l", "example.com/l", tmp_path / "log.key", key_height=4)
    log.append_all(reps[:3], signer.public_root)
    before = sorted(p.relative_to(log.directory).as_posix() for p in log.directory.rglob("*") if p.is_file())
    monkeypatch.setattr(IssuanceLog, "_sign_checkpoint", lambda self, size, root: (_ for _ in ()).throw(TlogError("x")))
    with pytest.raises(TlogError):
        log.append_all(reps[3:20], signer.public_root)
    monkeypatch.undo()
    after = sorted(p.relative_to(log.directory).as_posix() for p in log.directory.rglob("*") if p.is_file())
    assert after == before and tlog.verify_log_dir(log.directory, log.vkey)["size"] == 3


def test_what_a_stopped_process_left_is_refused_then_taken_away(tmp_path, reports, monkeypatch):
    signer, reps = reports
    log = IssuanceLog.create(tmp_path / "log", "example.com/l", "example.com/l", tmp_path / "log.key", key_height=4)
    log.append_all(reps[:3], signer.public_root)
    # a process stopped between writing tiles and signing: nothing is taken back
    monkeypatch.setattr(IssuanceLog, "_take_away_uncommitted", lambda self, size, quietly=False: None)
    monkeypatch.setattr(IssuanceLog, "_sign_checkpoint", lambda self, size, root: (_ for _ in ()).throw(TlogError("x")))
    with pytest.raises(TlogError):
        log.append_all(reps[3:20], signer.public_root)
    monkeypatch.undo()
    assert (log.directory / "tile/0/000.p/20").is_file()
    with pytest.raises(TlogError, match="past the signed checkpoint"):
        tlog.verify_log_dir(log.directory, log.vkey)
    log.append_all(reps[3:8], signer.public_root)      # a different append of a different size
    assert not (log.directory / "tile/0/000.p/20").exists()
    assert tlog.verify_log_dir(log.directory, log.vkey)["size"] == 8
    assert (log.directory / "tile/0/000.p/3").is_file()  # older partials stay, as tlog-tiles requires


@pytest.mark.parametrize("ending", [b"\r\n", b"\r"])
def test_a_checkpoint_is_read_as_stored(tmp_path, reports, ending):
    signer, reps = reports
    log = IssuanceLog.create(tmp_path / "log", "example.com/l", "example.com/l", tmp_path / "log.key", key_height=3)
    assert tlog.verify_log_dir(log.directory, log.vkey)["size"] == 0
    cp = log.directory / "checkpoint"
    cp.write_bytes(cp.read_bytes().replace(b"\n", ending))
    with pytest.raises(TlogError):
        tlog.verify_log_dir(log.directory, log.vkey)
    with pytest.raises(TlogError):
        IssuanceLog.open(log.directory, "example.com/l", tmp_path / "log.key")


def test_duplicate_and_short_signature_lines_are_refused(tmp_path):
    log = IssuanceLog.create(tmp_path / "log", "example.com/l", "example.com/l", tmp_path / "log.key", key_height=3)
    note = log.checkpoint()
    assert tlog.verify_checkpoint(note, log.vkey)[1] == 0
    sig_line = note.rstrip("\n").split("\n")[-1] + "\n"
    with pytest.raises(TlogError, match="same key name and key ID"):
        tlog.verify_checkpoint(note + sig_line, log.vkey)
    for raw in (b"", b"\x01", b"\x01\x02\x03"):
        short = tlog._SIG_PREFIX + "other.example/k " + tlog._b64(raw) + "\n"
        with pytest.raises(TlogError, match="4-byte key ID"):
            tlog.verify_checkpoint(note + short, log.vkey)
    other = tlog._SIG_PREFIX + "other.example/k " + tlog._b64(b"\x01\x02\x03\x04" + b"\x00" * 8) + "\n"
    assert tlog.verify_checkpoint(note + other, log.vkey)[1] == 0      # another key's line is still ignored


# ----------------------------------------------------------------------------------------- package URLs, conda
def _sbom_of(tmp_path, files: dict) -> list:
    for rel, text in files.items():
        (tmp_path / rel).write_text(text, encoding="utf-8", newline="")
    return build_sbom(tmp_path).components


def test_npm_and_conda_names_are_percent_encoded(tmp_path):
    comps = _sbom_of(tmp_path, {"package.json": json.dumps({"dependencies": {
        "a#b": "1.0.0", "c?d": "1.0.0", "x%41": "1.0.0", "left-pad": "1.3.0", "@s/p": "2.0.0"}})})
    purls = sorted(c["purl"] for c in comps)
    assert purls == ["pkg:npm/%40s/p@2.0.0", "pkg:npm/a%23b@1.0.0", "pkg:npm/c%3Fd@1.0.0", "pkg:npm/left-pad@1.3.0",
                     "pkg:npm/x%2541@1.0.0"]


def test_conda_quoted_items_and_any_indentation(tmp_path):
    two = "dependencies:\n  - numpy=1.26.4\n  - pip:\n    - requests==2.31.0\n  - conda-forge::scipy\n"
    four = "dependencies:\n    - numpy=1.26.4\n    - pip:\n        - requests==2.31.0\n    - conda-forge::scipy\n"
    quoted = 'dependencies:\n  - "numpy=1.26.4"\n  - \'conda-forge::scipy\'\n'
    expect = {("numpy", "conda"), ("requests", "pypi"), ("scipy", "conda")}
    for i, text in enumerate((two, four)):
        d = tmp_path / str(i)
        d.mkdir()
        assert {(c["name"], c["ecosystem"]) for c in _sbom_of(d, {"environment.yml": text})} == expect
    d = tmp_path / "q"
    d.mkdir()
    comps = _sbom_of(d, {"environment.yml": quoted})
    # `=1.26.4` is a conda fuzzy match, not a pin, so no version is written
    assert sorted(c["purl"] for c in comps) == ["pkg:conda/numpy", "pkg:conda/scipy?channel=conda-forge"]
    assert sorted(c["name"] for c in comps) == ["numpy", "scipy"]


# ----------------------------------------------------------------------------------------- CycloneDX
@pytest.mark.parametrize("name, category, primitive", [
    ("RC4", "cipher", "stream-cipher"), ("ChaCha20", "cipher", "stream-cipher"), ("Salsa20", "cipher", "stream-cipher"),
    ("ChaCha20-Poly1305", "cipher", "ae"), ("RSA-OAEP", "cipher", "pke"),
    ("libsodium/NaCl secret-key (XSalsa20/ChaCha20-Poly1305, AES-GCM)", "cipher", "ae"), ("X25519/Curve25519", "kem", "key-agree"),
    ("Diffie-Hellman (finite field)", "kem", "key-agree"), ("ECDH", "kem", "key-agree"), ("bcrypt", "kdf", "kdf"),
    ("Argon2", "kdf", "kdf"),
    ("AES", "cipher", "block-cipher"), ("ML-KEM (FIPS 203)", "kem", "kem"), ("SHA-256", "hash", "hash"),
])
def test_the_primitive_follows_the_algorithm(name, category, primitive):
    c = cyclonedx._component({"primitive": name, "category": category, "quantum": "SAFE", "file": "a.py", "line": 1})
    assert c["cryptoProperties"]["assetType"] == "algorithm"
    assert c["cryptoProperties"]["algorithmProperties"]["primitive"] == primitive
    assert "oid" not in c["cryptoProperties"]


@pytest.mark.parametrize("name, kind, version", [
    ("TLS 1.0 protocol constant", "tls", "1.0"), ("TLS 1.1 (TLSVersion)", "tls", "1.1"),
    ("TLS certificate verification disabled", "tls", None), ("SSL 3.0 protocol constant", "other", None),
    ("TLS certificate verification disabled (verify=False)", "tls", None),
    ("verify=False on a call not shown to be TLS", "unknown", None),
])
def test_protocols_are_protocol_assets(name, kind, version):
    c = cyclonedx._component({"primitive": name, "category": "protocol", "quantum": "BROKEN", "file": "a.py", "line": 2})
    cp = c["cryptoProperties"]
    assert cp["assetType"] == "protocol" and "algorithmProperties" not in cp
    assert cp["protocolProperties"].get("type") == kind and cp["protocolProperties"].get("version") == version


def test_a_tls_finding_reaches_the_bom_as_a_protocol(tmp_path):
    (tmp_path / "a.py").write_text("import ssl, hashlib\nssl.PROTOCOL_TLSv1\nhashlib.md5(b'x')\n", encoding="utf-8")
    bom = cyclonedx.to_cyclonedx(asdict(build_cbom(tmp_path)))
    kinds = {c["name"]: c["cryptoProperties"]["assetType"] for c in bom["components"]}
    assert kinds.get("TLS 1.0 protocol constant") == "protocol" and kinds.get("MD5") == "algorithm"


# ----------------------------------------------------------------------------------------- line numbers
@pytest.mark.parametrize("sep", [" ", " ", "\x85"])      # each allowed raw inside a JSON or TOML string
def test_a_line_separator_inside_a_string_is_not_a_line(tmp_path, sep):
    pj = '{\n  "name": "x",\n  "description": "a' + sep + 'b",\n  "dependencies": {\n    "requests": "2.31.0"\n  }\n}\n'
    assert [(c["name"], c["line"]) for c in _sbom_of(tmp_path, {"package.json": pj})] == [("requests", 5)]
    tm = '[project]\nname = "p"\nversion = "0"\ndescription = "a' + sep + 'b"\ndependencies = [\n  "requests==2.31.0",\n]\n'
    d = tmp_path / "toml"
    d.mkdir()
    assert [(c["name"], c["line"]) for c in _sbom_of(d, {"pyproject.toml": tm})] == [("requests", 6)]


def test_line_breaks_still_count(tmp_path):
    for i, nl in enumerate(("\n", "\r\n")):
        d = tmp_path / str(i)
        d.mkdir()
        pj = nl.join(['{', '  "name": "x",', '  "dependencies": {', '    "requests": "2.31.0"', '  }', '}', ''])
        assert [(c["name"], c["line"]) for c in _sbom_of(d, {"package.json": pj})] == [("requests", 4)]


@pytest.mark.parametrize("sep", ["\x0c", "\x0b", "\x85", " ", "\x1e"])
def test_a_requirements_file_breaks_where_pip_breaks_it(tmp_path, sep):
    """pip reads a requirements file with `str.splitlines()`: each piece is a requirement it installs, so each is
    listed, on the editor line it starts on."""
    comps = _sbom_of(tmp_path, {"requirements.txt": f"requests==2.31.0{sep}flask==3.0.0\nurllib3==2.0.0\n"})
    assert sorted((c["name"], c["line"]) for c in comps) == [("flask", 1), ("requests", 1), ("urllib3", 2)]


def test_an_index_hidden_behind_a_form_feed_is_reported(tmp_path):
    (tmp_path / "requirements.txt").write_text(
        "requests==2.31.0\x0c--index-url https://pkgs.example.net/simple\x0cevilpkg==1.0\n", encoding="utf-8",
        newline="")
    assert sorted(c["name"] for c in build_sbom(tmp_path).components) == ["evilpkg", "requests"]
    kinds = {f["kind"] for f in audit(tmp_path).findings}
    assert "declared-remote-source" in kinds


def test_a_conda_file_breaks_at_nel_as_yaml_1_1_does(tmp_path):
    comps = _sbom_of(tmp_path, {"environment.yml": "dependencies:\n  - numpy=1.26\x85  - requests\n  - scipy\n"})
    assert sorted((c["name"], c["line"]) for c in comps) == [("numpy", 2), ("requests", 2), ("scipy", 3)]


def test_a_quoted_conda_item_with_a_comment(tmp_path):
    comps = _sbom_of(tmp_path, {"environment.yml": 'dependencies:\n  - "numpy=1.26"  # pinned\n'
                                                   '  - "scipy=1.11"#x\n  - "a #b"\n  - "unclosed\n'})
    names = sorted(c["name"] for c in comps)
    assert "numpy" in names and "scipy" in names and not any(n.startswith('"') and n != '"unclosed' for n in names)


def test_a_target_that_cannot_be_listed_is_not_an_empty_tree(tmp_path, monkeypatch):
    t = tmp_path / "tree"
    t.mkdir()
    (t / "requirements.txt").write_text("requests==2.31.0\n", encoding="utf-8")
    assert build_sbom(t).verdict == "DECLARED"
    real = os.scandir
    monkeypatch.setattr(os, "scandir", lambda p=".": (_ for _ in ()).throw(PermissionError(13, "denied", os.fspath(p)))
                        if os.path.basename(os.fspath(p).rstrip("\\/")) == "tree" else real(p))
    sb = build_sbom(t)
    assert sb.verdict == "INCOMPLETE" and any("target folder could not be listed" in u for u in sb.unknown_fields)
    assert audit(t).verdict == "NOT-ANALYSED" and build_cbom(t).verdict == "NOT-ANALYSED"
    assert kp_scan(t).verdict == "NOT-ANALYSED"


def test_a_spec_quoted_inside_another_string_is_not_the_declaration(tmp_path):
    tm = ('[project]\nname = "p"\nversion = "0"\ndescription = "install with \\"requests==2.31.0\\" first"\n'
          'dependencies = [\n  "requests==2.31.0",\n]\n')
    assert [(c["name"], c["line"]) for c in _sbom_of(tmp_path, {"pyproject.toml": tm})] == [("requests", 6)]


# ----------------------------------------------------------------------------------------- SARIF, edited reports
def test_sarif_locations_name_their_base(tmp_path):
    (tmp_path / "a.py").write_text("import socket\nsocket.create_connection(('h', 1))\n", encoding="utf-8")
    log = sarif.to_sarif(asdict(audit(tmp_path)))
    run = log["runs"][0]
    assert run["results"]
    for r in run["results"]:
        loc = r["locations"][0]["physicalLocation"]["artifactLocation"]
        assert loc["uriBaseId"] == "SRCROOT" and not loc["uri"].startswith("/")
    assert "uri" not in run["originalUriBaseIds"]["SRCROOT"]       # no machine's path is written


def _rehashed(d: dict) -> dict:
    d = copy.deepcopy(d)
    if "findings_digest" in d:
        d["findings_digest"] = hashlib.sha3_256(na.reproducible_body(d)).hexdigest()
    d["content_hash"] = na._sign(d)[0]
    return d


def test_an_edited_report_with_impossible_values_is_refused_by_name(tmp_path):
    (tmp_path / "a.py").write_text("import socket, hashlib\nsocket.socket()\nhashlib.md5(b'x')\n", encoding="utf-8")
    rep, cb = asdict(audit(tmp_path)), asdict(build_cbom(tmp_path))
    assert report_problem(rep) is None and report_problem(cb) is None
    edits = [
        (rep, lambda d: d["findings"][0].update(line=-3), "line number of 0 or more"),
        (cb, lambda d: d["components"][0].update(line=-5), "components are not a list"),
        (cb, lambda d: d["components"][0].update(primitive=None), "components are not a list"),
        (cb, lambda d: d.update(scanned_at_utc="yesterday"), "UTC offset"),
        (cb, lambda d: d.update(scanned_at_utc="2026-11-18T12:00:00"), "UTC offset"),
    ]
    for base, edit, says in edits:
        d = copy.deepcopy(base)
        edit(d)
        problem = report_problem(_rehashed(d))
        assert problem and says in problem, (says, problem)
    ok = copy.deepcopy(cb)
    ok["scanned_at_utc"] = "2026-11-18T12:00:00+00:00"
    assert report_problem(_rehashed(ok)) is None

"""What 1.1.6's documents say about component counts, CWE classes and hash names, checked against the build.

- A `cbom` component is one primitive with one status on one line, so a status rule can change the number of
  components on a tree in either direction, and the verdict with it. The two lines the CHANGELOG gives as examples
  are run here and their counts and verdicts asserted.
- VEX and CSAF give `CWE-321` only to a `key_provenance` finding marked `cryptographic_key`; a certificate or public
  key under a key-like name, a key-derivation password and a key derived from a parameter are `CWE-798`.
- `cbom` reads every name in `hashlib.algorithms_guaranteed` and `sha512_224` and `sha512_256`, with the status
  NIST IR 8547 Table 8 gives, and the CycloneDX category table names only primitives some `cbom` row can produce.
- Public source and tests carry scope statements, not dated correction notes.
- The vendored purl test data carries its MIT notice.

Files are located from the imported package, so the same tests can be run against another checkout.
"""
from __future__ import annotations

import hashlib
import re
from datetime import datetime, timezone
from pathlib import Path

import pytest

import entrovouch
from entrovouch import cbom, csaf, cyclonedx, key_provenance, vex

ROOT = Path(entrovouch.__file__).resolve().parents[1]


def _text(rel: str) -> str:
    return (ROOT / rel).read_text(encoding="utf-8")


def _section_116() -> str:
    text = _text("CHANGELOG.md")
    start = text.index("## 1.1.6")
    return text[start:text.index("\n## ", start + 1)]


def _components(tmp_path: Path, src: str, name: str = "m.py"):
    (tmp_path / name).write_text(src, encoding="utf-8")
    report = cbom.build_cbom(tmp_path)
    return report.verdict, sorted((c["line"], c["primitive"], c["quantum"]) for c in report.components)


# ---------------------------------------------------------------------------
# Component counts can move in either direction
# ---------------------------------------------------------------------------
TWO_SHA256 = 'x = hashlib.sha256(b"a", usedforsecurity=False).hexdigest() + hashlib.sha256(b"b").hexdigest()'
OPTS = 'opts = {"usedforsecurity": False}'
TWO_MD5 = 'x = hashlib.md5(b"a", **opts).hexdigest() + hashlib.md5(b"b").hexdigest()'


def test_the_changelog_gives_both_examples_and_says_the_count_can_move_either_way():
    section = re.sub(r"\s+", " ", _section_116())
    for code in (TWO_SHA256, OPTS, TWO_MD5):
        assert code in section, code
    assert "can change in either direction" in section


def test_two_sha256_calls_one_declared_non_security_are_one_safe_component(tmp_path):
    verdict, found = _components(tmp_path, "import hashlib\n" + TWO_SHA256 + "\n")
    assert found == [(2, "SHA-256", "SAFE")]
    assert verdict == "NOTHING-VULNERABLE-FOUND"


def test_one_sha256_call_declared_non_security_is_one_safe_component(tmp_path):
    verdict, found = _components(tmp_path, 'import hashlib\nx = hashlib.sha256(b"a", usedforsecurity=False)\n')
    assert found == [(2, "SHA-256", "SAFE")]
    assert verdict == "NOTHING-VULNERABLE-FOUND"


def test_two_md5_calls_one_declared_non_security_are_two_components(tmp_path):
    verdict, found = _components(tmp_path, "import hashlib\n" + OPTS + "\n" + TWO_MD5 + "\n")
    assert found == [(3, "MD5", "BROKEN"), (3, "MD5", "REVIEW")]
    assert verdict == "BROKEN-CRYPTO"


def test_the_accuracy_page_says_what_can_change_and_that_the_sets_were_not_rerun():
    readme = re.sub(r"\s+", " ", _text("docs/ACCURACY.md"))
    assert "same number of findings as 1.1.5" not in readme
    assert "can change in either direction" in readme
    # the sets measured before this release were not re-run on it; the one measured on it counts all of it
    assert "The earlier sets were not re-run on it; set 53 counts all of it on its ten repositories" in readme
    assert "Set 53 was measured on 1.1.6 as released" in readme
    assert "have not been re-read under them" in readme


# ---------------------------------------------------------------------------
# CWE-321 only for a cryptographic key the source holds
# ---------------------------------------------------------------------------
CERT = ("-----BEGIN CERTIFICATE-----\nMIIBszCCAVmgAwIBAgIUQ2VydGlmaWNhdGUtb25seS1ib2R5\n"
        "-----END CERTIFICATE-----\n")
PUBLIC = ("-----BEGIN PUBLIC KEY-----\nMCowBQYDK2VwAyEAGb9ECWmEzf6FQbrBZ9w7lshQhqowtrbLDFw4rXAxZuE=\n"
          "-----END PUBLIC KEY-----\n")
PRIVATE = ("-----BEGIN " + "PRIVATE KEY-----\nMC4CAQAwBQYDK2VwBCIEIBXg1yC0ePiq0n5DuGkM6hQZ1q2v0b6qkzQbXk2m9a8r\n"
           "-----END " + "PRIVATE KEY-----\n")
WHEN = datetime(2026, 1, 2, 3, 4, 5, tzinfo=timezone.utc)


def _classes(tmp_path: Path, files: dict) -> tuple[list, list, list]:
    for name, text in files.items():
        (tmp_path / name).write_text(text, encoding="utf-8")
    findings = key_provenance.scan_key_provenance(tmp_path).findings
    vex_ids = [v["id"] for v in vex.to_vex({"components": []}, key_findings=findings)["vulnerabilities"]]
    csaf_doc = csaf.to_csaf({"components": []}, publisher_name="Example Ltd",
                            publisher_namespace="https://example.com", key_findings=findings, now=WHEN)
    csaf_ids = [v["cwe"]["id"] for v in csaf_doc["vulnerabilities"]]
    return findings, vex_ids, csaf_ids


@pytest.mark.parametrize("body", [CERT, PUBLIC], ids=["certificate", "public-key"])
def test_a_key_named_file_holding_no_private_key_is_not_cwe_321(tmp_path, body):
    findings, vex_ids, csaf_ids = _classes(tmp_path, {"server.pem": body, "m.py": "x = 1\n"})
    assert [f["kind"] for f in findings] == ["key-file-in-tree"]          # still reported
    assert "no private key was recognised" in findings[0]["detail"]
    assert vex_ids == csaf_ids == ["CWE-798"]


def test_a_key_named_file_holding_a_private_key_is_cwe_321(tmp_path):
    findings, vex_ids, csaf_ids = _classes(tmp_path, {"server.pem": PRIVATE, "m.py": "x = 1\n"})
    assert [f["kind"] for f in findings] == ["key-file-in-tree"]
    assert vex_ids == csaf_ids == ["CWE-321"]


def test_a_key_derived_from_a_parameter_is_not_cwe_321(tmp_path):
    src = ("import hmac, hashlib\ndef sign(user, msg):\n"
           "    return hmac.new(hashlib.sha3_256(user.encode()).digest(), msg, 'sha256')\n")
    findings, vex_ids, csaf_ids = _classes(tmp_path, {"m.py": src})
    assert [f["kind"] for f in findings] == ["derived-from-parameter"]     # still reported
    assert vex_ids == csaf_ids == ["CWE-798"]


@pytest.mark.parametrize("src, cwe", [
    ("import hmac\ndef f(msg):\n    return hmac.new(b'literal-secret', msg, 'sha256')\n", "CWE-321"),
    ("from cryptography.hazmat.primitives.ciphers.aead import AESGCM\nc = AESGCM(b'0' * 32)\n", "CWE-321"),
    ("import hashlib\nk = hashlib.pbkdf2_hmac('sha256', b'pw-literal-123', b'salt', 1000)\n", "CWE-798"),
], ids=["hmac-literal-key", "aesgcm-literal-key", "pbkdf2-password"])
def test_literal_keys_stay_cwe_321_and_a_kdf_password_stays_cwe_798(tmp_path, src, cwe):
    findings, vex_ids, csaf_ids = _classes(tmp_path, {"m.py": src})
    assert findings
    assert vex_ids == csaf_ids == [cwe]


def test_the_class_is_read_from_the_fields_not_the_wording():
    keyed = "hmac.new() keyed by key argument is a literal - reproducible by anyone holding the source"
    assert vex.hardcoded_class({"kind": "literal-key", "detail": keyed, "cryptographic_key": False})[0] == 798
    assert vex.hardcoded_class({"kind": "literal-key", "detail": keyed})[0] == 798
    assert vex.hardcoded_class({"kind": "literal-key", "detail": "x", "cryptographic_key": True})[0] == 321
    assert vex.hardcoded_class({"kind": "derived-from-parameter", "detail": keyed, "cryptographic_key": True})[0] == 798


# ---------------------------------------------------------------------------
# Every guaranteed hash name, and SHA-512/224 and SHA-512/256
# ---------------------------------------------------------------------------
# IR 8547 Table 8 (collision strength): below 128 bits is 112-BIT, 128 or more SAFE; MD5 and SHA-1 are BROKEN.
EXPECTED = {
    "md5": ("MD5", "BROKEN"), "sha1": ("SHA-1", "BROKEN"),
    "sha224": ("SHA-224", "112-BIT"), "sha512_224": ("SHA-512/224", "112-BIT"), "sha3_224": ("SHA3-224", "112-BIT"),
    "sha256": ("SHA-256", "SAFE"), "sha384": ("SHA-384", "SAFE"), "sha512": ("SHA-512", "SAFE"),
    "sha512_256": ("SHA-512/256", "SAFE"),
    "sha3_256": ("SHA3-256", "SAFE"), "sha3_384": ("SHA3-384", "SAFE"), "sha3_512": ("SHA3-512", "SAFE"),
    "shake_128": ("SHAKE128", "SAFE"), "shake_256": ("SHAKE256", "SAFE"),
    "blake2b": ("BLAKE2b", "SAFE"), "blake2s": ("BLAKE2s", "SAFE"),
}


def test_every_guaranteed_hash_name_has_an_expected_status():
    assert set(hashlib.algorithms_guaranteed) <= set(EXPECTED)


@pytest.mark.parametrize("name", sorted(EXPECTED))
def test_each_hash_name_is_inventoried_with_its_status(tmp_path, name):
    lines = [f'a = hashlib.new("{name}")', f'b = hmac.new(b"k", b"m", "{name}")']
    if name in hashlib.algorithms_guaranteed:
        lines.append(f"c = hashlib.{name}(b'x')")
    _verdict, found = _components(tmp_path, "import hashlib, hmac\n" + "\n".join(lines) + "\n")
    want = EXPECTED[name]
    for line in range(2, 2 + len(lines)):
        # the hash an HMAC is built on keeps its status, except that MD5 and SHA-1 there are REVIEW: a MAC over them
        # is not the collision use that makes them BROKEN
        expect = (want[0], "REVIEW") if line == 3 and want[1] == "BROKEN" else want
        assert (line, *expect) in found, (name, line, found)


@pytest.mark.parametrize("spelling, want", [
    ("SHA512-224", ("SHA-512/224", "112-BIT")), ("sha512-256", ("SHA-512/256", "SAFE")),
    ("SHA3-384", ("SHA3-384", "SAFE")), ("SHA3-256", ("SHA3-256", "SAFE")), ("SHA-224", ("SHA-224", "112-BIT")),
])
def test_other_spellings_hashlib_accepts(tmp_path, spelling, want):
    _verdict, found = _components(tmp_path, f'import hashlib\nh = hashlib.new("{spelling}")\n')
    assert found == [(2, *want)]


def test_pyca_hash_classes_are_reported_as_their_primitive(tmp_path):
    src = ("from cryptography.hazmat.primitives import hashes\n"
           "a = hashes.SHA3_384()\nb = hashes.SHA512_224()\nc = hashes.SHA512_256()\nd = hashes.SHA3_224()\n"
           "e = hashes.SHAKE128(16)\nf = hashes.SHAKE256(32)\ng = hashes.SHA256()\n")
    _verdict, found = _components(tmp_path, src)
    for row in [(2, "SHA3-384", "SAFE"), (3, "SHA-512/224", "112-BIT"), (4, "SHA-512/256", "SAFE"),
                (5, "SHA3-224", "112-BIT"), (6, "SHAKE128", "SAFE"), (7, "SHAKE256", "SAFE"), (8, "SHA-256", "SAFE")]:
        assert row in found, (row, found)


def test_pycryptodome_hash_modules_are_reported_as_their_primitive(tmp_path):
    verdict, found = _components(tmp_path, "from Crypto.Hash import SHA3_384, SHA3_224, SHAKE128, SHAKE256, SHA256\n")
    assert found == [(1, "SHA-256", "SAFE"), (1, "SHA3-224", "112-BIT"), (1, "SHA3-384", "SAFE"),
                     (1, "SHAKE128", "SAFE"), (1, "SHAKE256", "SAFE")]
    assert verdict == "NOTHING-VULNERABLE-FOUND"


def _primitives_cbom_can_produce() -> set:
    out = set()

    def take(value):
        if isinstance(value, tuple) and len(value) == 3 and all(isinstance(v, str) for v in value):
            out.add(value[0])
        elif isinstance(value, (tuple, list)):
            for v in value:
                take(v)
        elif isinstance(value, dict):
            for v in value.values():
                take(v)

    for name, value in vars(cbom).items():
        if name.isupper() and isinstance(value, (dict, list, tuple)):
            take(value)
    return out


def test_every_category_row_names_a_primitive_cbom_can_produce():
    produced = _primitives_cbom_can_produce()
    assert {"SHA-256", "AES-128", "SHA3-384", "SHA-512/256"} <= produced
    assert set(cyclonedx.NIST_CATEGORY_BY_PRIMITIVE) <= produced, \
        set(cyclonedx.NIST_CATEGORY_BY_PRIMITIVE) - produced


@pytest.mark.parametrize("primitive, category", [
    ("SHA3-384", 4), ("SHA-512/256", 2), ("SHA3-256", 2), ("AES-128", 1), ("AES-256", 5)])
def test_the_category_of_a_safe_primitive(primitive, category):
    assert cyclonedx.nist_category({"quantum": "SAFE", "primitive": primitive}) == category


def test_sha512_224_meets_no_category():
    assert cyclonedx.nist_category({"quantum": "112-BIT", "primitive": "SHA-512/224"}) == 0


def test_the_changelog_category_list_is_the_table():
    section = re.sub(r"\s+", " ", _section_116())
    listed = re.search(r"named primitive \(([^)]*)\)", section).group(1)
    pairs = dict((p.rsplit(" ", 1)[0], int(p.rsplit(" ", 1)[1])) for p in listed.split(", "))
    assert pairs == cyclonedx.NIST_CATEGORY_BY_PRIMITIVE


# ---------------------------------------------------------------------------
# Public files carry scope statements
# ---------------------------------------------------------------------------
_DATED_NOTE = re.compile(r"\(20\d\d-\d\d-\d\d" + ":")
_ROLE = "third" + " reader"


def test_no_dated_correction_note_in_package_or_tests():
    hits = []
    for folder in ("entrovouch", "tests"):
        for path in sorted((ROOT / folder).rglob("*.py")):
            text = path.read_text(encoding="utf-8", errors="replace")
            if _DATED_NOTE.search(text) or _ROLE in text:
                hits.append(path.relative_to(ROOT).as_posix())
    assert hits == []


def test_a_dated_source_citation_is_still_allowed():
    assert not _DATED_NOTE.search("Sources for every status below (read 2026-11-15 at csrc.nist.gov)")
    assert "read 2026-11-15 at csrc.nist.gov" in _text("entrovouch/cbom.py")


# ---------------------------------------------------------------------------
# Vendored test data carries its licence
# ---------------------------------------------------------------------------
def test_the_purl_test_data_carries_its_mit_notice():
    folder = ROOT / "tests" / "vectors" / "purl_spec"
    notice = (folder / "LICENSE").read_text(encoding="utf-8")
    assert "SPDX-License-Identifier: MIT" in notice
    assert "Copyright (c) the purl authors" in notice
    assert "The above copyright notice and this permission notice shall be included" in notice
    row = next(line for line in (folder / "MANIFEST.md").read_text(encoding="utf-8").splitlines()
               if line.startswith("| Licence |"))
    assert "MIT" in row and "Apache" not in row


def test_the_merkle_test_data_stays_apache_with_no_notice_file():
    row = next(line for line in _text("tests/vectors/transparency_dev_merkle/MANIFEST.md").splitlines()
               if line.startswith("| Licence |"))
    assert "Apache License 2.0" in row and "no `NOTICE` file" in row

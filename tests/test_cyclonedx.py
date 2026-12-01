"""CycloneDX 1.6 export, and the report properties the CBOM shares with the auditor.

The first section pins, for `cbom.py`, the same properties
`no_egress_auditor.py` guarantees for its reports: no absolute path, a label
that overrides the directory name, a bound subject, a reproducible findings
digest, and fail-closed verification. A property that holds in one report type
and not the other is a gap, so each is asserted here separately.
"""
from __future__ import annotations

import json
import subprocess
import sys
from dataclasses import asdict
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from entrovouch.cbom import build_cbom, verify_cbom  # noqa: E402
from entrovouch.cyclonedx import (  # noqa: E402
    NIST_QUANTUM_SECURITY_LEVEL, SPEC_VERSION, nist_category, to_cyclonedx,
)
from entrovouch.signer import ALGORITHM, MerkleSigner  # noqa: E402

REPO = Path(__file__).resolve().parents[1]
SRC = REPO / "entrovouch"


# ---------------------------------------------------------------------------
# Report properties shared with the no-egress auditor
# ---------------------------------------------------------------------------
def test_cbom_never_emits_an_absolute_path():
    """A CBOM is handed to a counterparty, so it must not carry the auditor's
    drive letter, OS username or directory layout. The target is recorded as
    the directory's name, never as its path.
    """
    rep = build_cbom(SRC.resolve())
    assert rep.target == "entrovouch"
    blob = json.dumps(asdict(rep))
    for leak in (":\\", ":/", "Users", "home/"):
        assert leak not in rep.target, f"target leaks {leak!r}"
    # The whole serialised document, not only the target field, must be free
    # of the audited directory's absolute path and of its parent's. Both the
    # native and the forward-slash spelling are checked, raw and JSON-escaped.
    audited = SRC.resolve()
    for local in (audited, audited.parent):
        for spelled in (str(local), local.as_posix()):
            assert spelled not in blob, "the report leaks a local path"
            assert json.dumps(spelled)[1:-1] not in blob, "the report leaks a local path"


def test_cbom_label_overrides_the_directory_name():
    rep = build_cbom(SRC, label="EntroLabs/entrovouch@abc1234")
    assert rep.target == "EntroLabs/entrovouch@abc1234"
    assert rep.subject[0]["name"] == "EntroLabs/entrovouch@abc1234"


def test_cbom_binds_its_subject():
    rep = build_cbom(SRC, label="x")
    assert len(rep.subject_digest) == 64
    assert rep.subject[0]["digest"]["sha3-256"] == rep.subject_digest


def test_cbom_subject_digest_moves_with_the_tree(tmp_path):
    f = tmp_path / "m.py"
    f.write_text("import hashlib\n", encoding="utf-8")
    a = build_cbom(tmp_path, label="x")
    f.write_text("import hashlib  # a comment\n", encoding="utf-8")
    b = build_cbom(tmp_path, label="x")
    assert a.components == b.components, "inventory unchanged by a comment"
    assert a.subject_digest != b.subject_digest


def test_cbom_findings_digest_reproduces():
    runs = [build_cbom(SRC, label="x") for _ in range(3)]
    assert len({r.findings_digest for r in runs}) == 1
    assert len({r.content_hash for r in runs}) == 3, "content_hash covers the clock"


def test_cbom_records_the_algorithm_it_actually_used(tmp_path):
    """The document's stated algorithm must be the one that signed it.

    A hard-coded label is a field that can be false while the document still
    verifies -- the algorithm is read by whoever is deciding whether to trust the
    signature, so it has to come from the signer rather than from a constant."""
    signer = MerkleSigner.create(tmp_path / "k.json", height=3)
    rep = build_cbom(SRC, label="x", signer=signer)
    expected = ALGORITHM
    assert rep.signature_algorithm == expected
    assert rep.signature_algorithm == rep.signature["algorithm"]
    assert verify_cbom(asdict(rep), expected_root=signer.public_root) == (True, "ATTESTED")


def test_unsigned_cbom_fails_closed():
    assert verify_cbom(asdict(build_cbom(SRC, label="x"))) == (False, "UNSIGNED")


# ---------------------------------------------------------------------------
# CycloneDX 1.6
# ---------------------------------------------------------------------------
@pytest.fixture(scope="module")
def bom():
    return to_cyclonedx(asdict(build_cbom(SRC, label="EntroLabs/entrovouch@test")))


def test_bom_header(bom):
    assert bom["bomFormat"] == "CycloneDX"
    assert bom["specVersion"] == SPEC_VERSION == "1.6"
    assert bom["version"] == 1


def test_components_are_cryptographic_assets(bom):
    assert bom["components"], "fixture must produce components"
    for c in bom["components"]:
        assert c["type"] == "cryptographic-asset"
        assert c["bom-ref"] and c["name"]
        props = c["cryptoProperties"]
        # an algorithm, or a protocol version or setting; never a certificate or key material, which are not found
        assert props["assetType"] in ("algorithm", "protocol")
        if props["assetType"] == "protocol":
            assert props["protocolProperties"]["type"] in ("tls", "other")
            continue
        # a category is written only where the status or the primitive settles it, and is 0 to 6
        lvl = props["algorithmProperties"].get("nistQuantumSecurityLevel")
        assert lvl is None or lvl in range(0, 7)
        assert c["evidence"]["occurrences"][0]["location"]


def test_bom_refs_are_unique(bom):
    refs = [c["bom-ref"] for c in bom["components"]]
    assert len(refs) == len(set(refs)), "duplicate bom-ref breaks dependency graphs"


def test_quantum_status_survives_the_mapping(bom):
    """The tool's own vocabulary is carried, not flattened into an integer."""
    for c in bom["components"]:
        props = {p["name"]: p["value"] for p in c["properties"]}
        assert props["entrovouch:quantumStatus"] in NIST_QUANTUM_SECURITY_LEVEL
        assert props["entrovouch:state"] in {"active", "deactivated", "compromised"}


def test_scope_and_binding_travel_inside_the_standard_artifact(bom):
    props = {p["name"]: p["value"] for p in bom["metadata"]["properties"]}
    assert props["entrovouch:scopeStatement"], "a CBOM without scope reads as completeness"
    assert props["entrovouch:verdict"]
    assert len(props["entrovouch:subjectDigest"]) == 64
    # the tree digest is not presented as a hash of an artifact
    assert "hashes" not in bom["metadata"]["component"]


def test_conformance_with_unpublished_minimum_elements_is_not_claimed(bom):
    """EO 14412's minimum elements are unpublished; claiming conformance to a
    document nobody has read is the overclaim the deadline invites."""
    props = {p["name"]: p["value"] for p in bom["metadata"]["properties"]}
    v = props["entrovouch:minimumElementsConformance"]
    assert "NOT CLAIMED" in v and "unpublished" in v


def test_serial_number_is_not_invented(bom):
    assert "serialNumber" not in bom
    withser = to_cyclonedx(asdict(build_cbom(SRC, label="x")),
                           serial_number="urn:uuid:00000000-0000-4000-8000-000000000000")
    assert withser["serialNumber"].startswith("urn:uuid:")


def test_bom_is_json_serialisable(bom):
    json.loads(json.dumps(bom))


def test_cli_round_trip(tmp_path):
    src = tmp_path / "s.py"
    src.write_text("import hashlib\nh = hashlib.md5()\n", encoding="utf-8")
    rep = tmp_path / "cbom.json"
    rep.write_text(json.dumps(asdict(build_cbom(tmp_path, label="t"))), encoding="utf-8")
    out = tmp_path / "bom.json"
    r = subprocess.run(
        [sys.executable, "-m", "entrovouch.cyclonedx", str(rep), "--out", str(out)],
        capture_output=True, text=True, cwd=str(REPO), timeout=180,
        encoding="utf-8", errors="replace",
    )
    assert r.returncode == 0, r.stderr
    loaded = json.loads(out.read_text(encoding="utf-8"))
    assert loaded["specVersion"] == "1.6"


def test_cyclonedx_module_is_stdlib_only():
    import ast
    allowed = {"argparse", "json", "sys", "pathlib", "__future__"}
    src = (SRC / "cyclonedx.py").read_text(encoding="utf-8")
    for node in ast.walk(ast.parse(src)):
        if isinstance(node, ast.Import):
            for a in node.names:
                assert a.name.split(".")[0] in allowed
        elif isinstance(node, ast.ImportFrom) and not node.level:
            assert (node.module or "").split(".")[0] in allowed


# ---------------------------------------------------------------------------
# The NIST security strength category, from NIST IR 8547 (final, October 2026)
# ---------------------------------------------------------------------------
@pytest.mark.parametrize("primitive, quantum, category", [
    ("AES-128", "SAFE", 1), ("AES-256", "SAFE", 5),                      # IR 8547 Table 6
    ("SHA-256", "SAFE", 2), ("SHA-384", "SAFE", 4), ("SHA-512", "SAFE", 5),
    ("SHA3-256", "SAFE", 2), ("SHAKE128", "SAFE", 2), ("SHAKE256", "SAFE", 5),   # Table 8, collision
    ("SHA-224", "112-BIT", 0), ("SHA3-224", "112-BIT", 0),               # Table 8: below category 1
    ("SHA-1", "BROKEN", 0), ("RSA", "VULNERABLE", 0), ("Ed25519", "VULNERABLE", 0),
])
def test_the_category_is_the_one_nist_ir_8547_gives(primitive, quantum, category):
    assert nist_category({"primitive": primitive, "quantum": quantum}) == category


@pytest.mark.parametrize("primitive, quantum", [
    ("AES", "SAFE"),                       # the key size is not known
    ("ML-KEM (FIPS 203)", "SAFE"),         # no parameter set
    ("HMAC", "SAFE"), ("BLAKE2b", "SAFE"), ("ChaCha20", "SAFE"),
    ("Falcon", "PQ-PENDING"),              # no final standard to take a category from
    ("pyca/cryptography (classical default suite)", "REVIEW"),
])
def test_a_category_nothing_settles_is_left_out_not_guessed(primitive, quantum):
    assert nist_category({"primitive": primitive, "quantum": quantum}) is None
    comp = to_cyclonedx({"components": [{"file": "a.py", "line": 1, "primitive": primitive,
                                         "category": "hash", "quantum": quantum, "detail": ""}]})["components"][0]
    assert "nistQuantumSecurityLevel" not in comp["cryptoProperties"]["algorithmProperties"]


def test_every_status_has_a_category_rule_and_a_state():
    from entrovouch.cbom import _QUANTUM_ORDER
    from entrovouch.cyclonedx import _STATE
    assert set(NIST_QUANTUM_SECURITY_LEVEL) == set(_QUANTUM_ORDER) == set(_STATE)

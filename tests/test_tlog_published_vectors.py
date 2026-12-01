"""The issuance log's proof verifiers against the inclusion and consistency proof vectors transparency-dev publishes.

The files are `testdata/inclusion/` and `testdata/consistency/` from transparency-dev/merkle at commit
c39fbf350a405f68571bf4c42a6a518eb0a46a4b, copied unchanged and pinned file by file in
`tests/vectors/transparency_dev_merkle/MANIFEST.md`. Upstream, `proof/verify_test.go` reads every file as one case
and calls `VerifyInclusion` or `VerifyConsistency` with the RFC 6962 SHA-256 hasher: `wantErr` false means the proof
must verify and true means it must be refused. The same files go through `tlog.verify_inclusion` and
`tlog.verify_consistency` here. A JSON `null` proof is an empty proof, as Go decodes it.

Each set has 98 cases and only 6 must verify, so a verifier that refused everything would agree with 92 of 98. The
tests therefore also assert that every case published as valid verifies.

Where this verifier and the library disagree is outside RFC 9162 Section 2.1.4, which defines a consistency proof
only for 0 < old size < new size. Both differences are pinned below rather than hidden:
- equal sizes: the library compares the two roots as byte strings of any length; this verifier refuses a root that
  is not 32 bytes, so one published case with 12-byte roots that the library accepts is refused here;
- an old size of 0: the library refuses every such proof ("consistency proof from empty tree is meaningless",
  `proof/verify.go` at the same commit); this verifier accepts an empty proof from size 0, as its docstring states,
  because the log's first append is checked that way. The three published cases that probe size 0 with no proof
  are refused here too, but because each carries a root that is not 32 bytes, not because of the size.

Running published vectors is not a conformance suite for C2SP or RFC 9162; none has been run.
"""
from __future__ import annotations

import base64
import hashlib
import json
import re
from pathlib import Path

import pytest

from entrovouch import tlog

ROOT = Path(__file__).resolve().parent / "vectors" / "transparency_dev_merkle"

# Where this verifier's verdict differs from the library's, by file. Outside RFC 9162 Section 2.1.4 (see above).
CONSISTENCY_DIVERGES = {
    "additional/sizes-are-equal-one-and-proof-is-empty.json":
        "equal sizes with equal 12-byte roots: the library accepts, this verifier refuses a root that is not 32 bytes",
}


def _manifest() -> dict:
    text = (ROOT / "MANIFEST.md").read_text(encoding="utf-8")
    block = re.search(r"```\n(.*?)```", text, re.S).group(1)
    return {line[66:]: line[:64] for line in block.splitlines() if line}


def test_the_vendored_files_are_the_pinned_ones():
    listed = _manifest()
    present = {p.relative_to(ROOT).as_posix() for p in ROOT.rglob("*") if p.is_file() and p.name != "MANIFEST.md"}
    assert present == set(listed), "a vendored file is missing or not listed in MANIFEST.md"
    for rel, digest in listed.items():
        assert hashlib.sha256((ROOT / rel).read_bytes()).hexdigest() == digest, rel
    assert sum(r.startswith("inclusion/") for r in listed) == 98
    assert sum(r.startswith("consistency/") for r in listed) == 98


def _cases(kind: str):
    for path in sorted((ROOT / kind).rglob("*.json")):
        case = json.loads(path.read_text(encoding="utf-8"))
        yield path.relative_to(ROOT / kind).as_posix(), case


def _b(text) -> bytes:
    return base64.b64decode(text or "")


def _proof(case) -> list:
    return [_b(p) for p in (case["proof"] or [])]


def _inclusion(case) -> bool:
    return tlog.verify_inclusion(_b(case["leafHash"]), case["leafIdx"], case["treeSize"], _proof(case), _b(case["root"]))


def _consistency(case) -> bool:
    return tlog.verify_consistency(case["size1"], case["size2"], _b(case["root1"]), _b(case["root2"]), _proof(case))


def test_every_published_inclusion_case_gets_the_published_answer():
    ran, verified, wrong = 0, [], []
    for name, case in _cases("inclusion"):
        got = _inclusion(case)
        if got is case["wantErr"]:
            wrong.append((name, case["desc"]))
        if got:
            verified.append(name)
        ran += 1
    assert ran == 98 and wrong == []
    assert verified == ["0/happy-path.json", "1/happy-path.json", "2/happy-path.json", "3/happy-path.json",
                        "4/happy-path.json", "single-entry/matching-root-and-leaf.json"]


def test_every_published_consistency_case_gets_the_published_answer_but_the_pinned_one():
    ran, verified, wrong = 0, [], {}
    for name, case in _cases("consistency"):
        got = _consistency(case)
        if got is case["wantErr"]:
            wrong[name] = case["desc"]
        if got:
            verified.append(name)
        ran += 1
    assert ran == 98
    assert set(wrong) == set(CONSISTENCY_DIVERGES), wrong
    assert verified == ["0/happy-path.json", "1/happy-path.json", "2/happy-path.json", "3/happy-path.json",
                        "4/happy-path.json"]


def test_the_divergent_consistency_case_is_refused_for_its_root_length():
    case = json.loads((ROOT / "consistency" / "additional/sizes-are-equal-one-and-proof-is-empty.json")
                      .read_text(encoding="utf-8"))
    assert case["wantErr"] is False and case["size1"] == case["size2"] == 1 and case["root1"] == case["root2"]
    assert len(_b(case["root1"])) == 12
    assert _consistency(case) is False
    # with a 32-byte root, equal sizes and equal roots and no proof verify here, as they do in the library
    root = hashlib.sha256(b"x").digest()
    assert tlog.verify_consistency(1, 1, root, root, []) is True


def test_the_size_zero_cases_are_refused_here_for_their_root_length_not_their_size():
    """Pinned so the agreement is not mistaken for agreement on the rule: from size 0, the library refuses every
    proof and this verifier accepts an empty one."""
    # the cases from size 0 with no proof that the library refuses for the size alone: a larger tree, or equal roots
    probes = [(name, c) for name, c in _cases("consistency")
              if c["size1"] == 0 and not (c["proof"] or []) and c["wantErr"]
              and (c["size2"] > 0 or c["root1"] == c["root2"])]
    assert sorted(name for name, _ in probes) == [
        "additional/size1-is-zero-and-does-not-equal-size2.json",
        "additional/size1-is-zero-and-size2-is-not-zero.json",
        "additional/sizes-are-equal-zero-and-proof-is-empty.json"]
    for name, case in probes:
        assert _consistency(case) is False, name
        assert len(_b(case["root1"])) != 32 or len(_b(case["root2"])) != 32, name
    empty, one = hashlib.sha256(b"").digest(), tlog.leaf_hash(b"x")
    assert tlog.verify_consistency(0, 1, empty, one, []) is True      # the library refuses this


@pytest.mark.parametrize("kind,expected", [("inclusion", 2560), ("consistency", 2816)])
def test_every_published_valid_proof_fails_after_any_one_bit_flip(kind, expected):
    """Beyond the published mutations: every bit of every proof hash of every valid case, flipped one at a time.
    The count is the one CONFORMANCE.md states (2,560 inclusion and 2,816 consistency mutations)."""
    check = _inclusion if kind == "inclusion" else _consistency
    flipped = 0
    for name, case in _cases(kind):
        if case["wantErr"] or not case["proof"]:
            continue
        for i, p in enumerate(case["proof"]):
            raw = bytearray(_b(p))
            for bit in range(len(raw) * 8):
                raw[bit // 8] ^= 1 << (bit % 8)
                mutated = dict(case, proof=case["proof"][:i] + [base64.b64encode(bytes(raw)).decode()]
                               + case["proof"][i + 1:])
                assert check(mutated) is False, (name, i, bit)
                raw[bit // 8] ^= 1 << (bit % 8)
                flipped += 1
    assert flipped == expected

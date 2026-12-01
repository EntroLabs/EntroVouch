"""Two properties of everything that verifies or writes state.

A verifier answers malformed input with the answer its documentation gives (a status, False, or its own error
type), never with whatever exception the input happened to cause. And a writer that finds the state locked waits
for it, however many other writers are waiting too.

Not a conformance test: no standard's vectors are run here. The standards this package names are tested in the files
CONFORMANCE.md lists.
"""
from __future__ import annotations

import copy
import hashlib
import json
import multiprocessing
from pathlib import Path

import pytest

from entrovouch import attestation, lms, tlog
from entrovouch import no_egress_auditor as nea
from entrovouch.signer import MerkleSigner, verify_signature

REPO = Path(__file__).resolve().parents[1]
SURROGATE = "\ud800"


def _nested(depth):
    value = "x"
    for _ in range(depth):
        value = [value]
    return value


@pytest.fixture(scope="module")
def signed(tmp_path_factory):
    base = tmp_path_factory.mktemp("signed")
    signer = MerkleSigner.create(base / "key.json", 4)
    report = nea.audit(REPO / "examples" / "sample_service", label="t", signer=signer)
    return signer, json.loads(json.dumps(nea.report_dict(report)))


@pytest.fixture(scope="module")
def logged(signed, tmp_path_factory):
    signer, report = signed
    base = tmp_path_factory.mktemp("log")
    log = tlog.IssuanceLog.create(base / "log", "example.test/log", "probe", base / "log.key.json", key_height=4)
    index = log.append(report, signer.public_root)
    return log.vkey, log.proof_bundle(index)


# ------------------------------------------------------------------ reports and statements

@pytest.mark.parametrize("depth", [50, 50_000])
def test_a_body_nested_too_deep_to_serialise_is_tampered_not_an_exception(signed, depth):
    signer, report = signed
    changed = copy.deepcopy(report)
    changed["deep"] = _nested(depth)
    changed.pop("signature")
    assert nea.verify_report(changed, expected_root=signer.public_root) == (False, "TAMPERED")
    assert nea.verify_report(report, expected_root=signer.public_root) == (True, "ATTESTED")


def test_a_statement_whose_predicate_cannot_be_put_in_canonical_form_is_tampered(signed):
    signer, report = signed
    statement = attestation.to_statement(report)
    assert attestation.verify_statement(statement, expected_root=signer.public_root) == (True, "ATTESTED")
    for spoil in (lambda p: p.__setitem__("n", float("nan")), lambda p: p.__setitem__(1, "x"),
                  lambda p: p.__setitem__("deep", _nested(50_000))):
        changed = copy.deepcopy(statement)
        changed["predicate"].pop("findings_digest", None)
        spoil(changed["predicate"])
        assert attestation.verify_statement(changed, expected_root=signer.public_root) == (False, "TAMPERED")


def _rehashed(report):
    report = copy.deepcopy(report)
    report.pop("signature", None)
    for name in ("signature_algorithm", "public_root"):
        if name in report:
            report[name] = ""
    return report


@pytest.mark.parametrize("findings", [["a string"], {"a": 1}, "text", [{"file": "a.py", "kind": "k", "detail": "d",
                                                                         "line": [1]}],
                                      [{"file": 5, "kind": "k", "detail": "d", "line": 1}]])
def test_a_body_that_is_not_shaped_like_a_report_is_refused_by_name_before_an_adapter_reads_it(findings):
    from entrovouch import sarif
    report = json.loads((REPO / "examples" / "reports" / "egress.json").read_text(encoding="utf-8"))
    assert nea.report_problem(report) is None                          # the real example is a report
    assert sarif.to_sarif(report)["runs"]
    report["findings"] = findings
    report.pop("findings_digest", None)
    report["content_hash"] = hashlib.sha3_256(nea.canonical_body(report)).hexdigest()
    problem = nea.report_problem(report)
    assert problem and "not a list of findings" in problem, problem


# ------------------------------------------------------------------ the issuance log

def test_text_that_cannot_be_utf8_is_a_log_error(logged):
    vkey, bundle = logged
    assert tlog.verify_bundle(bundle, vkey)                             # the bundle as issued verifies
    bad_entry = dict(bundle, entry=SURROGATE)
    bad_origin = dict(bundle, checkpoint=bundle["checkpoint"].replace("example.test/log", "example.test/l" + SURROGATE))
    bad_signer = bundle["checkpoint"].replace(" probe ", " pr" + SURROGATE + "be ")
    assert bad_signer != bundle["checkpoint"]
    for call in (lambda: tlog.verify_bundle(bad_entry, vkey),
                 lambda: tlog.verify_bundle(bad_origin, vkey),
                 lambda: tlog.verify_bundle(bundle, "pr" + SURROGATE + "be" + vkey[5:]),
                 lambda: tlog.parse_vkey("a" + SURROGATE + "+00000000+AAAA"),
                 lambda: tlog.verify_checkpoint(bad_signer, vkey)):
        with pytest.raises(tlog.TlogError):
            call()


# ------------------------------------------------------------------ RFC 8554 verifiers

def test_lms_and_hss_verify_answer_false_for_arguments_that_are_not_bytes(tmp_path):
    key = lms.LmsKey.create(tmp_path / "lms.json")
    signature = key.sign(b"message")
    assert lms.lms_verify(key.public_key, b"message", signature) is True
    assert lms.lms_verify(bytearray(key.public_key), b"message", memoryview(signature)) is True
    for public_key, sig in (("abc", b"s"), (None, b"s"), (key.public_key, 10), (key.public_key, [256]),
                            (key.public_key, "text"), (5, signature)):
        assert lms.lms_verify(public_key, b"message", sig) is False
        assert lms.hss_verify(public_key, b"message", sig) is False


# ------------------------------------------------------------------ many writers at once

WRITERS = 16


def _sign_worker(path, ready, start, result):
    try:
        signer = MerkleSigner.load(Path(path))
        _ = signer.public_root
        ready.put(True)
        if not start.wait(60):
            raise RuntimeError("the start signal never came")
        result.put(("ok", signer.sign(b"concurrent")))
    except Exception as exc:
        result.put(("error", repr(exc)))


def test_sixteen_processes_signing_at_once_each_get_their_own_leaf(tmp_path):
    """Every writer waits for the lock. With a lock call that gives up after a fixed number of tries, some of sixteen
    writers released at the same instant fail and their signatures are never made."""
    ctx = multiprocessing.get_context("spawn")
    path = tmp_path / "key.json"
    signer = MerkleSigner.create(path, 5)
    ready, result, start = ctx.Queue(), ctx.Queue(), ctx.Event()
    processes = [ctx.Process(target=_sign_worker, args=(str(path), ready, start, result)) for _ in range(WRITERS)]
    try:
        for process in processes:
            process.start()
        for _ in processes:
            assert ready.get(timeout=120)
        start.set()
        signatures = []
        for _ in processes:
            status, value = result.get(timeout=180)
            assert status == "ok", value
            signatures.append(value)
        assert sorted(s["leaf_index"] for s in signatures) == list(range(WRITERS))
        assert all(verify_signature(b"concurrent", s, expected_root=signer.public_root) for s in signatures)
        assert MerkleSigner.load(path).next_index == WRITERS
    finally:
        for process in processes:
            process.join(timeout=10)
            if process.is_alive():
                process.terminate()
                process.join()

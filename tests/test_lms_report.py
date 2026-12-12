"""lms_report (1.1.7): a detached RFC 8554 LMS signature over a report file, for PQ Readiness Snapshots."""
import json
import subprocess
import sys
from pathlib import Path

import pytest

from entrovouch.lms import LMOTS_SHA256_N32_W8, LMS_SHA256_M32_H5, LmsKey, lms_verify
from entrovouch.lms_report import FORMAT, LmsReportError, sign_report, statement, verify_report
from entrovouch.signer import KeyExhausted

REPORT = b"# PQ Readiness Snapshot\n\nFAIL 0 / REVIEW 3 / PASS 41\n"


@pytest.fixture
def key(tmp_path):
    return LmsKey.create(tmp_path / "lms.json", LMS_SHA256_M32_H5, LMOTS_SHA256_N32_W8)


def test_an_envelope_verifies_against_the_pinned_key_and_is_a_plain_rfc8554_signature(key):
    env = sign_report(REPORT, key, "Snapshot, example system, 2026-12-05")
    assert env["format"] == FORMAT and set(env) == {"format", "label", "lms_public_key", "report_sha256", "signature"}
    assert verify_report(REPORT, env, key.public_key)
    # nothing of its own: the signature is RFC 8554 LMS over the documented statement
    msg = statement(env["label"], key.public_key, env["report_sha256"])
    assert msg.startswith(b"entrovouch/lms-detached/v1\n")
    assert lms_verify(key.public_key, msg, bytes.fromhex(env["signature"]))


def test_any_change_is_refused(key, tmp_path):
    env = sign_report(REPORT, key, "Snapshot A")
    assert not verify_report(REPORT + b" ", env, key.public_key)                # the report
    assert not verify_report(REPORT, {**env, "label": "Snapshot B"}, key.public_key)   # the label
    other = LmsKey.create(tmp_path / "other.json", LMS_SHA256_M32_H5, LMOTS_SHA256_N32_W8)
    assert not verify_report(REPORT, env, other.public_key)                     # the pin
    assert not verify_report(REPORT, {**env, "lms_public_key": other.public_key.hex()}, other.public_key)
    sig = bytearray.fromhex(env["signature"])
    sig[-1] ^= 1
    assert not verify_report(REPORT, {**env, "signature": sig.hex()}, key.public_key)
    for bad in ({**env, "extra": 1}, {k: v for k, v in env.items() if k != "label"}, {**env, "signature": "XYZ"},
                {**env, "format": "v2"}, [], None, {**env, "report_sha256": env["report_sha256"].upper()}):
        assert not verify_report(REPORT, bad, key.public_key)


def test_each_signature_spends_a_leaf_and_an_exhausted_key_refuses(key):
    seen = set()
    for i in range(key.leaf_count):
        env = sign_report(REPORT, key, f"n{i}")
        seen.add(env["signature"][:8])               # u32str(q), the leaf index, leads the signature
    assert len(seen) == key.leaf_count == 32
    with pytest.raises(KeyExhausted):
        sign_report(REPORT, key, "one too many")
    assert LmsKey.load(key.path).next_q == 32         # recorded on disk, not only in this handle


def test_a_label_is_one_bounded_line():
    with pytest.raises(LmsReportError):
        statement("two\nlines", b"\0" * 56, "00")
    with pytest.raises(LmsReportError):
        statement("", b"\0" * 56, "00")


def test_the_command_line(tmp_path):
    repo = Path(__file__).resolve().parents[1]

    def cli(*args):
        return subprocess.run([sys.executable, "-m", "entrovouch.lms_report", *map(str, args)], cwd=repo,
                              capture_output=True, text=True, encoding="utf-8")

    report = tmp_path / "snapshot.md"
    report.write_bytes(REPORT)
    r = cli("init-key", tmp_path / "k.json", "--height", "5")
    assert r.returncode == 0, r.stderr
    pin = r.stdout.strip()
    assert cli("public-key", tmp_path / "k.json").stdout.strip() == pin
    assert cli("init-key", tmp_path / "k.json").returncode == 2                     # never overwrites a key
    r = cli("sign", report, "--key", tmp_path / "k.json", "--label", "Snapshot, test, 2026-12-05")
    assert r.returncode == 0, r.stderr
    env = tmp_path / "snapshot.md.lms.json"
    assert json.loads(env.read_text(encoding="utf-8"))["lms_public_key"] == pin
    assert cli("verify", report, env, "--public-key", pin).returncode == 0
    report.write_bytes(REPORT + b"edited")
    assert cli("verify", report, env, "--public-key", pin).returncode == 1
    assert cli("verify", report, env, "--public-key", "zz").returncode == 2

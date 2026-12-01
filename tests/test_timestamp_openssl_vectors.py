"""RFC 3161 against files OpenSSL wrote.

`tests/vectors/openssl_rfc3161/` holds timestamp queries, responses and a bare token made by OpenSSL's `ts` command
with a throwaway timestamping key (see its MANIFEST.md). Nothing there was written by this package, so these tests
hold `entrovouch.timestamp` to another implementation of the RFC: the query it builds is the query OpenSSL builds,
byte for byte, and the tokens OpenSSL issues are read as the RFC lays them out.
"""
from __future__ import annotations

import hashlib
import re
from pathlib import Path

import pytest

from entrovouch import timestamp

ROOT = Path(__file__).resolve().parent / "vectors" / "openssl_rfc3161"
DATA = hashlib.sha256((ROOT / "data.txt").read_bytes()).digest()
OTHER = hashlib.sha256((ROOT / "other.txt").read_bytes()).digest()


def _manifest() -> dict:
    text = (ROOT / "MANIFEST.md").read_text(encoding="utf-8")
    block = re.search(r"```\n(.*?)```", text, re.S).group(1)
    return {line[66:]: line[:64] for line in block.splitlines() if line}


def _nonce() -> int:
    """The nonce of OpenSSL's query, from OpenSSL's own printout of it (`openssl ts -query -in ... -text`)."""
    line = next(ln for ln in (ROOT / "query_sha256.txt").read_text(encoding="utf-8").splitlines() if "Nonce" in ln)
    return int(line.split("0x")[1], 16)


def test_the_vendored_files_are_the_pinned_ones():
    listed = _manifest()
    present = {p.relative_to(ROOT).as_posix() for p in ROOT.rglob("*") if p.is_file() and p.name != "MANIFEST.md"}
    assert present == set(listed)
    for rel, digest in listed.items():
        assert hashlib.sha256((ROOT / rel).read_bytes()).hexdigest() == digest, rel


def test_the_query_this_package_builds_is_the_query_openssl_builds():
    """Same digest, same nonce, the certificate asked for: the two DER encodings are identical."""
    ours, nonce = timestamp.build_request(DATA, nonce=_nonce(), cert_req=True)
    assert nonce == _nonce()
    assert ours == (ROOT / "query_sha256.tsq").read_bytes()
    # without the certificate request the encodings differ exactly by that field
    assert timestamp.build_request(DATA, nonce=_nonce(), cert_req=False)[0] != ours


@pytest.mark.parametrize("name", ["response_sha256.tsr", "token_sha256.tst", "response_sha256_no_nonce.tsr"])
def test_a_token_openssl_issued_binds_the_data_it_was_asked_for(name):
    token = (ROOT / name).read_bytes()
    assert timestamp.token_contains_digest(token, DATA)
    assert not timestamp.token_contains_digest(token, OTHER)        # and no other file


def test_the_nonce_openssl_echoed_is_the_one_read():
    assert timestamp._tst_nonce((ROOT / "response_sha256.tsr").read_bytes(), DATA) == _nonce()
    assert timestamp._tst_nonce((ROOT / "token_sha256.tst").read_bytes(), DATA) == _nonce()
    assert timestamp._tst_nonce((ROOT / "response_sha256_no_nonce.tsr").read_bytes(), DATA) is None


def test_what_is_not_a_granted_sha256_token_binds_nothing():
    # a granted token over SHA-512 of the same data: its imprint is not this package's digest
    assert not timestamp.token_contains_digest((ROOT / "response_sha512.tsr").read_bytes(), DATA)
    # a rejection (the policy asked for is not served): RFC 3161 section 2.4.2, no token is present
    assert timestamp._response_status((ROOT / "response_refused.tsr").read_bytes()) == 2
    assert not timestamp.token_contains_digest((ROOT / "response_refused.tsr").read_bytes(), DATA)
    # a query handed in where the response belongs
    for name in ("query_sha256.tsq", "query_sha256_no_nonce.tsq", "query_sha512.tsq", "query_refused.tsq"):
        query = (ROOT / name).read_bytes()
        assert timestamp._is_timestamp_request(query), name
        assert not timestamp.token_contains_digest(query, DATA), name


def test_the_command_line_checks_an_openssl_response(capsys):
    report = str(ROOT / "data.txt")
    response = str(ROOT / "response_sha256.tsr")
    assert timestamp.main(["check", report, "--token", response, "--nonce", str(_nonce())]) == 0
    assert timestamp.main(["check", report, "--token", response, "--nonce", "12345"]) == 1
    assert timestamp.main(["check", str(ROOT / "other.txt"), "--token", response]) == 1
    assert timestamp.main(["check", report, "--token", str(ROOT / "response_refused.tsr")]) == 1
    capsys.readouterr()

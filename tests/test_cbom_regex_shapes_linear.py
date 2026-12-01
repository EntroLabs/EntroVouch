"""cbom reads a long chain of upper-case parts joined by `_` in time in proportion to its length.

An IANA cipher suite name (`TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256`) is read from its prefix to `WITH_` and on to its
last part. A chain of parts with many prefixes in it and no `WITH_` after them (`TLS_0_TLS_0_...`) is read once: a
prefix inside the chain of a prefix that found no `WITH_` reads the same parts and can find none either. The suites
found are the ones the plain search finds, checked here on every short string over the pieces that matter and on
random ones, and a file holding such a chain of a megabyte is read in a few seconds."""
from __future__ import annotations

import itertools
import random
import subprocess
import sys
from pathlib import Path

import pytest

import entrovouch
from entrovouch import cbom
from entrovouch.cbom import build_cbom
from _speed import SLOW

ROOT = str(Path(entrovouch.__file__).resolve().parent.parent)
PLAIN = cbom._TLS_SUITE_RE


def _plain(s):
    return [(m.span(), m.groups()) for m in PLAIN.finditer(s)]


def _read(s):
    return [(m.span(), m.groups()) for m in cbom._tls_suites(s)]


def _child(argv, input=None):
    try:
        return subprocess.run(argv, input=input, capture_output=True, timeout=30)
    except subprocess.TimeoutExpired:
        pytest.fail("not done in 30 seconds")


PIECES = ["TLS_", "SSL_", "WITH_", "RSA_", "128", "_", "A", "a", "-", " ", "TLS", "WITH"]


def test_the_suites_are_the_ones_the_plain_search_finds_on_every_short_string():
    n = 0
    for k in range(6):
        for t in itertools.product(PIECES, repeat=k):
            s = "".join(t)
            n += 1
            assert _read(s) == _plain(s), s
    assert n == 271453


def test_the_suites_are_the_ones_the_plain_search_finds_on_random_strings():
    rng = random.Random(3)
    pieces = PIECES + ["ECDHE_", "AES_", "SHA256", "x", "\n", "__", "0", "TLS_RSA_WITH_AES_128_GCM_SHA256",
                       "SSL_RSA_WITH_RC4_128_MD5", "ssl_", "B9_"]
    for _ in range(20000):
        s = "".join(rng.choice(pieces) for _ in range(rng.randint(0, 14)))
        assert _read(s) == _plain(s), s


@pytest.mark.parametrize("text,suites", [
    ("TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256", [("ECDHE_RSA_", "AES_128_GCM_SHA256")]),
    ("x = 'SSL_RSA_WITH_RC4_128_MD5'", [("RSA_", "RC4_128_MD5")]),
    ("TLS_A_TLS_B_WITH_C", [("A_TLS_B_", "C")]), ("xTLS_RSA_WITH_RC4", []), ("TLS__WITH_X", []),
    ("TLS_X_TLS_Y TLS_RSA_WITH_RC4_128_MD5", [("RSA_", "RC4_128_MD5")]),
    ("TLS_A_B_C_TLS_D_WITH_E-TLS_F_WITH_G", [("A_B_C_TLS_D_", "E"), ("F_", "G")]),
    ("TLS_RSA_WITH_AES_128_GCM_SHA256a", [("RSA_", "AES_128_GCM")])])
def test_a_suite_name_is_still_read_part_by_part(text, suites):
    assert [m.groups() for m in cbom._tls_suites(text)] == suites
    assert [m.groups() for m in PLAIN.finditer(text)] == suites


@pytest.mark.parametrize("text,found", [
    ("TLS_0_" * 170_000 + "\n", 0), ("_TLS" * 250_000 + "_x", 0), ("TLS_A_" * 170_000 + "WITH_RC4", 1),
    ("TLS_" * 250_000 + "WITH_RC4_128_MD5", 1)], ids=["no-with", "underscore-prefixes", "with-at-the-end", "prefixes"])
def test_a_long_chain_is_read_in_linear_time(text, found):
    code = ("import sys, time; sys.path.insert(0, sys.argv[1]); from entrovouch import cbom; "
            "text = sys.stdin.buffer.read().decode(); t = time.perf_counter(); "
            "n = len(list(cbom._tls_suites(text))); print(time.perf_counter() - t, n)")
    p = _child([sys.executable, "-I", "-c", code, ROOT], input=text.encode())
    assert p.returncode == 0, p.stderr
    took, n = p.stdout.decode().split()
    assert int(n) == found
    assert float(took) < 2.0 * SLOW


CHAIN = "TLS_0_" * 170_000


@pytest.mark.parametrize("text", [
    "X = '" + CHAIN + " x'\n", "X = '" + CHAIN + "TLS_RSA_WITH_RC4_128_MD5 x'\n", CHAIN + "x = 1\n"],
    ids=["phrase", "phrase-with-a-suite", "name"])
def test_a_one_megabyte_chain_in_a_python_file_is_read_in_a_few_seconds(tmp_path, text):
    """A string holding a space that is assigned to a name is read whole, to know whether the name is the
    algorithm's; the components are the ones the same file gives with a chain of 1,000 parts."""
    (tmp_path / "m.py").write_text(text, encoding="utf-8")
    code = ("import sys, time; sys.path.insert(0, sys.argv[1]); from entrovouch.cbom import build_cbom; "
            "t = time.perf_counter(); r = build_cbom(sys.argv[2]); "
            "print(time.perf_counter() - t, r.verdict, len(r.components))")
    p = _child([sys.executable, "-I", "-c", code, ROOT, str(tmp_path)])
    assert p.returncode == 0, p.stderr
    took, verdict, n = p.stdout.decode().split()
    assert float(took) < 5.0 * SLOW
    shorter = tmp_path / "shorter"
    shorter.mkdir()
    (shorter / "m.py").write_text(text.replace(CHAIN, "TLS_0_" * 1000), encoding="utf-8")
    r = build_cbom(shorter)
    assert (verdict, int(n)) == (r.verdict, len(r.components))

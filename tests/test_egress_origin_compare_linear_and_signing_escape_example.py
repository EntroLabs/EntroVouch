"""A URL compared against an `origin` is reported as making no request from its line, and is read in linear time on a
long run of word characters and dots, while a fetch on the same line is reported as a request; SIGNING.md's
surrogate-pair example is what the signed bytes hold."""
import time
from pathlib import Path

import pytest

from entrovouch.no_egress_auditor import audit, canonical_body
from _speed import SLOW

SIGNING = " ".join((Path(__file__).resolve().parent.parent / "docs" / "SIGNING.md").read_text(encoding="utf-8").split())
NO_REQUEST = "URL string used only as a postMessage target origin or an origin comparison: no request from this line"


def _rows(tmp_path, name, text):
    p = tmp_path / name
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_bytes(text.encode("utf-8"))
    return [(f["line"], f["kind"], f["detail"]) if isinstance(f, dict) else (f.line, f.kind, f.detail)
            for f in audit(tmp_path).findings]


def test_a_url_compared_against_an_origin_makes_no_request(tmp_path):
    assert _rows(tmp_path, "a.js", 'if (event.origin === "https://app.example.com") { go(); }\n') == [
        (1, "external-url", NO_REQUEST)]
    assert _rows(tmp_path / "b", "b.js", 'if ("https://app.example.com" !== window.location.origin) stop();\n') == [
        (1, "external-url", NO_REQUEST)]


def test_a_fetch_beside_an_origin_compare_is_a_request(tmp_path):
    rows = _rows(tmp_path, "a.js", 'if (e.origin === "https://a.example.com") fetch("https://b.example.com/x");\n')
    assert (1, "external-url", "external URL in code or string") in rows
    assert (1, "network-call", "network call expression") in rows
    assert all(detail != NO_REQUEST for _, _, detail in rows)


def test_a_long_run_of_word_characters_and_dots_is_read_in_linear_time(tmp_path):
    (tmp_path / "f.js").write_bytes(("a." * 64_000 + "\n").encode("ascii"))
    t = time.process_time()
    audit(tmp_path)
    assert time.process_time() - t < 10 * SLOW      # quadratic in this shape it took about 20 s at this size


@pytest.mark.parametrize("unit", ["origin", "ORIGIN", "origin_"])
def test_a_long_run_of_origin_words_is_read_in_linear_time(tmp_path, unit):
    (tmp_path / "f.js").write_bytes((unit * (128_000 // len(unit)) + "\n").encode("ascii"))
    t = time.process_time()
    audit(tmp_path)
    assert time.process_time() - t < 10 * SLOW      # started at every `origin`, this shape took about 25 s at this size


def test_a_comparison_after_a_run_of_origin_words_is_still_no_request(tmp_path):
    assert _rows(tmp_path, "a.js", 'if (e.originoriginOrigin === "https://app.example.com") go();\n') == [
        (1, "external-url", NO_REQUEST)]
    # word characters after `origin` belong to the name compared (`allowedOrigins`, `originHost`)
    assert _rows(tmp_path / "b", "b.js", 'if (allowedOrigins === "https://app.example.com") go();\n') == [
        (1, "external-url", NO_REQUEST)]
    assert _rows(tmp_path / "c", "c.ts", "if (cfg.originHost == 'https://app.example.com') go();\n") == [
        (1, "external-url", NO_REQUEST)]


def test_signing_states_the_surrogate_pair_as_the_signed_bytes_hold_it():
    assert canonical_body({"a": "\U0001F600"}) == b'{"a":"\\ud83d\\ude00"}'
    assert "UTF-16 surrogate pair (U+1F600 as `\\ud83d\\ude00`)" in SIGNING

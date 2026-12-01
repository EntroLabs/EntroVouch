"""`cbom` and the items of an OpenSSL cipher list longer than the 64 characters a string is otherwise searched in: a
FIPS name and its round-3 name in two items give what they give in one short string, an empty item is skipped as
OpenSSL skips it, an item of up to 64 characters is read, and a name longer than 64 characters is not searched."""
import sys
from pathlib import Path

import pytest

_ROOT = Path(__file__).resolve().parents[1]
if (_ROOT / "entrovouch").is_dir():
    sys.path.insert(0, str(_ROOT))
from entrovouch.cbom import build_cbom  # noqa: E402

LONG = "ECDHE-RSA-AES128-GCM-SHA256:ECDHE-RSA-AES256-GCM-SHA384:DES-CBC3-SHA:RC4-SHA:AES128-SHA"
LONG_GOT = {("DES/3DES", "BROKEN"), ("RC4", "BROKEN"), ("ECDH", "VULNERABLE"), ("RSA", "VULNERABLE"),
            ("AES-128", "SAFE"), ("AES-256", "SAFE")}
PAD = ":@STRENGTH" * 6


def _report(tmp_path: Path, src: str):
    (tmp_path / "m.py").write_text(src, encoding="utf-8")
    return build_cbom(tmp_path)


def _pairs(tmp_path: Path, src: str) -> set:
    return {(c["primitive"], c["quantum"]) for c in _report(tmp_path, src).components}


def _ctx(ciphers: str) -> str:
    return f"import ssl\nctx = ssl.create_default_context()\nctx.set_ciphers({ciphers!r})\n"


@pytest.mark.parametrize("pair, fips, round3", [
    ("MLDSA65:DILITHIUM3", "ML-DSA (FIPS 204)", "CRYSTALS-Dilithium (round-3 name, not FIPS 204 ML-DSA)"),
    ("X25519MLKEM768:X25519Kyber768Draft00", "ML-KEM (FIPS 203)", "CRYSTALS-Kyber (round-3 name, not FIPS 203 ML-KEM)"),
    ("SLHDSA128S:SPHINCS128S", "SLH-DSA (FIPS 205)", "SPHINCS+ (round-3 name, not FIPS 205 SLH-DSA)"),
])
def test_a_fips_name_and_its_round3_name_in_a_long_list_give_what_a_short_list_gives(tmp_path, pair, fips, round3):
    short = _report(tmp_path, f"G = {pair!r}\n")
    padded = _report(tmp_path, f"G = {pair + PAD!r}\n")
    assert len(pair + PAD) > 64
    got = {(c["primitive"], c["quantum"]) for c in padded.components}
    assert got == {(c["primitive"], c["quantum"]) for c in short.components}
    assert padded.verdict == short.verdict
    assert (fips, "SAFE") in got and not any(p == round3 for p, _ in got)
    # the round-3 name alone in a long list is reported
    alone = _pairs(tmp_path, f"G = {pair.split(':')[1] + PAD!r}\n")
    assert (round3, "REVIEW") in alone


@pytest.mark.parametrize("value", [
    LONG + ":",                      # a `:` at the end
    ":" + LONG,                      # a `:` at the start
    LONG.replace(":RC4-SHA", "::RC4-SHA"),    # two `:` together
])
def test_an_empty_item_of_a_long_list_is_skipped_as_openssl_skips_it(tmp_path, value):
    assert len(value) > 64
    assert _pairs(tmp_path, _ctx(value)) == LONG_GOT


def test_a_long_list_written_over_lines_with_a_colon_at_its_end_is_read(tmp_path):
    src = ("import ssl\nctx = ssl.create_default_context()\nctx.set_ciphers(\n"
           "    'ECDHE-RSA-AES128-GCM-SHA256:ECDHE-RSA-AES256-GCM-SHA384:'\n"
           "    'DES-CBC3-SHA:RC4-SHA:AES128-SHA:'\n)\n")
    assert _pairs(tmp_path, src) == LONG_GOT


def test_a_long_string_of_empty_items_only_is_not_searched(tmp_path):
    assert _pairs(tmp_path, "x = '" + ":" * 80 + "'\n") == set()
    assert _pairs(tmp_path, "x = 'sha512::" + "ab" * 64 + "'\n") == set()


def test_an_fstring_long_list_beside_an_interpolation_is_not_read_unless_an_item_is_excluded(tmp_path):
    # the text of an f-string that begins or ends at an interpolation is not read as a long list
    pre = "import ssl\nbase = 'HIGH'\nctx = ssl.create_default_context()\n"
    assert _pairs(tmp_path, pre + "ctx.set_ciphers(f'{base}:" + LONG + "')\n") == set()
    assert _pairs(tmp_path, pre + "ctx.set_ciphers(f'" + LONG + ":{base}')\n") == set()
    # a short one is read, and so is a long one with an excluded item
    assert _pairs(tmp_path, pre + "ctx.set_ciphers(f'{base}:DES-CBC3-SHA:RC4-SHA')\n") == {("DES/3DES", "BROKEN"),
                                                                                        ("RC4", "BROKEN")}
    assert _pairs(tmp_path, pre + "ctx.set_ciphers(f'{base}:" + LONG + ":!aNULL')\n") == LONG_GOT


def test_an_item_of_41_to_64_characters_is_read(tmp_path):
    item = "TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256"
    assert 40 < len(item) <= 64
    value = item + ":DES-CBC3-SHA:RC4-SHA:@STRENGTH"
    assert len(value) > 64
    got = _pairs(tmp_path, _ctx(value))
    assert {("ChaCha20", "SAFE"), ("ECDSA/EC", "VULNERABLE"), ("DES/3DES", "BROKEN"), ("RC4", "BROKEN")} <= got


def test_a_name_longer_than_64_characters_is_not_searched_and_a_shorter_one_is(tmp_path):
    short = "ed25519_" + "x" * 56
    long = "ed25519_" + "x" * 57
    assert len(short) == 64 and len(long) == 65
    for form in ("{} = f()\n", "y = obj.{}(1)\n", "def {}(): pass\n"):
        assert _pairs(tmp_path, form.format(short)) == {("Ed25519", "VULNERABLE")}
        assert _pairs(tmp_path, form.format(long)) == set()

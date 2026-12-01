"""`cbom` does what docs/TOOLS.md's status table and the list below it say: ECB is the one cipher mode reported; a
round-3 name is dropped where the same string names its FIPS algorithm, wherever the items stand; a JWS header is not
read as a bytes literal, as a phrase, past the length rule or as the text of a message, and is read elsewhere."""
import sys
from pathlib import Path

import pytest

_ROOT = Path(__file__).resolve().parents[1]
if (_ROOT / "entrovouch").is_dir():
    sys.path.insert(0, str(_ROOT))
from entrovouch.cbom import CBOM, build_cbom  # noqa: E402

PAD = ":@STRENGTH" * 6
JWS = ("JWS alg=none (UNSIGNED)", "BROKEN")
H = '{"alg": "none", "typ": "JWT"}'
KYBER = "CRYSTALS-Kyber (round-3 name, not FIPS 203 ML-KEM)"
DILITHIUM = "CRYSTALS-Dilithium (round-3 name, not FIPS 204 ML-DSA)"


def _report(tmp_path: Path, src: str):
    (tmp_path / "m.py").write_text(src, encoding="utf-8")
    return build_cbom(tmp_path)


def _pairs(tmp_path: Path, src: str) -> set:
    return {(c["primitive"], c["quantum"]) for c in _report(tmp_path, src).components}


def test_ecb_is_the_one_cipher_mode_reported_and_the_scope_statement_says_so(tmp_path):
    lib = "from Crypto.Cipher import AES\n"
    assert ("ECB mode", "REVIEW") in _pairs(tmp_path, lib + "c = AES.new(k, AES.MODE_ECB)\n")
    for mode in ("MODE_CBC", "MODE_CTR", "MODE_GCM"):
        rep = _report(tmp_path, lib + f"c = AES.new(k, AES.{mode})\n")
        assert {(c["primitive"], c["quantum"]) for c in rep.components} == {("AES", "SAFE")}, mode
        assert rep.verdict == "NOTHING-VULNERABLE-FOUND"
    scope = CBOM().scope_statement
    assert "chosen at the call, ECB mode, a switch)" in scope and "a mode," not in scope


@pytest.mark.parametrize("items, want, dropped", [
    ("DILITHIUM3:MLDSA65", {("ML-DSA (FIPS 204)", "SAFE")}, DILITHIUM),             # the round-3 item first
    ("X25519:X25519MLKEM768:X25519Kyber768Draft00",                                  # another algorithm's item first
     {("ML-KEM (FIPS 203)", "SAFE"), ("X25519/Curve25519", "VULNERABLE")}, KYBER),
    ("MLDSA65:MLKEM768:Kyber768", {("ML-DSA (FIPS 204)", "SAFE"), ("ML-KEM (FIPS 203)", "SAFE")}, KYBER),
])
def test_a_round3_name_is_dropped_beside_its_fips_name_wherever_the_items_stand(tmp_path, items, want, dropped):
    for value in (items, items + PAD):
        got = _pairs(tmp_path, f"G = {value!r}\n")
        assert want <= got, value
        assert not any(p == dropped for p, _ in got), value


@pytest.mark.parametrize("items, kept", [("MLDSA65:Kyber768", KYBER), ("MLKEM768:DILITHIUM3", DILITHIUM)])
def test_a_round3_name_beside_another_fips_algorithm_is_still_reported(tmp_path, items, kept):
    for value in (items, items + PAD):
        assert (kept, "REVIEW") in _pairs(tmp_path, f"G = {value!r}\n"), value


@pytest.mark.parametrize("src, read", [
    (f"H = {H!r}\n", True),
    (f"H = b{H!r}\n", False),                                          # a bytes literal is not searched
    ("H = " + repr('{"alg": "none", "use": "sig"}') + "\n", False),     # a phrase: `use` is a function word
    ("H = " + repr('{"alg": "none", "kid": "sig"}') + "\n", True),
    ("H = " + repr('{"alg": "none", "typ": "JWT", "k": "ab"}') + "\n", True),    # 40 characters with spaces
    ("H = " + repr('{"alg": "none", "typ": "JWT", "k": "abc"}') + "\n", False),  # 41 with a space inside
    ("H = " + repr(' {"alg":"none","typ":"JWT","kid":"abcdefgh"}') + "\n", True),  # 45, its only space at an end
    ("H = " + repr(' {"alg": "none", "typ": "JWT", "k": "ab"}') + "\n", False),     # 41, a space inside too
    (f"raise ValueError({H!r})\n", False),
    (f"class E(Exception):\n    pass\n\n\nraise E({H!r})\n", True),     # a class name not ending in Error
    (f"import sys\nsys.stderr.write({H!r})\n", True),
    (f"import logging\nlogging.info(msg={H!r})\n", True),              # a message only by position
    (f"REJECTED_HEADERS = [{H!r}]\n", False),
    (f"HEADERS = [{H!r}]\n", True),
])
def test_a_jws_none_header_is_read_where_the_status_table_says(tmp_path, src, read):
    assert (JWS in _pairs(tmp_path, src)) is read


def test_a_bytes_literal_gives_no_component_and_the_same_text_as_str_does(tmp_path):
    lib = "from cryptography.hazmat.primitives import hashes\n"
    assert ("RSA", "VULNERABLE") not in _pairs(tmp_path, lib + "X = b'RSA'\n")
    assert ("RSA", "VULNERABLE") in _pairs(tmp_path, lib + "X = 'RSA'\n")
    assert _pairs(tmp_path, "import hmac\nhmac.new(k, m, b'md5')\n") == {("HMAC", "SAFE")}
    assert ("MD5", "REVIEW") in _pairs(tmp_path, "import hmac\nhmac.new(k, m, 'md5')\n")

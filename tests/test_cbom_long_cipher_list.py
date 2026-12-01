"""`cbom` and an OpenSSL cipher list longer than the 64 characters a string is otherwise searched in: written with `:`
and no white space, each item is read as a short list is read; what is not such a list keeps the length rule; time
in proportion to the list."""
import sys
import time
from pathlib import Path

import pytest

_ROOT = Path(__file__).resolve().parents[1]
if (_ROOT / "entrovouch").is_dir():
    sys.path.insert(0, str(_ROOT))
from entrovouch.cbom import build_cbom  # noqa: E402
from _speed import SLOW

LONG = "ECDHE-RSA-AES128-GCM-SHA256:ECDHE-RSA-AES256-GCM-SHA384:DES-CBC3-SHA:RC4-SHA:AES128-SHA"


def _pairs(tmp_path: Path, src: str) -> set:
    (tmp_path / "m.py").write_text(src, encoding="utf-8")
    return {(c["primitive"], c["quantum"]) for c in build_cbom(tmp_path).components}


def _ctx(ciphers: str) -> str:
    return f"import ssl\nctx = ssl.create_default_context()\nctx.set_ciphers('{ciphers}')\n"


def test_a_cipher_list_longer_than_64_characters_is_read_item_by_item(tmp_path):
    assert len(LONG) > 64
    assert _pairs(tmp_path, _ctx(LONG)) == {("DES/3DES", "BROKEN"), ("RC4", "BROKEN"), ("ECDH", "VULNERABLE"),
                                            ("RSA", "VULNERABLE"), ("AES-128", "SAFE"), ("AES-256", "SAFE")}


def test_a_long_list_gives_what_the_same_names_give_in_a_short_one(tmp_path):
    short = _pairs(tmp_path, _ctx("ECDHE-RSA-AES128-GCM-SHA256:DES-CBC3-SHA:RC4-SHA"))
    padded = "ECDHE-RSA-AES128-GCM-SHA256:DES-CBC3-SHA:RC4-SHA" + ":@STRENGTH" * 3
    assert len(padded) > 64
    assert _pairs(tmp_path, _ctx(padded)) == short


def test_an_excluded_item_of_a_long_list_is_not_read_and_the_others_are(tmp_path):
    src = _ctx("ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256:DES-CBC3-SHA:!aNULL:!MD5:!RC4")
    got = _pairs(tmp_path, src)
    assert ("DES/3DES", "BROKEN") in got and ("ECDSA/EC", "VULNERABLE") in got
    assert not any(p in ("RC4", "MD5") for p, _ in got)


@pytest.mark.parametrize("item", ["MD5", "SHA1"])
def test_an_md5_or_sha1_item_of_a_long_list_names_a_mac_and_is_not_a_hash(tmp_path, item):
    # in a short list (`'HIGH:MD5'`) the item is not read as the hash either
    got = _pairs(tmp_path, _ctx(LONG + ":" + item))
    assert not any(p in ("MD5", "SHA-1") for p, _ in got)
    assert ("RC4", "BROKEN") in got


def test_one_component_per_primitive_however_many_items_name_it(tmp_path):
    (tmp_path / "m.py").write_text(_ctx(":".join(["DES-CBC3-SHA", "EDH-RSA-DES-CBC3-SHA", "RC4-SHA"] * 10)),
                                   encoding="utf-8")
    comps = build_cbom(tmp_path).components
    assert len(comps) == len({(c["primitive"], c["quantum"]) for c in comps})


@pytest.mark.parametrize("value", [
    "sha512:" + "ab" * 64,                                       # a digest: no item holds an upper-case letter
    "ECDHE-RSA-AES128-GCM-SHA256 DES-CBC3-SHA RC4-SHA AES128-SHA AES256-SHA:!aNULL",   # white space between items
    "RC4-SHA:DES-CBC3-SHA:" + "A" * 65,                          # an item longer than 64 characters
    "RC4-SHA:DES-CBC3-SHA:AES128-SHA:AES256-SHA:CAMELLIA128-SHA:aes128-sha",   # an item with no upper-case letter
    "RC4-SHA:DES-CBC3-SHA:AES128-SHA:AES256-SHA:CAMELLIA128-SHA:IDEA-CBC/SHA",  # a character outside the items' set
    "RC4-SHA:DES-CBC3-SHA:AES128-SHA:AES256-SHA:CAMELLIA128-SHA::seed-sha",    # an empty item and no upper case
])
def test_a_long_string_that_is_not_such_a_list_is_not_searched(tmp_path, value):
    assert len(value) > 64
    assert _pairs(tmp_path, f"x = '{value}'\n") == set()


def test_a_long_cipher_list_takes_time_in_proportion_to_its_length(tmp_path):
    items = ["ECDHE-RSA-AES128-GCM-SHA256", "DES-CBC3-SHA", "RC4-SHA", "!aNULL", "kRSA+AESGCM", "TLSv1.2"]
    (tmp_path / "m.py").write_text(_ctx(":".join(items * 18000)), encoding="utf-8")    # about 1 MB
    t0 = time.process_time()
    comps = build_cbom(tmp_path).components
    assert time.process_time() - t0 < 8 * SLOW      # about 0.8 s
    assert {(c["primitive"], c["quantum"]) for c in comps} >= {("DES/3DES", "BROKEN"), ("RC4", "BROKEN")}

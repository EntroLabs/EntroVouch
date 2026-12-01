"""key_provenance reads a long run inside a value or a name in time in proportion to its length.

A message placeholder (`%05d`) is looked for in every configuration value: a run of zeros after `%` is taken by the
flags once, as printf reads a leading `0`, so it is not split between the flags and the width at every point. A name
that ends in `_key` and says what is keyed (`meta_schema_key`) is looked for in the run of letters, digits and `_`
that ends the name, which is where any match lies, so a long name is not searched again from each of its words.
Each gives what the plain pattern gives, checked here on every short string over the characters that matter and on
random ones, and a file holding such a run of a megabyte is read in a few seconds with the findings it had."""
from __future__ import annotations

import itertools
import json
import random
import re
import subprocess
import sys
from pathlib import Path

import pytest

import entrovouch
from entrovouch import key_provenance as kp
from entrovouch.key_provenance import scan_key_provenance
from _speed import SLOW

ROOT = str(Path(entrovouch.__file__).resolve().parent.parent)
VALUE = "q8Zr4Lp2Wx9Tn6Kd3Hs7"

# the plain forms, which give the same answers and are quadratic in a run
PLAIN_PLACEHOLDER = re.compile(r"%(?:\d+\$)?[-#+ 0]*\d*[sdif]\b|\{\d+(?:,[^{}]*)?\}")
PLAIN_KEYED_THING = kp._KEYED_THING


def _child(argv, input=None):
    """Run `argv` with a time limit: the plain forms take minutes or hours on these inputs, and the limit, not the
    time assertion, is what stops them."""
    try:
        return subprocess.run(argv, input=input, capture_output=True, timeout=30)
    except subprocess.TimeoutExpired:
        pytest.fail("not done in 30 seconds")


def _timed(call, text):
    code = ("import sys, time; sys.path.insert(0, sys.argv[1]); from entrovouch import key_provenance as kp; "
            "text = sys.stdin.buffer.read().decode(); t = time.perf_counter(); "
            f"r = ({call})(text); print(time.perf_counter() - t, bool(r))")
    p = _child([sys.executable, "-I", "-c", code, ROOT], input=text.encode())
    assert p.returncode == 0, p.stderr
    took, answer = p.stdout.decode().split()
    return float(took), answer == "True"


# ---- the message placeholder

PLACEHOLDER_ALPHABET = ["%", "0", "1", "9", "$", "-", "#", " ", "s", "d", "x", "{", "}", ",", "٠", "٣"]


def test_the_placeholder_gives_what_the_plain_pattern_gives_on_every_short_string():
    n = 0
    for k in range(5):
        for t in itertools.product(PLACEHOLDER_ALPHABET, repeat=k):
            s = "".join(t)
            n += 1
            assert (kp._FORMAT_PLACEHOLDER.search(s) is None) == (PLAIN_PLACEHOLDER.search(s) is None), ascii(s)
    assert n == 69905


def test_the_placeholder_gives_what_the_plain_pattern_gives_on_random_strings():
    rng = random.Random(7)
    pieces = ["%", "%%", "0", "000", "1", "12", "9", "$", "1$", "-", "+", "#", " ", "s", "d", "i", "f", "x", "_", "{",
              "}", "{0}", "{1,", ",", "\n", "\t", "é", "٣", "٠", " ", "Fehler ", "%05d", "."]
    for _ in range(20000):
        s = "".join(rng.choice(pieces) for _ in range(rng.randint(0, 14)))
        a, b = kp._FORMAT_PLACEHOLDER.search(s), PLAIN_PLACEHOLDER.search(s)
        assert (a is None) == (b is None) and (a is None or a.start() == b.start()), ascii(s)


@pytest.mark.parametrize("text,placeholder", [
    ("%s", True), ("%05d", True), ("%0d", True), ("%00s", True), ("%-08.3f", False), ("%1$05d", True), ("%10s", True),
    ("%010s", True), ("% 0-#+s", True), ("%٣s", True), ("%0٣d", True), ("{0} files", True), ("{1,x}", True),
    ("%0", False), ("%0x", False), ("100%", False), ("50% off", False), ("%" + "0" * 100 + "s", True),
    ("%" + "0" * 100 + "1s", True), ("%" + "0" * 100, False)])
def test_a_placeholder_is_still_read_and_a_run_of_zeros_is_not_one(text, placeholder):
    assert (kp._FORMAT_PLACEHOLDER.search(text) is not None) is placeholder
    assert (PLAIN_PLACEHOLDER.search(text) is not None) is placeholder


@pytest.mark.parametrize("text,answer", [
    ("Fehler %" + "0" * 1_000_000 + "x", False), ("Fehler %" + "0" * 1_000_000 + "s", True),
    ("Fehler %" + "٠" * 500_000 + "x", False), ("Fehler " + "%0" * 500_000 + "x", False)],
    ids=["zeros", "zeros-then-s", "arabic-indic-zeros", "many-percent-zero"])
def test_the_placeholder_reads_a_long_run_of_zeros_in_linear_time(text, answer):
    took, found = _timed("kp._FORMAT_PLACEHOLDER.search", text)
    assert found is answer
    assert took < 2.0 * SLOW


# ---- a name that says what is keyed

KEYED_PIECES = ["_", "key", "KEY", "Key", "config", "CONFIG", "meta", "x", "1", "!", "-", ".", "\n", "\r", " ",
                "K", "ſ", "é", "٣"]


def test_a_keyed_name_gives_what_the_plain_search_gives_on_every_short_name():
    n = 0
    for k in range(5):
        for t in itertools.product(KEYED_PIECES, repeat=k):
            s = "".join(t)
            n += 1
            assert kp._names_a_keyed_thing(s) == (PLAIN_KEYED_THING.search(s) is not None), ascii(s)
    assert n == 137561


def test_a_keyed_name_gives_what_the_plain_search_gives_on_random_names():
    rng = random.Random(9)
    chars = list("_keyKEYconfigmtarxz019!-. $") + ["\n", "\r", "\r\n", "K", "ſ", "İ", "ı",
                                                  "é", "٣", "Ω", "ß", " ", " "]
    parts = ["_config", "_meta", "_key", "_KEY", "_secret", "_x", "_Key", "config", "KEY", "_sort", "flag"]
    for _ in range(20000):
        if rng.random() < 0.5:
            s = "".join(rng.choice(chars) for _ in range(rng.randint(0, 16)))
        else:
            s = "".join(rng.choice(parts + chars) for _ in range(rng.randint(0, 10)))
        if rng.random() < 0.4:
            s += rng.choice(["_key", "_KEY", "_key\n", "_key\r\n", "_key\r", "\n", "_Key", "_key\n\n"])
        assert kp._names_a_keyed_thing(s) == (PLAIN_KEYED_THING.search(s) is not None), ascii(s)


@pytest.mark.parametrize("name,answer", [
    ("config_key", True), ("CONFIGFILE_KEY", True), ("meta_schema_key", True), ("x_sort_order_key", True),
    ("config_key\n", True), ("metaKey", False), ("config_key\r", False), ("config_key\n\n", False),
    ("config!_key", False), ("x!config_key", False), ("x!_config_key", True), ("aes_key", False), ("api_key", False),
    ("config1_key", True), ("config_Key", True), ("Konfig_key", False), ("_key", False), ("config", False), ("", False)])
def test_a_keyed_name_is_still_read_and_others_are_not(name, answer):
    assert kp._names_a_keyed_thing(name) is answer
    assert (PLAIN_KEYED_THING.search(name) is not None) is answer


@pytest.mark.parametrize("name,answer", [
    ("x" + "_config" * 150_000 + "_secret", False), ("x" + "_config" * 150_000 + "!_key", False),
    ("x" + "_config" * 150_000 + "_key", True), ("x" + "_CONFIG" * 150_000 + "_SECRET", False)],
    ids=["secret-ending", "other-character-before-key", "key-ending", "capitals"])
def test_a_long_keyed_name_is_read_in_linear_time(name, answer):
    took, found = _timed("kp._names_a_keyed_thing", name)
    assert found is answer
    assert took < 2.0 * SLOW


# ---- a name in the form the key-word rules read

PLAIN_NAME_CHARS = re.compile(r"[A-Za-z0-9_.-]*[A-Za-z][A-Za-z0-9_.-]*")
NAME_PIECES = ["a", "Z", "0", "_", ".", "-", "!", " ", "\n", "é", "K"]


def test_a_name_is_respelled_as_the_plain_pattern_reads_it():
    n = 0
    for k in range(6):
        for t in itertools.product(NAME_PIECES, repeat=k):
            s = "".join(t)
            n += 1
            assert (kp._NAME_CHARS.fullmatch(s) is None) == (PLAIN_NAME_CHARS.fullmatch(s) is None), ascii(s)
    assert n == 177156
    assert [kp._words(s) for s in ("apiKey", "client-secret", "spring.datasource.password", "APIKey", "SECRETKEY",
                                   "1.2", "x!_key")] == ["api_key", "client_secret", "spring_datasource_password",
                                                         "api_key", "secretkey", "1.2", "x!_key"]


@pytest.mark.parametrize("name,answer", [("a" * 1_000_000 + "!", False), ("1" * 1_000_000 + "a!", False),
                                         ("a_" * 500_000 + " ", False), ("1" * 1_000_000 + "a", True)],
                         ids=["letters-then-other", "digits-then-letter-then-other", "words-then-space", "digits-then-letter"])
def test_a_long_name_is_respelled_in_linear_time(name, answer):
    took, found = _timed("kp._NAME_CHARS.fullmatch", name)
    assert found is answer
    assert took < 2.0 * SLOW


# ---- where a JSON member and a JSON string are written

JSON_PIECES = ['"', "\\", "a", ":", " ", "\n"]


@pytest.mark.parametrize("name", ["_JSON_KEY", "_JSON_STRING"])
def test_json_places_are_the_ones_the_plain_search_finds_on_every_short_text(name):
    rx = getattr(kp, name)
    n = 0
    for k in range(8):
        for t in itertools.product(JSON_PIECES, repeat=k):
            s = "".join(t)
            n += 1
            assert [(m.span(), m.groups()) for m in kp._quoted(rx, s)] == \
                [(m.span(), m.groups()) for m in rx.finditer(s)], ascii(s)
    assert n == 335923


@pytest.mark.parametrize("name", ["_JSON_KEY", "_JSON_STRING"])
def test_json_places_are_the_ones_the_plain_search_finds_on_random_texts(name):
    rx = getattr(kp, name)
    rng = random.Random(13)
    pieces = JSON_PIECES + ['\\"', "\\\\", '": "', '"k"', "\r", "\t", "é", "\\u0041", '\\"x\\":', "{", "}", ","]
    for _ in range(20000):
        s = "".join(rng.choice(pieces) for _ in range(rng.randint(0, 24)))
        assert [(m.span(), m.groups()) for m in kp._quoted(rx, s)] == \
            [(m.span(), m.groups()) for m in rx.finditer(s)], ascii(s)


@pytest.mark.parametrize("call,text", [
    ("lambda s: list(kp._quoted(kp._JSON_KEY, s))", '"' + '\\"' * 500_000 + "!"),
    ("lambda s: list(kp._quoted(kp._JSON_STRING, s))", '"' + '\\"' * 500_000 + "\n"),
    ("kp._json_places", '{"p": "' + '{\\"k\\": \\"v\\"}, ' * 60_000 + '"}')],
    ids=["member-escaped-quotes", "string-escaped-quotes", "escaped-json"])
def test_a_json_string_full_of_escaped_quotes_is_read_in_linear_time(call, text):
    took, _ = _timed(call, text)
    assert took < 2.0 * SLOW


# ---- whole files

def _files(n):
    zeros = "0" * n
    words = (n // 7) + 1
    yield ".env", "A=1\nPASSWORD=Fehler %" + zeros + "x\n", ("REVIEW", 1)
    yield "a.properties", "a=1\npassword=Fehler %" + zeros + "x\n", ("REVIEW", 1)
    yield "a.yaml", "a: 1\npassword: Fehler %" + zeros + "x\n", ("REVIEW", 1)
    yield ".env", "A=1\nX" + "_CONFIG" * words + "_SECRET=" + VALUE + "\n", ("REVIEW", 1)
    yield "a.json", '{"a": 1, "x' + "_config" * words + '!_key": "' + VALUE + '"}\n', ("REVIEW", 1)
    yield "m.py", 'd = {"x' + "_config" * words + '!_key": "' + VALUE + '"}\n', ("REVIEW", 1)
    inner = json.dumps({f"key{i}": f"value {i}" for i in range(n // 25)})
    yield "a.json", json.dumps({"password": VALUE, "payload": inner}) + "\n", ("REVIEW", 1)


@pytest.mark.parametrize("name,text,want", list(_files(1_000_000)),
                         ids=[f"{k}-{name}" for k, (name, _, _) in enumerate(_files(1))])
def test_a_one_megabyte_run_in_a_value_or_a_name_is_read_in_a_few_seconds(tmp_path, name, text, want):
    (tmp_path / name).write_text(text, encoding="utf-8", newline="")
    code = ("import sys, time; sys.path.insert(0, sys.argv[1]); "
            "from entrovouch.key_provenance import scan_key_provenance; t = time.perf_counter(); "
            "r = scan_key_provenance(sys.argv[2]); print(time.perf_counter() - t, r.verdict, len(r.findings))")
    p = _child([sys.executable, "-I", "-c", code, ROOT, str(tmp_path)])
    assert p.returncode == 0, p.stderr
    took, verdict, found = p.stdout.decode().split()
    assert float(took) < 5.0 * SLOW
    assert (verdict, int(found)) == want


@pytest.mark.parametrize("name,text,found", [
    (".env", "PASSWORD=Fehler beim Lesen: %s\n", False), (".env", "PASSWORD=Fehler %05d beim Lesen\n", False),
    (".env", "PASSWORD=Fehler %٣d beim Lesen\n", False), ("a.properties", "password=Fehler {0} beim Lesen\n", False),
    (".env", "PASSWORD=Fehler %0000x\n", True), (".env", "PASSWORD=" + VALUE + "\n", True),
    (".env", "CONFIG_KEY=" + VALUE + "\n", False), (".env", "AES_KEY=" + VALUE + "\n", True),
    ("a.json", '{"meta_schema_key": "' + VALUE + '"}\n', False), ("a.json", '{"x_config!_key": "' + VALUE + '"}\n', True),
    ("m.py", 'meta_schema_key = "' + VALUE + '"\n', False), ("m.py", 'd = {"x_config!_key": "' + VALUE + '"}\n', True),
    ("a.yaml", "config_key: mysql\n", False)])
def test_messages_and_keyed_names_are_read_as_before(tmp_path, name, text, found):
    (tmp_path / name).write_text(text, encoding="utf-8", newline="")
    rep = scan_key_provenance(tmp_path)
    assert [(f["kind"], f["line"]) for f in rep.findings] == ([("literal-key", 1)] if found else [])

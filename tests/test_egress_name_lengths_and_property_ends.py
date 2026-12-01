"""A script that binds names of many lengths to created elements is read in time in proportion to its length, with
the reading the one pattern of all its names gives; the IGNORECASE key of a character is kept for a bounded number of
characters; a pipeline key that carries a long run of anchor and tag characters is read in time in proportion to the
line; and an anchor or a tag after a key's colon ends at white space, so a `#` straight after it is part of it."""
import random
import re
import subprocess
import sys
from pathlib import Path

import pytest

import entrovouch.no_egress_auditor as nea
from entrovouch.no_egress_auditor import audit
from _speed import SLOW

SRC = "declared-remote-source"
URL = "external-url"
EVIL = "https://evil.example.com/x"
ROOT = str(Path(nea.__file__).resolve().parent.parent)


def _kinds(tmp_path, files):
    for name, text in files.items():
        p = tmp_path / name
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(text.encode("utf-8"))
    return sorted({(f["line"] if isinstance(f, dict) else f.line, f["kind"] if isinstance(f, dict) else f.kind)
                   for f in audit(tmp_path).findings})


# --- names of many lengths: the reading the one pattern of the names gives -------------------------------------------

SETS = r"""\s*\.\s*(?:src\s*=(?!=)|setAttribute\s*\(\s*['"`]src['"`]\s*,)"""
CREATION = r"""(?:createElement\s*\(\s*['"`]\w+['"`]\s*\)|new\s+Image(?:\s*\(\s*\))?)(?:\s*\)+)?""" + SETS


def _one_pattern_created(names):
    if not names:
        return re.compile(CREATION, re.IGNORECASE)
    on_name = r"(?<![\w$.])(?:" + "|".join(re.escape(n) for n in sorted(names)) + r")" + SETS
    return re.compile(on_name + "|" + CREATION, re.IGNORECASE)


def _span(m):
    return None if m is None else (m.span(), m.groups())


def _same_as_one_pattern(names, lines):
    src = "\n".join(f"var {n} = new Image();" for n in names)
    # the names the file binds, as the module reads them (`var $ss` binds `ss`: a name starts at a word boundary)
    bound = {m.group(1) for m in re.finditer(r"\b([\w$]+) = new Image\(\);", src)}
    made, one = nea._created_element_src_re(src), _one_pattern_created(bound)
    found = 0
    for line in lines:
        want = [_span(m) for m in one.finditer(line)]
        assert [_span(m) for m in made.finditer(line)] == want, (names, line)
        assert _span(made.search(line)) == _span(one.search(line)), (names, line)
        found += len(want)
    return found


# letters of one IGNORECASE class (the Greek iota, its capital, the prosgegrammeni; the Kelvin sign and `k`; the long s
# and `s`), so that names which end the same way, and names that end with another of the same class, share a branch
LETTERS = ["a", "A", "k", "K", "\u212a", "s", "S", "\u017f", "\u03b9", "\u0399", "\u1fbe", "1", "$", "_"]
# characters that are not name characters, among them the combining ypogegrammeni, which a Greek iota matches
OTHER = ["\u0345", "(", ")", "=", " ", ".", "x.", "'", "\xa0"]
WORDS = [".src = u", ".src=", ". src =", ".SRC = ", ".src==", ".setAttribute('src', ", "new Image().src = u", ";"]


def test_names_that_end_the_same_way_are_found_where_the_one_pattern_finds_them():
    rng = random.Random("2026112890-lengths")
    found = 0
    for _ in range(300):
        stem = "".join(rng.choice(LETTERS) for _ in range(rng.randint(1, 4)))
        # names that are endings of one another (`a`, `ka`, `ska`), names of one letter repeated, and others
        names = {stem[-k:] for k in range(1, len(stem) + 1)} | {rng.choice(LETTERS) * rng.randint(1, 6)
                                                                for _ in range(rng.randint(0, 4))}
        names = {n for n in names if re.fullmatch(r"[\w$]+", n)}
        if not names:
            continue
        lines = []
        for _ in range(20):
            parts = []
            for _ in range(rng.randint(1, 8)):
                r = rng.random()
                if r < 0.4:
                    n = rng.choice(sorted(names))
                    parts.append("".join(rng.choice([c, c.upper()[:1], c.lower()[:1]]) for c in n))
                elif r < 0.7:
                    parts.append(rng.choice(WORDS))
                else:
                    parts.append(rng.choice(OTHER + LETTERS) * rng.randint(1, 3))
            lines.append("".join(parts))
        found += _same_as_one_pattern(sorted(names), lines)
    assert found > 1000


def test_several_names_that_end_where_one_src_starts_give_one_match():
    # `(` then three ypogegrammeni: the names of one, two and three Greek iotas each end where `.src =` starts, at
    # three places of one run; the one pattern gives one match, at the first, and the reading gives the same
    names = ["\u03b9", "\u03b9" * 2, "\u03b9" * 3]
    lines = ["(" + "\u0345" * k + ".src = u" for k in range(1, 6)]
    lines += ["x=(\u0345\u0345\u0345.src = u;(\u0345\u0345.src=v", "\u0345\u0345\u0345.src = u", "\u03b9\u0345\u03b9.src = u"]
    lines += ["((\u0345\u0345\u0345.src = u)\u0345\u0345.src = new Image().src = u"]
    assert _same_as_one_pattern(names, lines) == 12


@pytest.mark.parametrize("files,expected", [
    # a name of each length from 1 to 40: a `.src =` on a run as long as the longest name, and on a name after a run
    # of `(`, sets an element's address; on a name the file does not bind, the address is only an address
    ({"a.js": "".join(f"var {'a' * j} = new Image();\n" for j in range(1, 41))
      + "x = " + "a" * 40 + ".src = '" + EVIL + "';\n" + "x = " + "(" * 40 + "a.src = '" + EVIL + "';\n"
      + "x = " + "(" * 40 + "b.src = '" + EVIL + "';\n"},
     [(41, URL), (41, "unresolved-call"), (42, URL), (42, "unresolved-call"), (43, URL)]),
])
def test_names_of_many_lengths_are_read_as_the_one_pattern_reads_them(tmp_path, files, expected):
    assert _kinds(tmp_path, files) == expected


LENGTHS_CHILD = r'''
import sys, time
sys.path.insert(0, sys.argv[1])
import entrovouch.no_egress_auditor as m
run = sys.argv[2]
k = 1448
names = "".join(f"var {'a' * j} = new Image();\n" for j in range(1, k + 1))
line = "x = " + run * k + ".src = 'https://evil.example.com/x';"
lines = [line] * 700
made = m._created_element_src_re(names)
t = time.perf_counter()
found = sum(1 for ln in lines for _ in made.finditer(ln))
print(found, time.perf_counter() - t)
'''


@pytest.mark.parametrize("run,found", [("(", 0), ("=", 0), ("a", 700)])
def test_names_of_every_length_to_1448_are_read_in_a_few_seconds(run, found):
    # 1,448 names `a` to `aaa...a`, then 700 lines whose run before `.src =` is 1,448 characters long (about 2 MB): a
    # run's characters are each read once, not once for each length of a name that fits the run
    try:
        r = subprocess.run([sys.executable, "-c", LENGTHS_CHILD, ROOT, run], capture_output=True, text=True, timeout=90)
    except subprocess.TimeoutExpired:
        pytest.fail("1,448 names of every length did not finish in 90 s")
    assert r.returncode == 0, r.stderr
    got, seconds = r.stdout.split()
    assert int(got) == found and float(seconds) < 3 * SLOW, r.stdout


# --- the IGNORECASE key of a character is kept for a bounded number of characters --------------------------------------

def test_the_key_cache_holds_a_bounded_number_of_characters():
    assert not hasattr(nea, "_IGNORECASE_CHAR_KEYS")
    limit = nea._ignorecase_char_key.cache_info().maxsize
    assert limit == 4096
    # a file whose lines each end with another character, before `.src =`, keys each of them
    lines = ["x" + chr(c) + ".src = u" for c in range(0x4E00, 0x4E00 + 3 * limit)]
    made = nea._created_element_src_re("var a = new Image();\n" + "\n".join(lines))
    assert not any(made.search(ln) for ln in lines)
    assert made.search("a.src = u") and made.search("A.src = u") and not made.search("b.src = u")
    assert nea._ignorecase_char_key.cache_info().currsize <= limit
    # the key itself: a character with no case is its own key, a cased one is NUL + the uppercase of its lowercase
    assert nea._ignorecase_key("\u212aa1") == ("\0K", "\0A", "1")
    assert nea._ignorecase_key("\u0130") == nea._ignorecase_key("i") == nea._ignorecase_key("\u0131")


# --- a key that carries a long run of anchor and tag characters ----------------------------------------------------------

GH = "on: push\njobs:\n  t:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: a/b@v1\n"
PROPS_CHILD = r'''
import sys, time, tempfile
from pathlib import Path
sys.path.insert(0, sys.argv[1])
import entrovouch.no_egress_auditor as m
fname, text = sys.argv[2], sys.argv[3].replace("@@", sys.argv[4] * (256 * 1024))
d = Path(tempfile.mkdtemp())
p = d / fname
p.parent.mkdir(parents=True, exist_ok=True)
p.write_text(text, encoding="utf-8", newline="\n")
t = time.perf_counter()
r = m.audit(d)
print(len(r.findings), time.perf_counter() - t)
'''


@pytest.mark.parametrize("fname,text,run,found", [
    (".gitlab-ci.yml", "build:\n  image: &@@ x\n  script: [echo]\n", "!", 1),
    (".gitlab-ci.yml", "build:\n  image: !@@ x\n", "&", 1),
    (".gitlab-ci.yml", "variables: &@@\n  include: x\n", "!", 0),
    (".gitlab-ci.yml", "include: &@@ x\n", "!", 0),
    (".github/workflows/ci.yml", GH + "        with: &@@ x\n", "!", 1),
    (".github/workflows/ci.yml", GH + "      - name: !@@ x\n        uses: a/b@v1\n", "&", 2),
])
def test_a_key_with_a_long_run_of_anchor_and_tag_characters_is_read_in_a_few_seconds(fname, text, run, found):
    # a 256 KB line of `!` after `&` (or of `&` after `!`): each part of the properties is read once, not split at
    # every place of the run
    try:
        r = subprocess.run([sys.executable, "-c", PROPS_CHILD, ROOT, fname, text, run], capture_output=True, text=True,
                           timeout=120)
    except subprocess.TimeoutExpired:
        pytest.fail("a 256 KB line of anchor and tag characters did not finish in 120 s")
    assert r.returncode == 0, r.stderr
    got, seconds = r.stdout.split()
    assert int(got) == found and float(seconds) < 20 * SLOW, r.stdout


# --- an anchor or a tag ends at white space -----------------------------------------------------------------------------

KEYS = {
    # an input named `uses` or `image` under `with:` is a value; the step's own `uses:` is read
    "with": (lambda p: {".github/workflows/ci.yml": GH + f"        with: {p}\n          uses: evil/x@v1\n          image: alpine:3\n"},
             [(6, SRC)]),
    # a CI variable named `include` is a variable: its address is an address
    "variables": (lambda p: {".gitlab-ci.yml": f"variables: {p}\n  include: '{EVIL}'\n  image: alpine:3\n"}, [(2, URL)]),
    # the entries under `include:` are includes, the `name:` under `image:` and the entries under `services:` images
    "include": (lambda p: {".gitlab-ci.yml": f"include: {p}\n  - remote: {EVIL}\n"}, [(2, SRC)]),
    "image": (lambda p: {".gitlab-ci.yml": f"build:\n  image: {p}\n    name: alpine:3.19\n  script: [echo]\n"}, [(3, SRC)]),
    "services": (lambda p: {".gitlab-ci.yml": f"build:\n  services: {p}\n    - postgres:16\n  script: [echo]\n"}, [(3, SRC)]),
}


@pytest.mark.parametrize("props", ["!!map#x", "!!map#", "&w#x", "!!seq &s#x", "&v !!map#x", "!#x",
                                   "!<tag:yaml.org,2002#map>", "!!map #x", "&w #x"])
@pytest.mark.parametrize("key", sorted(KEYS))
def test_a_hash_straight_after_a_tag_is_part_of_the_tag(tmp_path, key, props):
    # `image: !!map#x` carries the tag `!!map#x` and nothing else, so its `name:` is the image and the tag is not;
    # with a space before the `#` it is a comment, read the same way
    make, expected = KEYS[key]
    assert _kinds(tmp_path, make(props)) == expected
    assert _kinds(tmp_path / "bare", make("")) == expected
    assert _kinds(tmp_path / "crlf", {k: v.replace("\n", "\r\n") for k, v in make(props).items()}) == expected


@pytest.mark.parametrize("props", ["&v !!map#x", "!!map#x", "&v#x", "!!map &v#x", "!<tag:yaml.org,2002#map>"])
def test_a_key_whose_properties_hold_a_hash_holds_the_lines_below_it_only_when_nothing_follows(props):
    # `variables: &v !!map#x x` is a key with the value `x` (the `#` is inside the tag, not a comment), so the lines
    # below it are not its value; with nothing after the properties, and with a comment after white space, they are
    below = ["  X: 1", "  Y: 2"]
    assert nea._yaml_lines_under_key([f"variables: {props} x"] + below, "variables", set()) == set()
    assert nea._yaml_lines_under_key([f"variables: {props}"] + below, "variables", set()) == {1, 2}
    assert nea._yaml_lines_under_key([f"variables: {props} # c"] + below, "variables", set()) == {1, 2}


@pytest.mark.parametrize("files,expected", [
    # a value after an anchor or a tag that holds a `#` is the value, as before
    ({".gitlab-ci.yml": "build:\n  image: &i#x alpine:3.19\n  script: [echo]\n"}, [(2, SRC)]),
    ({".gitlab-ci.yml": "build:\n  image: !!str#x alpine:3.19\n  script: [echo]\n"}, [(2, SRC)]),
    ({".gitlab-ci.yml": "build:\n  image: alpine:3.19#x\n  script: [echo]\n"}, [(2, SRC)]),
    ({".gitlab-ci.yml": f"include: !!str#x {EVIL}\n"}, [(1, SRC)]),
    # an include entry's key that carries a tag holding `#`, its value on the next line, as with the tag alone
    ({".gitlab-ci.yml": f"include:\n  - remote: !!str#x\n      {EVIL}\n"}, [(2, SRC), (3, URL)]),
    ({".gitlab-ci.yml": "include:\n  - template: !!str#x\n      Auto-DevOps.gitlab-ci.yml\n"}, [(2, SRC)]),
    # a `uses:` that carries a tag holding `#`, its reference on the next line, is not read, as with the tag alone
    ({".github/workflows/ci.yml": GH.replace("a/b@v1", "!!str#x") + "          evil/x@v1\n"}, []),
    # the tag itself is never the image
    ({".gitlab-ci.yml": "build:\n  image: !!map#x\n  script: [echo]\n"}, []),
])
def test_the_neighbours_of_a_tag_holding_a_hash_are_read_as_before(tmp_path, files, expected):
    assert _kinds(tmp_path, files) == expected

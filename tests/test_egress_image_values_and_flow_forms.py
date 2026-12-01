"""The images a CI pipeline pulls, in the forms YAML writes them beside the block form: the image alone on the line
after `image:` or `container:`, a flow mapping after the key (`image: {name: alpine:3.19}`), a flow list of services
(`services: [postgres:16]`), a services entry or a named service written as a flow mapping, and a quoted key
(`'image':`). A comment after the key's colon is no image. An `include:` whose properties a comment follows after any
white space has its entries read as includes, as the key readers read the same line. The name tree of the created
element reading holds about one code point per character of the names, with the reading the one pattern of the names
gives. Every row has the neighbour that must stay as it is."""
import random
import re
import time
import tracemalloc

import pytest

import entrovouch.no_egress_auditor as nea
from entrovouch.no_egress_auditor import audit
from _speed import SLOW

SRC = "declared-remote-source"
URL = "external-url"
U = "https://evil.example.com/x.yml"
GL = ".gitlab-ci.yml"
WF = ".github/workflows/x.yml"
AZ = "azure-pipelines.yml"
GHA = "on: push\njobs:\n  t:\n    runs-on: ubuntu-latest\n"


def _found(tmp_path, name, text):
    p = tmp_path / name
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_bytes(text.encode("utf-8"))
    def get(f, k):
        return f[k] if isinstance(f, dict) else getattr(f, k)
    return sorted((get(f, "line"), get(f, "kind"), get(f, "detail")) for f in audit(tmp_path).findings)


def _images(tmp_path, name, text):
    """(line, what is pulled) for each image the file pulls: the detail up to the sentence that says when."""
    return [(line, detail.split(": the ", 1)[0]) for line, kind, detail in _found(tmp_path, name, text)
            if kind == SRC and detail.startswith("image: ")]


# --- the image alone on the line after `image:` or `container:` ------------------------------------------------------

NEXT_LINE = [
    ("bare", GL, "build:\n  image:\n    alpine:3.19\n  script: [echo]\n", [(3, "image: alpine:3.19")]),
    ("comment", GL, "build:\n  image: # c\n    alpine:3.19\n  script: [echo]\n", [(3, "image: alpine:3.19")]),
    ("tab comment", GL, "build:\n  image:\t# c\n    alpine:3.19\n  script: [echo]\n", [(3, "image: alpine:3.19")]),
    ("tag", GL, "build:\n  image: !!str\n    alpine:3.19\n  script: [echo]\n", [(3, "image: alpine:3.19")]),
    ("anchor", GL, "build:\n  image: &i\n    alpine:3.19\n  script: [echo]\n", [(3, "image: alpine:3.19")]),
    ("quoted key", GL, "build:\n  'image':\n    alpine:3.19\n  script: [echo]\n", [(3, "image: alpine:3.19")]),
    ("quoted value", GL, "build:\n  image:\n    'alpine:3.19'  # c\n  script: [echo]\n", [(3, "image: alpine:3.19")]),
    ("flow map", GL, "build:\n  image:\n    {name: alpine:3.19}\n  script: [echo]\n", [(3, "image: alpine:3.19")]),
    ("crlf", GL, "build:\r\n  image:\r\n    alpine:3.19\r\n  script: [echo]\r\n", [(3, "image: alpine:3.19")]),
    ("comment line between", GL, "build:\n  image:\n    # which\n    alpine:3.19\n  script: [echo]\n",
     [(4, "image: alpine:3.19")]),
    ("blank line between", GL, "build:\n  image:\n\n    alpine:3.19\n  script: [echo]\n", [(4, "image: alpine:3.19")]),
    ("gha container", WF, GHA + "    container:\n      node:20\n    steps:\n      - run: echo\n", [(6, "image: node:20")]),
    ("gha service", WF, GHA + "    services:\n      db:\n        image:\n          postgres:16\n    steps:\n      - run: echo\n",
     [(8, "image: postgres:16")]),
    # neighbours: what is not the key's value, or is read as before
    ("not indented", GL, "build:\n  image:\n  alpine:3.19\n  script: [echo]\n", []),
    ("list item", GL, "build:\n  image:\n    - alpine:3.19\n  script: [echo]\n", []),
    ("name below", GL, "build:\n  image:\n    name: alpine:3.19\n  script: [echo]\n", [(3, "image: alpine:3.19")]),
    ("only the first line", GL, "build:\n  image:\n    alpine:3.19\n    more\n  script: [echo]\n",
     [(3, "image: alpine:3.19")]),
    ("a variable", GL, "variables:\n  image:\n    alpine:3.19\nbuild:\n  script: [echo]\n", []),
    ("an input", WF, GHA + "    steps:\n      - uses: a/b@v1\n        with:\n          image:\n            alpine:3.19\n", []),
    ("another key", GL, "build:\n  tags:\n    alpine:3.19\n  script: [echo]\n", []),
    ("a key below", GL, "build:\n  image:\n    entrypoint: ['']\n  script: [echo]\n", []),
    ("a quoted key below", GL, "build:\n  image:\n    'entrypoint': ['']\n  script: [echo]\n", []),
]


@pytest.mark.parametrize("label,name,text,want", NEXT_LINE, ids=[c[0] for c in NEXT_LINE])
def test_an_image_alone_on_the_line_after_its_key_is_the_keys_value(tmp_path, label, name, text, want):
    assert _images(tmp_path, name, text) == want


# --- a comment after the colon is no image ----------------------------------------------------------------------------

COMMENTS = [
    ("comment", GL, "build:\n  image: # TODO pick one\n  script: [echo]\n", []),
    ("comment no space", GL, "build:\n  image: #TODO\n  script: [echo]\n", []),
    ("comment after a tab", GL, "build:\n  image:\t# c\n  script: [echo]\n", []),
    ("comment many spaces", GL, "image:   # set below\nbuild:\n  script: [echo]\n", []),
    ("workflow container", WF, GHA + "    container: # none\n    steps:\n      - run: echo\n", []),
    ("the name below", GL, "build:\n  image: # c\n    name: alpine:3.19\n  script: [echo]\n", [(3, "image: alpine:3.19")]),
    # neighbours: an image with a comment after it, and a `#` inside an image
    ("image then comment", GL, "build:\n  image: alpine:3.19 # c\n  script: [echo]\n", [(2, "image: alpine:3.19")]),
    ("hash inside", GL, "build:\n  image: alpine#x\n  script: [echo]\n", [(2, "image: alpine#x")]),
]


@pytest.mark.parametrize("label,name,text,want", COMMENTS, ids=[c[0] for c in COMMENTS])
def test_a_comment_after_the_colon_is_no_image(tmp_path, label, name, text, want):
    assert _images(tmp_path, name, text) == want


# --- flow mappings, flow lists and quoted keys -----------------------------------------------------------------------

FLOW = [
    ("flow map", GL, "build:\n  image: {name: alpine:3.19, entrypoint: ['']}\n  script: [echo]\n", [(2, "image: alpine:3.19")]),
    ("flow map spaces", GL, "build:\n  image: { name: \"alpine:3.19\", entrypoint: [\"\"] }\n  script: [echo]\n",
     [(2, "image: alpine:3.19")]),
    ("flow map name second", GL, "build:\n  image: {entrypoint: [''], name: alpine:3.19}\n  script: [echo]\n",
     [(2, "image: alpine:3.19")]),
    ("flow map quoted key", GL, "build:\n  image: {\"name\":\"alpine:3.19\"}\n  script: [echo]\n", [(2, "image: alpine:3.19")]),
    ("flow map comment", GL, "build:\n  image: {name: alpine:3.19}  # c\n  script: [echo]\n", [(2, "image: alpine:3.19")]),
    ("flow map tag", GL, "build:\n  image: !!map {name: alpine:3.19}\n  script: [echo]\n", [(2, "image: alpine:3.19")]),
    ("flow map anchor", GL, "build:\n  image: &i {name: alpine:3.19}\n  script: [echo]\n", [(2, "image: alpine:3.19")]),
    ("flow map anchor tag", GL, "build:\n  image: &i !!map {name: alpine:3.19}\n  script: [echo]\n",
     [(2, "image: alpine:3.19")]),
    ("container flow map", WF, GHA + "    container: {image: 'node:20', options: --cpus 1}\n    steps:\n      - run: echo\n",
     [(5, "image: node:20")]),
    ("services flow list", GL, "build:\n  services: [postgres:16, redis:7]\n  script: [echo]\n",
     [(2, "image: postgres:16, redis:7")]),
    ("services flow list quoted", GL, "build:\n  services: ['postgres:16', \"registry.example.com/r/redis\"]\n  script: [echo]\n",
     [(2, "image: postgres:16, registry.example.com/r/redis")]),
    ("services flow list map item", GL, "build:\n  services: [{name: postgres:16, alias: db}, redis:7]\n  script: [echo]\n",
     [(2, "image: postgres:16, redis:7")]),
    ("services flow list comment", GL, "build:\n  services: [postgres:16]  # db\n  script: [echo]\n",
     [(2, "image: postgres:16")]),
    ("services tag flow list", GL, "build:\n  services: !!seq [postgres:16]\n  script: [echo]\n", [(2, "image: postgres:16")]),
    ("services anchor flow list", GL, "build:\n  services: &s [postgres:16]\n  script: [echo]\n", [(2, "image: postgres:16")]),
    ("services entry flow map", GL, "build:\n  services:\n    - {name: postgres:16, alias: db}\n  script: [echo]\n",
     [(3, "image: postgres:16")]),
    ("named service flow map", WF, GHA + "    services:\n      db: {image: 'postgres:16', ports: ['5432:5432']}\n"
     "    steps:\n      - run: echo\n", [(6, "image: postgres:16")]),
    ("quoted image key", GL, "build:\n  'image': alpine:3.19\n  script: [echo]\n", [(2, "image: alpine:3.19")]),
    ("double quoted image key", GL, "build:\n  \"image\": alpine:3.19\n  script: [echo]\n", [(2, "image: alpine:3.19")]),
    ("quoted image key, name below", GL, "build:\n  \"image\":\n    \"name\": alpine:3.19\n  script: [echo]\n",
     [(3, "image: alpine:3.19")]),
    ("quoted services key", GL, "build:\n  'services':\n    - postgres:16\n  script: [echo]\n", [(3, "image: postgres:16")]),
    ("quoted services key, flow list", GL, "build:\n  \"services\": [postgres:16]\n  script: [echo]\n",
     [(2, "image: postgres:16")]),
    ("quoted container key", WF, GHA + "    'container': node:20\n    steps:\n      - run: echo\n", [(5, "image: node:20")]),
    ("quoted uses key, docker image", WF, GHA + "    steps:\n      - \"uses\": docker://alpine:3.19\n",
     [(6, "image: alpine:3.19")]),
    # neighbours: a flow form that names no image, a value handed on, a list of names that are not images
    ("flow map no name", GL, "build:\n  image: {entrypoint: ['']}\n  script: [echo]\n", []),
    ("tag flow map no name", GL, "build:\n  image: !!map {entrypoint: ['']}\n  script: [echo]\n",
     [(2, "image: !!map {entrypoint: ['']}")]),
    ("flow map name alias", GL, "build:\n  image: {name: *img}\n  script: [echo]\n", []),
    ("flow map plain key with colon", GL, "build:\n  image: {name:alpine:3.19}\n  script: [echo]\n", []),
    ("container flow map no image", WF, GHA + "    container: {options: --cpus 1}\n    steps:\n      - run: echo\n", []),
    ("variable flow map", GL, "variables:\n  image: {name: alpine:3.19}\nbuild:\n  script: [echo]\n", []),
    ("input flow map", WF, GHA + "    steps:\n      - uses: a/b@v1\n        with:\n          image: {name: alpine:3.19}\n", []),
    ("services empty", GL, "build:\n  services: []\n  script: [echo]\n", []),
    ("services alias item", GL, "build:\n  services: [*db]\n  script: [echo]\n", []),
    ("variable services", GL, "variables:\n  services: [postgres:16]\nbuild:\n  script: [echo]\n", []),
    ("variable services entry flow map", GL, "variables:\n  services:\n    - {name: postgres:16}\nbuild:\n  script: [echo]\n",
     []),
    ("input named service flow map", WF, GHA + "    steps:\n      - uses: a/b@v1\n        with:\n          services:\n"
     "            db: {image: postgres:16}\n", []),
    ("bitbucket services", "bitbucket-pipelines.yml",
     "pipelines:\n  default:\n    - step:\n        services: [docker]\n        script: [echo]\n", []),
    ("services entry no name", GL, "build:\n  services:\n    - {alias: db}\n  script: [echo]\n", []),
    ("azure services mapping", AZ, "resources:\n  containers:\n  - container: redis\n    image: redis:7\njobs:\n- job: a\n"
     "  services:\n    redis: redis\n  steps:\n  - script: echo\n", [(4, "image: redis:7")]),
    ("quoted with key", WF, GHA + "    steps:\n      - uses: a/b@v1\n        'with':\n          image: alpine:3.19\n", []),
    ("quoted variables key", GL, "'variables':\n  image: alpine:3.19\nbuild:\n  script: [echo]\n", []),
    ("quoted container alias", AZ, "resources:\n  containers:\n  - 'container': py\n    image: python:3.12\njobs:\n- job: a\n"
     "  'container': py\n  steps:\n  - script: echo\n", [(4, "image: python:3.12")]),
    ("quotes that do not pair", GL, "build:\n  'image\": alpine:3.19\n  script: [echo]\n", []),
    ("another key", GL, "build:\n  imagex: alpine:3.19\n  script: [echo]\n", []),
]


@pytest.mark.parametrize("label,name,text,want", FLOW, ids=[c[0] for c in FLOW])
def test_flow_forms_and_quoted_keys_name_the_image_they_pull(tmp_path, label, name, text, want):
    assert _images(tmp_path, name, text) == want


LIMITS = [
    ("flow map over lines", GL, "build:\n  image: {name: alpine:3.19,\n    entrypoint: ['']}\n  script: [echo]\n"),
    ("flow list over lines", GL, "build:\n  services: [postgres:16,\n    redis:7]\n  script: [echo]\n"),
    ("name on the next line", GL, "build:\n  image:\n    name:\n      alpine:3.19\n  script: [echo]\n"),
    ("entry name on the next line", GL, "build:\n  services:\n    - name:\n        postgres:16\n  script: [echo]\n"),
    ("services bare name", GL, "build:\n  services:\n    - postgres\n  script: [echo]\n"),
    ("services flow list of bare names", GL, "build:\n  services: [docker, postgres]\n  script: [echo]\n"),
]


@pytest.mark.xfail(strict=True, reason="stated in WHAT_IS_READ as not reported")
@pytest.mark.parametrize("label,name,text", LIMITS, ids=[c[0] for c in LIMITS])
def test_the_forms_stated_as_not_reported_are_not_reported(tmp_path, label, name, text):
    assert _images(tmp_path, name, text)


# --- the properties of an `include:` and of an `image:`: one reading -------------------------------------------------

INCLUDES = [
    ("tag, no-break space, comment", "include: !!seq\u00a0#x\n  - remote: " + U + "\n", [(2, SRC)]),
    ("tag, ideographic space, comment", "include: !!seq\u3000#x\n  - remote: " + U + "\n", [(2, SRC)]),
    ("anchor, no-break space, comment", "include: &i\u00a0#x\n  - remote: " + U + "\n", [(2, SRC)]),
    ("tag and anchor, no-break space, comment", "include: !!seq &i\u00a0#x\n  - remote: " + U + "\n", [(2, SRC)]),
    # neighbours: a space before the comment, a `#` straight after the tag, a value after the properties
    ("tag, space, comment", "include: !!seq #x\n  - remote: " + U + "\n", [(2, SRC)]),
    ("hash straight after the tag", "include: !!seq#x\n  - remote: " + U + "\n", [(2, SRC)]),
    ("tag, no-break space, address", "include: !!str\u00a0" + U + "\n", [(1, SRC)]),
    ("a value after the properties", "include: !!seq x\n  - remote: " + U + "\n", [(2, URL)]),
]


@pytest.mark.parametrize("label,text,want", INCLUDES, ids=[c[0] for c in INCLUDES])
def test_an_include_whose_properties_a_comment_follows_has_its_entries_read(tmp_path, label, text, want):
    assert [(line, kind) for line, kind, _ in _found(tmp_path, GL, text)] == want


def test_the_key_readers_read_the_same_properties_as_the_bare_key(tmp_path):
    text = "build:\n  image: !!map\u00a0#x\n    name: alpine:3.19\n  script: [echo]\n"
    assert _images(tmp_path, GL, text) == [(3, "image: alpine:3.19")]


ANCHOR_ROWS = [
    # an anchor has a name: `&` alone is no anchor, so it is read as the value, and the lines below are not the key's
    ("anchor with no name", "build:\n  image: &\n  script: [echo]\n", [(2, "image: &")]),
    ("anchor with no name, a name below", "build:\n  image: &\n    name: alpine:3.19\n  script: [echo]\n",
     [(2, "image: &")]),
    # an anchor or a tag ends at any white space, a no-break space among it, and the value follows it
    ("anchor, no-break space, image", "build:\n  image: &a\u00a0alpine:3.19\n  script: [echo]\n",
     [(2, "image: alpine:3.19")]),
    ("tag, no-break space, image", "build:\n  image: !!str\u00a0alpine:3.19\n  script: [echo]\n",
     [(2, "image: !!str\u00a0alpine:3.19")]),
    ("tag, ideographic space, image", "build:\n  image: !!str\u3000alpine:3.19\n  script: [echo]\n",
     [(2, "image: !!str\u3000alpine:3.19")]),
    # neighbours
    ("anchor, space, image", "build:\n  image: &a alpine:3.19\n  script: [echo]\n", [(2, "image: alpine:3.19")]),
    ("anchor alone, a name below", "build:\n  image: &a\n    name: alpine:3.19\n  script: [echo]\n",
     [(3, "image: alpine:3.19")]),
]


@pytest.mark.parametrize("label,text,want", ANCHOR_ROWS, ids=[c[0] for c in ANCHOR_ROWS])
def test_where_an_anchor_or_a_tag_ends(tmp_path, label, text, want):
    assert _images(tmp_path, GL, text) == want


# --- the patterns these readings add: linear in the line -------------------------------------------------------------

LONG = 1 << 18
LONG_LINES = [
    ("services flow list of closers", "  services: [" + "] " * (LONG // 2) + "x"),
    ("services flow list of spaces", "  services: [" + " " * LONG + "x"),
    ("services flow list of items", "  services: [" + "a:1, " * (LONG // 5) + "a:1]"),
    ("services properties", "  services: " + "!a " * (LONG // 3) + "[a:1]"),
    ("image flow map of items", "  image: {" + "name: a, " * (LONG // 9) + "x: y}"),
    ("image flow map of properties", "  image: " + "&a " * (LONG // 3) + "{name: a}"),
    ("services entry of dashes", "    " + "-" * LONG),
    ("services entry key of name characters", "    " + "a" * LONG + " {name: a}"),
    ("next line value of spaces", "    a" + " " * LONG + "b"),
]


@pytest.mark.parametrize("label,line", LONG_LINES, ids=[c[0] for c in LONG_LINES])
def test_a_long_line_in_these_forms_is_read_in_time_linear_in_it(label, line):
    lines = ["build:", "  services:" if "entry" in label else "  image:" if "next line" in label else "x:", line]
    t = time.process_time()
    nea._ci_pulled_images(lines)
    assert time.process_time() - t < 2.0 * SLOW


# --- the name tree: one code point per character of the names, the reading of the one pattern ------------------------

SETS = r"""\s*\.\s*(?:src\s*=(?!=)|setAttribute\s*\(\s*['"`]src['"`]\s*,)"""
CREATION = r"""(?:createElement\s*\(\s*['"`]\w+['"`]\s*\)|new\s+Image(?:\s*\(\s*\))?)(?:\s*\)+)?""" + SETS


def _one_pattern(names):
    on_name = r"(?<![\w$.])(?:" + "|".join(re.escape(n) for n in sorted(names)) + r")" + SETS
    return re.compile(on_name + "|" + CREATION, re.IGNORECASE)


def _span(m):
    return None if m is None else (m.span(), m.groups())


def _same(names, lines):
    made, one = nea._CreatedElementSrc(names), _one_pattern(names)
    found = 0
    for line in lines:
        want = [_span(m) for m in one.finditer(line)]
        assert [_span(m) for m in made.finditer(line)] == want, (sorted(names), line)
        assert _span(made.search(line)) == _span(one.search(line)), (sorted(names), line)
        found += len(want)
    return found


def test_names_that_split_one_another_are_found_where_the_one_pattern_finds_them():
    # a name that ends inside another's run (`ab` in `cab`), one that goes on past another (`zab` past `ab`), a run
    # split twice (`xcab`, `ycab`), a name that is a whole run's ending and one of one letter
    names = {"ab", "cab", "dcab", "xcab", "ycab", "zab", "b", "bab", "abab", "kab", "\u212aab", "Sab"}
    words = sorted(names) + ["cb", "ccab", "eab", "a", "ycb", "ABAB", "KAB", "sAB", "\u017fab", "dcabab", "xab"]
    lines = [w + ".src = u" for w in words] + ["(" + w + ".src=u; " + v + ".setAttribute('src', u)" for w in words
                                               for v in words[:6]] + ["$" + w + ".src = u" for w in words]
    assert _same(names, lines) > 60


def test_a_name_is_not_read_past_the_start_of_its_run():
    # the run `ab` is the end of the names `xab` and `uab`; the characters before the run (the line's last character
    # among them) are not part of it
    names = {"xab", "uab", "bab"}
    lines = ["ab.src = x", "ab.src = u", "ab.src=b", " ab.src = x", "(ab.src = u", ".ab.src = u", "xab.src = u"]
    assert _same(names, lines) == 1


def test_random_names_over_few_letters_are_found_where_the_one_pattern_finds_them():
    rng = random.Random("2026112893-split")
    letters = ["a", "b", "A", "k", "K", "\u212a", "$", "_"]
    found = 0
    for _ in range(400):
        names = {"".join(rng.choice(letters) for _ in range(rng.randint(1, 7))) for _ in range(rng.randint(1, 12))}
        names = {n for n in names if re.fullmatch(r"[\w$]+", n)}
        if not names:
            continue
        pool = sorted(names)
        lines = []
        for _ in range(20):
            run = "".join(rng.choice(pool + letters + ["(", "x"]) for _ in range(rng.randint(1, 5)))
            lines.append(rng.choice(["", " ", "("]) + run + rng.choice([".src = u", ".src=u", ".src == u", ". src = u"]))
        found += _same(names, lines)
    assert found > 500


def test_the_name_tree_holds_about_one_code_point_per_character():
    rng = random.Random("2026112893-tree")
    names = ["".join(rng.choice("abcdefghijklmnopqrstuvwxyz") for _ in range(1000)) for _ in range(1000)]
    tracemalloc.start()
    try:
        made = nea._CreatedElementSrc(names)
        held = tracemalloc.get_traced_memory()[0]
    finally:
        tracemalloc.stop()
    # a million characters of names: the tree holds them as runs (about a megabyte), not as a node per character
    assert held < 8 * 2 ** 20

    def nodes(node):
        return 1 + sum(nodes(e[1]) for e in node.values() if isinstance(e, tuple))
    assert nodes(made._tree) < 2 * len(names)
    # and reads them: the names' last characters, a name, and a line one letter short of a name
    assert _span(made.search(names[7] + ".src = u")) == ((0, len(names[7]) + len(".src =")), ())
    assert made.search(names[7][1:] + ".src = u") is None
    assert made.search("x" + names[7][1:] + ".src = u") is None

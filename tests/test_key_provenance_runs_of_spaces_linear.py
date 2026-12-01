"""key_provenance reads a file holding a long run of spaces or tabs in time in proportion to its length.

Three patterns read the space around a line break: the join of base64 wrapped over lines, the glue removed between
strings joined across lines (`"LS0t..." +` then `"MIIE..."`), and a `key: value` line of a configuration file. Each is
written so that a run of spaces that no line break follows is tried a fixed number of times, not once per space; each
gives what the plain form of the pattern gives (`[ \\t]*\\r?\\n[ \\t]*`, the glue with both of its space runs, and the
configuration line with a lazy value), checked here on edge strings and on random ones. A 1 MB run is read in well
under a few seconds in every file type, and armour wrapped or glued over lines and a secret under a key name are
still found."""
from __future__ import annotations

import base64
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
MARK = "LS0tLS1CRUdJTi"          # "-----BEGIN" in base64
VALUE = "q8Zr4Lp2Wx9Tn6Kd3Hs7"

# the plain forms, which give the same text and are quadratic (the glue and the configuration line cubic) in a run
PLAIN_JOIN = re.compile(r"[ \t]*\r?\n[ \t]*")
PLAIN_GLUE = re.compile(r"""["']?[ \t]*[+,]?[ \t]*\\?\r?\n[ \t]*["']?""")
PLAIN_CONFIG = re.compile(r"""^\s*(?:-\s+(?=["']?[A-Za-z_][\w.-]*["']?\s*[:=]))?["']?([A-Za-z_][\w.-]*)["']?\s*[:=]"""
                          r"""\s*["']?([^"'\n]+?)["']?,?\s*$""")

TEXT_EDGES = ["", " ", "\n", "\r", "\r\n", " \n", "\n ", "a \n  \n", " \n \n", "\n  +\n", "x \r\n  \r\ny", "a \rb\n",
              "a \r\r\n", "\n  \rx", "\ufeff \n", "\ufeffa\n b", "\t" * 40 + "\n" + " " * 40, " " * 40 + "x",
              "x" + " " * 40, "\t \t\n \t \n\t", '"a" +\n  "b"', "'a',\n 'b'", "a \\\n b", "a , \n b", "a\n\n\n b",
              " \r \n \r\n", "a\t+\t\n\t'b'", "'\n'", "\"  ,  \\\r\n  \""]
CONFIG_EDGES = ["k:", "k: ", "k:  ", "k: '", "k:  '", "k: ''", "k: 'x", "k: x'", "k: x' ", "k: x',", "k: x' y", "k: x,",
                "k: x, ", "k: ,", "k: ,,", "k: a,,", "k: a ,", "k: a , ", "k:\t\t", "k: \xa0", "- k: v", "-  'k': 'v',",
                "k = v", " k=v ", '"k": "v",', "k: v # c", "k: a b c", "k: a  'b", "k: ' a'", "k: '  '", "k: ' ",
                "k:" + " " * 40 + "x'y", "k: x" + " " * 40 + "y", "k: x" + " " * 40, "k:" + " " * 40,
                "k:" + " " * 40 + "'", "password = " + VALUE, "db.password=" + VALUE, "  token:  " + VALUE + "  ",
                "\ufeffk: v", "k:\u3000v\u3000", "k: x\ty\t,",
                # (the scanner hands the pattern one line at a time; with a line feed in it, it still gives the same)
                "k: '\n", "k:\n\n", "k: \t'\n \t", "k:  \n'", "k: \t\n", "k: x\n", "k: x'\n y", "k:\n'"]


def _match(rx, s):
    m = rx.match(s)
    return None if m is None else (m.group(0), m.group(1), m.group(2), m.start(2))


def _random_texts(seed, n):
    rng = random.Random(seed)
    alpha = [" ", "\t", "\n", "\r", "\r\n", "a", "M", "=", "  ", "\t\t", "\ufeff", '"', "'", "+", ",", "\\"]
    for _ in range(n):
        s = "".join(rng.choice(alpha) for _ in range(rng.randint(0, 24)))
        if rng.random() < 0.2:
            at = rng.randint(0, len(s))
            s = s[:at] + rng.choice([" ", "\t"]) * rng.randint(8, 20) + s[at:]
        yield s


def _random_config_lines(seed, n):
    rng = random.Random(seed)
    alpha = [" ", "\t", "\xa0", '"', "'", ",", ":", "=", "a", "x", "1", "-", "#", ".", "  "]
    for _ in range(n):
        s = rng.choice(["", " ", "- ", "  - "]) + rng.choice(["k", "'k'", '"db_password"', "A.b-c", ""])
        s += rng.choice(["", " "]) + rng.choice([":", "=", ""]) + rng.choice(["", " ", "  ", "'", ' "'])
        s += "".join(rng.choice(alpha) for _ in range(rng.randint(0, 14)))
        if rng.random() < 0.2:
            at = rng.randint(0, len(s))
            s = s[:at] + " " * rng.randint(8, 20) + s[at:]
        yield s


def test_the_line_join_gives_what_the_plain_join_gives():
    for s in TEXT_EDGES + list(_random_texts(1, 20000)):
        assert kp._LINE_JOIN_RE.sub("", s) == PLAIN_JOIN.sub("", s), repr(s)
    assert kp._LINE_JOIN_RE.sub("", "a \n  \n\tb\r\n c") == "abc"


def test_the_glue_between_strings_gives_what_the_plain_glue_gives():
    for s in TEXT_EDGES + list(_random_texts(2, 20000)):
        assert kp._B64_GLUE_RE.sub("", s) == PLAIN_GLUE.sub("", s), repr(s)
    assert kp._B64_GLUE_RE.sub("", '"LS0t" +\n    "MIIE"') == '"LS0tMIIE"'


def test_a_configuration_line_is_read_as_the_plain_pattern_reads_it():
    for s in CONFIG_EDGES + list(_random_config_lines(3, 20000)):
        assert _match(kp._CONFIG_LINE_RE, s) == _match(PLAIN_CONFIG, s), repr(s)
    assert _match(kp._CONFIG_LINE_RE, "k: a b, ")[2] == "a b"
    assert _match(kp._CONFIG_LINE_RE, "k:   '")[2] == " "


def _child(argv, input=None):
    """Run `argv` with a time limit: a form quadratic in the run takes minutes on these inputs, and the limit, not
    the time assertion, is what stops it."""
    try:
        return subprocess.run(argv, input=input, capture_output=True, timeout=30)
    except subprocess.TimeoutExpired:
        pytest.fail("not done in 30 seconds")


@pytest.mark.parametrize("rx,text", [
    ("join", "x" + " " * 60000 + "y\n"), ("glue", MARK + "\nx" + " " * 60000 + "+" + " " * 60000 + "y\n"),
    ("config", "k: x" + " " * 60000 + "y"), ("config", "k:" + " " * 60000 + "x'y"),
    ("config", "k: x" + "\t" * 60000 + "'" + " " * 60000 + "y"),
    ("join", "x" + "\t" * 60000 + "y\n"), ("join", "x" + " \t" * 30000 + "y\n"),
    ("glue", MARK + "\nx" + "\t" * 60000 + "+" + "\t" * 60000 + "y\n"),
    ("glue", MARK + "\nx" + "\t " * 30000 + "," + " \t" * 30000 + "y\n")],
    ids=["join", "glue", "config", "config-quote", "config-two-runs", "join-tabs", "join-mixed", "glue-tabs",
         "glue-mixed"])
def test_each_pattern_reads_a_long_run_of_spaces_in_linear_time(rx, text):
    code = ("import sys, time; sys.path.insert(0, sys.argv[1]); from entrovouch import key_provenance as kp; "
            "text = sys.stdin.buffer.read().decode(); t = time.perf_counter(); "
            "{'join': kp.has_base64_armour_marker, 'glue': lambda s: kp._B64_GLUE_RE.sub('', s), "
            "'config': kp._CONFIG_LINE_RE.match}[sys.argv[2]](text); print(time.perf_counter() - t)")
    p = _child([sys.executable, "-I", "-c", code, ROOT, rx], input=text.encode())
    assert p.returncode == 0, p.stderr
    assert float(p.stdout) < 2.0


def _files(n):
    sp = " " * n
    yield "a.txt", "head\nx" + sp + "y\ntail\n"
    yield "a.txt", MARK + "\nx" + sp + "+" + sp + "y\n"
    yield "m.py", "a = 1\nx = 'a'" + sp + "# c\nb = 2\n"
    yield ".env", "A=1\nK=x" + sp + "y\n"
    yield "a.yaml", "a: 1\nk: x" + sp + "y\nb: 2\n"
    yield "a.yaml", "a: 1\nk:" + sp + "x'y\n"
    yield "a.ini", "[s]\nk = 'x" + sp + "y\n"
    yield "a.properties", "a=1\nk=x" + sp + "'" + sp + "y\n"
    yield "a.json", '{"a": 1,\n"k": "x' + sp + 'y"\n}\n'
    tabs = "\t" * n
    yield "a.txt", MARK + "\nx" + tabs + "+" + tabs + "y\n"


@pytest.mark.parametrize("name,text", list(_files(1_000_000)),
                         ids=[f"{k}-{name}" for k, (name, _) in enumerate(_files(1))])
def test_a_one_megabyte_run_of_spaces_is_read_in_a_few_seconds(tmp_path, name, text):
    (tmp_path / name).write_text(text, encoding="utf-8", newline="")
    code = ("import sys, time; sys.path.insert(0, sys.argv[1]); "
            "from entrovouch.key_provenance import scan_key_provenance; t = time.perf_counter(); "
            "r = scan_key_provenance(sys.argv[2]); print(time.perf_counter() - t, r.verdict, len(r.findings))")
    p = _child([sys.executable, "-I", "-c", code, ROOT, str(tmp_path)])
    assert p.returncode == 0, p.stderr
    took, verdict, found = p.stdout.decode().split()
    assert float(took) < 5.0 * SLOW
    assert (verdict, found) == ("NOTHING-FOUND", "0")


def _pem_encoded():
    rng = random.Random(5)
    body = base64.b64encode(bytes(rng.randrange(256) for _ in range(600))).decode()
    pem = ("---" "--BEGIN PRIVATE KEY-----\n" + "\n".join(body[i:i + 64] for i in range(0, len(body), 64))
           + "\n-----END PRIVATE KEY-----\n")
    return base64.b64encode(pem.encode()).decode()


@pytest.mark.parametrize("name,text,line", [
    ("s.yaml", "data:\n  tls.key: |\n" + "\n".join("    " + _pem_encoded()[i:i + 76] + "  "
                                                   for i in range(0, len(_pem_encoded()), 76)) + "\n", 3),
    ("s.txt", "x\r\n" + "\r\n".join("\t" + _pem_encoded()[i:i + 76] for i in range(0, len(_pem_encoded()), 76))
     + "\r\n", 2),
    ("k.txt", "K = (\n" + " +\n".join('    "' + _pem_encoded()[i:i + 60] + '"'
                                       for i in range(0, len(_pem_encoded()), 60)) + "\n)\n", 2),
    ("k.txt", "K = (\n" + ",\n".join("  '" + _pem_encoded()[i:i + 60] + "'  "
                                      for i in range(0, len(_pem_encoded()), 60)) + "\n)\n", 2)],
    ids=["yaml-wrapped", "crlf-tab-wrapped", "plus-glued", "comma-glued"])
def test_armour_wrapped_or_glued_over_lines_is_still_found(tmp_path, name, text, line):
    (tmp_path / name).write_text(text, encoding="utf-8", newline="")
    rep = scan_key_provenance(tmp_path)
    assert [(f["kind"], f["line"]) for f in rep.findings] == [("key-file-in-tree", line)]
    assert rep.findings[0]["detail"].startswith("---" "--BEGIN PRIVATE KEY----- (base64-encoded)")


@pytest.mark.parametrize("name,text,var", [
    ("c.yaml", "db:\n  password:    " + VALUE + "   \n", "password"),
    ("c.yaml", "db:\n  password: '" + VALUE + "',\n", "password"),
    ("c.ini", "[db]\npassword =\t\t" + VALUE + "\n", "password"),
    ("c.properties", "db.password=" + VALUE + "\n", "db.password"),
    ("c.toml", "[db]\napi_token = \"" + VALUE + "\"\n", "api_token")],
    ids=["yaml-spaces", "yaml-quoted-comma", "ini-tabs", "properties", "toml"])
def test_a_secret_under_a_key_name_in_a_configuration_file_is_still_found(tmp_path, name, text, var):
    (tmp_path / name).write_text(text, encoding="utf-8", newline="")
    rep = scan_key_provenance(tmp_path)
    assert [(f["kind"], f["line"]) for f in rep.findings] == [("literal-key", 2 if "\n" in text[:-1] else 1)]
    assert rep.findings[0]["detail"].startswith(var + " is assigned a value")

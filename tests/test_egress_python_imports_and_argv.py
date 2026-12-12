"""Python reading: names a star import binds, calls reached by a spelled-out reflection, the reason given for a file
that was not parsed, and the argv, import and notebook forms around them.

Each case asserts both halves: what must be reported is, and the neighbour that must not be, is not.
"""
import re
import threading
from pathlib import Path

import pytest

from entrovouch import no_egress_auditor as n
from entrovouch.no_egress_auditor import audit, report_dict

URL = "https://e.example/x"


def _audit(tmp_path: Path, src, name: str = "a.py"):
    p = tmp_path / name
    if isinstance(src, bytes):
        p.write_bytes(src)
    else:
        p.write_text(src, encoding="utf-8")
    return audit(tmp_path, label="t")


def _kinds(tmp_path: Path, src, name: str = "a.py") -> list:
    return [f["kind"] for f in _audit(tmp_path, src, name).findings]


def _call_kinds(tmp_path: Path, src: str) -> list:
    """The finding kinds below the import line, sorted: what the call is read as."""
    return sorted(f["kind"] for f in _audit(tmp_path, src).findings if f["line"] != 1)


# ---------------------------------------------------------------- the pairs the call rules read, from the rule tables
def _table_pairs() -> set:
    """Every (module, name) a call rule reads off a module, built from the rule tables themselves (not from the
    auditor's own list of them), so a name added to a table later is in it."""
    pairs = {("subprocess", x) for x in n.SUBPROCESS_CALLERS}
    pairs |= {("os", x) for x in n.OS_SHELL_CALLERS | n.SPAWN_CALLERS}
    pairs |= {(m, x) for m in ("asyncio", "pty") for x in n.SPAWN_CALLERS}
    pairs |= {(m, x) for m in ("asyncio", "socket") for x in n.ASYNCIO_NET_CALLS}
    pairs |= {("socket", x) for x in n._LOOKUP_CALLS}
    pairs |= {p for p in n.FFI_CALLS | set(n.LOADER_CALLS) | set(n.STDLIB_NET_CALLS) if p[0]}
    pairs |= {("ctypes", x) for x in n.FFI_ATTR_ROOTS}
    pairs |= {tuple(f.rsplit(".", 1)) for f in n._SAX_FACTORIES}
    return pairs


_UNBOUND = getattr(n, "_STAR_UNBOUND", frozenset())
_STAR_PAIRS = sorted(p for p in _table_pairs() if p not in _UNBOUND and not p[1].startswith("_"))

# argument shapes, tried in order until the attribute spelling of a call gives a finding (a library loader object such
# as `ctypes.cdll` is used through its `LoadLibrary`)
_ARGS = [f"(['curl', {URL!r}])", f"('curl {URL}')", f"('curl', ['curl', {URL!r}])", f"('curl', ['curl', {URL!r}], {{}})",
         f"(M, 'curl', 'curl', {URL!r})", f"(M, 'curl', ['curl', {URL!r}])", f"('curl', 'curl', {URL!r})",
         f"({URL!r})", "('example.org', 80)", "(('example.org', 80))", "(h, 'example.org', 80)", "('x')", "()",
         "('/x')", "(h, '/x')", f"({URL!r}, h)", "().parse(src)", "(b)"]


def test_the_rule_pairs_are_the_rule_tables():
    # the auditor's own list is the tables' pairs, and a star import binds every one but those it names as unbound
    assert n._RULE_PAIRS == frozenset(_table_pairs())
    bound = {(m, x) for m, names in n._STAR_BOUND.items() for x in names}
    assert bound == {p for p in _table_pairs() if p not in n._STAR_UNBOUND and not p[1].startswith("_")}
    assert not any(x.startswith("_") for names in n._STAR_BOUND.values() for x in names)


def test_a_pair_named_unbound_is_not_bound_by_a_star_import_here():
    # what this interpreter's `from M import *` binds: `__all__`, or the public names; an unbound pair is in neither
    # (checked on the interpreter that runs the test, for the modules it can import without a network import of its
    # own; a name bound on another system only is never listed unbound)
    import asyncio
    import ctypes
    import os
    import pydoc
    modules = {"asyncio": asyncio, "ctypes": ctypes, "os": os, "pydoc": pydoc}
    checked = 0
    for mod, name in sorted(n._STAR_UNBOUND):
        m = modules.get(mod)
        if m is None:
            continue
        exported = getattr(m, "__all__", None)
        assert name not in (exported if exported is not None else [x for x in dir(m) if not x.startswith("_")]), (mod, name)
        checked += 1
    assert checked


@pytest.mark.parametrize("pair", _STAR_PAIRS, ids=lambda p: f"{p[0]}.{p[1]}")
def test_a_star_import_reads_each_rule_name_as_the_named_import_does(tmp_path, pair):
    mod, name = pair
    for args in ([".LoadLibrary('x')"] if name in n.FFI_ATTR_ROOTS else _ARGS):
        attr = _call_kinds(tmp_path, f"import {mod}\n{mod}.{name}{args}\n")
        if attr:
            break
    else:
        pytest.fail(f"no argument shape gives {mod}.{name} a finding: add one to _ARGS")
    named = _call_kinds(tmp_path, f"from {mod} import {name}\n{name}{args}\n")
    star = _call_kinds(tmp_path, f"from {mod} import *\n{name}{args}\n")
    assert attr == named == star, (attr, named, star)


@pytest.mark.parametrize("src", [
    "from ctypes import *\nCDLL('libc.so.6')\n",
    "from ctypes import *\nWinDLL('ws2_32')\n",
    "from ctypes import *\nfrom ctypes.wintypes import *\nlib = WinDLL('ws2_32.dll')\n",
    f"from os import *\nsystem('curl {URL}')\n",
    f"from os import *\npopen('wget {URL}')\n",
])
def test_the_star_imports_that_were_clean(tmp_path, src):
    found = _kinds(tmp_path, src)
    assert found and set(found) <= {"native-call", "subprocess-shell"}


def test_a_star_import_binds_only_what_it_binds(tmp_path):
    # `pydoc.__all__` is `['help']`: `from pydoc import *` does not bind `browse`, `from pydoc import browse` does
    assert "inbound-listener" not in _kinds(tmp_path, "from pydoc import *\nbrowse()\n")
    assert "inbound-listener" in _kinds(tmp_path, "from pydoc import browse\nbrowse()\n")
    # a name the file imports by name from elsewhere is that import, whatever the star import binds
    assert "subprocess-shell" not in _kinds(tmp_path, f"from os import *\nfrom mylib import system\nsystem('curl {URL}')\n")
    assert "subprocess-shell" in _kinds(tmp_path, f"from os import *\nimport mylib\nsystem('curl {URL}')\n")
    # an unknown module's star import binds nothing this tool reads
    assert "subprocess-shell" not in _kinds(tmp_path, f"from mylib import *\nsystem('curl {URL}')\n")


@pytest.mark.parametrize("rebind", ["def system(c):\n    print(c)\n", "system = print\n", "class system:\n    pass\n"])
def test_a_star_name_the_module_binds_again_is_its_own(tmp_path, rebind):
    # bound again after the star import, the name is the file's own; bound before it, the star import binds over it
    assert "subprocess-shell" not in _call_kinds(tmp_path, f"from os import *\n{rebind}system('curl {URL}')\n")
    assert "subprocess-shell" in _call_kinds(tmp_path, f"{rebind}from os import *\nsystem('curl {URL}')\n")


def test_a_name_lookup_through_a_named_import(tmp_path):
    assert "network-call" in _kinds(tmp_path, "from socket import getaddrinfo\ngetaddrinfo('example.org', 443)\n")
    assert "network-call" in _kinds(tmp_path, "from socket import *\ngetaddrinfo('example.org', 443)\n")
    assert "network-call" not in _kinds(tmp_path, "from socket import getaddrinfo\ngetaddrinfo('localhost', 443)\n")


# ---------------------------------------------------------------- reflection with the name spelled out
@pytest.mark.parametrize("src, kind", [
    (f"import os\ngetattr(os, 'system')('curl {URL}')\n", "subprocess-shell"),
    (f"import os\ngetattr(os, 'system', None)('curl {URL}')\n", "subprocess-shell"),
    (f"import os\nf = getattr(os, 'system')\nf('curl {URL}')\n", "subprocess-shell"),
    (f"import subprocess\ngetattr(subprocess, 'run')(['curl', '{URL}'])\n", "subprocess-net-binary"),
    (f"import subprocess as sp\ngetattr(sp, 'Popen')(['curl', '{URL}'])\n", "subprocess-net-binary"),
    ("import ctypes\ngetattr(ctypes, 'CDLL')('x')\n", "native-call"),
    ("import ctypes\nlib = getattr(ctypes, 'WinDLL')\n", "native-call"),
    (f"import os\nvars(os)['system']('curl {URL}')\n", "subprocess-shell"),
    (f"import os\nos.__dict__['system']('curl {URL}')\n", "subprocess-shell"),
    (f"import os\nos.system.__call__('curl {URL}')\n", "subprocess-shell"),
    (f"import functools, subprocess\nfunctools.partial(subprocess.run, ['curl', '{URL}'])()\n", "unresolved-call"),
    (f"import subprocess\nlist(map(subprocess.run, [['curl', '{URL}']]))\n", "unresolved-call"),
    (f"import subprocess, threading\nthreading.Thread(target=subprocess.run, args=(['curl', '{URL}'],))\n",
     "unresolved-call"),
    (f"import subprocess\nclass A:\n    run = staticmethod(subprocess.run)\n", "unresolved-call"),
    (f"from subprocess import *\nlist(map(run, [['curl', '{URL}']]))\n", "unresolved-call"),
])
def test_a_spelled_out_reflection_is_read(tmp_path, src, kind):
    assert kind in _kinds(tmp_path, src)


@pytest.mark.parametrize("src", [
    f"import os\nname = input()\ngetattr(os, name)('curl {URL}')\n",            # a name the line does not spell out
    f"import os\ndef getattr(o, n):\n    return print\ngetattr(os, 'system')('curl {URL}')\n",   # not the builtin
    "import subprocess\nassert isinstance(p, subprocess.Popen)\n",               # looked at, not called
    "import subprocess, inspect\ninspect.signature(subprocess.run)\n",
    "import subprocess\nlist(map(str, [subprocess]))\n",                          # the module, not a callable it reads
])
def test_reflection_the_line_does_not_spell_out_stays_as_it_was(tmp_path, src):
    found = _kinds(tmp_path, src)
    assert "subprocess-shell" not in found and "unresolved-call" not in found


# ---------------------------------------------------------------- one reason for a file that was not parsed
def _unparsed(tmp_path: Path, data: bytes, stack: int | None = None):
    (tmp_path / "m.py").write_bytes(data)
    box = []

    def go():
        rep = report_dict(audit(tmp_path, label="t"))
        box.append((rep["findings_digest"],
                    [(f["line"], f["detail"]) for f in rep["findings"] if f["kind"] == "unparseable-source"]))
    if stack is None:
        go()
    else:
        old = threading.stack_size(stack)
        try:
            t = threading.Thread(target=go)
            t.start()
            t.join()
        finally:
            threading.stack_size(old)
    return box[0]


def test_a_deep_file_gives_one_digest_on_every_stack(tmp_path):
    data = b"import socket\nx = " + b"1+" * 60000 + b"1\n"
    # from the main thread and from threads with 1 MB, 8 MB and 64 MB stacks: CPython refuses the file on the small
    # stacks and the tool's own depth limit on the large ones, and the report is the same
    seen = {(d, tuple(u)) for d, u in (_unparsed(tmp_path, data, s) for s in (None, 1 << 20, 8 << 20, 64 << 20))}
    assert len(seen) == 1, seen
    (_, unparsed), = seen
    assert len(unparsed) == 1 and unparsed[0][0] == 0 and "nests deeper than 1,000 levels" in unparsed[0][1]


@pytest.mark.parametrize("body, reason", [
    (b"# coding: utf-16\nimport socket\n", "do not decode"),
    (b"# coding: utf-16\nimport socket\nx\n", "do not decode"),
    (b"import socket\nx = '\xff'\n", "do not decode"),
    (b"# coding: nosuchcodec\nimport socket\n", "do not decode"),
    (b"import socket\nprint 'x'\n", "not valid Python"),
    (b"import socket\nx = (1,\n", "not valid Python"),
    (b"import socket\nx = " + b"not " * 5000 + b"1\n", "not valid Python"),
    (b"import socket\nx = " + b"(" * 300 + b"1" + b")" * 300 + b"\n", "not valid Python"),
], ids=["utf16-even", "utf16-odd", "bad-utf8", "unknown-codec", "py2-print", "unclosed", "not-5000", "parens-300"])
def test_a_refused_file_gives_one_reason_whatever_its_line_endings(tmp_path, body, reason):
    lf = _unparsed(tmp_path, body)
    crlf = _unparsed(tmp_path, body.replace(b"\n", b"\r\n"))
    assert lf == crlf
    (line, detail), = lf[1]
    assert line == 0 and reason in detail
    # the reason is the tool's, never the name of the exception that refused the file
    assert not re.search(r"\((?:[A-Z]\w*(?:Error|Deep|Large)|ValueError)\)", detail)


def test_a_file_that_parses_is_still_read(tmp_path):
    assert _kinds(tmp_path, "import socket\nx = " + "1+" * 900 + "1\n") == ["network-import"]


# ---------------------------------------------------------------- argv forms
def test_a_starred_literal_is_read_as_the_same_list_bound_to_a_name(tmp_path):
    starred = f"import asyncio\nasync def f():\n    await asyncio.create_subprocess_exec(*['curl', '{URL}'])\n"
    named = f"import asyncio\nCMD = ['curl', '{URL}']\nasync def f():\n    await asyncio.create_subprocess_exec(*CMD)\n"
    assert "subprocess-net-binary" in _kinds(tmp_path, starred)
    assert "subprocess-net-binary" in _kinds(tmp_path, named)
    assert "subprocess-net-binary" not in _kinds(
        tmp_path, "import asyncio\nasync def f():\n    await asyncio.create_subprocess_exec(*['ls', '-l'])\n")


def test_an_event_loop_starts_a_process(tmp_path):
    head = "import asyncio\nasync def f():\n    loop = asyncio.get_running_loop()\n"
    assert "subprocess-net-binary" in _kinds(tmp_path, head + f"    await loop.subprocess_exec(P, 'curl', '{URL}')\n")
    assert "subprocess-shell" in _kinds(tmp_path, head + f"    await loop.subprocess_shell(P, 'curl {URL}')\n")
    assert "subprocess-net-binary" not in _kinds(tmp_path, head + "    await loop.subprocess_exec(P, 'ls', '-l')\n")


@pytest.mark.parametrize("argv, reported", [
    ("[sys.executable, '-m', 'pip', 'install', '--no-index', 'x']", False),
    ("[sys.executable, '-m', 'pip', 'install', '--no-index', '-f', 'wheels', 'x']", False),
    ("[sys.executable, '-m', 'pip', 'uninstall', '-y', 'x']", False),
    ("[sys.executable, '-m', 'pip', 'install', 'x']", True),
    ("['python3', '-mpip', 'install', 'x']", True),
    ("['python3', '-mpip', 'install', '--no-index', 'x']", False),
    ("[sys.executable, '-m', 'pip', 'install', name]", True),
])
def test_python_dash_m_pip_is_judged_as_pip(tmp_path, argv, reported):
    found = _kinds(tmp_path, f"import subprocess, sys\nsubprocess.run({argv})\n")
    assert ("subprocess-net-binary" in found) is reported, found


def test_a_versioned_pip_is_pip(tmp_path):
    rep = _audit(tmp_path, "import subprocess\nsubprocess.run(['pip3.12', 'install', 'x'])\n")
    assert "subprocess-net-binary" in [f["kind"] for f in rep.findings]
    assert "pip3.12" not in report_dict(rep).get("unlisted_programs", [])
    assert _kinds(tmp_path, "import subprocess\nsubprocess.run(['pip3.12', 'list'])\n") == []


def test_a_repeated_list_is_read_as_its_words(tmp_path):
    src = ("import subprocess\nsubprocess.run(['chroot'] + ['x', 'timeout'] * 3 + ['xargs', 'x', 'x', 'curl', "
           f"'{URL}'])\n")
    rep = report_dict(_audit(tmp_path, src))
    # `timeout x` is refused (not a duration), as the same list written out is: no program named `x` is read as run
    assert rep["findings"] == [] and "x" not in rep.get("unlisted_programs", [])
    assert "subprocess-net-binary" in _kinds(tmp_path, f"import subprocess\nsubprocess.run(['nice'] * 3 + ['curl', '{URL}'])\n")
    # a repetition the line does not spell out stands for words it does not spell out: the program after it is read
    assert "unresolved-call" in _kinds(tmp_path, f"import subprocess\nsubprocess.run(['nice'] * n + ['curl', '{URL}'])\n")
    assert _kinds(tmp_path, "import subprocess\nsubprocess.run(['nice'] * n + ['ls', '-l'])\n") == []


def test_wrappers_past_the_depth_read_are_reported_as_not_resolved(tmp_path):
    deep = _kinds(tmp_path, "import subprocess\nsubprocess.run(%r)\n" % (["nice"] * 33 + ["curl", URL],))
    assert "unresolved-call" in deep
    assert "subprocess-net-binary" in _kinds(tmp_path, "import subprocess\nsubprocess.run(%r)\n" % (["nice"] * 32 + ["curl", URL],))


@pytest.mark.parametrize("argv, reported", [
    (["taskset", "0x3", "curl", URL], True),
    (["taskset", "-c", "0,1", "curl", URL], True),
    (["taskset", "-p", "0x3", "1234"], False),
    (["unshare", "-n", "curl", URL], True),
    (["unshare", "--net=/run/netns/x", "-f", "curl", URL], True),
    (["unshare", "-R", "/srv", "curl", URL], True),
    (["nsenter", "-t", "1", "-n", "curl", URL], True),
    (["nsenter", "--help", "curl", URL], False),
])
def test_util_linux_wrappers(tmp_path, argv, reported):
    rep = report_dict(_audit(tmp_path, "import subprocess\nsubprocess.run(%r)\n" % (argv,)))
    assert ("subprocess-net-binary" in [f["kind"] for f in rep["findings"]]) is reported, rep["findings"]
    assert argv[0] not in rep.get("unlisted_programs", [])


def test_a_server_submodule_reached_through_the_package_name(tmp_path):
    assert "inbound-listener" in _kinds(
        tmp_path, "import http\nhttp.server.HTTPServer(('', 8000), H).serve_forever()\n")
    assert _kinds(tmp_path, "import http\nx = http.HTTPStatus.OK\n") == []
    assert "network-import" in _kinds(tmp_path, "import http\nhttp.client.HTTPSConnection('example.org')\n")


# ---------------------------------------------------------------- notebooks
def _notebook(cells) -> str:
    import json
    return json.dumps({"nbformat": 4, "nbformat_minor": 5, "metadata": {}, "cells": cells})


@pytest.mark.parametrize("bad", [{"source": "import socket\n"}, {"cell_type": "Code", "source": "import socket\n"},
                                 {"cell_type": 5, "source": "x"}])
def test_a_cell_with_no_known_type_is_named_as_not_read(tmp_path, bad):
    good = {"cell_type": "code", "source": "import requests\n", "metadata": {}, "outputs": []}
    found = _audit(tmp_path, _notebook([good, bad]), "n.ipynb").findings
    assert ("unparseable-source", 2) in [(f["kind"], f["line"]) for f in found]
    assert ("network-import", 1) in [(f["kind"], f["line"]) for f in found]      # the cell beside it is still read


def test_cells_of_known_types_give_no_such_finding(tmp_path):
    cells = [{"cell_type": t, "source": "x = 1\n", "metadata": {}} for t in ("code", "markdown", "raw")]
    cells[0]["outputs"] = []
    assert _kinds(tmp_path, _notebook(cells), "n.ipynb") == []


# ---------------------------------------------------------------- the shipped source states rules, not history
def test_the_auditor_source_carries_no_correction_history():
    src = Path(n.__file__).read_text(encoding="utf-8")
    assert not re.search(r"Until 20\d\d-\d\d|rounds? of (?:blind )?readers|in every earlier build", src)


# ---------------------------------------------------------------- a package file whose bytes do not decode
@pytest.mark.parametrize("data", [b"# caf\xe9\n", b'"""Biblioth\xe8que."""\n', b"\x00\n", "x = 1\n".encode("utf-16"),
                                  b"# coding: klingon\n", b"\xef\xbb\xbf# coding: latin-1\n"],
                         ids=["latin1-comment", "latin1-docstring", "nul", "utf16", "unknown-codec", "bom-and-cookie"])
@pytest.mark.parametrize("where", ["__init__.py", "pkg/__init__.py"])
def test_an_undecodable_package_file_is_reported_and_the_rest_is_read(tmp_path, data, where):
    target = tmp_path / where
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_bytes(data)
    (tmp_path / "mod.py").write_text("import socket\n", encoding="utf-8")
    found = [(f["file"], f["line"], f["kind"]) for f in audit(tmp_path, label="t").findings]
    assert (where, 0, "unparseable-source") in found
    assert ("mod.py", 1, "network-import") in found


def test_a_package_file_that_decodes_still_extends_its_path(tmp_path):
    (tmp_path / "pkg").mkdir()
    (tmp_path / "pkg" / "__init__.py").write_text(
        "__path__ = __import__('pkgutil').extend_path(__path__, __name__)\n", encoding="utf-8")
    assert n._extends_its_path(tmp_path, "pkg/__init__.py")
    (tmp_path / "pkg" / "__init__.py").write_bytes(b"# caf\xe9\n__path__ = 1\n")
    assert not n._extends_its_path(tmp_path, "pkg/__init__.py")


# ---------------------------------------------------------------- python -m pip: reported unless known to stay here
@pytest.mark.parametrize("words, reported", [
    (["search", "x"], True), (["lock", "x"], True), (["list", "--outdated"], True), (["list", "-o"], True),
    (["list", "--uptodate"], True),
    (["install", "--no-index", "x @ https://e.example/x.whl"], True),
    (["install", "--no-index", "--find-links", "\\\\fs01\\wheels", "x"], True),
    (["install", "--no-index", "--find-links", "file://fs01/wheels", "x"], True),
    (["install", "--no-index", "--find-links=//fs01/wheels", "x"], True),
    (["install", "x"], True),
    (["list"], False), (["freeze"], False), (["uninstall", "-y", "x"], False), (["hash", "x.whl"], False),
    (["debug"], False), (["inspect"], False), (["--version"], False),
    (["install", "--no-index", "x"], False), (["install", "--no-index", "--find-links", "./wheels", "x"], False),
    (["install", "--no-index", "--find-links", "file:///srv/wheels", "x"], False),
    (["download", "--no-index", "-d", "w", "x"], False),
])
def test_pip_is_judged_alike_in_both_spellings(tmp_path, words, reported):
    for argv in (["pip"] + words, ["python3", "-m", "pip"] + words):
        found = _kinds(tmp_path, "import subprocess\nsubprocess.run(%r)\n" % (argv,))
        assert ("subprocess-net-binary" in found) is reported, (argv, found)


def test_python_dash_m_pip_with_words_the_line_does_not_spell_out_is_reported(tmp_path):
    # `--no-index` then a word in a variable: it may be an address, so the install is not known to stay here
    found = _kinds(tmp_path, "import subprocess, sys\nsubprocess.run([sys.executable, '-m', 'pip', 'install', "
                             "'--no-index', name])\n")
    assert "subprocess-net-binary" in found
    assert _kinds(tmp_path, "import subprocess\nsubprocess.run(['python3', '-mpip', '--version'])\n") == []


# ---------------------------------------------------------------- one reason for a NUL byte, decided by the tool
@pytest.mark.parametrize("body", [b"\x00import socket\n", b"#\n\x00import socket\n", b"#\n#\n\x00import socket\n",
                                  b"import socket\nx = 1\x00\n", "import socket\n".encode("utf-16-le")],
                         ids=["line1", "line2", "line3", "end", "utf16-no-bom"])
def test_a_nul_byte_gives_one_reason_wherever_it_is(tmp_path, body):
    lf = _unparsed(tmp_path, body)
    crlf = _unparsed(tmp_path, body.replace(b"\n", b"\r\n"))
    assert [d for _, d in lf[1]] == [d for _, d in crlf[1]]
    (line, detail), = lf[1]
    assert line == 0 and "it holds a NUL byte" in detail
    # the decision is the tool's: it does not change when the interpreter's encoding detection says nothing of NULs
    import tokenize
    real = tokenize.detect_encoding
    tokenize.detect_encoding = lambda readline: ("utf-8", [])
    try:
        assert _unparsed(tmp_path, body)[1] == lf[1]
    finally:
        tokenize.detect_encoding = real


def test_a_file_without_a_nul_keeps_its_reason(tmp_path):
    (line, detail), = _unparsed(tmp_path, b"import socket\nx = '\xff'\n")[1]
    assert "do not decode" in detail and "NUL" not in detail


# ---------------------------------------------------------------- star imports in source order
@pytest.mark.parametrize("src, reported", [
    (f"from mylib import system\nfrom os import *\nsystem('curl {URL}')\n", True),
    (f"from os import *\nfrom mylib import system\nsystem('curl {URL}')\n", False),
    (f"import mylib as system\nfrom os import *\nsystem('curl {URL}')\n", True),
    (f"try:\n    from mylib import system\nexcept ImportError:\n    from os import *\nsystem('curl {URL}')\n", True),
    ("from mylib import CDLL\nfrom ctypes import *\nlib = CDLL('libcurl.so')\n", True),
    (f"def system(c):\n    pass\nfrom os import *\nsystem('curl {URL}')\n", True),
    # a binding that may not run leaves the star import's reading
    ("import sys\nif sys.platform == 'win32':\n    from os import *\nelse:\n    def system(c):\n        print(c)\n"
     "system('dir')\n", True),
])
def test_the_later_binding_of_a_star_name_wins(tmp_path, src, reported):
    found = _kinds(tmp_path, src)
    assert bool({"subprocess-shell", "native-call"} & set(found)) is reported, found


@pytest.mark.parametrize("src", [
    "from os import *\ndef f(*, system=None):\n    if system:\n        system('ls')\n",
    f"from os import *\nf = lambda system: system('curl {URL}')\n",
    "from socket import *\ndef create_server(port):\n    return port\ncreate_server(8080)\n",
    "from ctypes import *\nclass CDLL:\n    pass\nCDLL('x')\n",
    "from os import *\nfor system in ['linux', 'win']:\n    names.append(system)\n",
    "from pickle import *\ndef f(d):\n    load = d['load']\n    return max(load, 1)\n",
    "from subprocess import run\ndef go(run):\n    return list(map(run, [1]))\n",
    "from os import *\nfrom pwn import *\nsystem = elf.symbols['system']\nlog.info(hex(system))\n",
])
def test_a_name_the_file_binds_itself_is_not_the_star_imports(tmp_path, src):
    found = _kinds(tmp_path, src)
    assert not {"subprocess-shell", "inbound-listener", "native-call", "unresolved-call", "dynamic-exec"} & set(found)


def test_a_star_name_is_still_read_where_the_file_does_not_bind_it(tmp_path):
    src = f"from os import *\ndef f(system=None):\n    return system\nsystem('curl {URL}')\n"
    assert "subprocess-shell" in _kinds(tmp_path, src)
    assert "unresolved-call" in _kinds(tmp_path, "from subprocess import *\nlist(map(run, [['ls']]))\n")


@pytest.mark.parametrize("later", ["mylib", "numpy", ".helpers"])
def test_a_later_star_import_of_a_module_with_no_rule_leaves_the_call_unresolved(tmp_path, later):
    name, call = ("load", "load(open('c'))") if later == "numpy" else ("system", f"system('curl {URL}')")
    first = "pickle" if name == "load" else "os"
    found = _kinds(tmp_path, f"from {first} import *\nfrom {later} import *\n{call}\n")
    assert "unresolved-call" in found and not {"subprocess-shell", "dynamic-exec"} & set(found)
    # with no later star import the call is the first module's, and a module of the same standard-library package
    # binds nothing else under that name
    assert "unresolved-call" not in _kinds(tmp_path, f"from {first} import *\n{call}\n")
    assert "native-call" in _kinds(tmp_path, "from ctypes import *\nfrom ctypes.wintypes import *\nWinDLL('x')\n")


# ---------------------------------------------------------------- repetitions and `+` chains of any length
@pytest.mark.parametrize("argv, kind", [
    (f"['nice'] * 17 + ['curl', '{URL}']", "unresolved-call"),
    (f"['curl', '{URL}'] * 9", "subprocess-net-binary"),
    (f"['sudo'] * n + ['curl', '{URL}']", "unresolved-call"),
    (f"(['nice'] * 2) * 2 + ['curl', '{URL}']", "subprocess-net-binary"),
    (f"['nice'] * 2 * 2 + ['curl', '{URL}']", "subprocess-net-binary"),
    (f"['curl'] + ['-s'] + ['-S'] + ['-L'] + ['-f'] + ['{URL}']", "subprocess-net-binary"),
    (f"['nice'] * 2 + ['nice'] * 2 + ['nice'] * 2 + ['nice'] * 2 + ['curl', '{URL}']", "subprocess-net-binary"),
])
def test_a_repetition_or_chain_not_read_in_full_is_not_silent(tmp_path, argv, kind):
    assert kind in _kinds(tmp_path, f"import subprocess\nsubprocess.run({argv})\n")


@pytest.mark.parametrize("argv", ["['ls'] * n + ['-l']", "base + ['--verbose']", f"prefix + ['curl', '{URL}']", "['x', 'timeout'] * 3",
                                  f"['curl', '{URL}'] * -1 + ['ls']", f"['curl', '{URL}'] * 0 + ['ls']"])
def test_a_repetition_or_chain_running_nothing_known_stays_clean(tmp_path, argv):
    assert _kinds(tmp_path, f"import subprocess\nsubprocess.run({argv})\n") == []


def test_a_shell_string_joined_with_plus_is_still_a_shell_string(tmp_path):
    assert "subprocess-shell" in _kinds(tmp_path, "import os\nos.system('curl ' + url)\n")


# ---------------------------------------------------------------- calls that only look at what they are handed
@pytest.mark.parametrize("src", [
    "import subprocess\nhelp(subprocess.run)\n", "import os\nbool(os.system)\n",
    "import logging, subprocess\nlogging.info('using %s', subprocess.run)\n",
    "import typing, subprocess\nT = typing.TypeVar('T', bound=subprocess.Popen)\n",
    "import inspect, subprocess\ninspect.isclass(subprocess.Popen)\ninspect.getmembers(subprocess.Popen)\n",
    "import inspect, subprocess\ninspect.getfullargspec(subprocess.run)\n",
    "import weakref, subprocess\nweakref.ref(subprocess.Popen)\n",
    "import subprocess\nclass P(subprocess.Popen):\n    def f(self):\n        super(subprocess.Popen, self)\n",
    "import zipimport, pkg_resources\npkg_resources.register_loader_type(zipimport.zipimporter, P)\n",
])
def test_a_callable_only_looked_at_is_not_reported(tmp_path, src):
    assert "unresolved-call" not in _kinds(tmp_path, src)


@pytest.mark.parametrize("src", [
    "import functools, subprocess\nfunctools.partial(subprocess.run, ['ls'])\n",
    "import atexit, os\natexit.register(os.system, 'ls')\n",
    "import pytest, subprocess\npytest.raises(OSError, subprocess.run, ['nope'])\n",
])
def test_a_callable_handed_on_to_be_called_is_still_reported(tmp_path, src):
    assert "unresolved-call" in _kinds(tmp_path, src)


# ---------------------------------------------------------------- event-loop keywords and long cell types
@pytest.mark.parametrize("call", ["loop.subprocess_shell(P, cmd='curl https://e.example/x')",
                                  "loop.subprocess_shell(protocol_factory=P, cmd='curl https://e.example/x')"])
def test_an_event_loop_shell_command_given_by_keyword(tmp_path, call):
    src = f"import asyncio\nasync def f():\n    loop = asyncio.get_running_loop()\n    await {call}\n"
    assert "subprocess-shell" in _kinds(tmp_path, src)
    assert "subprocess-shell" not in _kinds(tmp_path, src.replace("subprocess_shell", "run_in_executor"))


def test_a_long_cell_type_is_shown_with_both_quotes(tmp_path):
    bad = {"cell_type": "c" * 60, "source": "x"}
    detail, = [f["detail"] for f in _audit(tmp_path, _notebook([bad]), "n.ipynb").findings
               if f["kind"] == "unparseable-source"]
    assert "'" + "c" * 40 + "'..." in detail
    short = {"cell_type": "Code", "source": "x"}
    assert any("'Code'," in f["detail"] for f in _audit(tmp_path, _notebook([short]), "n.ipynb").findings)


# ---------------------------------------------------------------- a long dotted module name costs what its parse does
def test_a_long_dotted_import_is_read_in_linear_time(tmp_path, monkeypatch):
    # Python's own parser takes seconds on the longer name, so its time is measured inside the reading and left out
    import ast
    import time
    parse, parsing = ast.parse, []

    def timed(*args, **kwargs):
        t0 = time.process_time()
        try:
            return parse(*args, **kwargs)
        finally:
            parsing.append(time.process_time() - t0)

    monkeypatch.setattr(ast, "parse", timed)
    times = []
    for k in (10000, 40000):
        src = "import socket\nimport a" + ".b" * k + "\n"
        parsing.clear()
        t0 = time.process_time()
        found = _kinds(tmp_path, src)
        times.append(time.process_time() - t0 - sum(parsing))
        assert "network-import" in found and parsing
    # four times the components: well under the sixteen times a cost that grows with the square would take
    assert times[1] < max(8 * times[0], 0.5), times


# ---------------------------------------------------------------- the module-name sets, measured once each
_THIRD_PARTY = ["django.db.models", "google.cloud.storage", "numpy.linalg", "pandas.core.frame", "sklearn.svm",
                "matplotlib.pyplot", "scipy.sparse.linalg", "yaml.loader", "attr.validators", "click.testing"]


def _package_tree(root: Path, files: int) -> None:
    for k in range(files):
        d = root / f"p{k % 50}" / f"s{k % 7}"
        d.mkdir(parents=True, exist_ok=True)
        (d / "__init__.py").write_text("", encoding="utf-8")
        (d.parent / "__init__.py").write_text("", encoding="utf-8")
        (d / f"m{k}.py").write_text("".join(f"from {_THIRD_PARTY[(k + j) % 10]} import x{j}\n" for j in range(8)),
                                    encoding="utf-8")


def test_a_tree_of_dotted_imports_is_read_in_linear_time(tmp_path):
    import time
    warm = tmp_path / "warm"
    warm.mkdir()
    _package_tree(warm, 20)
    audit(warm, label="t")
    times = []
    for files in (250, 2000):
        root = tmp_path / str(files)
        root.mkdir()
        _package_tree(root, files)
        t0 = time.process_time()
        rep = audit(root, label="t")
        times.append(time.process_time() - t0)
        assert len(rep.findings) == 8 * files // 5
    # eight times the files: a cost that grows with the square would take sixty-four times as long
    assert times[1] < max(10 * times[0], 1.5), times


class _CountedNames(frozenset):
    """A set of module names that counts how often it is read whole."""
    reads = 0

    def __iter__(self):
        self.reads += 1
        return super().__iter__()


def test_each_module_set_is_measured_once(tmp_path):
    # sets cached by earlier tests can fill the cache to its bound, which clears it once; start from an empty one
    n._PREFIX_DEPTH.clear()
    tree = _CountedNames({"a.b.c", "a"})
    other = _CountedNames({"x.y"})
    for _ in range(5):
        assert n._has_dotted_prefix(["a", "b", "c", "d"], tree, 2, 5)
        assert not n._has_dotted_prefix(["a", "b", "c", "d"], other, 2, 5)
        assert not n._has_dotted_prefix(["x", "z"], other, 2, 3)
    # sets used in turn are each read whole once, not once per call
    assert (tree.reads, other.reads) == (1, 1)


# ---------------------------------------------------------------- pip: a place on another machine in any word
_SHARE_WORDS = [
    ["install", "--no-index", "\\\\fs01\\share\\x-1.0-py3-none-any.whl"],
    ["install", "--no-index", "//fs01/share/x-1.0-py3-none-any.whl"],
    ["install", "--no-index", "file://fs01/share/x-1.0-py3-none-any.whl"],
    ["install", "--no-index", "x@file://fs01/share/x.whl"],
    ["install", "--no-index", "-r", "\\\\fs01\\share\\req.txt"],
    ["install", "--no-index", "-c", "\\\\fs01\\share\\c.txt", "x"],
    ["install", "--no-index", "-e", "\\\\fs01\\share\\src"],
    ["install", "--no-index", "--target", "\\\\fs01\\share\\site", "x"],
    ["install", "--no-index", "--prefix", "//fs01/share", "x"],
    ["install", "--no-index", "--report", "\\\\fs01\\share\\r.json", "x"],
    ["download", "--no-index", "-d", "\\\\fs01\\share\\out", "x"],
    ["wheel", "--no-index", "-w", "//fs01/share/w", "x"],
    ["--cert", "\\\\fs01\\share\\ca.pem", "install", "--no-index", "x"],
    ["--cache-dir", "\\\\fs01\\share\\cache", "install", "--no-index", "x"],
    ["--log", "\\\\fs01\\share\\pip.log", "install", "--no-index", "x"],
    ["install", "--no-index", "--find-link", "\\\\fs01\\share\\w", "x"],
    ["install", "--no-index", "--target=//fs01/share/site", "x"],
    ["install", "--no-index", "-r\\\\fs01\\share\\req.txt"],
    ["uninstall", "-y", "-r", "https://e.example/req.txt"],
    ["uninstall", "-y", "-r", "\\\\fs01\\share\\req.txt"],
    ["inspect", "--path", "\\\\fs01\\share\\site"],
    ["list", "--outd"], ["list", "-lo"], ["list", "-ou"],
]
_LOCAL_WORDS = [
    ["show", "https://e.example/x"], ["config", "set", "global.index-url", "https://e.example/simple"],
    ["-v", "list"], ["install", "--no-index", "--find-links", "file:///C:/wheels", "x"],
    ["install", "--no-index", "--find-links", "file://localhost/srv/w", "x"],
    ["install", "--no-index", "x @ file:///srv/x.whl"], ["install", "--no-index", "-r", "requirements.txt"],
    ["install", "--no-index", "--target", "C:\\site", "x"], ["list", "-l"], ["uninstall", "-y", "-r", "req.txt"],
]


@pytest.mark.parametrize("words", _SHARE_WORDS, ids=lambda w: " ".join(w)[:40])
def test_pip_naming_a_place_elsewhere_is_reported_in_both_spellings(tmp_path, words):
    for argv in (["pip"] + words, ["python3", "-m", "pip"] + words):
        found = _kinds(tmp_path, "import subprocess\nsubprocess.run(%r)\n" % (argv,))
        assert "subprocess-net-binary" in found, (argv, found)


@pytest.mark.parametrize("words", _LOCAL_WORDS, ids=lambda w: " ".join(w)[:40])
def test_pip_naming_only_places_here_is_not(tmp_path, words):
    for argv in (["pip"] + words, ["python3", "-m", "pip"] + words):
        found = _kinds(tmp_path, "import subprocess\nsubprocess.run(%r)\n" % (argv,))
        assert "subprocess-net-binary" not in found, (argv, found)


# ---------------------------------------------------------------- a call is read against the binding in force there
@pytest.mark.parametrize("src, kind", [
    (f"from os import *\nsystem('curl {URL}')\nsystem = print\n", "subprocess-shell"),
    (f"from subprocess import *\nrun(['curl', '{URL}'])\ndef run():\n    pass\n", "subprocess-net-binary"),
    ("from ctypes import *\nlib = CDLL('libcurl.so')\nclass CDLL:\n    pass\n", "native-call"),
    (f"from os import *\nsystem('curl {URL}')\nfrom mylib import system\n", "subprocess-shell"),
    (f"from os import *\ndef main():\n    system('curl {URL}')\nmain()\nsystem = print\n", "subprocess-shell"),
    (f"from subprocess import *\ncall(['curl', '{URL}'])\ndef call(*a):\n    pass\n", "subprocess-net-binary"),
])
def test_a_call_before_a_later_binding_is_the_star_imports(tmp_path, src, kind):
    assert kind in _kinds(tmp_path, src)


@pytest.mark.parametrize("src", [
    f"from os import *\nsystem = print\nsystem('curl {URL}')\n",
    f"from os import *\ndef system(c):\n    pass\ndef main():\n    system('curl {URL}')\nmain()\n",
    f"from os import *\nfor system in [print]:\n    pass\nsystem('curl {URL}')\n",
    f"from os import *\nwith open('x') as system:\n    system('curl {URL}')\n",
])
def test_a_call_after_a_later_binding_is_the_files_own(tmp_path, src):
    assert "subprocess-shell" not in _kinds(tmp_path, src)


# ---------------------------------------------------------------- a name handed on, read in its own scope and place
@pytest.mark.parametrize("src", [
    f"import threading\nfrom subprocess import run\ndef main(run=False):\n    return run\n"
    f"threading.Thread(target=run, args=(['curl', '{URL}'],)).start()\n",
    "import atexit\nfrom os import system\nclass A:\n    def system(self):\n        pass\natexit.register(system, 'ls')\n",
    "from subprocess import call\nnames = [call for call in ('a', 'b')]\nlist(map(call, cmds))\n",
    "import concurrent.futures as cf\nfrom pickle import loads\nkey = lambda loads: loads\n"
    "cf.ThreadPoolExecutor().submit(loads, b'x')\n",
    "import threading\nfrom subprocess import run\nthreading.Thread(target=run).start()\nrun = None\n",
])
def test_a_callable_handed_on_where_the_name_is_still_it(tmp_path, src):
    assert "unresolved-call" in _kinds(tmp_path, src)


@pytest.mark.parametrize("src", [
    "import threading\nfrom subprocess import run\nrun = None\nthreading.Thread(target=run).start()\n",
    "from subprocess import run\ndef go(run):\n    return list(map(run, [1]))\n",
])
def test_a_name_bound_again_before_it_is_handed_on_is_not_the_callable(tmp_path, src):
    assert "unresolved-call" not in _kinds(tmp_path, src)


# ---------------------------------------------------------------- a later star import of a standard-library module
@pytest.mark.parametrize("later", ["tkinter", "math", "typing", "struct", "time", "ctypes.wintypes", "collections",
                                   "shutil", "sys", "io", "os.path"])
def test_a_later_standard_library_star_import_binding_none_of_the_names_keeps_the_reading(tmp_path, later):
    assert "subprocess-shell" in _kinds(tmp_path, f"from os import *\nfrom {later} import *\nsystem('curl {URL}')\n")
    assert "network-call" in _kinds(
        tmp_path, f"from socket import *\nfrom {later} import *\ncreate_connection(('example.org', 80))\n")


@pytest.mark.parametrize("src", [
    "from os import *\nfrom platform import *\nif system() == 'Windows':\n    pass\n",
    "from pickle import *\nfrom json import *\ncfg = load(open('c.json'))\n",
    "import threading\nfrom subprocess import *\nfrom asyncio.runners import *\nthreading.Thread(target=run).start()\n",
])
def test_a_later_standard_library_star_import_binding_the_name_makes_it_that_modules(tmp_path, src):
    found = _kinds(tmp_path, src)
    assert not {"subprocess-shell", "dynamic-exec", "unresolved-call", "subprocess-net-binary"} & set(found), found


def test_the_standard_library_star_table_names_what_this_python_exports(tmp_path):
    # imported by name, so this file imports nothing it does not name; a module that reaches the network
    # (`xmlrpc`, `asyncio.streams`) or exists on another system only (`posix`, `nt`, `popen_fork`) is not checked here
    import ast  # noqa: F401
    import asyncio.runners  # noqa: F401
    import asyncio.subprocess  # noqa: F401
    import cProfile  # noqa: F401
    import json  # noqa: F401
    import operator  # noqa: F401
    import pdb  # noqa: F401
    import platform  # noqa: F401
    import plistlib  # noqa: F401
    import profile  # noqa: F401
    import sys
    import tomllib  # noqa: F401
    import unittest.mock  # noqa: F401
    import xml.dom.expatbuilder  # noqa: F401
    import xml.dom.minidom  # noqa: F401
    import xml.dom.pulldom  # noqa: F401
    import xml.etree.ElementTree  # noqa: F401
    import _operator  # noqa: F401
    import _pickle  # noqa: F401
    checked = 0
    for mod, (_, names) in sorted(n._STDLIB_STAR_BINDS.items()):
        m = sys.modules.get(mod)
        if m is None:
            continue
        exported = getattr(m, "__all__", None)
        exported = set(exported) if exported is not None else {x for x in dir(m) if not x.startswith("_")}
        assert names <= exported, (mod, names - exported)
        checked += 1
    assert checked >= 15


# ---------------------------------------------------------------- products of constants, deep products, starred chains
@pytest.mark.parametrize("argv", [
    f"2 * 3 * ['curl', '{URL}']", f"(2 * 3) * ['curl', '{URL}']",
    f"(((((['curl', '{URL}'] * 1) * 1) * 1) * 1) * 1) * 1",
    "(" * 40 + f"['curl', '{URL}']" + " * 1)" * 40,
    f"['nice'] * (2 * 2) + ['curl', '{URL}']",
])
def test_a_product_of_constants_or_a_deep_product_is_read(tmp_path, argv):
    assert "subprocess-net-binary" in _kinds(tmp_path, f"import subprocess\nsubprocess.run({argv})\n")


@pytest.mark.parametrize("argv", [f"2 * -1 * ['curl', '{URL}']", f"(2 * 0) * ['curl', '{URL}']", "2 * 3 * ['ls']"])
def test_a_product_giving_no_network_program_stays_clean(tmp_path, argv):
    assert _kinds(tmp_path, f"import subprocess\nsubprocess.run({argv})\n") == []


@pytest.mark.parametrize("call", [
    f"asyncio.create_subprocess_exec(*(['curl'] + ['{URL}']))",
    f"asyncio.create_subprocess_exec(*(['nice'] * 2 + ['curl', '{URL}']))",
    f"loop.subprocess_exec(P, *(['curl'] + ['{URL}']))",
])
def test_a_starred_chain_is_read_in_place(tmp_path, call):
    src = f"import asyncio\nasync def f(loop):\n    await {call}\n"
    assert "subprocess-net-binary" in _kinds(tmp_path, src)
    assert "subprocess-net-binary" not in _kinds(tmp_path, src.replace("'curl'", "'ls'"))


def test_a_keyword_shell_command_on_an_object_that_is_not_a_loop(tmp_path):
    src = ("import asyncio\nclass A:\n    def subprocess_shell(self, cmd):\n        pass\n"
           f"A().subprocess_shell(cmd='curl {URL}')\n")
    assert "subprocess-shell" not in _kinds(tmp_path, src)
    assert "subprocess-shell" in _kinds(tmp_path, src.replace("A().subprocess_shell(", "loop.subprocess_shell(P, "))


# ---------------------------------------------------------------- a name imported by name beside a star import
@pytest.mark.parametrize("src", [
    f"from os import *\nfrom os import system\ndef main():\n    system('curl {URL}')\nmain()\nsystem = print\n",
    f"from os import *\nfrom os import system\ndef f(x=system('curl {URL}')):\n    pass\nsystem = print\n",
    f"from os import *\nfrom os import system\nclass A:\n    def m(self):\n        system('curl {URL}')\n"
    "A().m()\ndef system(c):\n    pass\n",
    # run by the class statement below it (`__init_subclass__`), before the rebinding, with no call written there
    f"from os import *\nfrom os import system\nclass Base:\n    def __init_subclass__(cls):\n        system('curl {URL}')\n"
    "class A(Base):\n    pass\nsystem = print\n",
])
def test_a_name_imported_by_name_keeps_that_reading_beside_a_star_import(tmp_path, src):
    assert "subprocess-shell" in _kinds(tmp_path, src)


def test_a_name_imported_by_name_from_a_module_with_no_rule_is_that_module_s(tmp_path):
    src = f"from os import *\nfrom mylib import system\nsystem('curl {URL}')\n"
    assert not {"subprocess-shell", "unresolved-call"} & set(_kinds(tmp_path, src))
    # the star import after it binds the name again
    assert "subprocess-shell" in _kinds(tmp_path, f"from mylib import system\nfrom os import *\nsystem('curl {URL}')\n")


# ---------------------------------------------------------------- default values run where the function is defined
@pytest.mark.parametrize("src", [
    f"from os import *\ndef f(x=system('curl {URL}')):\n    pass\nsystem = print\n",
    f"from os import *\ndef f(*, x=system('curl {URL}')):\n    pass\nsystem = print\n",
    f"from os import *\ng = lambda x=system('curl {URL}'): x\nsystem = print\n",
    f"from os import *\nclass A:\n    def m(self, x=system('curl {URL}')):\n        pass\nsystem = print\n",
])
def test_a_default_value_is_read_where_the_function_is_defined(tmp_path, src):
    assert "subprocess-shell" in _kinds(tmp_path, src)


def test_a_call_in_a_function_body_is_still_read_against_the_end_of_the_module(tmp_path):
    src = f"from os import *\ndef f(x=None):\n    system('curl {URL}')\nsystem = print\n"
    assert not {"subprocess-shell", "unresolved-call"} & set(_kinds(tmp_path, src))


# ---------------------------------------------------------------- a `for` target is bound only if the loop runs
@pytest.mark.parametrize("src", [
    f"from os import *\nfor system in []:\n    pass\nsystem('curl {URL}')\n",
    f"from os import *\nfor system in names:\n    pass\ndef main():\n    system('curl {URL}')\n",
    f"from os import *\nfor system in []:\n    pass\nelse:\n    system('curl {URL}')\n",
])
def test_a_call_after_a_for_loop_binding_the_name_is_not_resolved(tmp_path, src):
    found = _kinds(tmp_path, src)
    assert "unresolved-call" in found and "subprocess-shell" not in found, found


def test_inside_the_loop_the_for_target_is_the_loop_s(tmp_path):
    src = f"from os import *\nfor system in [print]:\n    system('curl {URL}')\n"
    assert not {"subprocess-shell", "unresolved-call"} & set(_kinds(tmp_path, src))


# ---------------------------------------------------------------- a tree module named like a standard-library one
def _tree_kinds(root: Path, files: dict) -> list:
    root.mkdir()
    for rel, text in files.items():
        (root / rel).write_text(text, encoding="utf-8")
    return [f["kind"] for f in audit(root, label="t").findings]


@pytest.mark.parametrize("later, module", [("platform", "from os import system\n"),
                                           ("types", "def system(c):\n    return c\n")])
def test_a_star_import_of_a_tree_module_named_like_the_standard_library_s_is_not_resolved(tmp_path, later, module):
    m = f"from os import *\nfrom {later} import *\nsystem('curl {URL}')\n"
    assert "unresolved-call" in _tree_kinds(tmp_path / "tree", {"m.py": m, f"{later}.py": module})
    # without the tree's module, the standard library's is read
    assert "unresolved-call" not in _tree_kinds(tmp_path / "plain", {"m.py": m})


# ---------------------------------------------------------------- a standard-library module the tables do not list
@pytest.mark.parametrize("src, kind", [
    ("from pickle import *\nfrom tomllib._parser import *\nloads(b'x')\n", "dynamic-exec"),
    (f"from os import *\nfrom re._parser import *\nsystem('curl {URL}')\n", "subprocess-shell"),
    (f"from os import *\nfrom imp import *\nsystem('curl {URL}')\n", "subprocess-shell"),
    (f"from os import *\nfrom json.nosuch import *\nsystem('curl {URL}')\n", "subprocess-shell"),
])
def test_a_star_import_of_a_standard_library_module_not_listed_is_not_resolved(tmp_path, src, kind):
    found = _kinds(tmp_path, src)
    assert "unresolved-call" in found and kind not in found, found
    # the call without that star import is the earlier star import's
    assert kind in _kinds(tmp_path, "".join(x for x in src.splitlines(True) if x.count("import *") == 0
                                            or x == src.splitlines(True)[0]))


def test_the_star_tables_name_standard_library_modules_once():
    assert not set(n._STDLIB_STAR_NONE) & set(n._STDLIB_STAR_BINDS)
    assert not (set(n._STDLIB_STAR_NONE) | set(n._STDLIB_STAR_BINDS)) & set(n._STAR_BOUND)
    stdlib = n.STDLIB_MODULE_NAMES | n.PRIVATE_STDLIB_MODULE_NAMES
    assert all(m.split(".")[0] in stdlib for m in set(n._STDLIB_STAR_NONE) | set(n._STDLIB_STAR_BINDS))


# A fresh interpreter (`-I`) imports every table module this test names, by name, and nothing else of the tables:
# what pytest or this package imported before cannot stand in for an import this test does not make. The modules
# not built on every system are imported where they exist.
_TABLE_CHILD = """
import json, sys
import abc, argparse, array, atexit, base64, binascii, bisect, builtins, bz2, calendar, cmath
import codecs, collections, collections.abc, colorsys, concurrent.futures, configparser
import contextlib, contextvars, copy, copyreg, csv, dataclasses, datetime, decimal, difflib
import dis, doctest, enum, errno, fnmatch, fractions, functools, gc, genericpath, getopt
import getpass, gettext, glob, gzip, hashlib, heapq, hmac, html, importlib, inspect, io
import itertools, keyword, locale, logging, lzma, math, mmap, ntpath, numbers, opcode
import os.path, pathlib, posixpath, pprint, pyexpat, queue, random, re, reprlib, sched
import secrets, select, selectors, shlex, shutil, signal, sqlite3, sqlite3.dbapi2, stat
import statistics, string, stringprep, struct, tarfile, tempfile, textwrap, threading
import time, timeit, token, tokenize, traceback, types, typing, unicodedata, uuid
import warnings, weakref, xml.dom.minicompat, zipfile, zlib
import ast, asyncio.runners, asyncio.subprocess, cProfile, operator, pdb, platform, plistlib, profile
import tomllib, unittest.mock, xml.dom.expatbuilder, xml.dom.minidom, xml.dom.pulldom, xml.etree.ElementTree
import _operator, _pickle
try:
    import tkinter, tkinter.colorchooser, tkinter.constants, tkinter.filedialog, tkinter.font
    import tkinter.messagebox, tkinter.scrolledtext, tkinter.simpledialog, tkinter.ttk
    import turtle
except ImportError:
    pass
try:
    import winreg
except ImportError:
    pass
try:
    import ctypes.wintypes
except (ImportError, ValueError):
    pass
rule = set(json.loads(sys.argv[1]))
out = {}
for name in json.loads(sys.argv[2]):
    m = sys.modules.get(name)
    if m is None:
        out[name] = None
        continue
    names = getattr(m, "__all__", None)
    names = set(names) if names is not None else {x for x in vars(m) if not x.startswith("_")}
    out[name] = sorted(x for x in names if x in rule and hasattr(m, x))
print(json.dumps(out))
"""
# Of `_STDLIB_STAR_BINDS`: the modules that reach the network, exist on another system only, or are gone from this
# Python, which the child does not import
_TABLE_NOT_IMPORTED = {"asyncio.streams", "asyncio.windows_utils", "curses.has_key", "importlib.metadata.diagnose",
                       "multiprocessing.popen_fork", "multiprocessing.popen_forkserver",
                       "multiprocessing.popen_spawn_posix", "multiprocessing.popen_spawn_win32", "nt", "posix",
                       "_socket", "xml.etree.cElementTree", "xmlrpc.client", "xmlrpc.server"}
_TABLE_OPTIONAL = {"winreg", "ctypes.wintypes", "turtle"}       # and every `tkinter` module


def _table_imports() -> set:
    import ast
    return {a.name for x in ast.walk(ast.parse(_TABLE_CHILD)) if isinstance(x, ast.Import) for a in x.names}


def _table_exports(modules) -> dict:
    import json
    import subprocess
    import sys
    rule_names = sorted({nm for _, nm in n._RULE_PAIRS})
    done = subprocess.run([sys.executable, "-I", "-c", _TABLE_CHILD, json.dumps(rule_names), json.dumps(sorted(modules))],
                          capture_output=True, text=True, timeout=300, stdin=subprocess.DEVNULL)
    assert done.returncode == 0, done.stderr[-2000:]
    return json.loads(done.stdout.strip().splitlines()[-1])


def test_every_module_read_as_binding_no_rule_name_binds_none_here():
    # the table may not hold a module the child does not import by name
    assert set(n._STDLIB_STAR_NONE) <= _table_imports(), sorted(set(n._STDLIB_STAR_NONE) - _table_imports())
    for optional in ("tkinter", "winreg", "ctypes.wintypes"):  # not built on every system
        assert optional in n._STDLIB_STAR_NONE
    found = _table_exports(n._STDLIB_STAR_NONE)
    unchecked = {mod for mod, names in found.items() if names is None}
    assert unchecked <= _TABLE_OPTIONAL | {x for x in n._STDLIB_STAR_NONE if x.startswith("tkinter")}, sorted(unchecked)
    assert not {mod: names for mod, names in found.items() if names}, {mod: names for mod, names in found.items() if names}


def test_every_module_read_as_binding_rule_names_binds_exactly_those_here():
    # each module of the table is imported by name in the child, or named as one it does not import
    assert set(n._STDLIB_STAR_BINDS) == (set(n._STDLIB_STAR_BINDS) & _table_imports()) | _TABLE_NOT_IMPORTED, \
        sorted(set(n._STDLIB_STAR_BINDS) ^ ((set(n._STDLIB_STAR_BINDS) & _table_imports()) | _TABLE_NOT_IMPORTED))
    found = _table_exports(set(n._STDLIB_STAR_BINDS) - _TABLE_NOT_IMPORTED)
    checked = 0
    for mod, (_, names) in sorted(n._STDLIB_STAR_BINDS.items()):
        if mod in _TABLE_NOT_IMPORTED or (found[mod] is None and mod in _TABLE_OPTIONAL):
            continue
        assert found[mod] == sorted(names), (mod, found[mod], sorted(names))
        checked += 1
    assert checked >= 18


# ---------------------------------------------------------------- the rows above test what they name
@pytest.mark.parametrize("src, line, kind", [
    ("from os import *\nfrom platform import *\nsystem('curl https://e.example/x')\n", "from platform import *\n",
     "subprocess-shell"),
    ("from pickle import *\nfrom json import *\ncfg = load(open('c.json', 'rb'))\n", "from json import *\n",
     "dynamic-exec"),
    ("import threading\nfrom subprocess import *\nfrom asyncio.runners import *\nthreading.Thread(target=run).start()\n",
     "from asyncio.runners import *\n", "unresolved-call"),
    ("from logging.config import *\nfrom turtle import *\nlisten()\n", "from turtle import *\n", "inbound-listener"),
])
def test_a_later_star_import_binding_the_name_is_what_removes_the_finding(tmp_path, src, line, kind):
    assert kind not in _kinds(tmp_path, src)
    assert kind in _kinds(tmp_path, src.replace(line, ""))


# ---------------------------------------------------------------- a named import handed on in a function
def test_a_named_import_handed_on_in_a_function_run_before_a_rebinding(tmp_path):
    src = (f"import atexit\nfrom os import system\ndef go():\n    atexit.register(system, 'curl {URL}')\ngo()\n"
           "system = None\n")
    assert "unresolved-call" in _kinds(tmp_path, src)
    # the function runs after the rebinding: what it hands on is None
    assert "unresolved-call" not in _kinds(tmp_path, src.replace("go()\nsystem = None\n", "system = None\ngo()\n"))


# ---------------------------------------------------------------- pip --no-index with a word not spelled out
@pytest.mark.parametrize("words", [["install", "--no-index", "PKG"], ["install", "--no-index", "-f", "PKG", "x"],
                                   ["download", "--no-index", "-d", "PKG", "x"], ["wheel", "PKG", "--no-index"]])
def test_pip_no_index_with_a_word_the_line_does_not_spell_out_is_reported_in_both_spellings(tmp_path, words):
    for head in (["'pip'"], ["sys.executable", "'-m'", "'pip'"]):
        argv = ", ".join(head + [w if w == "PKG" else repr(w) for w in words]).replace("PKG", "name")
        found = _kinds(tmp_path, f"import subprocess, sys\nsubprocess.run([{argv}])\n")
        assert "subprocess-net-binary" in found, (argv, found)
        # every word spelled out and naming this machine: not reported
        spelled = argv.replace("name", "'./wheels'")
        assert "subprocess-net-binary" not in _kinds(tmp_path, f"import subprocess, sys\nsubprocess.run([{spelled}])\n")


# ---------------------------------------------------------------- a run of star imports costs one look per call
def test_calls_after_a_run_of_unknown_star_imports_are_read_in_linear_time(tmp_path):
    import time
    times = []
    for k in (3000, 12000):
        src = "from os import *\n" + "".join(f"from mylib{i} import *\n" for i in range(k)) + "system('x')\n" * k
        t0 = time.process_time()
        found = _kinds(tmp_path, src)
        times.append(time.process_time() - t0)
        assert found.count("unresolved-call") == k
    # four times the star imports and four times the calls: a cost that grows with their product takes sixteen times
    assert times[1] < max(8 * times[0], 1.0), times


# ---------------------------------------------------------------- a binding that may not run never ends a rule reading
_RUN = f"run(['curl', '{URL}'])\n"


@pytest.mark.parametrize("src, kind", [
    (f"try:\n    from subprocess import run\nexcept ImportError:\n    from mylib import run\n{_RUN}", "subprocess-net-binary"),
    (f"try:\n    from mylib import run\nexcept ImportError:\n    from subprocess import run\n{_RUN}", "subprocess-net-binary"),
    (f"from subprocess import run\nif DEBUG:\n    from mylib import run\n{_RUN}", "subprocess-net-binary"),
    (f"from subprocess import run\ndef helper():\n    from mylib import run\n    return run\n{_RUN}", "subprocess-net-binary"),
    (f"from os import *\nfrom os import system\nif DEBUG:\n    from mylib import system\nsystem('curl {URL}')\n",
     "subprocess-shell"),
    (f"from nt import system\nif DEBUG:\n    from mylib import system\nsystem('curl {URL}')\n", "subprocess-shell"),
])
def test_a_name_imported_by_name_from_a_rule_s_module_and_from_another_is_not_resolved(tmp_path, src, kind):
    found = _kinds(tmp_path, src)
    assert "unresolved-call" in found and kind not in found, found
    # the other module's import alone: not reported; the rule's alone: its kind
    lines = src.splitlines(True)
    other = next(x for x in lines if "mylib" in x)
    rule = next(x for x in lines if "import" in x and "mylib" not in x and "*" not in x)
    call = lines[-1]
    assert not {"unresolved-call", kind} & set(_kinds(tmp_path, other.strip() + "\n" + call))
    assert kind in _kinds(tmp_path, rule.strip() + "\n" + call)


def test_a_relative_import_of_the_name_is_another_module(tmp_path):
    src = f"try:\n    from subprocess import run\nexcept ImportError:\n    from .compat import run\n{_RUN}"
    found = _kinds(tmp_path, src, "pkg_m.py")
    assert "unresolved-call" in found and "subprocess-net-binary" not in found, found
    assert "subprocess-net-binary" in _kinds(tmp_path, f"from subprocess import run\n{_RUN}", "pkg_m.py")


def test_a_call_before_every_binding_taken_to_run_is_read_as_the_end_of_the_module(tmp_path):
    src = f"system('curl {URL}')\nfrom os import *\nif X:\n    from platform import *\n"
    found = _kinds(tmp_path, src)
    assert "unresolved-call" in found and "subprocess-shell" not in found, found
    # the end of the module's body surely binds the rule callable: its kind
    assert "subprocess-shell" in _kinds(tmp_path, f"system('curl {URL}')\nfrom os import *\n")
    # a name imported by name and not star-bound keeps that import's reading there, the file's own binding after it
    handed = ("import threading\ntry:\n    pass\nexcept ImportError:\n    from subprocess import run\n"
              "threading.Thread(target=run).start()\nrun = None\n")
    assert "unresolved-call" in _kinds(tmp_path, handed)


def test_a_name_imported_by_name_from_two_modules_with_no_rule_stays_clean(tmp_path):
    for src in (f"from mylib import run\nif DEBUG:\n    from otherlib import run\n{_RUN}",
                "try:\n    from subprocess import run\nexcept ImportError:\n    from mylib import run\nrun(['echo', 'hi'])\n"):
        assert not {"unresolved-call", "subprocess-net-binary"} & set(_kinds(tmp_path, src)), src
    # the same rule import twice is read as that import
    same = f"from subprocess import run\nif DEBUG:\n    from subprocess import run\n{_RUN}"
    assert "subprocess-net-binary" in _kinds(tmp_path, same)


@pytest.mark.parametrize("src, kind", [
    ("from pickle import *\nif FLAG:\n    from json import *\nloads(b'x')\n", "dynamic-exec"),
    ("from pickle import *\nif FLAG:\n    pass\nelse:\n    from json import *\nloads(b'x')\n", "dynamic-exec"),
    ("try:\n    from pickle import *\nexcept ImportError:\n    from json import *\nloads(b'x')\n", "dynamic-exec"),
    (f"from os import *\nfor _ in []:\n    from platform import *\nsystem('curl {URL}')\n", "subprocess-shell"),
    (f"from os import *\nwhile X:\n    from platform import *\n    break\nsystem('curl {URL}')\n", "subprocess-shell"),
    (f"from os import *\nwith ctx():\n    from platform import *\nsystem('curl {URL}')\n", "subprocess-shell"),
    (f"from os import *\nmatch X:\n    case 1:\n        from platform import *\nsystem('curl {URL}')\n", "subprocess-shell"),
    (f"from os import *\ntry:\n    pass\nfinally:\n    from platform import *\nsystem('curl {URL}')\n", "subprocess-shell"),
])
def test_a_star_import_inside_a_compound_statement_s_body_may_not_run(tmp_path, src, kind):
    found = _kinds(tmp_path, src)
    assert "unresolved-call" in found and kind not in found, found
    # the same star import as a statement of the module's body runs: the name is that module's own
    flat = "".join(x.lstrip() for x in src.splitlines(True) if "import" in x) + src.splitlines(True)[-1]
    assert not {"unresolved-call", kind} & set(_kinds(tmp_path, flat)), flat


@pytest.mark.parametrize("src", [
    f"for system in [1]:\n    from os import *\n    pass\nsystem('curl {URL}')\n",
    f"for system in xs:\n    from os import *\n    pass\nsystem('curl {URL}')\n",
    f"for system in xs:\n    from os import *\nsystem('curl {URL}')\n",
    f"for system in xs:\n    from os import *\n    pass\ndef f():\n    system('curl {URL}')\nf()\n",
    f"system = print\nfor system in xs:\n    from os import *\n    pass\nsystem('curl {URL}')\n",
    f"from mylib import *\nfor system in []:\n    from os import *\n    pass\nsystem('curl {URL}')\n",
])
def test_a_rule_star_import_inside_a_for_loop_s_body_is_not_lost_after_the_loop(tmp_path, src):
    found = _kinds(tmp_path, src)
    assert "unresolved-call" in found and "subprocess-shell" not in found, found
    # bound again after the loop: the file's own
    again = re.sub(r"\n(?=system\('curl|def f)", "\nsystem = print\n", src, count=1)
    assert again.count("system = print") == src.count("system = print") + 1, again
    assert not {"unresolved-call", "subprocess-shell", "unparseable-source"} & set(_kinds(tmp_path, again)), again


def test_the_same_rule_binding_before_a_for_loop_and_in_its_body_is_that_binding(tmp_path):
    src = f"from os import *\nfor system in xs:\n    from os import *\n    pass\nsystem('curl {URL}')\n"
    found = _kinds(tmp_path, src)
    assert "subprocess-shell" in found and "unresolved-call" not in found, found
    # another star import between them: not resolved
    assert "unresolved-call" in _kinds(tmp_path, src.replace("for system", "from mylib import *\nfor system"))


def test_a_call_after_only_a_for_loop_s_binding_is_the_loop_s(tmp_path):
    src = f"for system in [print]:\n    pass\nsystem('curl {URL}')\nfrom os import *\n"
    assert not {"unresolved-call", "subprocess-shell"} & set(_kinds(tmp_path, src))
    # with no binding before it, a call is read against the binding at the end of the module's body
    assert "subprocess-shell" in _kinds(tmp_path, f"system('curl {URL}')\nfrom os import *\n")


@pytest.mark.parametrize("module, name, call, kind", [
    ("nt", "system", f"system('curl {URL}')", "subprocess-shell"),
    ("posix", "system", f"system('curl {URL}')", "subprocess-shell"),
    ("nt", "execv", f"execv('/usr/bin/curl', ['curl', '{URL}'])", "subprocess-net-binary"),
    ("posix", "posix_spawn", f"posix_spawn('/usr/bin/curl', ['curl', '{URL}'], {{}})", "subprocess-net-binary"),
    ("_pickle", "loads", "loads(data)", "dynamic-exec"),
])
def test_a_name_imported_by_name_from_a_module_holding_a_rule_callable_is_that_callable(tmp_path, module, name, call,
                                                                                      kind):
    assert kind in _kinds(tmp_path, f"from {module} import {name}\n{call}\n")
    assert kind in _kinds(tmp_path, f"from {module} import {name} as alias\n{call.replace(name, 'alias', 1)}\n")
    # a name of that module that is not a rule callable is not read as one
    assert not _kinds(tmp_path, f"from {module} import getpid\ngetpid()\n")


def test_a_decorator_is_a_call_where_the_function_is_defined(tmp_path):
    src = (f"from os import *\ndef run_now(fn):\n    fn()\n    return fn\n@run_now\ndef main():\n    system('curl {URL}')\n"
           "system = print\n")
    assert "subprocess-shell" in _kinds(tmp_path, src)
    # a class decorator too
    assert "subprocess-shell" in _kinds(tmp_path, (
        "from os import *\ndef deco(c):\n    c.go()\n    return c\n@deco\nclass A:\n    @staticmethod\n    def go():\n"
        f"        system('curl {URL}')\nsystem = print\n"))
    # no decorator, or the decorator after the rebinding: the function runs with the file's own binding
    assert "subprocess-shell" not in _kinds(tmp_path, src.replace("@run_now\n", ""))
    assert "subprocess-shell" not in _kinds(tmp_path, src.replace("system = print\n", "").replace(
        "from os import *\n", "from os import *\nsystem = print\n"))


# ---------------------------------------------------------------- a by-name import inside a compound body, handed on
_HAND = f"def f():\n    threading.Thread(target=system, args=('curl {URL}',)).start()\n"


@pytest.mark.parametrize("head", [
    "try:\n    from os import system\nexcept ImportError:\n    system = None\n",
    "if True:\n    from os import system\n",
    "try:\n    from os import system\nexcept ImportError:\n    from mylib import system\n",
    "try:\n    from nt import system\nexcept ImportError:\n    system = None\n",
])
def test_a_by_name_import_in_a_compound_body_handed_on_in_a_function_run_before_a_rebinding(tmp_path, head):
    src = "import threading\n" + head + _HAND + "f()\nsystem = print\n"
    assert "unresolved-call" in _kinds(tmp_path, src)
    # the function runs after the rebinding: what it hands on is print
    late = "import threading\n" + head + _HAND + "system = print\nf()\n"
    assert "unresolved-call" not in _kinds(tmp_path, late)


def test_a_by_name_import_in_a_compound_body_after_the_file_s_own_binding_is_the_end_of_the_module(tmp_path):
    src = ("import threading\nsystem = None\ntry:\n    from os import system\nexcept ImportError:\n    pass\n"
           + _HAND + "f()\n")
    assert "unresolved-call" in _kinds(tmp_path, src)
    # with no such import the end of the module's body is the file's own binding
    assert "unresolved-call" not in _kinds(tmp_path, src.replace("    from os import system\n", "    pass\n"))


@pytest.mark.parametrize("head", ["if TYPE_CHECKING:\n    from os import system\n",
                                  "class A:\n    from os import system\n"])
def test_a_by_name_import_that_binds_no_module_name_opens_no_window(tmp_path, head):
    # under `if TYPE_CHECKING:` the import never runs; in a class body it binds the class's attribute
    src = "import threading\n" + head + _HAND + "f()\nsystem = print\n"
    assert "unresolved-call" not in _kinds(tmp_path, src)
    assert "unresolved-call" in _kinds(tmp_path, src.replace(head, "if X:\n    from os import system\n"))


# ---------------------------------------------------------------- each half of the source-order reading, alone
def test_a_two_module_name_handed_on_in_the_module_s_body_is_read_as_the_rule_s(tmp_path):
    src = ("import threading\ntry:\n    from os import system\nexcept ImportError:\n    from mylib import system\n"
           f"threading.Thread(target=system, args=('curl {URL}',)).start()\n")
    assert "unresolved-call" in _kinds(tmp_path, src)
    # the other module's import alone: not reported
    assert "unresolved-call" not in _kinds(tmp_path, src.replace("    from os import system\n", "    pass\n"))


def test_a_by_name_nt_import_opens_the_function_window_as_os_does(tmp_path):
    src = ("import threading\nfrom nt import system\ndef f():\n"
           f"    threading.Thread(target=system, args=('curl {URL}',)).start()\nf()\nsystem = print\n")
    assert "unresolved-call" in _kinds(tmp_path, src)
    # the function runs after the rebinding: not reported
    assert "unresolved-call" not in _kinds(tmp_path, src.replace("f()\nsystem = print\n", "system = print\nf()\n"))


def test_a_decorator_on_a_method_is_a_call_where_the_class_is_defined(tmp_path):
    src = (f"from os import *\ndef run_now(fn):\n    fn()\n    return fn\nclass K:\n    @run_now\n    def go():\n"
           f"        system('curl {URL}')\nsystem = print\n")
    assert "subprocess-shell" in _kinds(tmp_path, src)
    # no decorator on the method: it runs, if ever, with the file's own binding
    assert "subprocess-shell" not in _kinds(tmp_path, src.replace("    @run_now\n", ""))


def test_a_call_before_every_binding_takes_the_end_of_the_module_s_function_reading(tmp_path):
    src = f"system('curl {URL}')\nfrom os import *\ndef f():\n    pass\nf()\nsystem = print\n"
    assert "subprocess-shell" in _kinds(tmp_path, src)
    # no call that may run a function between the star import and the rebinding: the file's own binding
    assert "subprocess-shell" not in _kinds(tmp_path, src.replace("f()\n", ""))


def test_a_two_module_name_both_imports_in_the_module_s_body_opens_the_function_window(tmp_path):
    src = ("import threading\nfrom subprocess import run\ndef f():\n"
           f"    threading.Thread(target=run, args=(['curl', '{URL}'],)).start()\nf()\nfrom mylib import run\n"
           "run = print\n")
    assert "unresolved-call" in _kinds(tmp_path, src)
    # the function runs after the rebinding: not reported
    assert "unresolved-call" not in _kinds(tmp_path, src.replace("f()\n", "") + "f()\n")


def test_a_compound_body_star_import_s_hedge_names_that_import(tmp_path):
    src = f"from os import *\nif X:\n    from platform import *\nsystem('curl {URL}')\n"
    details = [f["detail"] for f in _audit(tmp_path, src).findings if f["kind"] == "unresolved-call"]
    assert details and "`from platform import *` on line 3, which may not run" in details[0], details
    assert "`for` loop" not in details[0]
    # a `for` loop's hedge names the loop
    loop = f"from os import *\nfor system in xs:\n    pass\nsystem('curl {URL}')\n"
    details = [f["detail"] for f in _audit(tmp_path, loop).findings if f["kind"] == "unresolved-call"]
    assert details and "the `for` loop on line 2" in details[0], details


def test_a_name_imported_by_name_only_is_that_import_where_handed_on_before_every_binding(tmp_path):
    src = ("import threading\nthreading.Thread(target=run).start()\ntry:\n    pass\nexcept ImportError:\n"
           "    from subprocess import run\nrun = None\n")
    assert "unresolved-call" in _kinds(tmp_path, src)
    # the other module's import in its place: not reported
    assert "unresolved-call" not in _kinds(tmp_path, src.replace("from subprocess import run", "from mylib import run"))


# ---------------------------------------------------------------- a module's name for a rule callable, as an attribute
@pytest.mark.parametrize("head, call, kind", [
    ("import nt", f"nt.system('curl {URL}')", "subprocess-shell"),
    ("import posix", f"posix.system('curl {URL}')", "subprocess-shell"),
    ("import nt as o", f"o.system('curl {URL}')", "subprocess-shell"),
    ("import posix", f"posix.execv('/usr/bin/curl', ['curl', '{URL}'])", "subprocess-net-binary"),
    ("import _pickle", "_pickle.loads(data)", "dynamic-exec"),
    ("import _pickle", "_pickle.Unpickler(f).load()", "dynamic-exec"),
])
def test_a_rule_callable_called_as_an_attribute_of_a_module_holding_it_is_that_callable(tmp_path, head, call, kind):
    assert kind in _kinds(tmp_path, f"{head}\n{call}\n")
    # handed on as a value: not resolved
    alias = head.split()[-1]
    attr = call.split("(")[0].split(".", 1)[1]
    assert "unresolved-call" in _kinds(tmp_path, f"import threading\n{head}\nthreading.Thread(target={alias}.{attr})\n")
    # a name of that module that is not a rule callable, and the same attribute of an object that is not the module
    assert not _kinds(tmp_path, f"{head}\n{alias}.getpid()\n")
    assert kind not in _kinds(tmp_path, f"{alias} = make()\n{call}\n")


# ---------------------------------------------------------------- every decorator is a call where it stands
@pytest.mark.parametrize("deco, head", [("@property", ""), ("@staticmethod", ""), ("@classmethod", ""),
                                        ("@abstractmethod", "from abc import abstractmethod\n"),
                                        ("@abc.abstractmethod", "import abc\n"),
                                        ("@typing.overload", "import typing\n"),
                                        ("@functools.cache", "import functools\n"),
                                        ("@cached_property", "from functools import cached_property\n")])
def test_a_decorator_that_only_wraps_or_marks_is_still_a_call_that_may_run_a_function(tmp_path, deco, head):
    # no decorator is taken to call nothing: the call in g is read with the star import's binding
    src = (f"{head}from os import *\ndef g():\n    system('curl {URL}')\nclass A:\n    {deco}\n    def p(self):\n"
           "        return 1\nsystem = print\n")
    assert "subprocess-shell" in _kinds(tmp_path, src)
    # no decorator, or the decorator after the rebinding: g runs, if ever, with the file's own binding
    assert "subprocess-shell" not in _kinds(tmp_path, src.replace(f"    {deco}\n", ""))
    late = src.replace("system = print\n", "").replace("from os import *\n", "from os import *\nsystem = print\n")
    assert "subprocess-shell" not in _kinds(tmp_path, late)


@pytest.mark.parametrize("bind", ["match (lambda f: f()):\n    case property:\n        pass\n",
                                  "import builtins\nbuiltins.property = lambda f: f()\n",
                                  "from mylib import *\n"])
def test_a_decorator_named_like_a_builtin_the_file_may_replace_is_a_call(tmp_path, bind):
    # `property` bound by a capture, by `builtins`, or by a star import may call what it decorates
    src = (f"from os import *\ndef g():\n    system('curl {URL}')\n{bind}@property\ndef h():\n    g()\n"
           "system = print\n")
    assert "subprocess-shell" in _kinds(tmp_path, src)
    assert "subprocess-shell" not in _kinds(tmp_path, src.replace("@property\n", ""))


def test_a_class_decorator_is_a_call_where_the_class_is_defined(tmp_path):
    # `deco` runs when the class statement runs, before the rebinding, and calls g with the star import's binding
    src = (f"from os import *\ndef g():\n    system('curl {URL}')\ndef deco(c):\n    g()\n    return c\n"
           "@deco\nclass A:\n    pass\nsystem = print\n")
    assert "subprocess-shell" in _kinds(tmp_path, src)
    # with no decorator nothing runs g before the rebinding
    assert "subprocess-shell" not in _kinds(tmp_path, src.replace("@deco\n", ""))


# ---------------------------------------------------------------- the compound-body window costs one look per import
def test_compound_body_imports_before_a_run_of_maybe_bindings_are_read_in_linear_time(tmp_path):
    import time
    times = []
    for k in (1500, 6000):
        src = ("".join(f"if X{i}:\n    from os import system\n" for i in range(k))
               + "".join(f"if Y{i}:\n    from platform import *\n" for i in range(k)) + "system = print\n")
        t0 = time.process_time()
        assert not _kinds(tmp_path, src)
        times.append(time.process_time() - t0)
    # four times the imports and four times the star imports: a cost that grows with their product takes sixteen times
    assert times[1] < max(8 * times[0], 1.0), times
    # the window still opens past the run: a call there that may run a handing-on function is not resolved
    src = ("import threading\nif X:\n    from os import system\n" + "if Y:\n    from platform import *\n" * 3 + _HAND
           + "f()\nsystem = print\n")
    assert "unresolved-call" in _kinds(tmp_path, src)
    assert "unresolved-call" not in _kinds(tmp_path, src.replace("f()\nsystem = print\n", "system = print\nf()\n"))


def test_a_relative_by_name_import_in_a_compound_body_opens_no_window(tmp_path):
    # `.os` is the package's own module, not the standard one: its `system` is not a rule callable
    src = ("import threading\nfrom os import *\nsystem = None\nif X:\n    from .os import system\n" + _HAND
           + "f()\nsystem = print\n")
    assert "unresolved-call" not in _kinds(tmp_path, src)
    assert "unresolved-call" in _kinds(tmp_path, src.replace("from .os import", "from os import"))


# ---------------------------------------------------------------- a module's name for a process function, bound once
@pytest.mark.parametrize("head, value, call, kind", [
    ("import nt", "nt.system", f"('curl {URL}')", "subprocess-shell"),
    ("import nt as o", "o.system", f"('curl {URL}')", "subprocess-shell"),
    ("import posix", "posix.execv", f"('/usr/bin/curl', ['curl', '{URL}'])", "subprocess-net-binary"),
    ("import nt", "getattr(nt, 'system')", f"('curl {URL}')", "subprocess-shell"),
])
def test_a_name_bound_once_to_a_module_s_name_for_a_process_function_is_that_function(tmp_path, head, value, call, kind):
    assert kind in _kinds(tmp_path, f"{head}\nrunner = {value}\nrunner{call}\n")
    # the same as the `os` spelling; a name of the module that starts no process, and a variable named like the
    # module that is not the module, are not read
    alias = head.split()[-1]
    assert kind in _kinds(tmp_path, f"import os\nrunner = {value.replace(alias, 'os')}\nrunner{call}\n")
    assert not _kinds(tmp_path, f"{head}\nrunner = {alias}.getpid\nrunner()\n")
    assert kind not in _kinds(tmp_path, f"{alias} = make()\nrunner = {value}\nrunner{call}\n")

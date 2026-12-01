"""Package files: tox's own folder substitutions in an include, a file that cannot be opened, a long chain of
includes, tox's packaging environments, addresses inside the strings of the tools' tables, package names that are
also metadata words, a requirement in a multi-line TOML string, a field of the wrong type named for what it is,
a continued `.gitmodules` URL, and the time a large file takes.

Each test asserts both halves: what was wrong is gone, and the neighbour that was right stays as it was.
"""
from __future__ import annotations

import time
from pathlib import Path

import pytest

from entrovouch import _reads, manifests
from entrovouch.manifests import ManifestError, RemoteSource
from entrovouch.no_egress_auditor import audit
from _speed import SLOW


def _tree(tmp_path: Path, files: dict) -> Path:
    for rel, text in files.items():
        p = tmp_path.joinpath(*rel.split("/"))
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(text.encode("utf-8"))
    return tmp_path


def _scan(tmp_path: Path, files: dict):
    return manifests.collect_manifests(_tree(tmp_path, files))


def _errors(scan) -> list[str]:
    return [f"{e.file}:{e.line} {e.detail}" for e in scan.errors]


def _remotes(scan) -> list[str]:
    return [f"{r.file}:{r.line} {r.detail}" for r in scan.remotes]


TOX = "[tox]\nenvlist = py\n\n[testenv]\n"


# ------------------------------------------------------------------------- tox's folder substitutions in an include
@pytest.mark.parametrize("files", [
    {"tox.ini": TOX + "deps = -r{toxinidir}/requirements.txt\n"},
    {"tox.ini": TOX + "deps =\n    -r{toxinidir}/requirements.txt\n"},
    {"tox.ini": TOX + "deps = -r {tox_root}/requirements.txt\n"},
    {"tox.ini": TOX + "deps = -r{toxinidir}{/}requirements.txt\n"},
    {"tox.ini": TOX + "deps =\n    -c{toxinidir}/requirements.txt\n    pytest\n"},
    {"tox.toml": "[env_run_base]\ndeps = ['-r{toxinidir}/requirements.txt']\n"},
    {"tox.toml": "[env_run_base]\ndeps = ['-r{tox_root}{/}requirements.txt']\n"},
    {"pyproject.toml": "[tool.tox.env_run_base]\ndeps = ['-r{tox_root}/requirements.txt']\n"},
    {"setup.cfg": "[tox:tox]\nenvlist = py\n[testenv]\ndeps = -r{toxinidir}/requirements.txt\n"},
], ids=["toxinidir", "toxinidir-own-line", "tox_root", "separator", "constraint", "tox.toml", "tox.toml-sep",
        "pyproject-native", "setup.cfg"])
def test_an_include_under_tox_s_own_folder_is_the_file_beside_the_tox_file(tmp_path, files):
    scan = _scan(tmp_path, {**files, "requirements.txt": "pytest\n"})
    assert not [e for e in _errors(scan) if "was not read" in e]
    assert "requirements.txt" in [rel for _, rel in scan.files]


def test_a_file_reached_only_through_a_tox_include_is_read(tmp_path):
    scan = _scan(tmp_path, {"tox.ini": TOX + "deps = -r{toxinidir}/ci/deps.txt\n",
                            "ci/deps.txt": "--extra-index-url https://hidden-tox.example/simple\nfoo\n"})
    assert any(r.startswith("ci/deps.txt:1 ") and "hidden-tox.example" in r for r in _remotes(scan))
    assert not [e for e in _errors(scan) if "was not read" in e]
    # the include written as a plain path is followed as before
    scan = _scan(tmp_path / "plain", {"tox.ini": TOX + "deps = -r ci/deps.txt\n",
                                      "ci/deps.txt": "-i https://plain-tox.example/s\n"})
    assert any(r.startswith("ci/deps.txt:1 ") and "plain-tox.example" in r for r in _remotes(scan))


def test_a_missing_include_under_tox_s_folder_says_what_was_looked_for(tmp_path):
    scan = _scan(tmp_path, {"tox.ini": TOX + "deps = -r{toxinidir}/nothere.txt\n"})
    assert _errors(scan) == ["tox.ini:5 included requirements file '{toxinidir}/nothere.txt' was not read: it was "
                             "looked for as 'nothere.txt', and it is outside the tree, a link, in a skipped "
                             "directory, or missing"]
    # a missing plain include keeps the text it had
    scan = _scan(tmp_path / "plain", {"tox.ini": TOX + "deps = -r nothere.txt\n"})
    assert _errors(scan) == ["tox.ini:5 included requirements file 'nothere.txt' was not read: it is outside the "
                             "tree, a link, in a skipped directory, or missing"]
    scan = _scan(tmp_path / "out", {"sub/tox.ini": TOX + "deps = -r{toxinidir}/../../x.txt\n"})
    assert ["looked for as '../x.txt'" in e for e in _errors(scan)] == [True]


@pytest.mark.parametrize("inc, why", [
    ("{envtmpdir}/r.txt", "it is in a folder tox makes or chooses when it runs ({envtmpdir}), not a file of the tree"),
    ("{toxworkdir}/r.txt", "it is in a folder tox makes or chooses when it runs ({toxworkdir}), not a file of the tree"),
    ("{env_tmp_dir}{/}r.txt",
     "it is in a folder tox makes or chooses when it runs ({env_tmp_dir}), not a file of the tree"),
    ("{env:REQS}", "its path is filled in from an environment variable (`{env:...}`) when tox runs, so it is not "
                   "looked up in the tree"),
    ("{setupdir}/r.txt", "its path holds the tox substitution {setupdir}, which this reader does not resolve"),
])
def test_an_include_under_a_folder_tox_makes_when_it_runs_is_reported_as_such(tmp_path, inc, why):
    scan = _scan(tmp_path, {"tox.ini": TOX + f"deps = -r{inc}\n", "r.txt": "pytest\n"})
    shown = "${REQS}" if inc == "{env:REQS}" else inc           # a variable is written as tox reads it
    assert _errors(scan) == [f"tox.ini:5 included requirements file {shown!r} was not read: {why}"]


def test_the_folder_substitution_is_taken_only_as_a_whole_folder():
    assert manifests._tox_include_path("{toxinidir}/r.txt") == ("./r.txt", "")
    assert manifests._included_rel("a/tox.ini", manifests._tox_include_path("{toxinidir}\\r.txt")[0]) == "a/r.txt"
    assert manifests._tox_include_path("{toxinidir}r.txt")[0] is None          # tox writes the folder's path there
    assert manifests._tox_include_path("r.txt") == ("r.txt", "")


# ------------------------------------------------------------------------- a package file that cannot be opened
NAMED = {
    "pyproject.toml": "[project]\nname='x'\ndependencies=['a']\n",
    "package.json": '{"dependencies": {"a": "1.0.0"}}\n',
    "setup.cfg": "[options]\ninstall_requires = a\n",
    "setup.py": "from setuptools import setup\nsetup(install_requires=['a'])\n",
    "Pipfile": "[packages]\na = '*'\n",
    "environment.yml": "dependencies:\n  - a\n",
    "environment.yaml": "dependencies:\n  - a\n",
    ".gitmodules": "[submodule \"x\"]\n\turl = ../x.git\n",
    ".npmrc": "save-exact=true\n",
    "pip.conf": "[global]\ntimeout = 5\n",
    "pip.ini": "[global]\ntimeout = 5\n",
    "requirements.txt": "a\n",
    "requirements/dev.txt": "a\n",
    "constraints.txt": "a==1\n",
    "tox.ini": TOX + "deps = a\n",
    "tox.toml": "[env_run_base]\ndeps = ['a @ https://locked.example/a.whl']\n",
}


@pytest.mark.parametrize("rel", sorted(NAMED))
def test_every_package_file_that_cannot_be_opened_is_reported_as_not_read(tmp_path, monkeypatch, rel):
    _tree(tmp_path, {rel: NAMED[rel], "ok.py": "x = 1\n"})
    real = _reads._read

    def refuse(path):
        if Path(path).name == rel.rsplit("/", 1)[-1]:
            raise PermissionError(13, "Permission denied", str(path))
        return real(path)

    monkeypatch.setattr(_reads, "_read", refuse)
    scan = manifests.collect_manifests(tmp_path)
    assert len([e for e in scan.errors if e.file == rel and "could not be opened (PermissionError)" in e.detail]) \
        == 1, _errors(scan)
    rep = audit(tmp_path)
    assert rep.verdict != "CLEAN"


@pytest.mark.parametrize("files, refused", [
    ({"requirements.txt": "-r deps.txt\n", "deps.txt": "a\n"}, "deps.txt"),
    ({"tox.ini": TOX + "deps = -r{toxinidir}/deps.txt\n", "deps.txt": "a\n"}, "deps.txt"),
    ({"setup.cfg": "[options]\ninstall_requires = file: deps.in\n", "deps.in": "a\n"}, "deps.in"),
    ({"pyproject.toml": "[project]\nname='x'\ndynamic=['dependencies']\n[tool.setuptools.dynamic]\n"
                        "dependencies={file=['deps.in']}\n", "deps.in": "a\n"}, "deps.in"),
    ({"environment.yml": "dependencies:\n  - pip:\n    - -r deps.txt\n", "deps.txt": "a\n"}, "deps.txt"),
], ids=["requirements-include", "tox-include", "setup.cfg-file", "pyproject-dynamic", "conda-include"])
def test_a_file_a_package_file_names_that_cannot_be_opened_is_reported_once(tmp_path, monkeypatch, files, refused):
    _tree(tmp_path, files)
    real = _reads._read

    def refuse(path):
        if Path(path).name == refused:
            raise PermissionError(13, "Permission denied", str(path))
        return real(path)

    monkeypatch.setattr(_reads, "_read", refuse)
    scan = manifests.collect_manifests(tmp_path)
    assert len([e for e in scan.errors if e.file == refused and "could not be opened" in e.detail]) == 1, \
        _errors(scan)


def test_a_readable_tox_toml_is_read_and_listed(tmp_path):
    scan = _scan(tmp_path, {"tox.toml": NAMED["tox.toml"]})
    assert ("tox.toml" in [rel for _, rel in scan.files]) and any("locked.example" in r for r in _remotes(scan))
    assert scan.errors == []


# ------------------------------------------------------------------------- a long chain of includes
def test_a_chain_of_many_includes_is_followed_to_its_end(tmp_path):
    n = 3000
    files = {f"r{i}.txt": (f"-r r{i + 1}.txt\n" if i + 1 < n else "-i https://end-of-chain.example/simple\n")
             for i in range(n)}
    files["requirements.txt"] = "-r r0.txt\n"
    scan = _scan(tmp_path, files)
    assert any(r.startswith(f"r{n - 1}.txt:1 ") and "end-of-chain.example" in r for r in _remotes(scan))
    assert scan.errors == []


def test_an_include_cycle_ends_and_its_files_are_read_once(tmp_path):
    scan = _scan(tmp_path, {"requirements.txt": "-r b.txt\n-i https://cyc-a.example/s\n",
                            "b.txt": "-r requirements.txt\n-i https://cyc-b.example/s\n"})
    assert sorted(r.split(" ", 1)[0] for r in _remotes(scan)) == ["b.txt:2", "requirements.txt:2"]
    assert scan.errors == []


def test_includes_are_read_depth_first_in_the_order_they_are_written(tmp_path):
    scan = _scan(tmp_path, {"requirements.txt": "-r a.txt\n-r c.txt\n-r gone.txt\n",
                            "a.txt": "-r b.txt\npa\n", "b.txt": "pb\n", "c.txt": "pc\n"})
    assert [d.name for d in scan.deps] == ["pa", "pb", "pc"]
    assert _errors(scan) == ["requirements.txt:3 included requirements file 'gone.txt' was not read: it is outside "
                             "the tree, a link, in a skipped directory, or missing"]


# ------------------------------------------------------------------------- tox's packaging environments
def test_tox_s_packaging_environments_are_read(tmp_path):
    scan = _scan(tmp_path, {"tox.ini": TOX + "deps = a\n[pkgenv]\ndeps = pk @ https://tx-pkgenv.example/p.whl\n"})
    assert ["tox.ini:7 requirement installed from a URL: pk @ https://tx-pkgenv.example/p.whl"] == \
        [r for r in _remotes(scan) if "tx-pkgenv" in r]
    scan = _scan(tmp_path / "t", {"tox.toml": "[env_pkg_base]\ndeps = ['p @ https://tt-pkg.example/p.whl']\n"})
    assert ["tox.toml:2 requirement installed from a URL: p @ https://tt-pkg.example/p.whl"] == _remotes(scan)
    # `[testenv:.pkg]` is read as before
    scan = _scan(tmp_path / "d", {"tox.ini": TOX + "deps = a\n[testenv:.pkg]\ndeps = d @ https://tx-dotpkg.example/d.whl\n"})
    assert [r for r in _remotes(scan) if "tx-dotpkg" in r]


def test_a_tox_toml_deps_that_is_not_a_list_is_reported_as_not_read(tmp_path):
    scan = _scan(tmp_path, {"tox.toml": "[env_run_base]\ndeps = 'a @ https://tt-str.example/a.whl'\n"})
    assert _errors(scan) == ["tox.toml:2 tox.toml gives `deps` of tox's `env_run_base` as something other than a "
                             "list of strings, so it was NOT read"]
    scan = _scan(tmp_path / "e", {"tox.toml": "requires = 'tox>4'\n[env.lint]\ndeps = [5]\n"})
    assert _errors(scan) == [
        "tox.toml:1 tox.toml gives tox's `requires` as something other than a list of strings, so it was NOT read",
        "tox.toml:3 tox.toml gives `deps` of tox's `env.lint` as something other than a list of strings, so it was "
        "NOT read"]
    # a list, and a list holding tox's `{replace = "ref"}`, are read and give no note
    scan = _scan(tmp_path / "ok", {"tox.toml": "[env_run_base]\ndeps = ['a']\n[env.lint]\n"
                                              "deps = [{ replace = 'ref', of = ['env_run_base', 'deps'] }, 'b']\n"})
    assert scan.errors == []


def test_many_tox_toml_environments_take_time_in_proportion():
    text = "".join(f"[env.e{i}.set_env]\nPIP_INDEX_URL = 'https://h{i}.example/s'\n" for i in range(20_000))
    start = time.process_time()
    got = manifests._tox_toml_remotes(manifests.load_toml(text), "tox.toml", text)
    assert time.process_time() - start < 20 * SLOW
    assert len(got) == 20_000 and got[-1].line == 40_000 - 1 + 1 and "h19999.example" in got[-1].detail


def test_a_tox_toml_environment_s_keys_are_looked_for_under_its_own_header():
    text = "[env.a]\ndeps = ['x']\n[env.b.set_env]\nPIP_INDEX_URL = 'https://hb.example/s'\n[env.b]\nx = 1\n"
    finder = manifests._LineFinder(text)
    assert manifests._toml_env_start(finder, "env.b") == 2
    assert manifests._toml_env_start(finder, "env.a") == 0
    assert manifests._toml_env_start(finder, "env.c") == 0
    t2 = "[tool.tox.env.lint.set_env]\nPIP_INDEX_URL = 'https://x.example/s'\n"
    assert manifests._toml_env_start(manifests._LineFinder(t2), "env.lint") == 0
    t3 = "[x]\n[tool.tox.env.lint.set_env]\nPIP_INDEX_URL = 'https://x.example/s'\n"
    assert manifests._toml_env_start(manifests._LineFinder(t3), "env.lint") == 1


# ------------------------------------------------------------------------- addresses inside the tools' strings
@pytest.mark.parametrize("text, line, host", [
    ("[tool.hatch.envs.default.scripts]\ndl = 'curl -fsSL https://hatch-script.example/data.tgz -o data.tgz'\n",
     2, "hatch-script.example"),
    ("[tool.hatch.envs.docs.scripts]\nbuild = ['pip install -i https://hatch-sl.example/simple mkdocs', 'mkdocs']\n",
     2, "hatch-sl.example"),
    ("[tool.pdm.scripts]\nsetup = {cmd = 'pip install --index-url https://pdm-cmd.example/simple x'}\n",
     2, "pdm-cmd.example"),
    ("[tool.pixi.tasks]\nfetch = 'wget https://pixi-task.example/x.zip'\n", 2, "pixi-task.example"),
    ("[tool.uv]\nx = 1\n[tool.hatch.envs.default.scripts]\nsetup = '''\npip install x\n"
     "curl -o y https://hatch-ml.example/y\n'''\n", 6, "hatch-ml.example"),
    ("[tool.pdm.scripts]\nmount = 'ls //pdm-share.example/s/x'\n", 2, "pdm-share.example"),
])
def test_an_address_inside_a_string_of_a_tool_table_is_reported_on_its_line(text, line, host):
    _, notes = manifests._deps_from_pyproject(text, "pyproject.toml")
    hits = [n for n in notes if isinstance(n, RemoteSource) and host in n.detail]
    assert [(n.line, n.kind) for n in hits] == [(line, "url-requirement")], notes


def test_a_tool_string_that_is_one_address_or_a_requirement_is_reported_once_as_before():
    text = ("[project]\nname = 'x'\n[project.urls]\nHome = 'https://people.example/'\n"
            "[tool.pdm.scripts]\nfetch = 'https://whole.example/x.sh'\n"
            "[tool.uv]\noverride-dependencies = ['p @ https://ov.example/p.whl']\n"
            "[tool.hatch.envs.x.scripts]\nt = 'pytest -q'\nu = 'pip install p @ https://ov.example/p.whl'\n"
            "[tool.uv.pip]\nextra-index-url = ['https://idx.example/s']\n"
            "[tool.pixi.tasks]\ni = 'pip install -i https://idx.example/s x'\n")
    _, notes = manifests._deps_from_pyproject(text, "pyproject.toml")
    shown = sorted((n.line, n.detail) for n in notes if isinstance(n, RemoteSource))
    # the script that installs the same requirement names its address on its own line; an address already
    # reported by the reader of a named key is not reported again
    assert shown == [(6, "`tool.pdm.scripts.fetch` names the address https://whole.example/x.sh"),
                     (8, "requirement installed from a URL: p @ https://ov.example/p.whl"),
                     (11, "`tool.hatch.envs.x.scripts.u` names the address https://ov.example/p.whl"),
                     (13, "package index https://idx.example/s")]


def test_many_addresses_in_one_tool_string_take_time_in_proportion():
    body = "\n".join(f"curl https://h{i}.example/x" for i in range(30_000))
    text = "[tool.pdm.scripts]\nall = '''\n" + body + "\n'''\n"
    start = time.process_time()
    _, notes = manifests._deps_from_pyproject(text, "pyproject.toml")
    assert time.process_time() - start < 20 * SLOW
    remotes = [n for n in notes if isinstance(n, RemoteSource)]
    assert len(remotes) == 30_000 and remotes[0].line == 3 and remotes[-1].line == 30_002


# ------------------------------------------------------------------------- package names that are metadata words
@pytest.mark.parametrize("text, host", [
    ("[tool.pixi.dependencies]\nlicense = { version = '*', channel = 'https://pixi-chlic.example/mychan' }\n",
     "pixi-chlic.example"),
    ("[tool.poetry.dependencies]\nreadme = [ { url = 'https://pol-readme.example/a.whl', python = '<3.9' }, "
     "{ version = '1' } ]\n", "pol-readme.example"),
    ("[tool.poetry.dependencies]\nrepository = [ { git = 'https://pol-repo.example/a.git', python = '<3.9' } ]\n",
     "pol-repo.example"),
    ("[tool.pixi.dependencies]\nkeywords = { channel = 'https://pixi-kw.example/ch' }\n", "pixi-kw.example"),
])
def test_a_package_named_like_a_metadata_key_is_read_as_a_package(text, host):
    _, notes = manifests._deps_from_pyproject(text, "pyproject.toml")
    assert [n.line for n in notes if isinstance(n, RemoteSource) and host in n.detail] == [2]


@pytest.mark.parametrize("text", [
    "[tool.poetry]\nname = 'x'\nhomepage = 'https://home.example/'\nrepository = 'https://repo.example/x'\n"
    "documentation = 'https://docs.example/'\n[tool.poetry.urls]\nTracker = 'https://issues.example/'\n",
    "[tool.pixi.workspace]\nname = 'x'\nhomepage = 'https://home.example/'\nrepository = 'https://repo.example/x'\n",
    "[tool.pixi.project]\ndocumentation = 'https://docs.example/'\n",
    "[tool.pixi.package]\nhomepage = 'https://home.example/'\n",
])
def test_an_address_for_people_at_the_top_of_a_tool_s_table_is_still_left_out(text):
    _, notes = manifests._deps_from_pyproject(text, "pyproject.toml")
    assert [n for n in notes if isinstance(n, RemoteSource)] == []


# ------------------------------------------------------------------------- substitution depth (stated as it is)
def _chain(n: int) -> str:
    s = "".join(f"[s{i}]\nd = {{[s{i + 1}]d}}\n" for i in range(n - 1))
    return s + f"[s{n - 1}]\nd = q @ https://depth{n}.example/q.whl\n[testenv]\ndeps = {{[s0]d}}\n"


def test_substitutions_nested_ten_levels_deep_are_reported_as_not_fully_read(tmp_path):
    nine = _scan(tmp_path / "9", {"tox.ini": _chain(9)})
    assert any("depth9.example" in r for r in _remotes(nine)) and nine.errors == []
    ten = _scan(tmp_path / "10", {"tox.ini": _chain(10)})
    assert [e for e in _errors(ten) if "goes past what is read" in e]


# ------------------------------------------------------------------------- .gitmodules
def test_a_continued_gitmodules_url_is_reported_once_joined():
    found = manifests._remotes_from_config('[submodule "x"]\n\turl = https://gm-cont.example/\\\nx.git\n',
                                           ".gitmodules", ".gitmodules")
    assert [(r.line, r.detail) for r in found] == [(2, "git submodule from https://gm-cont.example/x.git")]
    # a URL ending in an escaped backslash is not continued, and its line keeps the text it had
    found = manifests._remotes_from_config('[submodule "x"]\n\turl = https://gm-bs.example/x\\\\\n',
                                           ".gitmodules", ".gitmodules")
    assert "git submodule from https://gm-bs.example/x\\\\" in [r.detail for r in found]
    found = manifests._remotes_from_config('[submodule "x"]\n\turl = https://gm-basic.example/x.git\n',
                                           ".gitmodules", ".gitmodules")
    assert [(r.line, r.detail) for r in found] == [(2, "git submodule from https://gm-basic.example/x.git")]


# ------------------------------------------------------------------------- pyproject.toml lines and fields
@pytest.mark.parametrize("text, line", [
    ("[project]\nname='x'\ndependencies=[\"\"\"\na @ https://py-ml.example/a.whl\"\"\"]\n", 4),
    ("[project]\r\nname='x'\r\ndependencies=[\r\n'''\r\n\r\na @ https://py-ml.example/a.whl''']\r\n", 6),
    ("[project]\nname='x'\ndependencies=['''a @ https://py-ml.example/a.whl''']\n", 3),
])
def test_a_requirement_in_a_multi_line_string_is_reported_where_its_text_starts(text, line):
    _, notes = manifests._deps_from_pyproject(text, "pyproject.toml")
    assert [n.line for n in notes if isinstance(n, RemoteSource)] == [line]


def test_a_requirement_in_a_one_line_string_keeps_its_line():
    text = "[project]\nname='a'\ndescription='a @ https://py-ml.example/a.whl'\ndependencies=[\n" \
           "  'a @ https://py-ml.example/a.whl',\n  'b',\n  'b',\n]\n"
    deps, notes = manifests._deps_from_pyproject(text, "pyproject.toml")
    assert [n.line for n in notes if isinstance(n, RemoteSource)] == [5]
    assert [(d.name, d.line) for d in deps] == [("b", 6), ("b", 7)]


@pytest.mark.parametrize("text, want", [
    ("[build-system]\nrequires='setuptools @ https://py-brs.example/s.whl'\n",
     "pyproject.toml:2 pyproject.toml gives build-system.requires as something other than a list, which PEP 518 "
     "does not allow, so it was NOT read"),
    ("[dependency-groups]\ndev=5\n",
     "pyproject.toml:2 pyproject.toml gives the dependency group 'dev' as something other than a list, which "
     "PEP 735 does not allow, so it was NOT read"),
    ("[project]\nname='x'\n[project.optional-dependencies]\ndev='a'\n",
     "pyproject.toml:4 pyproject.toml gives the extra 'dev' as something other than a list, which PEP 621 does not "
     "allow, so it was NOT read"),
    ("[project]\nname='x'\noptional-dependencies=['a @ https://py-optl.example/a.whl']\n",
     "pyproject.toml:3 pyproject.toml gives optional-dependencies as something other than a table of extras, which "
     "PEP 621 does not allow, so they were NOT read"),
    ("[tool.uv]\ndev-dependencies='a'\n",
     "pyproject.toml:2 pyproject.toml gives tool.uv.dev-dependencies as something other than a list, which uv does "
     "not allow, so it was NOT read"),
    ("[project]\nname='x'\ndependencies='a'\n",
     "pyproject.toml:3 pyproject.toml gives dependencies as something other than a list, which PEP 621 does not "
     "allow, so it was NOT read"),
])
def test_a_field_that_is_not_a_list_is_named_for_what_it_is(text, want):
    _, notes = manifests._deps_from_pyproject(text, "pyproject.toml")
    assert [f"{n.file}:{n.line} {n.detail}" for n in notes if isinstance(n, ManifestError)] == [want]


def test_lists_and_tables_of_the_right_type_give_no_note():
    text = ("[project]\nname='x'\ndependencies=['a']\n[project.optional-dependencies]\ndev=['b']\n"
            "[build-system]\nrequires=['setuptools']\n[dependency-groups]\ntest=['c', {include-group='dev2'}]\n"
            "dev2=['d']\n")
    deps, notes = manifests._deps_from_pyproject(text, "pyproject.toml")
    assert notes == [] and sorted(d.name for d in deps) == ["a", "b", "c", "d", "setuptools"]


# ------------------------------------------------------------------------- time
def test_one_setup_cfg_line_of_many_requirements_takes_time_in_proportion():
    text = "[metadata]\nname = x\n[options]\ninstall_requires = " + "; ".join(f"p{i}" for i in range(140_000)) + "\n"
    start = time.process_time()
    deps, _ = manifests._deps_from_setup_cfg(text, "setup.cfg")
    assert time.process_time() - start < 20 * SLOW
    assert len(deps) == 140_000 and {d.line for d in deps} == {4}


def test_the_same_requirement_many_times_in_pyproject_takes_time_in_proportion():
    text = "[project]\nname='x'\ndependencies = [\n" + "  'requests',\n" * 30_000 + "]\n"
    start = time.process_time()
    deps, _ = manifests._deps_from_pyproject(text, "pyproject.toml")
    assert time.process_time() - start < 20 * SLOW
    assert [d.line for d in deps] == list(range(4, 30_004))


def test_many_package_json_dependencies_take_time_in_proportion():
    n = 60_000
    text = '{"dependencies":{' + ",".join(f'"d{i}":"https://p{i}.example/x.tgz"' for i in range(n)) + "}}"
    start = time.process_time()
    deps, _ = manifests._deps_from_package_json(text, "package.json")
    remotes = manifests._remotes_from_package_json(text, "package.json")
    assert time.process_time() - start < 20 * SLOW
    assert len(deps) == n and len(remotes) == n and {d.line for d in deps} == {1}


def test_a_package_json_name_is_found_as_the_plain_search_finds_it():
    text = '{\n  "description": "uses \\"lodash\\" a lot",\n  "dependencies": {\n    "lodash": "4.17.21",\n' \
           '    "lodash-es": "4.17.21"\n  },\n  "devDependencies": {"lodash": "4.17.21"}\n}\n'
    for name in ("lodash", "lodash-es", "absent", 'a"b'):
        for used_a, used_b in ((None, None), (set(), manifests._UsedLines())):
            want = [manifests._line_of(text, f'"{name}"', used=used_a) for _ in range(3)]
            got = [manifests._line_of_quoted(text, name, used=used_b) for _ in range(3)]
            assert got == want, name


# ------------------------------------------------------- tool-table strings: text for people and this machine's ports
@pytest.mark.parametrize("table", [
    '[tool.pdm.scripts]\ndocs = { cmd = "mkdocs serve", help = "Serve docs at http://127.0.0.1:8001" }\n',
    '[tool.pdm.scripts]\nrelease = { call = "tasks:main", help = "see https://pdm-project.org/latest/usage/scripts/" }\n',
    '[tool.pixi.tasks]\nfmt = { cmd = ["ruff", "format"], description = "rules at https://docs.astral.sh/ruff/rules/" }\n',
    '[tool.hatch.envs.default.scripts]\nopen-docs = "python -m webbrowser http://localhost:8000"\n',
    '[tool.hatch.envs.default.scripts]\ncheck-links = "linkchecker http://127.0.0.1:8000/ --ignore-url=^//fonts"\n',
    '[tool.pdm.scripts]\nhealth = { shell = "curl -fsS http://localhost:8000/healthz || exit 1" }\n',
    '[tool.pixi.tasks]\nopen = "python -c \\"import webbrowser; webbrowser.open(\'http://[::1]:8000\')\\""\n',
    '[tool.pdm.scripts]\nserve = "curl http://0.0.0.0:8000/ http://docs.localhost/"\n',
    '[tool.hatch.version]\npath = "v.py"\npattern = "__version__ = (?P<version>.+)  # see https://hatch.pypa.io/latest/version/"\n',
])
def test_text_for_people_and_this_machine_in_a_tool_table_are_not_sources(tmp_path, table):
    # text for people, and addresses on this machine, are not sources the tool fetches from
    scan = _scan(tmp_path, {"pyproject.toml": '[project]\nname = "p"\nversion = "1"\n\n' + table})
    assert _remotes(scan) == []


@pytest.mark.parametrize("table, host", [
    ('[tool.hatch.envs.docs.scripts]\nfetch = "curl -sSfo s.json https://json.schemastore.org/pyproject.json"\n',
     "json.schemastore.org"),
    ('[tool.pdm.scripts]\nget = { cmd = "curl https://get.example/x", help = "fetches" }\n', "get.example"),
    ('[tool.pdm.scripts]\nup = { shell = "curl http://127.0.0.2.example/x" }\n', "127.0.0.2.example"),
    ('[tool.poetry.dependencies]\ndescription = { url = "https://files.example/d.whl" }\n', "files.example"),
    ('[tool.pixi.tasks]\nhelp = "curl https://help.example/x"\n', "help.example"),
])
def test_a_command_that_names_another_machine_is_still_a_source(tmp_path, table, host):
    scan = _scan(tmp_path, {"pyproject.toml": '[project]\nname = "p"\nversion = "1"\n\n' + table})
    assert any(host in r for r in _remotes(scan))


# ------------------------------------------------------------------------------- an include written with backslashes
BS = "\\"


def test_a_requirements_include_with_backslashes_is_named_as_written_and_as_pip_reads_it(tmp_path):
    scan = _scan(tmp_path, {"requirements.txt": f"six\n--requirement=a{BS}b{BS}f1.txt\n",
                            "a/b/f1.txt": "git+https://h705.test/r.git#egg=e\n"})
    assert _errors(scan) == [
        f"requirements.txt:2 included requirements file 'a{BS}b{BS}f1.txt' was not read: pip reads a backslash in a "
        "requirements line's options as an escape character, so the line names 'abf1.txt', which is outside the "
        "tree, a link, in a skipped directory, or missing; the tree holds 'a/b/f1.txt', which pip does not read "
        "from this line"]
    # pip does not open a/b/f1.txt from this line, so its host is not a source of this tree
    assert not any("h705.test" in r for r in _remotes(scan))


def test_a_requirements_include_pip_reads_through_its_escapes_is_followed(tmp_path):
    # `-r ci\r.txt` is `cir.txt` to pip; that file is read, as pip reads it
    scan = _scan(tmp_path, {"requirements.txt": f"-r ci{BS}r.txt\n", "cir.txt": "git+https://h2.test/r.git#egg=e\n"})
    assert _errors(scan) == [] and any("h2.test" in r for r in _remotes(scan))


def test_a_plain_missing_include_keeps_its_note(tmp_path):
    scan = _scan(tmp_path, {"requirements.txt": "-r nothere.txt\n"})
    assert _errors(scan) == ["requirements.txt:1 included requirements file 'nothere.txt' was not read: it is outside "
                             "the tree, a link, in a skipped directory, or missing"]


def test_a_tox_include_with_backslashes_is_named_as_written_on_its_line(tmp_path):
    scan = _scan(tmp_path, {"tox.ini": TOX + "commands = pytest\n"
                            f"deps = -r{{toxinidir}}{BS}ci{BS}deps{BS}r.txt\n", "ci/deps/r.txt": "six\n"})
    assert _errors(scan) == [
        f"tox.ini:6 included requirements file '{{toxinidir}}{BS}ci{BS}deps{BS}r.txt' was not read: its path is "
        "written with a backslash, which a requirements line reads as an escape character (pip reads it as "
        "'{toxinidir}cidepsr.txt'), so which file tox installs from is not decided here"]


def test_a_tox_include_with_slashes_is_still_followed(tmp_path):
    scan = _scan(tmp_path, {"tox.ini": TOX + "deps = -r{toxinidir}/ci/r.txt\n",
                            "ci/r.txt": "git+https://h3.test/r.git#egg=e\n"})
    assert _errors(scan) == [] and any("h3.test" in r for r in _remotes(scan))


# --------------------------------------------------------------------------- a version past the integer-string limit
@pytest.mark.parametrize("files", [
    {"requirements.txt": "big==" + "9" * 5000 + "\n"},
    {"requirements.txt": "big==1.0.post" + "9" * 5000 + "\n"},
    {"requirements.txt": "big==1.0+" + "9" * 5000 + "\n"},
    {"requirements.txt": "big===" + "9" * 5000 + "\n"},
    {"environment.yml": "dependencies:\n  - pip:\n    - big==" + "9" * 5000 + "\n"},
    {"setup.cfg": "[options]\ninstall_requires =\n    big==" + "9" * 5000 + "\n"},
])
def test_a_version_too_long_to_be_a_number_does_not_stop_sbom(tmp_path, files):
    import subprocess
    import sys
    tree = _tree(tmp_path / "t", dict(files, **{"sub/a.py": "x = 1\n"}))
    p = subprocess.run([sys.executable, "-m", "entrovouch.sbom", str(tree), "--json", str(tmp_path / "s.json")],
                       capture_output=True, text=True, timeout=300)
    assert p.returncode in (0, 1), p.stderr[-400:]
    assert "Traceback" not in p.stderr and "ValueError" not in p.stderr


def test_a_version_too_long_to_be_a_number_is_kept_as_declared():
    from entrovouch.sbom import pep440_normal
    big = "9" * 5000
    assert pep440_normal(f"1.0.post{big}") == f"1.0.post{big}"
    assert pep440_normal(f" {big} ") == big
    # the neighbours keep their normal form
    assert pep440_normal("01.0") == "1.0" and pep440_normal("1.0-1") == "1.0.post1" and pep440_normal("0!1.0") == "1.0"
    assert pep440_normal("1!02.0") == "1!2.0" and pep440_normal("1.0+Ubuntu-01") == "1.0+ubuntu.1"


# ------------------------------------------------------------- an include written with backslashes: time and words
@pytest.mark.parametrize("files", [
    {"requirements.txt": "-r missing.txt\n" + "--a=" * 262144 + f"\nx {BS}\n"},
    {"tox.ini": f"[testenv]\ndeps =\n    -r{{toxinidir}}{BS}missing{BS}r.txt\n    " + "--a=" * 262144 + "\n"},
    {"requirements.txt": "-r missing.txt\n" + "--a =" * 209715 + f"\nx {BS}\n"},
])
def test_a_long_line_of_options_beside_a_backslash_takes_time_in_proportion(tmp_path, files):
    t = time.process_time()
    _scan(tmp_path, files)
    assert time.process_time() - t < 20 * SLOW


def test_an_include_quoted_or_after_a_bracket_is_still_named_as_written(tmp_path):
    scan = _scan(tmp_path, {"tox.toml": f'[env_run_base]\ndeps = ["-r{{toxinidir}}{BS}{BS}ci{BS}{BS}r.txt"]\n',
                            "ci/r.txt": "six\n"})
    assert any("written with a backslash" in e for e in _errors(scan)), _errors(scan)


# ------------------------------------------------------------- text for people is decided by where the table stands
@pytest.mark.parametrize("table, host", [
    ('[tool.pdm.resolution.overrides]\ncall = "1.0"\nhelp = "https://h3.example/help-1.0.tar.gz"\n', "h3.example"),
    ('[tool.pdm.resolution.overrides]\nshell = "1.0"\ndescription = "git+https://h3g.example/d.git"\n', "h3g.example"),
    ('[tool.hatch.envs.default.overrides]\nshell = "1"\nhelp = "https://h16.example/x.tar.gz"\n', "h16.example"),
])
def test_a_package_named_help_or_description_beside_a_task_word_is_read(tmp_path, table, host):
    scan = _scan(tmp_path, {"pyproject.toml": '[project]\nname = "p"\nversion = "1"\n\n' + table})
    assert any(host in r for r in _remotes(scan))


@pytest.mark.parametrize("table", [
    '[tool.pixi.tasks]\nall = { depends-on = ["a", "b"], description = "rules at https://docs.astral.sh/ruff/rules/" }\n',
    '[tool.pixi.feature.lint.tasks]\nfmt = { cmd = "ruff", description = "see https://docs.astral.sh/ruff/" }\n',
    '[tool.hatch.envs.docs]\ndescription = "Build docs; see https://www.mkdocs.org/"\n',
    '[tool.pdm.scripts]\nup = { env_file = ".env", help = "see https://pdm-project.org/" }\n',
    '[tool.hatch.envs.default.scripts]\nopen = "python -m webbrowser http://localhost.:8000"\n',
    '[tool.hatch.envs.default.scripts]\nopen = "python -m webbrowser http://127.1:8000/"\n',
    '[tool.hatch.envs.default.scripts]\nopen = "python -m webbrowser http://[::ffff:127.0.0.1]:8000/"\n',
])
def test_more_text_for_people_and_this_machine_are_not_sources(tmp_path, table):
    scan = _scan(tmp_path, {"pyproject.toml": '[project]\nname = "p"\nversion = "1"\n\n' + table})
    assert _remotes(scan) == []


@pytest.mark.parametrize("address, here", [
    ("http://localhost.:8000", True), ("http://127.1:8000/", True), ("http://0x7f.1/", True),
    ("http://2130706433/", True), ("http://[::ffff:127.0.0.1]/", True), ("http://[::1]/", True),
    ("http://0.0.0.0/", True), ("http://[::]/", True), ("http://LOCALHOST/", True),
    ("http://127.0.0.1.h7.example/", False), ("http://localhost.h5.example/", False),
    ("http://localhost@h6.example/", False), ("http://10.0.0.1/", False), ("http://[::ffff:10.0.0.1]/", False),
    ("http://128.0.0.1/", False), ("https://h.example/", False),
])
def test_this_machine_is_decided_from_the_address_alone(address, here):
    assert manifests._this_machine(address) is here


# ------------------------------------------------------------------ an SBOM does not depend on the interpreter
def test_a_long_version_gives_the_same_sbom_under_every_integer_limit(tmp_path):
    import json
    import os
    import subprocess
    import sys
    tree = _tree(tmp_path / "t", {"requirements.txt": "a==01." + "0" * 4999 + "1\nb==1.0-" + "7" * 3000 + "\nc==01.0\n",
                                  "m.py": "x = 1\n"})
    got = []
    for limit in ("4300", "0", "100000", "640"):
        out = tmp_path / f"s{limit}.json"
        env = dict(os.environ, PYTHONINTMAXSTRDIGITS=limit)
        p = subprocess.run([sys.executable, "-m", "entrovouch.sbom", str(tree), "--json", str(out), "--label", "t"],
                           capture_output=True, text=True, timeout=300, env=env)
        assert p.returncode in (0, 1), p.stderr[-400:]
        got.append(sorted((c["name"], c.get("version"), c.get("purl")) for c in json.loads(
            out.read_text(encoding="utf-8"))["components"]))
    assert all(g == got[0] for g in got)
    assert ("c", "1.0", "pkg:pypi/c@1.0") in got[0]


# ------------------------------------------------------------- options read word by word: time and the `deps=` form
@pytest.mark.parametrize("word, n", [(",-r", 349525), ("[-r", 349525), (",--a=", 209715), ("--a=", 262144),
                                     ("-r ", 349525)], ids=["comma_r", "bracket_r", "comma_opt", "opt_eq", "dash_r"])
@pytest.mark.parametrize("backslash_on_the_line", [False, True], ids=["backslash_below", "backslash_on_line"])
def test_a_megabyte_of_option_words_takes_time_in_proportion(tmp_path, word, n, backslash_on_the_line):
    line = word * n
    text = "-r missing.txt\n" + line + (BS + "x\n" if backslash_on_the_line else f"\nx {BS}\n")
    t = time.process_time()
    _scan(tmp_path, {"requirements.txt": text})
    assert time.process_time() - t < 20 * SLOW


@pytest.mark.parametrize("deps", [f"deps=-r{{toxinidir}}{BS}r.txt", f"deps =-r{{toxinidir}}{BS}r.txt"])
def test_a_tox_include_written_straight_after_deps_equals_is_named_as_written(tmp_path, deps):
    scan = _scan(tmp_path, {"tox.ini": TOX + deps + "\n"})
    assert any("written with a backslash" in e for e in _errors(scan)), _errors(scan)


def test_an_include_inside_another_option_s_value_is_not_read_again(tmp_path):
    from entrovouch.manifests import _escaped_includes
    got = _escaped_includes(f"--a=-r{BS}x,-r{BS}y\n-r a{BS}b.txt\n")
    assert set(got) == {"-rx,-ry", "ab.txt"} and got["ab.txt"] == (f"a{BS}b.txt", 2)


# ------------------------------------------------------------------ a Pixi table named `tasks` that holds no tasks
def test_a_pixi_package_table_under_a_tasks_segment_keeps_its_packages(tmp_path):
    table = '[tool.pixi.target.tasks.pypi-dependencies]\nhelp = { url = "https://r19.example/h.tar.gz" }\n'
    scan = _scan(tmp_path, {"pyproject.toml": '[project]\nname = "p"\nversion = "1"\n\n' + table})
    assert any("r19.example" in r for r in _remotes(scan))


# --------------------------------------------------------------------------- versions are read in ASCII digits only
def test_a_version_in_digits_other_than_ascii_is_kept_as_written():
    from entrovouch.sbom import pep440_normal
    assert pep440_normal("１.０") == "１.０"
    assert pep440_normal("1.\U00011f50\U00011f51") == "1.\U00011f50\U00011f51"
    assert pep440_normal("01.0") == "1.0" and pep440_normal("v1.0") == "1.0"


# ------------------------------------------------- a flag with no value before an include, a comment after one
@pytest.mark.parametrize("line, written, read", [
    (f"--pre -r a{BS}b{BS}r.txt", f"a{BS}b{BS}r.txt", "abr.txt"),
    (f"--no-deps -r ci{BS}r.txt", f"ci{BS}r.txt", "cir.txt"),
    (f"--require-hashes -r req{BS}base.txt", f"req{BS}base.txt", "reqbase.txt"),
    (f"--prefer-binary -c c{BS}x.txt", f"c{BS}x.txt", "cx.txt"),
    (f"-c c.txt --pre -r a{BS}r.txt", f"a{BS}r.txt", "ar.txt"),
    (f"--upgrade --pre -r a{BS}r.txt", f"a{BS}r.txt", "ar.txt"),
])
def test_a_flag_with_no_value_before_an_include_keeps_the_backslash_note(tmp_path, line, written, read):
    scan = _scan(tmp_path, {"requirements.txt": line + "\n", "c.txt": "six\n"})
    assert _errors(scan) == [
        f"requirements.txt:1 included requirements file '{written}' was not read: pip reads a backslash in a "
        f"requirements line's options as an escape character, so the line names '{read}', which is outside the "
        "tree, a link, in a skipped directory, or missing"]


def test_a_flag_with_no_value_keeps_the_hint_of_the_file_the_backslashes_separate(tmp_path):
    scan = _scan(tmp_path, {"requirements.txt": f"--no-deps -r ci{BS}r.txt\n", "ci/r.txt": "six\n"})
    assert _errors(scan) == [
        f"requirements.txt:1 included requirements file 'ci{BS}r.txt' was not read: pip reads a backslash in a "
        "requirements line's options as an escape character, so the line names 'cir.txt', which is outside the "
        "tree, a link, in a skipped directory, or missing; the tree holds 'ci/r.txt', which pip does not read from "
        "this line"]


def test_a_tox_flag_with_no_value_before_an_include_keeps_the_backslash_note(tmp_path):
    scan = _scan(tmp_path, {"tox.ini": TOX + f"deps =\n    --pre -r{{toxinidir}}{BS}ci{BS}r.txt\n",
                            "ci/r.txt": "six\n"})
    assert any("written with a backslash" in e for e in _errors(scan)), _errors(scan)


def test_an_option_that_takes_a_value_or_a_comment_is_read_as_pip_reads_it():
    from entrovouch.manifests import _escaped_includes
    # `--index-url` takes the next word as its value; `--pre` takes none; a comment is not read
    assert _escaped_includes(f"--index-url https://h{BS}x -r a{BS}r.txt\n") == {
        "https://hx": (f"https://h{BS}x", 1), "ar.txt": (f"a{BS}r.txt", 1)}
    assert _escaped_includes(f"-r a{BS}r.txt # --pre -r b{BS}x.txt\n") == {"ar.txt": (f"a{BS}r.txt", 1)}
    assert _escaped_includes(f"-r a{BS}r.txt#x -r b{BS}y.txt\n") == {"ar.txt#x": (f"a{BS}r.txt#x", 1),
                                                                    "by.txt": (f"b{BS}y.txt", 1)}


# ------------------------------------------------------------- a long run of white space in a requirement line
@pytest.mark.parametrize("make", [
    lambda n: "a" + " " * n + "b", lambda n: "a" + "\t" * n + "b", lambda n: "flask" + " " * n + "# c",
    lambda n: "flask" + " " * n + "==1.0", lambda n: "deps" + " " * n + f"= -r a{BS}b", lambda n: "a" + " \t" * n + "b",
], ids=["spaces", "tabs", "comment", "version", "deps_key", "mixed"])
def test_a_long_run_of_white_space_in_a_requirement_line_takes_time_in_proportion(tmp_path, make):
    for size, bound in ((64 * 1024, 2), (1024 * 1024, 20)):
        d = tmp_path / str(size)
        d.mkdir()
        t = time.process_time()
        _scan(d, {"requirements.txt": make(size) + "\n"})
        assert time.process_time() - t < bound * SLOW, size


def test_a_requirement_spec_and_its_remote_reading_are_unchanged_by_white_space():
    assert manifests._requirement_spec("flask   ==1.0   --hash=sha256:ab") == "flask   ==1.0"
    assert manifests._requirement_spec("flask\t \t--hash=x") == "flask"
    assert manifests._requirement_spec("flask [a] ==1.0 -r x") == "flask [a] ==1.0"
    assert manifests._requirement_remote("pkg [extra]   ==1.0 ${X}") is None
    assert manifests._requirement_remote("${URL}  ")[0] == "url-requirement"


# ---------------------------------------------------------------------- an npm version is read in ASCII digits
def test_an_npm_version_in_other_digits_is_not_a_pinned_version(tmp_path):
    import json
    from entrovouch.sbom import build_sbom
    deps = {"a": "1.0.1١", "b": "1.0.1", "c": "1.0.1１", "d": "1١.0.0", "e": "=1.0.1\U00011f50",
            "f": "v1.0.1"}
    tree = _tree(tmp_path / "t", {"package.json": json.dumps({"name": "x", "dependencies": deps})})
    got = {c["name"]: (c.get("version"), c.get("purl")) for c in build_sbom(tree).components}
    assert got["b"] == ("1.0.1", "pkg:npm/b@1.0.1") and got["f"] == ("1.0.1", "pkg:npm/f@1.0.1")
    for name in "acde":
        assert got[name] == ("", f"pkg:npm/{name}"), (name, got[name])
    assert manifests.pinned_npm_version("1.0.1١") is None and manifests.pinned_npm_version("10.20.30") == "10.20.30"


# ------------------------------------------- a continued requirement line: white space and comparisons, in proportion
@pytest.mark.parametrize("make, small", [
    (lambda n: "a" + BS + "\n" + " " * n + "b", 1000),
    (lambda n: "a" + " " * n + BS + "\nb", 1000),
    (lambda n: "a" + BS + "\n" + " " * n + "[x]" + " " * n + "b", 1000),
    (lambda n: "a" + BS + "\n" + " " * n + "(" + " " * n + "b", 1000),
    (lambda n: "a" + BS + "\n" + " " * n + "==1" + " " * n + "b", 1000),
    (lambda n: "a" + BS + "\n" + "\t" * n + "b", 1000),
    (lambda n: "a" + BS + "\n" + "<=1," * (n // 4) + "<=1 b", 96),
    (lambda n: "a" + BS + "\n" + "===1," * (n // 5) + "===1 b", 120),
], ids=["spaces", "spaces_before", "extras", "paren", "version", "tabs", "le_list", "arbitrary_list"])
def test_a_continued_requirement_line_takes_time_in_proportion_to_it(tmp_path, make, small):
    for size, bound in ((small, 1), (1024 * 1024, 20)):
        d = tmp_path / str(size)
        d.mkdir()
        t = time.process_time()
        scan = _scan(d, {"requirements.txt": make(size) + "\n"})
        assert time.process_time() - t < bound * SLOW, size
        assert any("cannot read as one requirement" in e for e in _errors(scan)), size


@pytest.mark.parametrize("text, note", [
    (f"a{BS}\n   b\n", True),
    (f"a{BS}\n   ==1\n", False),
    (f"a{BS}\n<=1,<=2 b\n", True),
    (f"a{BS}\n<=1,<=2\n", False),
    (f"a (  {BS}\n  >= 1 )\n", False),
    (f"a{BS}\n<= ,==1\n", False),           # `<` and the version `=`, then a second comparison
    (f"a==={BS}\n x\n", False),
    (f"a[x]{BS}\n  ( ==1 , !=2 )\n", False),
    (f"a{BS}\n[x] b\n", True),
    (f"a{BS}\n~=1 b\n", True),
])
def test_a_continued_requirement_line_is_read_as_one_requirement_or_not(tmp_path, text, note):
    got = _errors(_scan(tmp_path, {"requirements.txt": text}))
    assert any("cannot read as one requirement" in e for e in got) is note, got


def test_an_option_that_takes_a_value_takes_a_word_that_starts_with_a_dash():
    from entrovouch.manifests import _escaped_includes
    # pip's parser gives `--index-url` (or its abbreviation) the next word whatever it starts with: `-r` is the URL
    # here, and the line includes no file
    for option in ("--index-url", "--ind", "--extra"):
        assert _escaped_includes(f"{option} -r a{BS}r.txt\n") == {}, option
    assert _escaped_includes(f"--upgrade -r a{BS}r.txt\n") == {"ar.txt": (f"a{BS}r.txt", 1)}

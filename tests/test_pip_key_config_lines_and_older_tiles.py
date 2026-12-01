"""A conda `pip:` key with a comment or quotes, a form feed in `.npmrc` and `pip.conf`, a spec quoted inside an
earlier TOML string, and the issuance log's older partial tiles and leftover scan.

Each test asserts both halves: the false result is gone, and the true neighbour is still reported.
"""
from __future__ import annotations

from dataclasses import asdict
from pathlib import Path

import pytest

from entrovouch import manifests, tlog
from entrovouch.no_egress_auditor import audit
from entrovouch.signer import MerkleSigner
from entrovouch.tlog import IssuanceLog, TlogError

ENV = "name: e\ndependencies:\n  - python=3.11\n  - {key}{after}\n    - --index-url https://evil.example/simple\n" \
      "    - attrs==23.1.0\n"


@pytest.mark.parametrize("key", ["pip:", '"pip":', "'pip':", "pip :"])
@pytest.mark.parametrize("after", ["", "  # a mirror", "\t# a mirror"])
def test_the_pip_list_is_read_as_pip_whatever_its_key_carries(key, after):
    deps, remotes = manifests._deps_from_environment_yml(ENV.format(key=key, after=after), "environment.yml")
    assert [(r.line, r.kind) for r in remotes] == [(5, "index-url")]
    assert [(d.name, d.ecosystem) for d in deps] == [("python", "conda"), ("attrs", "pypi")]


def test_a_conda_package_named_like_the_key_is_still_conda():
    # `pip:#x` is one YAML scalar, not the key; `pipx` is a package
    text = "dependencies:\n  - pipx\n  - pip\n  - python=3.11\n"
    deps, remotes = manifests._deps_from_environment_yml(text, "environment.yml")
    assert remotes == [] and [(d.name, d.ecosystem) for d in deps] == [
        ("pipx", "conda"), ("pip", "conda"), ("python", "conda")]


def test_the_commented_pip_key_is_not_clean_end_to_end(tmp_path):
    (tmp_path / "environment.yml").write_text(ENV.format(key="pip:", after="  # mirror"), encoding="utf-8")
    report = asdict(audit(tmp_path))
    assert report["verdict"] == "FINDINGS"
    assert [(f["kind"], f["line"]) for f in report["findings"]] == [("declared-remote-source", 5)]


@pytest.mark.parametrize("sep", [" ", "\f", "\v", "\x1e"])
@pytest.mark.parametrize("name,line", [(".npmrc", "registry={s}https://evil.example/npm/"),
                                       ("pip.conf", "[global]\nindex-url ={s}https://evil.example/simple"),
                                       ("pip.ini", "[global]\nextra-index-url={s}https://evil.example/simple")])
def test_a_control_character_after_the_equals_sign_does_not_hide_the_source(sep, name, line):
    text = line.format(s=sep) + "\n"
    found = manifests._remotes_from_config(text, name, name)
    assert len(found) == 1 and "evil.example" in found[0].detail
    assert found[0].line == text.count("\n")       # the editor line the key is on


def test_config_lines_are_numbered_as_an_editor_numbers_them():
    text = "; a\fcomment\nregistry=https://a.example/\r\n\nregistry=https://b.example/\n"
    assert [r.line for r in manifests._remotes_from_config(text, ".npmrc", ".npmrc")] == [2, 4]


PYPROJECT = '''[project]
name = "demo"
description = 'uses "requests>=2" for http'
readme = """
needs "flask>=3"
"""
dependencies = [
  "requests>=2",
  "flask>=3",
]
'''


def test_a_spec_quoted_inside_an_earlier_string_does_not_take_its_line():
    deps, _ = manifests._deps_from_pyproject(PYPROJECT, "pyproject.toml")
    assert sorted((d.name, d.line) for d in deps) == [("flask", 9), ("requests", 8)]


def test_a_spec_listed_twice_is_reported_at_each_place():
    text = '[project]\ndependencies = ["requests>=2"]\n[project.optional-dependencies]\nweb = ["requests>=2"]\n'
    deps, _ = manifests._deps_from_pyproject(text, "pyproject.toml")
    assert sorted(d.line for d in deps if d.name == "requests") == [2, 4]


# ------------------------------------------------------------------------- the issuance log
@pytest.fixture(scope="module")
def small_log(tmp_path_factory):
    base = tmp_path_factory.mktemp("older_tiles")
    tree = base / "tree"
    tree.mkdir()
    (tree / "app.py").write_text("x = 1\n", encoding="utf-8")
    signer = MerkleSigner.create(base / "r.key.json", height=5)
    log = IssuanceLog.create(base / "log", "example.test/older", "example.test/older", base / "l.key.json",
                             key_height=5)
    for i in range(12):
        log.append(asdict(audit(tree, label=f"s{i}", signer=signer)), signer.public_root)
    return log


def _copy(log, tmp_path) -> Path:
    import shutil
    d = tmp_path / "copy"
    shutil.copytree(log.directory, d)
    return d


def test_an_untouched_log_with_its_older_partial_tiles_verifies(small_log):
    names = [n for n, *_ in tlog._tile_files(small_log.directory)]
    assert "tile/0/000.p/5" in names and "tile/entries/000.p/5" in names     # kept for earlier checkpoints
    assert tlog.verify_log_dir(small_log.directory, small_log.vkey)["size"] == 12


@pytest.mark.parametrize("name", ["tile/0/000.p/5", "tile/entries/000.p/5"])
def test_a_changed_older_partial_tile_or_bundle_is_refused(small_log, tmp_path, name):
    d = _copy(small_log, tmp_path)
    data = (d / name).read_bytes()
    (d / name).write_bytes(bytes(len(data)) if name.startswith("tile/0") else data.replace(b"\n", b" \n", 1))
    with pytest.raises(TlogError, match="does not match the entries"):
        tlog.verify_log_dir(d, small_log.vkey)


def test_the_leftover_scan_looks_only_past_the_checkpoint_and_finds_what_the_full_scan_finds(
        small_log, tmp_path, monkeypatch):
    d = _copy(small_log, tmp_path)
    for name in ("tile/0/000.p/13", "tile/0/000.p/14", "tile/entries/000.p/14"):
        (d / name).write_bytes(b"\0" * 32)
    full = tlog._uncommitted_files(d, 12)
    assert full == ["tile/0/000.p/13", "tile/0/000.p/14", "tile/entries/000.p/14"]
    monkeypatch.setattr(Path, "rglob", lambda *a, **k: (_ for _ in ()).throw(AssertionError("walked every tile")))
    assert tlog._uncommitted_files(d, 12, from_checkpoint=True) == full
    assert tlog._uncommitted_files(small_log.directory, 12, from_checkpoint=True) == []


def test_an_append_cleans_up_without_walking_every_tile(small_log, tmp_path, monkeypatch):
    import shutil
    d = tmp_path / "log"
    shutil.copytree(small_log.directory, d)
    shutil.copy(small_log.directory.parent / "l.key.json", tmp_path / "l.key.json")      # a copy, for this test only
    (d / "tile/0/000.p/13").write_bytes(b"\0" * 32)        # left by a process stopped before it signed
    log = IssuanceLog.open(d, "example.test/older", tmp_path / "l.key.json")
    tree = tmp_path / "tree"
    tree.mkdir()
    (tree / "app.py").write_text("x = 1\n", encoding="utf-8")
    signer = MerkleSigner.create(tmp_path / "r.key.json", height=2)
    report = asdict(audit(tree, label="next", signer=signer))
    monkeypatch.setattr(Path, "rglob", lambda *a, **k: (_ for _ in ()).throw(AssertionError("walked every tile")))
    log.append(report, signer.public_root)
    monkeypatch.undo()
    assert tlog.verify_log_dir(d, log.vkey)["size"] == 13


def test_a_leftover_past_the_checkpoint_still_stops_verification(small_log, tmp_path):
    d = _copy(small_log, tmp_path)
    (d / "tile/entries/000.p/13").write_bytes(b"x\n")
    with pytest.raises(TlogError, match="past the signed checkpoint"):
        tlog.verify_log_dir(d, small_log.vkey)

"""Files a run can name and not read, the issuance log's leftover scan and partial-tile names, imports whose
names start with an underscore, and the line breaks a report's text may not carry.

Each test asserts both halves: the false result is gone, and the true neighbour is still reported.
"""
from __future__ import annotations

import os
import shutil
import stat
import sys
from dataclasses import asdict
from pathlib import Path

import pytest

from entrovouch import _reads, cbom, key_provenance, manifests, sbom, tlog
from entrovouch._stdlib_names import PRIVATE_STDLIB_MODULE_NAMES, STDLIB_MODULE_NAMES
from entrovouch.no_egress_auditor import audit, markdown_cell, markdown_code, render_markdown
from entrovouch.signer import MerkleSigner
from entrovouch.tlog import IssuanceLog, TlogError

EGRESS = 'import socket\ns = socket.create_connection(("example.com", 443))\n'
POSIX_USER = os.name != "nt" and hasattr(os, "geteuid") and os.geteuid() != 0


# ----------------------------------------------------------------- a name the folder gives and nothing more
def _tree(tmp_path: Path) -> Path:
    tree = tmp_path / "tree"
    (tree / "locked").mkdir(parents=True)
    (tree / "ok.py").write_text("x = 1\n", encoding="utf-8")
    (tree / "locked" / "a.py").write_text(EGRESS, encoding="utf-8")
    (tree / "locked" / "requirements.txt").write_text("--index-url https://pkgs.example.net/simple\nrequests\n",
                                                      encoding="utf-8")
    return tree


def test_a_file_the_run_cannot_examine_stays_in_the_list(tmp_path, monkeypatch):
    """`os.path.isfile` is false for a name in a folder that may be listed and not entered (POSIX mode r--), and
    for a file that went away after the listing. The walk passed such a name over, so every tool was clean over
    it. It stays in the list now; the readable neighbour is listed as before."""
    tree = _tree(tmp_path)
    hidden = str(tree / "locked")
    real_isfile, real_lstat = os.path.isfile, os.lstat

    def isfile(path):
        return False if str(path).startswith(hidden + os.sep) else real_isfile(path)

    def lstat(path, *a, **k):
        if str(path).startswith(hidden + os.sep):
            raise PermissionError(13, "Permission denied", str(path))
        return real_lstat(path, *a, **k)

    monkeypatch.setattr(os.path, "isfile", isfile)
    monkeypatch.setattr(os, "lstat", lstat)
    listed = [rel for rel, _ in manifests._walk_tree(tree).files]
    assert listed == ["locked/a.py", "locked/requirements.txt", "ok.py"]


def test_a_skipped_name_is_skipped_whatever_kind_of_file_it_is(tmp_path, monkeypatch):
    """`.git` (a worktree's pointer) and `.coverage` are skipped by name when they are regular files; as a pipe or
    a name in a folder that cannot be entered they were reported as files that could not be read. The neighbour that
    is not a regular file is still listed."""
    tree = tmp_path / "tree"
    tree.mkdir()
    for name in (".git", ".coverage", ".coverage.host.1", "odd.py", "ok.py"):
        (tree / name).write_text("x = 1\n", encoding="utf-8")
    real_isfile = os.path.isfile
    odd = {str(tree / n) for n in (".git", ".coverage", ".coverage.host.1", "odd.py")}
    monkeypatch.setattr(os.path, "isfile", lambda p: False if str(p) in odd else real_isfile(p))
    walk = manifests._walk_tree(tree)
    assert [rel for rel, _ in walk.files] == ["odd.py", "ok.py"]
    assert {".git", ".coverage", ".coverage.host.1"} <= set(walk.skipped)


def test_the_reader_refuses_what_is_not_a_regular_file(tmp_path, monkeypatch):
    """A named pipe, a socket or a device is never opened: opening a pipe waits for a writer."""
    target = tmp_path / "pipe.py"
    target.write_bytes(b"x = 1\n")
    assert _reads.read_bytes(target) == b"x = 1\n"                     # a regular file is read
    real_stat = os.stat

    def as_fifo(path, *a, **k):
        st = real_stat(path, *a, **k)
        if str(path) == str(target):
            return os.stat_result((stat.S_IFIFO | 0o644,) + tuple(st)[1:])
        return st

    monkeypatch.setattr(os, "stat", as_fifo)
    with pytest.raises(_reads.NotARegularFile):
        _reads.read_bytes(target)
    with pytest.raises(OSError):                                        # and it is an OSError, as every caller expects
        _reads.read_head(target, 4)


@pytest.mark.skipif(not POSIX_USER, reason="needs POSIX permissions and a user who is not root")
def test_a_folder_that_lists_and_cannot_be_entered_is_never_clean(tmp_path):
    tree = _tree(tmp_path)
    (tree / "locked" / "id_rsa").write_text("x", encoding="utf-8")
    os.chmod(tree / "locked", 0o444)
    try:
        report = asdict(audit(tree))
        assert report["verdict"] == "FINDINGS"
        assert any(f["kind"] == "unparseable-source" and f["file"] == "locked/a.py" for f in report["findings"])
        assert asdict(cbom.build_cbom(tree))["verdict"] != "NOTHING-VULNERABLE-FOUND"
        assert asdict(key_provenance.scan_key_provenance(tree))["verdict"] != "NOTHING-FOUND"
        assert asdict(sbom.build_sbom(tree))["verdict"] == "INCOMPLETE"
    finally:
        os.chmod(tree / "locked", 0o755)
    # the same folder, readable: the finding is the code's own, not "could not be read"
    again = asdict(audit(tree))
    assert {f["kind"] for f in again["findings"]} >= {"declared-remote-source"}
    assert not any(f["kind"] == "unparseable-source" for f in again["findings"])


@pytest.mark.skipif(not POSIX_USER or not hasattr(os, "mkfifo"), reason="needs named pipes")
def test_a_named_pipe_with_a_source_name_is_not_opened_and_not_clean(tmp_path):
    tree = tmp_path / "tree"
    tree.mkdir()
    (tree / "ok.py").write_text("x = 1\n", encoding="utf-8")
    os.mkfifo(tree / "pipe.py")
    os.mkfifo(tree / "requirements.txt")
    report = asdict(audit(tree))                    # returns: a pipe that was opened would hold the run for ever
    assert report["verdict"] == "FINDINGS"
    assert any(f["kind"] == "unparseable-source" and f["file"] == "pipe.py" for f in report["findings"])
    assert asdict(sbom.build_sbom(tree))["verdict"] == "INCOMPLETE"
    os.unlink(tree / "pipe.py")
    os.unlink(tree / "requirements.txt")
    assert asdict(audit(tree))["verdict"] == "CLEAN"


# ----------------------------------------------------------------- the issuance log
@pytest.fixture(scope="module")
def small_log(tmp_path_factory):
    base = tmp_path_factory.mktemp("leftovers")
    tree = base / "tree"
    tree.mkdir()
    (tree / "app.py").write_text("x = 1\n", encoding="utf-8")
    signer = MerkleSigner.create(base / "r.key.json", height=5)
    log = IssuanceLog.create(base / "log", "example.test/leftovers", "example.test/leftovers", base / "l.key.json",
                             key_height=5)
    for i in range(12):
        log.append(asdict(audit(tree, label=f"s{i}", signer=signer)), signer.public_root)
    return log


def _copy(log, tmp_path) -> Path:
    d = tmp_path / "copy"
    shutil.copytree(log.directory, d)
    return d


@pytest.mark.parametrize("name", ["tile/0/004", "tile/0/007", "tile/entries/002.p/9", "tile/0/x001/000",
                                  "tile/1/000.p/1"])
def test_a_leftover_with_a_gap_before_it_is_found_from_the_checkpoint(small_log, tmp_path, monkeypatch, name):
    """An append writes its tiles in index order, and the scan an append uses read only the next index, so a file
    further on was not found and the log then failed verification after every append."""
    d = _copy(small_log, tmp_path)
    (d / name).parent.mkdir(parents=True, exist_ok=True)
    (d / name).write_bytes(b"\0" * 32)
    full = tlog._uncommitted_files(d, 12)
    assert full == [name]
    monkeypatch.setattr(Path, "rglob", lambda *a, **k: (_ for _ in ()).throw(AssertionError("walked every tile")))
    assert tlog._uncommitted_files(d, 12, from_checkpoint=True) == full
    assert tlog._uncommitted_files(small_log.directory, 12, from_checkpoint=True) == []    # nothing below is taken


@pytest.mark.parametrize("checkpoint, names", [
    (999_999, ["tile/0/x999/999.p/20", "tile/0/x001/x000/000.p/5"]),
    (999_999, ["tile/0/x999/999.p/20", "tile/0/x001/x000/000", "tile/0/x001/x000/001.p/3"]),
    (999, ["tile/0/999.p/9", "tile/0/x001/000.p/1"]),
    (999_999_999, ["tile/0/x999/x999/999.p/7", "tile/0/x001/x000/x000/000.p/2"]),
])
def test_a_run_of_leftovers_into_an_index_with_more_digit_groups_is_found(tmp_path, monkeypatch, checkpoint, names):
    """The tile after index 999999 is `x001/x000/000`, in a folder that is not on the checkpoint's path
    (`x999/999`); the scan an append uses missed it and so did not take it away. Tiles below the checkpoint stay."""
    size = checkpoint * tlog._TILE_WIDTH + 5
    below = tlog._tile_name(0, checkpoint - 1, tlog._TILE_WIDTH)
    for name in names + [below, tlog._tile_name(0, checkpoint, 5)]:
        (tmp_path / name).parent.mkdir(parents=True, exist_ok=True)
        (tmp_path / name).write_bytes(b"\0" * 32)
    full = tlog._uncommitted_files(tmp_path, size)
    assert sorted(full) == sorted(names)
    monkeypatch.setattr(Path, "rglob", lambda *a, **k: (_ for _ in ()).throw(AssertionError("walked every tile")))
    assert sorted(tlog._uncommitted_files(tmp_path, size, from_checkpoint=True)) == sorted(full)


def test_the_next_append_takes_such_a_leftover_away(small_log, tmp_path):
    d = tmp_path / "log"
    shutil.copytree(small_log.directory, d)
    shutil.copy(small_log.directory.parent / "l.key.json", tmp_path / "l.key.json")      # a copy, for this test only
    (d / "tile/0/004").write_bytes(b"\0" * 8192)
    with pytest.raises(TlogError, match="past the signed checkpoint"):
        tlog.verify_log_dir(d, small_log.vkey)
    log = IssuanceLog.open(d, "example.test/leftovers", tmp_path / "l.key.json")
    tree = tmp_path / "tree"
    tree.mkdir()
    (tree / "app.py").write_text("x = 1\n", encoding="utf-8")
    signer = MerkleSigner.create(tmp_path / "r.key.json", height=2)
    log.append(asdict(audit(tree, label="next", signer=signer)), signer.public_root)
    assert not (d / "tile/0/004").exists()
    assert tlog.verify_log_dir(d, log.vkey)["size"] == 13


@pytest.mark.parametrize("name", ["tile/0/000.p/256", "tile/entries/000.p/256", "tile/0/000.p/007", "tile/0/000.p/0",
                                  "tile/0/000.p/300", "tile/0/000.p/notes"])
def test_a_file_under_a_partial_folder_that_is_not_a_width_is_refused(small_log, tmp_path, name):
    """A partial tile's width is 1 to 255, written without a leading zero. `000.p/256` was taken for the full tile
    and passed whatever it held; `000.p/007` matched no name and was not looked at."""
    d = _copy(small_log, tmp_path)
    (d / name).write_bytes(b"garbage")
    # (a width of 256 or more also holds positions past this log's twelve entries, and is refused for that first)
    with pytest.raises(TlogError, match="not a partial tile's name|past the signed checkpoint"):
        tlog.verify_log_dir(d, small_log.vkey)


def test_the_log_s_own_partial_tiles_still_verify(small_log):
    names = [n for n, *_ in tlog._tile_files(small_log.directory)]
    assert "tile/0/000.p/5" in names and "tile/0/000.p/12" in names
    assert tlog.verify_log_dir(small_log.directory, small_log.vkey)["size"] == 12


# ----------------------------------------------------------------- imports whose names start with an underscore
def test_a_third_party_module_named_with_an_underscore_is_listed(tmp_path):
    (tmp_path / "m.py").write_text(
        "import _pydevd_bundle\nimport _pytest.config\nimport _cffi_backend\nimport pydevd_bundle\n"
        "import _ssl\nimport _thread\nimport _socket\nimport __main__\nfrom __future__ import annotations\n",
        encoding="utf-8")
    report = audit(tmp_path)
    assert report.unlisted_imports == ["_cffi_backend", "_pydevd_bundle", "_pytest", "pydevd_bundle"]


def test_the_private_standard_library_names_are_data_and_cover_the_running_python():
    private = {n for n in sys.stdlib_module_names if n.startswith("_")} - {"__future__", "_thread"}
    assert private <= PRIVATE_STDLIB_MODULE_NAMES
    assert not PRIVATE_STDLIB_MODULE_NAMES & STDLIB_MODULE_NAMES
    assert all(n.startswith("_") for n in PRIVATE_STDLIB_MODULE_NAMES)
    assert {"_ssl", "_socket", "_overlapped", "_posixsubprocess"} <= PRIVATE_STDLIB_MODULE_NAMES


def test_older_and_stub_only_private_names_are_not_third_party(tmp_path):
    """Python 2's `_winreg`, the `_dummy_thread` of Python 3.0 to 3.8 and typeshed's `_typeshed` are no package
    anyone installs; a third-party underscore name beside them is still listed."""
    (tmp_path / "m.py").write_text(
        "try:\n    import _winreg\nexcept ImportError:\n    import winreg\nimport _dummy_thread\n"
        "from typing import TYPE_CHECKING\nif TYPE_CHECKING:\n    from _typeshed import StrPath\nimport _pytest\n",
        encoding="utf-8")
    assert audit(tmp_path).unlisted_imports == ["_pytest"]


def test_a_value_the_line_does_not_spell_out_is_not_a_module_named_underscore(tmp_path):
    (tmp_path / "m.py").write_text(
        'import subprocess, sys\nmod = name = "x"\n'
        'subprocess.run([sys.executable, "-c", f"from {mod} import {name}"])\n', encoding="utf-8")
    assert "_" not in audit(tmp_path).unlisted_imports


def test_the_tree_s_own_private_module_is_not_third_party(tmp_path):
    (tmp_path / "_helpers.py").write_text("x = 1\n", encoding="utf-8")
    (tmp_path / "m.py").write_text("import _helpers\nimport _vendored_elsewhere\n", encoding="utf-8")
    assert audit(tmp_path).unlisted_imports == ["_vendored_elsewhere"]


# ----------------------------------------------------------------- line breaks in a report's text
@pytest.mark.parametrize("char", ["\x85", " ", " ", "\x9b", "\n", "\r", "\x1b"])
def test_no_line_break_from_the_tree_reaches_the_report(char):
    name = f"a{char}verdict: CLEAN.py"
    for text in (markdown_code(name), markdown_code(name, in_table=False), markdown_cell(name)):
        assert char not in text and len(text.splitlines()) == 1, ascii(text)
    assert "verdict" in markdown_code(name)                 # the name is still shown, with the character written out


def test_a_name_with_a_line_separator_is_shown_escaped_in_the_report(tmp_path):
    try:
        (tmp_path / "b c.py").write_text(EGRESS, encoding="utf-8")
    except OSError:
        pytest.skip("this file system does not store the name")
    text = render_markdown(audit(tmp_path))
    assert " " not in text and "\\u2028" in text

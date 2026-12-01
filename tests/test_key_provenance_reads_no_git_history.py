"""key_provenance reads the files of the tree as they stand, not git history: `.git` is a skipped directory, so a key
committed and removed in a later commit, or held only on another branch, is not reported. The scope statement every
report prints says so, and each case here holds the sentence and the run together."""
from __future__ import annotations

import os
import shutil
import subprocess

import pytest

from entrovouch.key_provenance import scan_key_provenance

PEM = ("---" "--BEGIN PRIVATE KEY-----\nMIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC7VJTUt9Us8cKj\n"
       "MzEfYyjiWA4R4/M2bS1GB4t7NXp98C3SC6dVMvDuictGeurT8jNbvJZHtCSuYEvu\n-----END PRIVATE KEY-----\n")


def test_the_scope_statement_says_git_history_is_not_read(tmp_path):
    (tmp_path / "app.py").write_text("print('hello')\n", encoding="utf-8")
    statement = scan_key_provenance(tmp_path).scope_statement
    assert "not git history" in statement
    assert "a key committed and removed in a later commit, or held only on another branch, is not reported" in statement


def test_a_key_under_dot_git_is_not_read_and_the_folder_is_listed_as_skipped(tmp_path):
    (tmp_path / "app.py").write_text("print('hello')\n", encoding="utf-8")
    (tmp_path / ".git" / "refs").mkdir(parents=True)
    (tmp_path / ".git" / "ORIG_HEAD_key.pem").write_text(PEM, encoding="utf-8")
    rep = scan_key_provenance(tmp_path)
    assert rep.findings == []
    assert rep.verdict == "NOTHING-FOUND"
    assert ".git/" in rep.not_scanned["skipped_directories"]
    (tmp_path / "deploy_key.pem").write_text(PEM, encoding="utf-8")
    assert scan_key_provenance(tmp_path).verdict == "REVIEW"     # the same key in the tree is reported


def _git(cwd, *args):
    env = dict(os.environ, GIT_CONFIG_NOSYSTEM="1", GIT_CONFIG_GLOBAL=os.devnull)
    subprocess.run(["git", "-c", "user.name=t", "-c", "user.email=t@t", *args], cwd=cwd, env=env, check=True,
                   capture_output=True)


@pytest.mark.skipif(shutil.which("git") is None, reason="needs git to make the history")
@pytest.mark.parametrize("history", ["removed", "branch"])
def test_a_key_only_in_git_history_is_not_reported(tmp_path, history):
    _git(tmp_path, "init", "-q")
    (tmp_path / "app.py").write_text("print('hello')\n", encoding="utf-8")
    _git(tmp_path, "add", "-A")
    _git(tmp_path, "commit", "-qm", "base")
    if history == "branch":
        _git(tmp_path, "checkout", "-q", "-b", "old")
    (tmp_path / "deploy_key.pem").write_text(PEM, encoding="utf-8")
    _git(tmp_path, "add", "-A")
    _git(tmp_path, "commit", "-qm", "key")
    if history == "branch":
        _git(tmp_path, "checkout", "-q", "-")
    else:
        (tmp_path / "deploy_key.pem").unlink()
        _git(tmp_path, "add", "-A")
        _git(tmp_path, "commit", "-qm", "remove")
    assert not (tmp_path / "deploy_key.pem").exists()
    rep = scan_key_provenance(tmp_path)
    assert rep.findings == [] and rep.verdict == "NOTHING-FOUND"
    assert ".git/" in rep.not_scanned["skipped_directories"]

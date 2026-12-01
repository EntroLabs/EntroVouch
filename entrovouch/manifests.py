"""The tree walk and the declared-dependency manifests.

Shared by every scanner, so the four tools cannot drift onto different readings of
the same tree or the same pyproject.toml.

`tree_files` is the one place a tree is walked. It decides what is skipped by the
path INSIDE the tree (never by where the tree sits on disk), does not follow
symbolic links, and returns files in one order on every operating system.
"""
from __future__ import annotations

import ast
import bisect
import shlex
import functools
import ipaddress
import warnings
import configparser
import json
import os
import posixpath
import re
import stat
import unicodedata
import urllib.parse
from dataclasses import dataclass, field, replace
from pathlib import Path
from . import _reads
from ._parse import load_json, load_toml, parse_python

# Directories skipped by name wherever they appear inside the audited tree.
SKIP_DIRS = {
    ".git", "node_modules", "__pycache__", ".venv", "venv",
    "dist", "build",
    # tool caches and tool-made environments
    ".mypy_cache", ".pytest_cache", ".hypothesis", ".ruff_cache", ".tox", ".nox",
    # what installing in place and running a notebook leave in a checkout
    ".ipynb_checkpoints", ".eggs",
    # coverage.py's HTML report and the documentation builders' output (Sphinx, Jupyter Book)
    "htmlcov", "_build",
}


def is_skipped_dir(name: str) -> bool:
    """A directory skipped by its name: tool output, caches, environments, git's own data. `x.egg-info/` is what
    `pip install -e .` writes."""
    return name in SKIP_DIRS or name.endswith(".egg-info")

MANIFEST_EXACT = {"pyproject.toml", "package.json", "setup.cfg"}
# Read for declared dependencies or for the remote sources they name.
MANIFEST_EXTRA = {"pipfile", "environment.yml", "environment.yaml", ".npmrc", "pip.conf", "pip.ini",
                  ".gitmodules", "setup.py"}
# Directories whose .txt and .in files are requirement files whatever they are called.
_REQUIREMENTS_DIRS = {"requirements", "requirements.d", "reqs"}
# Requirement-file options and specifier forms that name a host to fetch from.
_REQ_INCLUDE_RE = re.compile(r"^(?:-r|--requirement|-c|--constraint)[=\s]+(\S+)", re.IGNORECASE)
_EDITABLE_RE = re.compile(r"^(?:-e|--editable)(?:\s+|=|(?=\$\{))", re.IGNORECASE)
# an editable with its value attached too (`-e/opt/src/proj`, `-e'../lib'`): where only the path is wanted
_EDITABLE_ATTACHED_RE = re.compile(r"^(?:-e|--editable)(?:\s+|=|(?=[$\\/'\".~]))", re.IGNORECASE)
_VCS_URL_RE = re.compile(r"^(?:git|hg|svn|bzr)\+[a-z][a-z0-9+.-]*://|^(?:https?|ftp|git|svn)://", re.IGNORECASE)
# A package.json dependency value npm fetches from somewhere other than the registry (npm-package-arg): a URL or a
# repository with its scheme in any case (`HTTPS://`, `GIT+HTTPS://`), a hosted shortcut (`github:`, `gist:`,
# `GitLab:`), the scp form (`git@host:org/x.git`), and `org/repo`.
_NPM_REMOTE_RE = re.compile(r"^(?:git\+|github:|gitlab:|bitbucket:|gist:|sourcehut:|https?://|git://|ssh://|file:)"
                            r"|^[^@\s:/]+@[^:\s/]+:(?!//)\S|^[\w.-]+/[\w.-]+(?:#|$)", re.IGNORECASE)
_INSTALL_SCRIPTS = {"preinstall", "install", "postinstall", "prepare", "prepublish", "prepublishOnly"}
_SCRIPT_NET_RE = re.compile(r"(?<![\w.-])(curl|wget|aria2c|nc|ncat|ssh|scp|rsync|git\s+(?:clone|pull|fetch)|"
                            r"npx|pip3?\s+install|(?:npm|pnpm|yarn|bun)\s+(?:install|i|ci|add)"
                            r"|Invoke-WebRequest|iwr|Invoke-RestMethod|irm)(?![\w.-])", re.IGNORECASE)
_URL_VALUE_RE = re.compile(r"^(?:[a-z][a-z0-9+.-]*)://", re.IGNORECASE)


# One parse for every tool: the audited file's warnings set aside, and one depth limit on every Python version
# and every stack (see _parse.py).
_parse_quietly = parse_python



@dataclass(frozen=True)
class DeclaredDep:
    """One requirement line (or package.json key) as the author wrote it."""
    file: str
    line: int
    name: str
    spec: str
    ecosystem: str          # "pypi" | "npm" | "conda"
    scope: str = "required"  # "required" | "optional" | "dev" | "build"
    extra: str = ""         # optional-extra or group name, if any
    source: str = ""        # where it is installed from when not the registry: git, url, path, index, workspace


@dataclass(frozen=True)
class ManifestError:
    file: str
    line: int
    detail: str


@dataclass(frozen=True)
class RemoteSource:
    """A manifest line that names a host something will be fetched from, or a script
    that fetches when it runs. Not a dependency; a declared network action."""
    file: str
    line: int
    kind: str       # index-url | url-requirement | vcs-requirement | install-script | script | registry | submodule
    detail: str


@dataclass
class ManifestScan:
    deps: list
    errors: list
    files: list       # (Path, posix rel) of every manifest read
    remotes: list     # RemoteSource
    paths: list = field(default_factory=list)   # (posix rel, line, path): requirements given only as a path


@dataclass
class TreeWalk:
    files: list       # (posix rel, Path), in the canonical order
    skipped: dict     # "path/of/skipped-dir/" -> number of files under it that could be listed
    symlinks: int     # symbolic links met and not followed
    # "path/of/folder/" -> the error's name, for every folder inside the tree that could not be listed (permissions):
    # what is under it was not read, and every tool reports it as not read, never as absent
    unlisted: dict = field(default_factory=dict)
    # the error's name when the target folder itself could not be listed, else "": nothing at all was read
    root_unlisted: str = ""


def _sort_key(rel: str) -> bytes:
    return rel.encode("utf-8", "backslashreplace")


# ASCII on purpose: `\w` follows the Unicode database of the running Python, so a name in a newer script would be a
# link on one version and a file on another
_LINK_TEXT_RE = re.compile(r"(?:\.\.?/)*[A-Za-z0-9_.~@+-]+(?:/[A-Za-z0-9_.~@+-]+)*")


_LINK_TEXT_MAX = 1024


def _is_link_placeholder(full: str, root: str, listing: dict, own: str | None = None) -> bool:
    """A file that is a symbolic link checked out as text: one short line, no line break, naming a
    relative path that exists inside the tree. `docs/config.py` holding `../app/config.py` is the usual shape.

    Decided from the tree alone, so the same tree gives the same answer wherever it sits and on every file system:
    the path must stay inside the tree, and each part of it must exist with exactly that spelling (a listing is
    compared, so a file system that ignores case does not make `MAIN.PY` name `main.py`)."""
    try:
        if os.path.getsize(full) > _LINK_TEXT_MAX:
            # decided by size alone: a later read of this file in the run must agree, or the run stops
            _reads.require_more_than(full, _LINK_TEXT_MAX)
            return False
        raw = _reads.read_bytes(full)
    except OSError:
        return False
    if len(raw) > _LINK_TEXT_MAX:
        return False
    if not raw or b"\n" in raw or b"\r" in raw or b"\0" in raw:
        return False
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        return False
    # Only the characters of a path: no spaces, brackets, quotes, `=` or `:`. Text made of these alone cannot import a
    # module, call a function, pass an argument or name an address, so treating such a file as a link hides nothing
    # this tool would report.
    if not _LINK_TEXT_RE.fullmatch(text):
        return False
    if text == os.path.basename(full) or text.startswith("-"):
        return False        # names itself, or is an option (`-rdeps/net.txt` in a requirements file is an include)
    # In a manifest a bare word (`requests`) or `.` is a declaration, not a link. A link there names another file
    # by a path with a separator, which pip reads as a local path and which names no package.
    if "/" not in text and is_manifest_path(os.path.basename(os.path.dirname(full)) + "/" + os.path.basename(full)):
        return False
    if own is None:
        own = os.path.relpath(full, root).replace(os.sep, "/")
    joined = posixpath.normpath(posixpath.join(posixpath.dirname(own), text))
    if joined in (".", "..", own):
        return False        # names this file or the tree itself
    if joined.startswith("../"):
        return True         # a link out of the tree (`vendor` -> `../shared`): on Linux it is a link, not read
    if any(is_skipped_dir(part) for part in joined.split("/")):
        # into or onto a skipped directory (`bin/eslint` -> `../node_modules/.bin/eslint`, a file holding `build`):
        # whether that directory exists depends on the checkout (a fresh clone has no `node_modules/` or `build/`),
        # so its existence decides nothing
        return True
    return _exists_exactly(root, joined, listing)


def _exists_exactly(root: str, rel: str, listing: dict) -> bool:
    """Every part of `rel` is in its directory's listing with exactly that spelling."""
    cur = root
    for part in rel.split("/"):
        names = listing.get(cur)
        if names is None:
            try:
                names = set(os.listdir(cur))
            except OSError:
                names = set()
            listing[cur] = names
        if part not in names:
            return False
        cur = os.path.join(cur, part)
    return True


_LINK_TAGS = {getattr(stat, "IO_REPARSE_TAG_SYMLINK", 0xA000000C), getattr(stat, "IO_REPARSE_TAG_MOUNT_POINT", 0xA0000003)}


def _is_link(full: str) -> bool:
    """A symbolic link, or a Windows junction or volume mount point. `os.path.islink` is False for a junction, and
    `os.walk` follows one; it needs no administrator rights to create and can point anywhere, itself included.
    Other reparse points (a cloud-storage placeholder, a deduplicated file) are ordinary files and are read."""
    if os.path.islink(full):
        return True
    try:
        return getattr(os.lstat(full), "st_reparse_tag", 0) in _LINK_TAGS
    except OSError:
        return False


def tree_files(target: Path) -> TreeWalk:
    """Every regular file under `target`; see `_walk_tree`. Walked once per run, so each pass of one audit (the
    source, then the manifests) sees the same files."""
    return _reads.once_per_run(("tree_files", _reads._key(target)), lambda: _walk_tree(Path(target)))


def _extended_path(dirpath: str, name: str) -> str:
    """`dirpath/name` as a Windows extended-length path (`\\\\?\\C:\\...`), which keeps a trailing dot or space."""
    if dirpath.startswith("\\\\?\\"):
        # already long: os.path.abspath would drop a trailing dot or space from its last part
        return dirpath + "\\" + name
    base = os.path.abspath(dirpath)
    if base.startswith("\\\\"):
        return "\\\\?\\UNC\\" + base[2:] + "\\" + name
    return "\\\\?\\" + base + "\\" + name


def _walk_tree(target: Path) -> TreeWalk:
    """Every regular file under `target` outside the skipped directories.

    * A directory is skipped by its name INSIDE the tree. The folders above
      `target` play no part, so the same tree gives the same answer wherever it
      sits on disk.
    * Symbolic links, Windows junctions and mount points are counted and not followed:
      a link can point outside the tree, or at the tree itself, and what it points at
      differs from machine to machine. A directory reached a second time (a bind mount
      of a folder above it) is counted the same way and not walked again. Git on Windows
      usually checks a link out as a small text file holding the link's target;
      such a file is counted as the link it stands for, so one repository gives one
      report on both systems.
    * Relative paths use forward slashes, are normalised to Unicode NFC, and are
      ordered by their UTF-8 bytes, so the order is the same on Windows, Linux
      and macOS.
    """
    target = Path(target)
    files: list[tuple[str, Path]] = []
    skipped: dict[str, int] = {}
    symlinks = 0
    root = str(target)
    listing: dict = {}           # directory -> names, for the link stand-in rule
    seen: set[tuple[int, int]] = set()
    try:
        st = os.stat(root)
        seen.add((st.st_dev, st.st_ino))
    except OSError:
        pass
    # (directory to walk, the tree's root written the same way, that directory's parts inside the tree)
    pending: list[tuple[str, str, list[str]]] = [(root, root, [])]
    stored: dict[str, str] = {}     # each file's path as stored (not NFC) -> its NFC rel
    unlisted: dict[str, str] = {}
    while pending:
        top, form_root, base_parts = pending.pop(0)
        _walk_one(top, form_root, base_parts, pending, files, skipped, listing, seen, counter := [0], stored,
                  unlisted)
        symlinks += counter[0]
    # Two names the file system keeps apart can be one name after NFC (`é` written as one code point and as two):
    # those keep the form they are stored in, so each finding names its own file and the order does not depend on
    # how the file system lists them.
    counts: dict[str, int] = {}
    for rel, _ in files:
        counts[rel] = counts.get(rel, 0) + 1
    if any(c > 1 for c in counts.values()):
        as_stored = {}
        for raw, rel in stored.items():
            as_stored.setdefault(rel, []).append(raw)
        files = [(as_stored[rel].pop(0) if counts[rel] > 1 else rel, full) for rel, full in files]
    files.sort(key=lambda item: _sort_key(item[0]))
    root_error = unlisted.pop("", "")
    return TreeWalk(files=files, skipped=dict(sorted(skipped.items())), symlinks=symlinks,
                    unlisted=dict(sorted(unlisted.items(), key=lambda kv: _sort_key(kv[0]))), root_unlisted=root_error)


def _long_path(path: str) -> str:
    """`path` as a Windows extended-length path (`\\\\?\\C:\\...`)."""
    base = os.path.abspath(path)
    if base.startswith("\\\\?\\"):
        return base
    if base.startswith("\\\\"):
        return "\\\\?\\UNC\\" + base[2:]
    return "\\\\?\\" + base


def _walk_one(top: str, root: str, base_parts: list[str], pending: list, files: list, skipped: dict, listing: dict,
              seen: set, counter: list, stored: dict, unlisted: dict | None = None) -> None:
    """Walk one directory into `files` and `skipped`. On Windows, a directory whose name ends in a dot or a space
    cannot be opened by an ordinary path; it is queued in `pending` to be walked by its extended-length path, with
    the tree's root written the same way, so its files are read like any other. A directory that cannot be listed
    is recorded in `unlisted` by its path inside the tree, so no tool reports a clean result over it."""
    # each directory's parts inside the tree, built from the names as listed: a path helper would drop a trailing
    # dot or space from an extended-length path's last part
    parts_of: dict[str, list[str]] = {top: base_parts}

    def not_listed(exc: OSError) -> None:
        # `os.walk` calls this for a directory it cannot list, and otherwise skips it without a word
        if unlisted is None:
            return
        failed = exc.filename if isinstance(exc.filename, str) else top
        parts = parts_of.get(failed)
        if parts is None:
            parts = parts_of.get(os.path.normpath(failed), base_parts)
        if not parts:
            # the target itself: nothing was read; the auditor, cbom and key_provenance say NOT-ANALYSED, and sbom
            # reads `root_unlisted` so it does not describe the tree as one that declares nothing
            unlisted.setdefault("", type(exc).__name__)
            return
        unlisted[unicodedata.normalize("NFC", "/".join(parts)) + "/"] = type(exc).__name__

    for dirpath, dirnames, filenames in os.walk(top, followlinks=False, onerror=not_listed):
        parts = parts_of.pop(dirpath)
        keep: list[str] = []
        for d in dirnames:
            full = os.path.join(dirpath, d)
            if os.name == "nt" and d[-1:] in (".", " ") and not dirpath.startswith("\\\\?\\"):
                # no skipped name ends in a dot or a space, so the folder is walked like any other, by its long path;
                # a link or junction with such a name is counted and not followed, as every other link is
                long_d = _extended_path(dirpath, d)
                if _is_link(long_d):
                    counter[0] += 1
                else:
                    pending.append((long_d, _long_path(root), parts + [d]))
                continue
            if _is_link(full):
                counter[0] += 1
                continue
            try:
                st = os.stat(full)
                ident = (st.st_dev, st.st_ino)
            except OSError:
                ident = None
            if ident is not None and ident[1] and ident in seen:
                counter[0] += 1          # the same directory again: a mount of a folder already walked
                continue
            if ident is not None:
                seen.add(ident)
            if is_skipped_dir(d):
                count, complete = _count_files(full)
                if count or not complete:      # a skipped folder that could not be listed is still named
                    skipped["/".join(parts + [d]) + "/"] = count
            else:
                keep.append(d)
        dirnames[:] = keep
        for d in keep:
            parts_of[os.path.join(dirpath, d)] = parts + [d]
        for name in filenames:
            full = os.path.join(dirpath, name)
            if os.name == "nt" and name[-1:] in (".", " "):
                # Windows drops a trailing dot or space from an ordinary path (`run.` opens `run`): the file is reached
                # by its extended-length path, which keeps the name as stored
                full = _extended_path(dirpath, name)
            if _is_link(full):
                counter[0] += 1
                continue
            rel = unicodedata.normalize("NFC", "/".join(parts + [name]))
            if name == ".git" or name == ".coverage" or name.startswith(".coverage."):
                # a worktree's or a submodule's pointer to its repository (`gitdir: <a path on this machine>`), and the
                # data file a test run with coverage leaves: what a checkout holds, not what it ships; skipped like the
                # `.git/` directory of a clone, by its name, whatever kind of file it is
                skipped[rel] = 1
                continue
            if not os.path.isfile(full):
                # Not a regular file this run can examine: the folder gives the name and nothing more (on POSIX, a
                # folder that may be listed and not entered), the file went away after the listing, or it is a named
                # pipe, a socket or a device. It stays in the list and is never opened (`_reads` refuses anything
                # that is not a regular file), so the tool that would have read it says it could not, and no result
                # is clean over it.
                files.append((rel, Path(full)))
                stored["/".join(parts + [name])] = rel
                continue
            if _is_link_placeholder(full, root, listing, own="/".join(parts + [name])):
                counter[0] += 1
                continue
            files.append((rel, Path(full)))
            stored["/".join(parts + [name])] = rel

def _count_files(top: str) -> tuple[int, bool]:
    """Files under a skipped directory, counted without following any link, junction or repeated directory, and
    whether every folder under it could be listed."""
    count, seen = 0, set()
    failed: list[OSError] = []
    for dirpath, dirnames, filenames in os.walk(top, followlinks=False, onerror=failed.append):
        keep = []
        for d in dirnames:
            full = os.path.join(dirpath, d)
            if _is_link(full):
                continue
            try:
                st = os.stat(full)
                ident = (st.st_dev, st.st_ino)
            except OSError:
                continue
            if ident[1] and ident in seen:
                continue
            seen.add(ident)
            keep.append(d)
        dirnames[:] = keep
        count += len(filenames)
    return count, not failed


def is_requirements_filename(name: str) -> bool:
    """`requirements.txt`, `requirements-dev.txt`, `dev-requirements.txt`, `requirements.in`,
    `constraints.txt`: a pip requirement or constraint file by its name."""
    n = name.lower()
    if not n.endswith((".txt", ".in")):
        return False
    stem = n.rsplit(".", 1)[0]
    return "requirements" in stem or stem.startswith("constraints")


def is_requirements_path(rel: str) -> bool:
    """A requirement file by name, or any `.txt` / `.in` file directly inside a
    directory named `requirements` (the `requirements/base.txt` layout)."""
    parts = rel.lower().split("/")
    if is_requirements_filename(parts[-1]):
        return True
    return len(parts) > 1 and parts[-2] in _REQUIREMENTS_DIRS and parts[-1].endswith((".txt", ".in"))


def is_manifest_path(rel: str) -> bool:
    name = rel.rsplit("/", 1)[-1].lower()
    return name in MANIFEST_EXACT or name in MANIFEST_EXTRA or is_requirements_path(rel)


def _strip_editable(spec: str) -> str:
    """The requirement of an editable line (`-e X`, `--editable=X`), and in the spellings pip's option parser also
    takes: `-eX`, an abbreviation (`--edit X`), a quoted value, other options before it (`--pre -e X`)."""
    s = spec.strip()
    if s.startswith("-"):
        editable = [value for name, value in _pip_options(s) if name == "editable" and value]
        if editable:
            return editable[0]
    m = _EDITABLE_RE.match(s)
    return s[m.end():].strip() if m else s


def requirement_name(spec: str) -> str | None:
    """'stripe[foo]>=2.0; python_version>\"3\"' -> 'stripe'; 'pkg @ https://h/x.whl' -> 'pkg';
    'git+https://h/x.git#egg=name' -> 'name'; '-e git+https://h/x.git' -> 'x'. None if not a requirement."""
    s = _strip_editable(spec)
    if not s or s.startswith("#") or s.startswith("-"):
        return None
    if _VCS_URL_RE.match(s):
        m = re.search(r"[#&]egg=([\w.-]+)", s)
        if m:
            return m.group(1)
        tail = s.split("#", 1)[0].rstrip("/").rsplit("/", 1)[-1]
        tail = tail.split("@", 1)[0]
        if not re.match(r"(?i)(?:git|hg|svn|bzr)\+", s):
            # a file at an address: a wheel's name is its first part (PEP 427); an archive's (`u-1.0.tar.gz`) is not
            # settled by its file name, and pip reads it from the archive
            return tail.split("-", 1)[0] or None if tail.lower().endswith(".whl") else None
        return re.sub(r"\.git$|-[0-9][^-]*-py.*$", "", tail) or None
    if s.startswith((".", "/", "~")) or re.match(r"^[A-Za-z]:[\\/]", s):
        return None     # a local path (`-e .`), not a named requirement
    s = s.split("#", 1)[0].strip()
    s = s.split(";", 1)[0].strip()
    if not s:
        return None
    s = s.split("@", 1)[0].strip()          # direct-URL form: name @ URL
    s = re.split(r"[<>=!~\[\s]", s, maxsplit=1)[0].strip()
    s = s.strip("\"'")
    if "/" in s or "\\" in s:
        return None     # a path (`requirements/base.txt`, `libs/pkg`): pip installs a location, not a package
    # a project name is ASCII letters, digits, `.`, `_` and `-` (PEP 508); anything else (a control character, a NUL
    # from a file that is not text) names no package pip would install
    if not re.fullmatch(r"[A-Za-z0-9](?:[A-Za-z0-9._-]*[A-Za-z0-9])?", s):
        return None
    return s


def _package_source_option(s: str) -> bool:
    """A pip option that names where packages come from: `-i`, `-f` (spaced or attached), `--index-url`,
    `--extra-index-url`, `--find-links`, `--trusted-host`, and any abbreviation pip's parser accepts for them
    (`--index`, `--extra`, `--find`, `--trusted`)."""
    if re.match(r"-[if](?:\s|\S)", s, re.IGNORECASE):
        return True
    m = re.match(r"--([a-z-]+)(?:=|\s|$)", s, re.IGNORECASE)
    if not m:
        return False
    given = m.group(1).lower()
    wanted = _PIP_SOURCE_OPTIONS
    matches = [o for o in _PIP_FILE_LONG_OPTIONS if o.startswith(given)]
    return given in wanted or (len(matches) == 1 and matches[0] in wanted)


def _requirement_remote(line: str) -> tuple[str, str] | None:
    """(kind, detail) when a requirement line names a host to fetch from, read from the start of the line: an
    editable only where the line starts with `-e` or `--editable`. This is the reading earlier versions gave, kept
    word for word; `_requirement_remotes` adds each option on the line as pip's parser reads it."""
    raw = line.strip()
    if not raw or raw.startswith("#"):
        return None
    m = _EDITABLE_RE.match(raw)
    s = raw[m.end():].strip() if m else raw
    if _VCS_URL_RE.match(s):
        return "vcs-requirement", f"requirement fetched from a URL: {_shown_text(raw)}"
    if _package_source_option(s):
        return "index-url", f"package index or download location set in the manifest: {_shown_text(raw)}"
    body = s.split("#", 1)[0].split(";", 1)[0]
    # a network share as the requirement or its location, in any spelling pip opens (`\\host\share\pkg.whl`,
    # `pkg @ file:///%5Chost/share/p.whl`, `-e //host/share/proj`): pip opens it on that host
    at = body.split("@", 1)[1].strip() if "@" in body else ""
    if (s.split() and _share_location(s.split()[0])) or (at and _share_location(at.split()[0])):
        return "url-requirement", f"requirement installed from a network share: {_shown_text(raw)}"
    # `pkg @ file:///${PROJECT_ROOT}/..` is a path on this machine; `file://server/share/...` names another host
    if "@" in body and re.search(r"@\s*file://(?:localhost)?/(?![/\\])", body, re.IGNORECASE):
        return None
    if "@" in body and re.search(r"@\s*[a-z][a-z0-9+.-]*://", body, re.IGNORECASE):
        return "url-requirement", f"requirement installed from a URL: {_shown_text(raw)}"
    # a network share as the requirement or its location (`\\host\share\pkg.whl`, `pkg @ //host/share/p.whl`): pip
    # reads it as `file://host/share/...`, fetched from that host
    if re.match(r"file://(?!(?:localhost)?/|\{)", s, re.IGNORECASE) and not _share_location(s.split()[0]):
        return "url-requirement", f"requirement installed from a URL: {_shown_text(raw)}"
    # a location pip takes from the environment (`pkg @ ${URL}`, `git+${REPO}#egg=x`): pip fills `${NAME}` in, so the
    # file does not say where the package comes from
    # (anywhere in the location: `http${S}://`, `file:${SHARE}/x`, `GIT+${REPO}`; not in a version after a name)
    location = body.split("@", 1)[1] if "@" in body else s
    # (one run of white space where the name and the extras meet: the match takes time in proportion to the line)
    named = re.match(r"[A-Za-z0-9][A-Za-z0-9._-]*\s*(?:\[[^\]]*\]\s*)?(?:[<>=!~(]|$)", location) and "@" not in body
    if "${" in location and re.search(r"\$\{[A-Za-z0-9_]+\}", location) and not named:
        return "url-requirement", f"requirement installed from a location the environment names: {_shown_text(raw)}"
    return None


def _requirement_remotes(line: str) -> list[tuple[str, str]]:
    """Every (kind, detail) a requirement line gives: `_requirement_remote`'s reading of the line, and each option
    on it as pip's own parser reads the line. pip takes several options on one line (`--pre -i URL`,
    `--no-index -f URL`), an option attached to its value (`-egit+https://...`), an abbreviation and a quoted
    value; a finding names the option's own value when the first 120 characters of the line do not hold it."""
    hits: list[tuple[str, str]] = []
    first = _requirement_remote(line)
    if first:
        hits.append(first)
    shown = _shown_text(line.strip())
    for name, value in _pip_options(line):
        if not value:
            continue
        if name in _PIP_SOURCE_OPTIONS:
            if not (first and first[0] == "index-url" and value[:100] in shown):
                hits.append(("index-url", "package index or download location set in the manifest: "
                                          f"--{name} {value[:100]}"))
        elif name == "editable" and _share_location(_named_location(value)) and not (first and "network share" in first[1]):
            # an editable on a network share, its value as pip's option parser reads it (`-efile://host/...`,
            # `--pre -e //host/...`, `--edit`, `-e "\\\\host\\share"` which the split halves)
            hits.append(("url-requirement", "requirement installed from a network share: "
                                            + (shown if value in shown else f"--editable {_shown_text(value, 100)}")))
        elif name == "editable" and not (first and first[0] in ("vcs-requirement", "url-requirement")
                                         and value[:100] in shown):
            # (also when the line is reported already and does not show the address as pip reads it: a backslash
            # inside it, which the shell-style split takes away)
            if _VCS_URL_RE.match(value):
                hits.append(("vcs-requirement", "requirement fetched from a URL: "
                                                + (shown if value in shown else f"--editable {value[:100]}")))
            elif re.search(r"@\s*(?!file://(?:localhost)?/(?![/\\]))[a-z][a-z0-9+.-]*://", value, re.IGNORECASE):
                hits.append(("url-requirement", "requirement installed from a URL: "
                                                + (shown if value in shown else f"--editable {value[:100]}")))
    if not hits and "\\" in line:
        # pip joins a continued line by taking the backslashes off both ends of each piece, so a backslash at the
        # start of the last piece stays inside the address (`https` + `\://host/x`). What pip then does with such
        # an address is not settled here; the line is read without the backslashes too, so it is reported
        hits = _requirement_remotes(line.replace("\\", ""))
    return hits


def pep503_name(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name.strip().lower())


def pinned_pypi_version(spec: str) -> str | None:
    """Only an exact pin (`==` / `===`). A range is not a component version."""
    m = re.search(r"===?\s*([^\s,;'\")}\]]+)", spec)
    if not m:
        return None
    ver = m.group(1).strip()
    # PEP 440 allows a leading `v` (`==v1.16.0` is 1.16.0)
    ver = ver[1:] if ver[:1] in ("v", "V") and ver[1:2].isdigit() else ver
    # one exact version: `==2.*` is a range written with ==, and a quote or a brace is not part of a version
    if not re.fullmatch(r"[0-9][0-9A-Za-z.+!_-]*", ver) or ver.endswith("."):
        return None
    return ver


def pinned_npm_version(ver: str) -> str | None:
    v = (ver or "").strip()
    v = v[1:].strip() if v.startswith("=") else v
    v = v[1:] if v[:1] in ("v", "V") and v[1:2].isdigit() else v
    # one exact semver version; a range, a tag (`latest`), a partial version (`1.2`), a union (`1 || 2`), a file, a
    # link, a repository, a URL or an alias is not a component version
    # (in ASCII digits, as npm's semver grammar reads them, and on every Python version)
    if re.fullmatch(r"(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?",
                    v):
        return v
    return None


def _line_of_spec(text: str, spec: str, name: str, used: set | None = None) -> int:
    """Line of a PEP 621 requirement: the quoted spec itself first, then the bare name.

    `_line_of(name)` alone would take the first line that CONTAINS the name, which can be the project's own
    `name = "..."` line. The quoted requirement is where the dependency is declared: a one-line string whose whole
    text is the spec, found as a TOML lexer finds strings, so the same text quoted inside an earlier string (a
    description, a literal or a multi-line string) or a comment is not taken for it. A requirement written as a
    multi-line string is found next, on the line its text starts on. The strings are indexed by their text once per
    file, and `used` (a `_UsedLines`) keeps where each text's search resumes, so a requirement written many times
    costs no more than once."""
    one_line, multi_line = _toml_spec_index(text)
    cursor = getattr(used, "cursor", None)
    for index, tag in ((one_line, 1), (multi_line, 2)):
        entry = index.get(spec)
        if not entry:
            continue
        # a requirement is an element of a list; a key, a single value or an inline table's value holding the same
        # text (`pin = "requests>=2"` in another table) is taken only when no list element does
        for wanted in (True, False):
            lines = entry[wanted]
            j = cursor.get((spec, tag, wanted), 0) if cursor is not None else 0
            while used is not None and j < len(lines) and ('"' + spec, lines[j]) in used:
                j += 1
            if cursor is not None:
                cursor[(spec, tag, wanted)] = j
            if j < len(lines):
                if used is not None:
                    used.add(('"' + spec, lines[j]))
                return lines[j]
    return _line_of(text, name)


class _UsedLines(set):
    """The places of a file already given to a requirement, as `(text, line)`, and where the search for each text's
    next place resumes (`_line_of_spec`)."""

    def __init__(self) -> None:
        super().__init__()
        self.cursor: dict = {}


def _toml_element(text: str, start: int, end: int) -> bool:
    """Whether the TOML string at text[start:end] stands as an element of a list: after `[` or `,` (white space and
    line breaks passed over) and before `,`, `]`, a comment or the end of its line."""
    k = start - 1
    while k >= 0 and text[k] in " \t\r\n":
        k -= 1
    j = end
    while j < len(text) and text[j] in " \t":
        j += 1
    return k >= 0 and text[k] in "[," and text[j:j + 1] in (",", "]", "#", "\n", "\r", "")


@functools.lru_cache(maxsize=8)
def _toml_spec_index(text: str) -> tuple[dict, dict]:
    """For each one-line string's value, and then each multi-line string's value, of a TOML text: {value: {True: the
    lines it stands on as an element of a list, False: the other lines}}, in order. A multi-line string is placed on
    the line its text starts on (the line break after its opening quotes and white space before the text passed
    over)."""
    one: dict = {}
    for line, content, element in _toml_string_tokens(text):
        one.setdefault(content, {True: [], False: []})[element].append(line)
    multi: dict = {}
    if "'''" in text or '"""' in text:
        from ._parse import _TOML_SKIP
        starts = [0] + [m.end() for m in _LINE_BREAK.finditer(text)]
        for m in _TOML_SKIP.finditer(text):
            tok = m.group()
            if tok[:3] not in ('"""', "'''") or len(tok) < 6 or not tok.endswith(tok[:3]):
                continue
            try:
                value = load_toml("v = " + tok)["v"]
            except Exception:
                continue
            if not isinstance(value, str):
                continue
            raw = tok[3:]
            k = 0
            while k < len(raw) and raw[k] in " \t\r\n\\":
                k += 1
            line = bisect.bisect_right(starts, m.start()) + len(_LINE_BREAK.findall(raw, 0, k))
            multi.setdefault(value, {True: [], False: []})[_toml_element(text, m.start(), m.end())].append(line)
    return one, multi


@functools.lru_cache(maxsize=8)
def _toml_string_tokens(text: str) -> tuple[tuple[int, str, bool], ...]:
    """(line, the string's value, whether it stands as an element of a list) for each one-line basic or literal
    string of a TOML text, in order; the multi-line strings and comments `_TOML_SKIP` also matches are passed over,
    so a quote inside them starts nothing. A basic string's value is what TOML reads from it (an escaped quote is a
    quote, `\\u003e` is `>`), so a requirement written with an escape is found on its own line."""
    from ._parse import _TOML_SKIP
    starts = [0] + [m.end() for m in _LINE_BREAK.finditer(text)]
    out = []
    for m in _TOML_SKIP.finditer(text):
        tok = m.group()
        if tok[:3] in ('"""', "'''") or tok[:1] not in "\"'" or len(tok) < 2 or tok[-1] != tok[0]:
            continue
        value = tok[1:-1]
        if tok[0] == '"' and "\\" in value:
            try:
                value = load_toml("v = " + tok)["v"]
            except Exception:
                pass
        # the character before the string, white space and line breaks passed over, and the one after it on its line
        # (looked for from where the string stands: a slice of the text for every string would cost the square)
        k = m.start() - 1
        while k >= 0 and text[k] in " \t\r\n":
            k -= 1
        j = m.end()
        while j < len(text) and text[j] in " \t":
            j += 1
        element = k >= 0 and text[k] in "[," and text[j:j + 1] in (",", "]", "#", "\n", "\r", "")
        out.append((bisect.bisect_right(starts, m.start()), value, element))
    return tuple(out)


def _line_of_key(text: str, key: str, default: int = 1, section: str | None = None) -> int:
    """Line of a TOML key (`requests = "^2.31"`), not the first line that merely mentions the name (a description).
    With `section` (`packages`, `tool.poetry.group.dev.dependencies`), the key inside that table: a name listed in two
    tables is reported at each."""
    first, by_section = _toml_key_lines(text)
    if section is not None:
        at = by_section.get((tuple(p.strip() for p in section.split(".")), key))
        if at:
            return at
    return first.get(key) or _line_of(text, key, default)


def _unquote_key(k: str) -> str:
    """A key as written before `=`, without one quote at either end (`"requests"` and `requests` are one key)."""
    k = k.strip()
    if k[:1] in "\"'":
        k = k[1:]
    if k[-1:] in "\"'":
        k = k[:-1]
    return k


@functools.lru_cache(maxsize=8)
def _toml_key_lines(text: str) -> tuple[dict, dict]:
    """For each key written at the start of a line (`requests = "^2"`): the first line it is on, and the first line it
    is on inside each table (`[tool.poetry.dependencies]`, the table's name split at its dots). One pass per text."""
    first: dict[str, int] = {}
    by_section: dict[tuple, int] = {}
    table = None
    for i, line in enumerate(_physical_lines(text), 1):
        if line.lstrip()[:1] == "[":
            name = _toml_header_name(line, arrays=False)
            table = tuple(p.strip() for p in name.split(".")) if name else None
            continue
        if "=" not in line:
            continue
        k = _unquote_key(line.split("=", 1)[0])
        if not k or k != k.strip():
            continue
        first.setdefault(k, i)
        if table is not None:
            by_section.setdefault((table, k), i)
    return first, by_section


# table keys that install from somewhere other than the public index (Poetry names its other index `source`)
_TABLE_SOURCES = ("git", "hg", "svn", "bzr", "url", "path", "file", "index", "source", "workspace")


def _table_source(v) -> str:
    """Where a dependency written as a table (`{git = "..."}`, `{path = "../lib"}`) is installed from, or ""."""
    if isinstance(v, dict):
        return next((f for f in _TABLE_SOURCES if v.get(f)), "")
    return ""


def _exact_spec(name: str, v) -> str:
    """A Poetry or Pipfile version as a requirement: a bare version (`"2.31.0"`) is exact in Poetry."""
    version = v.get("version") if isinstance(v, dict) else v
    if not isinstance(version, str):
        return name
    version = version.strip()
    if re.fullmatch(r"[0-9][0-9A-Za-z.+!_-]*", version):
        return f"{name}=={version}"
    return f"{name} {version}".strip()


def _line_of(text: str, needle: str, default: int = 1, used: set | None = None, unescaped: bool = False) -> int:
    """First non-comment line containing needle. Comments that *mention*
    a package name must not steal the line number of the real requirement. With `unescaped`, a match right after a
    backslash does not count."""
    if not needle:
        for i, line in enumerate(_physical_lines(text), 1):
            if not line.lstrip().startswith("#") and (used is None or (needle, i) not in used):
                if used is not None:
                    used.add((needle, i))
                return i
        return default
    lines = _split_lines(text)
    if lines.offsets is None:
        lines.offsets = [0]
        for ln in lines.lines[:-1]:
            lines.offsets.append(lines.offsets[-1] + len(ln))
        lines.joined = "".join(lines.lines)
    joined, offsets = lines.joined, lines.offsets
    pos = joined.find(needle)
    while pos >= 0:
        i = bisect.bisect_right(offsets, pos)        # 1-based line number
        line = lines.lines[i - 1]
        start = offsets[i - 1]
        escaped = unescaped and pos > start and joined[pos - 1] == "\\"
        if pos + len(needle) <= start + len(line) and not line.lstrip().startswith("#") and (
                used is None or (needle, i) not in used) and not escaped:
            if used is not None:
                used.add((needle, i))
            return i
        pos = joined.find(needle, start + len(line) if pos + len(needle) <= start + len(line) and not escaped
                          else pos + 1)
    return default


@functools.lru_cache(maxsize=8)
def _quoted_index(text: str) -> dict[str, list[int]]:
    """For the text between each two quotes `"` that follow one another on a physical line that is not a comment, the
    lines it stands on, in order, each once. Text written `"name"` stands between two such quotes wherever it
    occurs, so this gives every line `_line_of(text, '"name"')` could give, in one pass over the file."""
    out: dict[str, list[int]] = {}
    for i, line in enumerate(_physical_lines(text), 1):
        if '"' not in line or line.lstrip().startswith("#"):
            continue
        parts = line.split('"')
        for seg in dict.fromkeys(parts[1:-1]):
            out.setdefault(seg, []).append(i)
    return out


def _line_of_quoted(text: str, name: str, used: set | None = None) -> int:
    """`_line_of(text, f'"{name}"', used=used)` for a name with no quote or line break in it, found in the index of
    `_quoted_index`; `used` as a `_UsedLines` keeps where each name's search resumes, so many names cost one pass."""
    if '"' in name or "\n" in name or "\r" in name:
        return _line_of(text, f'"{name}"', used=used)
    needle = f'"{name}"'
    lines = _quoted_index(text).get(name, [])
    cursor = getattr(used, "cursor", None)
    j = cursor.get(needle, 0) if cursor is not None else 0
    while used is not None and j < len(lines) and (needle, lines[j]) in used:
        j += 1
    if cursor is not None:
        cursor[needle] = j
    if j >= len(lines):
        return 1
    if used is not None:
        used.add((needle, lines[j]))
    return lines[j]


class _Lines:
    __slots__ = ("lines", "offsets", "joined")

    def __init__(self, lines: list[str]):
        self.lines, self.offsets, self.joined = lines, None, ""


_LINE_BREAK = re.compile(r"\r\n|\r|\n")


def _physical_lines(text: str) -> list[str]:
    """The lines of a manifest as an editor, a JSON or TOML reader and a SARIF viewer number them: broken at LF,
    CR LF and CR only. `str.splitlines()` also breaks at U+2028, U+2029, U+0085, form feed and others, so a
    description holding one of them would move every later line number by one."""
    parts = _LINE_BREAK.split(text)
    if parts and parts[-1] == "":
        parts.pop()
    return parts


def _reader_lines(text: str) -> list[tuple[int, str]]:
    """(line number, line) for a requirements file or a conda environment file: broken where that format's reader
    breaks it, and numbered by the physical line each piece starts on. pip reads a requirements file with
    `str.splitlines()`, and YAML 1.1 (PyYAML) breaks at NEL, U+2028 and U+2029, so a form feed or a NEL can put a
    second requirement on what an editor shows as one line: it is read as its own requirement here too, and reported
    on that editor line. Not for `.npmrc`, `pip.conf`, `pip.ini` or `.gitmodules`: npm's ini reader and configparser
    reading a file break only at LF, CR LF and CR, and git only at LF and CR LF (a lone CR is white space to it), so
    a form feed inside a line stays in it (`_physical_lines`; `_gitconfig_urls` reads git's own way)."""
    out: list[tuple[int, str]] = []
    number = 1
    for piece in text.splitlines(keepends=True):
        out.append((number, piece.splitlines()[0] if piece.splitlines() else ""))
        number += len(_LINE_BREAK.findall(piece))
    return out


@functools.lru_cache(maxsize=8)
def _split_lines(text: str) -> _Lines:
    """`_physical_lines(text)` once per text, with each line's offset filled in on first use."""
    return _Lines(_physical_lines(text))


def iter_manifest_files(target: Path):
    """Yield (path, posix-rel, text) for every manifest under target, in the canonical order. A manifest that cannot
    be opened is left out here; `collect_manifests` reports it."""
    for p, rel, text in _manifest_texts(target):
        if not isinstance(text, OSError):
            yield p, rel, text


def _manifest_texts(target: Path):
    """(path, posix-rel, text) for every manifest under target, in the canonical order; the error in place of the
    text for one that cannot be opened (permissions, a lock held by another program)."""
    for rel, p in tree_files(target).files:
        if not is_manifest_path(rel):
            continue
        try:
            # a requirements file is decoded as pip decodes it (a coding line in its first two lines is honoured)
            text = _reads.read_requirements_text(p) if is_requirements_path(rel) else _reads.read_text(p)
        except OSError as exc:
            text = exc
        yield p, rel, text


def _unreadable(rel: str, exc: OSError, what: str = "the dependencies it declares") -> ManifestError:
    return ManifestError(rel, 0, f"could not be opened ({type(exc).__name__}), so {what} were NOT read")


def _requirements_includes(text: str) -> list[tuple[int, str]]:
    """(line, path) for every `-r other.txt` / `-c constraints.txt` in a requirements file. An include given as a
    URL is not a file in the tree: it is reported as a remote source instead."""
    out: list[tuple[int, str]] = []
    for i, line in _logical_lines(text):
        target = _include_target(line)
        if target and not _URL_INCLUDE_RE.match(target):
            out.append((i, target))
    return out


# a URL a pip include would fetch; `file:` names this machine, so it is a path (inside the tree or not read)
_URL_INCLUDE_RE = re.compile(r"^(?!file:)[a-z][a-z0-9+.-]*://", re.IGNORECASE)


def _remotes_from_requirements(text: str, rel: str) -> list[RemoteSource]:
    out: list[RemoteSource] = []
    for i, line in _logical_lines(text):
        target = _include_target(line)
        if target and _URL_INCLUDE_RE.match(target):
            shown = line.strip()[:120]
            out.append(RemoteSource(rel, i, "url-requirement", "requirements file fetched from a URL: "
                                    + (shown if target[:100] in shown else f"{shown[:60]} (read by pip as {target[:100]})")))
            # and what the line's other options name (`--extra-index-url URL -r URL`), as it was reported before an
            # include after another option was read
        for hit in _requirement_remotes(line):
            out.append(RemoteSource(rel, i, hit[0], hit[1]))
    return out


def _without_comment(line: str) -> str:
    """A requirement line without its comment. pip reads `#` as a comment at the start or after whitespace;
    `#egg=` inside a URL is part of the URL."""
    return re.sub(r"(?:^|\s)#.*$", "", line).strip()


def _logical_lines(text: str) -> list[tuple[int, str]]:
    """Lines as pip reads a requirements file: a line ending in a backslash continues on the next one (pip's
    `join_lines`), and the joined line keeps the number of its first physical line."""
    return [(i, line) for i, line, _ in _joined_lines(text)]


def _joined_lines(text: str) -> list[tuple[int, str, bool]]:
    """`_logical_lines`, with whether each line was joined from more than one: made once per text for the readers
    of one requirements file (`_joined_lines_once`)."""
    return list(_joined_lines_once(text))


@functools.lru_cache(maxsize=8)
def _joined_lines_once(text: str) -> tuple[tuple[int, str, bool], ...]:
    out: list[tuple[int, str, bool]] = []
    held: list[str] = []
    first = 0
    for i, line in _reader_lines(text):
        comment = re.match(r"(^|\s+)#.*$", line) is not None
        if line.endswith("\\") and not comment:
            if not held:
                first = i
            held.append(line.strip("\\"))      # pip's `join_lines`: `line.strip("\\")`, both ends
            continue
        if held:
            held.append(line if not comment else " " + line)
            out.append((first, "".join(held), True))
            held = []
        else:
            out.append((i, line, False))
    if held:
        out.append((first, "".join(held), True))
    return tuple(out)


# One PEP 508 requirement without its marker: a name, extras, and comparisons (`~=`, `===`, `==`, `!=`, `<=`, `>=`,
# `<`, `>`, then white space and a version). Each string has one reading, so a line that is not a requirement fails in
# time in proportion to its length: one run of white space where the name, the extras and a `(` meet, and `<=` written
# as `<` followed by white space or by `=` and white space (`<=1` is `<` and the version `=1`, the same text), and the
# same for `>=` and `===`.
_ONE_COMPARISON = r"(?:~=\s*|!=\s*|==(?:=\s+|\s*)|<(?:=\s+|\s*)|>(?:=\s+|\s*))[^\s,;()]+"
_ONE_REQUIREMENT_RE = re.compile(
    r"[A-Za-z0-9](?:[A-Za-z0-9._-]*[A-Za-z0-9])?\s*(?:\[[^\]]*\]\s*)?"
    r"(?:(?:\(\s*)?" + _ONE_COMPARISON + r"(?:\s*,\s*" + _ONE_COMPARISON + r")*\s*\)?)?")


def _requirement_spec(line: str) -> str:
    """The requirement itself, without its comment or pip's per-requirement options (`--hash=...`) after it."""
    # (the split is tried only where a run of white space starts, so a long run is read once, not once per character)
    return re.split(r"(?<!\s)\s+--?[A-Za-z]", _without_comment(line), maxsplit=1)[0].strip()


def _unreadable_joined(line: str) -> bool:
    """A line joined from several that is not one requirement: pip refuses it, so no name is taken from it."""
    spec = _requirement_spec(line)
    if not spec or spec.startswith(("-", ".", "/")) or " @ " in spec or "@" in spec.split(";")[0] or _VCS_URL_RE.match(spec):
        return False
    return not _ONE_REQUIREMENT_RE.fullmatch(spec.split(";", 1)[0].strip())


# pip's requirement-file options (pip 26.2, `req_file.build_parser`): the long name and whether it takes a value. An
# abbreviated long option is matched the way pip's parser (optparse) matches it: the one option it is a prefix of.
_PIP_FILE_OPTIONS = {
    "index-url": True, "pypi-url": True, "extra-index-url": True, "no-index": False, "constraint": True,
    "requirement": True, "editable": True, "find-links": True, "no-binary": True, "only-binary": True,
    "prefer-binary": False, "require-hashes": False, "no-require-hashes": False, "pre": False, "all-releases": True,
    "only-final": True, "trusted-host": True, "use-feature": True, "hash": True, "config-settings": True,
    "global-option": True,          # pip before 25.3
}
_PIP_FILE_SHORT = {"i": "index-url", "c": "constraint", "r": "requirement", "e": "editable", "f": "find-links",
                   "C": "config-settings"}
_PIP_FILE_LONG_OPTIONS = tuple(_PIP_FILE_OPTIONS)


def _pip_option_takes_value(name: str) -> bool | None:
    """Whether pip's requirement-file option `--name` (or the one option it abbreviates) takes a value; None for a
    name that is not one of them (an option of `pip install` on a command line, `--upgrade`, `--no-deps`)."""
    name = name.lower()
    if name in _PIP_FILE_OPTIONS:
        return _PIP_FILE_OPTIONS[name]
    matches = [o for o in _PIP_FILE_LONG_OPTIONS if o.startswith(name)]
    return _PIP_FILE_OPTIONS[matches[0]] if len(matches) == 1 else None
# the options that name where packages come from (`--pypi-url` is pip's other name for `--index-url`)
_PIP_SOURCE_OPTIONS = frozenset({"index-url", "pypi-url", "extra-index-url", "find-links", "trusted-host"})


_SHELL_PLAIN_RE = re.compile(r"""[^ \t\r\n'"\\]+""")
_SHELL_QUOTED_RE = re.compile(r"""[^"\\]+""")


def _shell_split(text: str) -> list[str]:
    """`shlex.split(text)`, the POSIX word splitting pip gives a line's options, in time proportional to the text.
    The standard library's splitter builds each word one character at a time and takes time growing with the
    square of a word's length, so one two-megabyte word on a requirements line held a run for minutes. The rules
    are the same: words end at white space; single quotes keep everything; in double quotes a backslash escapes a
    double quote or a backslash and is kept before anything else; outside quotes a backslash escapes the next
    character. A quote that never closes, or a backslash at the end, raises ValueError as `shlex.split` does."""
    words: list[str] = []
    word: list[str] = []
    started = False
    i, n = 0, len(text)
    while i < n:
        c = text[i]
        if c in " \t\r\n":
            if started:
                words.append("".join(word))
                word, started = [], False
            i += 1
        elif c == "'":
            close = text.find("'", i + 1)
            if close < 0:
                raise ValueError("No closing quotation")
            word.append(text[i + 1:close])
            started, i = True, close + 1
        elif c == '"':
            started, i = True, i + 1
            while True:
                if i >= n:
                    raise ValueError("No closing quotation")
                c = text[i]
                if c == '"':
                    i += 1
                    break
                if c == "\\":
                    if i + 1 >= n:
                        raise ValueError("No escaped character")
                    word.append(text[i + 1] if text[i + 1] in '"\\' else text[i:i + 2])
                    i += 2
                else:
                    run = _SHELL_QUOTED_RE.match(text, i)
                    word.append(run.group())
                    i = run.end()
        elif c == "\\":
            if i + 1 >= n:
                raise ValueError("No escaped character")
            word.append(text[i + 1])
            started, i = True, i + 2
        else:
            run = _SHELL_PLAIN_RE.match(text, i)
            word.append(run.group())
            started, i = True, run.end()
    if started:
        words.append("".join(word))
    return words


def _pip_options(line: str) -> list[tuple[str, str]]:
    """(long name, value) for each option of one requirements-file line, read as pip reads it: the options start
    at the first space-separated word that begins with `-` (`break_args_options`), are split as a shell splits
    them (`shlex.split`, so a quoted value loses its quotes), and are matched as optparse matches them: `--name
    value`, `--name=value`, an unambiguous abbreviation, `-n value` and `-nvalue`. pip stops at a line it cannot
    parse; this passes over the word it cannot read and goes on."""
    words = _without_comment(line).split(" ")
    start = next((k for k, word in enumerate(words) if word.startswith("-")), None)
    if start is None:
        return []
    rest = " ".join(words[start:])
    try:
        words = _shell_split(rest)
    except ValueError:              # a quote that never closes
        words = rest.split()
    out: list[tuple[str, str]] = []
    k = 0
    while k < len(words):
        word = words[k]
        k += 1
        if word == "--":
            break
        if word.startswith("--"):
            given, eq, value = word[2:].partition("=")
            if given in _PIP_FILE_OPTIONS:
                name = given
            else:
                matches = [o for o in _PIP_FILE_OPTIONS if given and o.startswith(given)]
                if len(matches) != 1:
                    continue
                name = matches[0]
        elif len(word) > 1 and word[0] == "-" and word[1] in _PIP_FILE_SHORT:
            name, eq, value = _PIP_FILE_SHORT[word[1]], word[2:], word[2:]
        else:
            continue
        if not _PIP_FILE_OPTIONS[name]:
            out.append((name, ""))
            continue
        if not eq:
            if k >= len(words):
                continue
            value = words[k]
            k += 1
        out.append((name, value))
    return out


def _include_target(line: str) -> str | None:
    """The file a `-r` / `-c` line includes, in every spelling pip accepts: `-r f`, `-rf`, `--requirement f`,
    `--requirement=f`, and any unambiguous abbreviation of the long option (`--requirem f`, `--cons f`)."""
    s = _without_comment(line)
    # as pip reads the line: the first `-r` on it, else the first `-c`, wherever it stands among the options, and
    # without the quotes a shell would take away
    options = _pip_options(s) if s.startswith("-") else []
    for wanted in ("requirement", "constraint"):
        for name, value in options:
            if name == wanted and value:
                return value
    m = re.match(r"-([rc])(?:\s+|(?=[^\s=]))(\S+)", s)
    if m:
        return m.group(2)
    m = re.match(r"--([a-z-]+)(?:=|\s+)(\S+)", s, re.IGNORECASE)
    if m:
        given = m.group(1).lower()
        matches = [o for o in _PIP_FILE_LONG_OPTIONS if o.startswith(given)]
        if given in ("requirement", "constraint") or (len(matches) == 1 and matches[0] in ("requirement", "constraint")):
            return m.group(2)
    return None


def _requirement_errors(text: str, rel: str) -> list[ManifestError]:
    """Lines continued with a backslash that pip cannot read as one requirement."""
    return [ManifestError(rel, i, f"a continued requirement line pip cannot read as one requirement: "
                                  f"{_requirement_spec(line)[:120]!r}")
            for i, line, joined in _joined_lines(text) if joined and _unreadable_joined(line)]


def _requirements_scope(rel: str) -> str:
    """What a requirements file declares, by its name: a constraints file only pins versions and adds nothing
    (`constraints.txt`); one for development, tests, linting, typing or documentation is not the product's
    (`dev-requirements.txt`, `requirements/test.txt`); any other is required."""
    low = rel.lower()
    if "constraint" in low.rsplit("/", 1)[-1]:
        return "constraint"
    if re.search(r"(?:^|[-_./])(?:dev|develop|devel|test|tests|testing|lint|linting|docs?|typing|mypy|ci|bench)(?:[-_./]|$)",
                 low):
        return "dev"
    return "required"


def _deps_from_requirements(text: str, rel: str, scope: str | None = None) -> list[DeclaredDep]:
    """The requirements a file declares, in the scope its name gives them, or in `scope` when a manifest names the
    file as where its dependencies come from (a file named like a development file is then the product's)."""
    out: list[DeclaredDep] = []
    scope = scope or _requirements_scope(rel)
    for i, line, joined in _joined_lines(text):
        if _include_target(line) or (joined and _unreadable_joined(line)):
            continue
        name = requirement_name(line)
        if not name:
            continue
        spec = _requirement_spec(line)
        if spec.startswith("-") and not _EDITABLE_RE.match(spec):
            # the requirement is an option's value after other options (`--pre -e git+https://...`, `-egit+...`):
            # the spec is that editable as pip reads it, not the first option, so what it is installed from shows
            editable = [value for option, value in _pip_options(line) if option == "editable" and value]
            if editable:
                spec = f"-e {editable[0]}"
        out.append(DeclaredDep(
            file=rel, line=i, name=name, spec=spec,
            ecosystem="pypi", scope=scope,
        ))
    return out


def _dynamic_requirement_files(text: str) -> tuple[list[tuple[str, str]], list[str]]:
    """(each requirement file a pyproject.toml's dynamic dependencies come from, with the scope it declares, and the
    dynamic fields whose source is not named here). setuptools' `[tool.setuptools.dynamic]` (`dependencies =
    {file = [...]}` and each optional group's) and hatch's requirements-txt hook
    (`[tool.hatch.metadata.hooks.requirements_txt]`) are read; Poetry's own table is read elsewhere."""
    try:
        data = load_toml(text)
    except Exception:
        return [], []
    project = data.get("project") if isinstance(data.get("project"), dict) else {}
    dynamic = project.get("dynamic") if isinstance(project.get("dynamic"), list) else []
    if "dependencies" not in dynamic and "optional-dependencies" not in dynamic:
        return [], []
    tool = data.get("tool") if isinstance(data.get("tool"), dict) else {}
    files: list[tuple[str, str]] = []
    named = {"required": False, "optional": False}

    def take(v, scope: str) -> None:
        if isinstance(v, dict):
            v = v.get("file", v.get("files"))
        found = [v] if isinstance(v, str) else [x for x in v if isinstance(x, str)] if isinstance(v, list) else []
        files.extend((f, scope) for f in found)
        named[scope] = named[scope] or bool(found)

    # each table on the way taken only when it is one (`[tool.hatch] metadata = 5` is a value of another type)
    for table in (_subtable(tool, "setuptools", "dynamic"), _subtable(tool, "hatch", "metadata", "hooks", "requirements_txt")):
        if not isinstance(table, dict):
            continue
        take(table.get("dependencies", table.get("files")), "required")
        opt = table.get("optional-dependencies")
        for v in (opt.values() if isinstance(opt, dict) else ()):
            take(v, "optional")
    poetry = (tool.get("poetry") or {}) if isinstance(tool.get("poetry"), dict) else {}
    unresolved = []
    if "dependencies" in dynamic and not named["required"] and not poetry.get("dependencies"):
        unresolved.append("dependencies")
    if "optional-dependencies" in dynamic and not named["optional"] and not poetry.get("extras"):
        unresolved.append("optional-dependencies")
    return files, unresolved


def _path_requirements(text: str, rel: str) -> list[tuple[str, int, str]]:
    """Requirements given only as a path or an archive's address (`./pkg`, `-e ../lib`, `dist/x.whl`, `file:../w`,
    `https://h/u-1.0.tar.gz`): pip installs what is there, named by that project's own metadata, which this file does
    not show. The project itself (`.`, `-e .`) is not one."""
    out = []
    for i, line, joined in _joined_lines(text):
        if _include_target(line) or (joined and _unreadable_joined(line)) or requirement_name(line):
            continue
        path = _EDITABLE_ATTACHED_RE.sub("", line.split(" #", 1)[0].strip()).strip()
        word = path.split()[0] if path else ""
        if word.rstrip("/\\") in ("", ".", "file:.") or word.startswith(("-", "#")):
            continue
        if (word.startswith((".", "/", "~", "file:")) or re.match(r"^[A-Za-z]:[\\/]", word) or "/" in word
                or word.lower().endswith((".whl", ".zip", ".tar.gz", ".tgz", ".tar.bz2"))):
            out.append((rel, i, word))
    return out


def _pep508_list(specs, text: str, rel: str, scope: str, extra: str = "",
                 used: set | None = None, field: tuple | None = None) -> tuple[list[DeclaredDep], list[RemoteSource]]:
    """A list of PEP 508 strings from pyproject.toml: the dependencies and any that name a URL. `field` is (what the
    list is, the rule that makes it a list, its table, its key), named when the value is not a list."""
    deps: list[DeclaredDep] = []
    remotes: list[RemoteSource] = []
    if specs is not None and not isinstance(specs, list):
        # `dependencies = "requests"`: not the list PEP 621 requires, which a build refuses; recorded as not read
        if field:
            what, rule, section, key = field
            line = _line_of_key(text, key, section=section)
        else:
            what, rule = "dependencies" if scope == "required" else "an extra", "PEP 621"
            line = _line_of(text, "dependencies") if scope == "required" else 1
        return deps, [ManifestError(rel, line, f"pyproject.toml gives {what} as something other than a list, which "
                                               f"{rule} does not allow, so it was NOT read")]
    if specs is None:
        return deps, remotes
    for spec in specs:
        if not isinstance(spec, str):
            continue        # `{include-group = "..."}` tables name another group, not a package
        name = requirement_name(spec) or spec
        line = _line_of_spec(text, spec, name.split("[", 1)[0], used)
        hit = _requirement_remote(spec)
        if hit:
            remotes.append(RemoteSource(rel, line, hit[0], hit[1]))
        deps.append(DeclaredDep(file=rel, line=line, name=name, spec=spec, ecosystem="pypi",
                                scope=scope, extra=extra))
    return deps, remotes


def _poetry_table(block, text: str, rel: str, scope: str, extra: str = "",
                  section: str | None = None, ecosystem: str = "pypi") -> tuple[list[DeclaredDep], list[RemoteSource]]:
    """A `[tool.poetry...dependencies]` table (or a table of the same shape: Pixi's): names, and entries fetched from
    a repository or URL."""
    deps: list[DeclaredDep] = []
    remotes: list[RemoteSource] = []
    if not isinstance(block, dict):
        return deps, remotes
    for k, v in block.items():
        if k == "python":
            continue
        spec = _exact_spec(str(k), v)
        line = _line_of_key(text, k, section=section)
        # `websockets = {version = "^12", optional = true}`: installed only with an extra that names it
        optional = scope == "required" and isinstance(v, dict) and v.get("optional") is True
        deps.append(DeclaredDep(file=rel, line=line, name=str(k), spec=spec, ecosystem=ecosystem,
                                scope="optional" if optional else scope, extra=extra, source=_table_source(v)))
        if isinstance(v, dict):
            for field in ("git", "url"):
                where = v.get(field)
                if isinstance(where, str) and where:
                    remotes.append(RemoteSource(rel, line, "vcs-requirement" if field == "git" else "url-requirement",
                                                f"dependency {k!r} fetched from {where[:120]}"))
    return deps, remotes


def _deps_from_pyproject(text: str, rel: str) -> tuple[list[DeclaredDep], list]:
    """Returns (deps, notes) where notes holds ManifestError and RemoteSource items."""
    try:
        data = load_toml(text)
    except Exception:
        return [], [ManifestError(rel, 1, "pyproject.toml could not be parsed")]

    out: list[DeclaredDep] = []
    notes: list = []
    used: set = _UsedLines()   # each place a requirement is written is reported once

    def take(pair) -> None:
        out.extend(pair[0])
        notes.extend(pair[1])

    project = data.get("project") if isinstance(data.get("project"), dict) else {}
    take(_pep508_list(project.get("dependencies"), text, rel, "required", used=used))
    optional = project.get("optional-dependencies")
    if isinstance(optional, dict):
        for extra, specs in optional.items():
            take(_pep508_list(specs, text, rel, "optional", str(extra), used=used,
                              field=(f"the extra {str(extra)!r}", "PEP 621", "project.optional-dependencies",
                                     str(extra))))
    elif optional is not None:
        notes.append(ManifestError(rel, _line_of_key(text, "optional-dependencies", section="project"),
                                   "pyproject.toml gives optional-dependencies as something other than a table of "
                                   "extras, which PEP 621 does not allow, so they were NOT read"))
    # What the build itself installs before any of the project's own code runs.
    build = data.get("build-system") if isinstance(data.get("build-system"), dict) else {}
    take(_pep508_list(build.get("requires"), text, rel, "build", used=used,
                      field=("build-system.requires", "PEP 518", "build-system", "requires")))
    # PEP 735 dependency groups.
    groups = data.get("dependency-groups")
    if isinstance(groups, dict):
        for group, specs in groups.items():
            take(_pep508_list(specs, text, rel, "dev", str(group), used=used,
                              field=(f"the dependency group {str(group)!r}", "PEP 735", "dependency-groups",
                                     str(group))))
    elif groups is not None:
        notes.append(ManifestError(rel, _line_of_key(text, "dependency-groups"),
                                   "pyproject.toml gives dependency-groups as something other than a table of "
                                   "groups, which PEP 735 does not allow, so they were NOT read"))

    tool = data.get("tool") if isinstance(data.get("tool"), dict) else {}
    poetry = tool.get("poetry") if isinstance(tool.get("poetry"), dict) else {}
    take(_poetry_table(poetry.get("dependencies"), text, rel, "required", section="tool.poetry.dependencies"))
    take(_poetry_table(poetry.get("dev-dependencies"), text, rel, "dev", "dev", section="tool.poetry.dev-dependencies"))
    pgroups = poetry.get("group")
    if isinstance(pgroups, dict):
        for group, body in pgroups.items():
            if isinstance(body, dict):
                take(_poetry_table(body.get("dependencies"), text, rel, "dev", str(group),
                                   section=f"tool.poetry.group.{group}.dependencies"))
    tool_from = _tool_tables_start(text)

    def tool_line(value: str, *parts: str) -> int:
        # the address's own line under its key in `[tool...]`, not an earlier line where the same address stands for
        # something else (`[project.urls]`)
        return _line_in_tool(text, value, _tool_key_line(text, ["tool", *parts]) or tool_from)

    for src in _toml_list(poetry.get("source")):
        url = src.get("url", "") if isinstance(src, dict) else ""
        if isinstance(url, str) and url:
            notes.append(RemoteSource(rel, tool_line(url, "poetry", "source"), "index-url", f"package source {url[:120]}"))

    uv = tool.get("uv") if isinstance(tool.get("uv"), dict) else {}
    for idx in _toml_list(uv.get("index")):
        url = idx.get("url", "") if isinstance(idx, dict) else ""
        if isinstance(url, str) and url:
            notes.append(RemoteSource(rel, tool_line(url, "uv", "index"), "index-url", f"package index {url[:120]}"))
    for key in ("index-url", "extra-index-url", "find-links"):
        val = uv.get(key)
        for url in ([val] if isinstance(val, str) else val if isinstance(val, list) else []):
            if isinstance(url, str) and url:
                notes.append(RemoteSource(rel, tool_line(url, "uv", key), "index-url", f"package index {url[:120]}"))
    uv_pip = uv.get("pip") if isinstance(uv.get("pip"), dict) else {}
    for key in ("index-url", "extra-index-url", "find-links"):
        val = uv_pip.get(key)
        for url in ([val] if isinstance(val, str) else val if isinstance(val, list) else []):
            if isinstance(url, str) and url and (_URL_VALUE_RE.match(url) and not _FILE_HERE_RE.match(url)
                                                 or _share_location(url)):
                notes.append(RemoteSource(rel, tool_line(url, "uv", "pip", key), "index-url", f"package index {url[:120]}"))
    sources = uv.get("sources")
    if isinstance(sources, dict):
        for name, where_any in sources.items():
          for where in (where_any if isinstance(where_any, list) else [where_any]):
            if isinstance(where, dict):
                for field in ("git", "url", "path"):
                    loc = where.get(field)
                    if isinstance(loc, str) and loc and (field != "path" or _share_location(loc)):
                        notes.append(RemoteSource(rel, tool_line(loc, "uv", "sources", str(name)),
                                                  "vcs-requirement" if field == "git" else "url-requirement",
                                                  f"dependency {name!r} fetched from {loc[:120]}"))
    take(_pep508_list(uv.get("dev-dependencies"), text, rel, "dev", "dev", used=used,
                      field=("tool.uv.dev-dependencies", "uv", "tool.uv", "dev-dependencies")))
    # PDM: its package sources and its development groups
    pdm = tool.get("pdm") if isinstance(tool.get("pdm"), dict) else {}
    for src in _toml_list(pdm.get("source")):
        url = src.get("url", "") if isinstance(src, dict) else ""
        if isinstance(url, str) and url:
            notes.append(RemoteSource(rel, tool_line(url, "pdm", "source"), "index-url", f"package source {url[:120]}"))
    pdm_dev = pdm.get("dev-dependencies")
    if isinstance(pdm_dev, dict):
        for group, specs in pdm_dev.items():
            take(_pep508_list(specs, text, rel, "dev", str(group), used=used,
                              field=(f"the PDM development group {str(group)!r}", "PDM",
                                     "tool.pdm.dev-dependencies", str(group))))
    # Hatch: what each environment installs
    hatch_envs = (tool.get("hatch") or {}).get("envs") if isinstance(tool.get("hatch"), dict) else None
    if isinstance(hatch_envs, dict):
        for env, body in hatch_envs.items():
            if isinstance(body, dict):
                for key in ("dependencies", "extra-dependencies"):
                    take(_pep508_list(body.get(key), text, rel, "dev", str(env), used=used,
                                      field=(f"`{key}` of the Hatch environment {str(env)!r}", "Hatch",
                                             f"tool.hatch.envs.{env}", key)))
    # Pixi: conda packages and PyPI packages, for the project and for each feature
    pixi = tool.get("pixi") if isinstance(tool.get("pixi"), dict) else {}
    features = pixi.get("feature") if isinstance(pixi.get("feature"), dict) else {}
    tables = [("tool.pixi", pixi)] + [(f"tool.pixi.feature.{f}", b) for f, b in features.items() if isinstance(b, dict)]
    for section, body in tables:
        for key, ecosystem in (("dependencies", "conda"), ("pypi-dependencies", "pypi")):
            take(_poetry_table(body.get(key), text, rel, "required", section=f"{section}.{key}", ecosystem=ecosystem))
    known = set()
    for note in notes:
        if isinstance(note, RemoteSource):
            known.update(part.strip("'\"") for part in note.detail.split())
            known.add(note.detail.split(": ", 1)[-1])   # a requirement reported whole (`x @ https://...`)
    notes.extend(_tool_table_remotes(tool, text, rel, known))
    if isinstance(sources, dict):
        from_uv = {pep503_name(str(n)): _table_source(w) for n, w in sources.items() if _table_source(w)}
        out[:] = [replace(d, source=from_uv[pep503_name(d.name)])
                  if d.ecosystem == "pypi" and not d.source and pep503_name(d.name) in from_uv else d for d in out]
    # an extra that names the project itself (`all = ["demo[aws]"]`) adds that extra's own requirements, read above;
    # the project is not a dependency of itself
    own = project.get("name") or poetry.get("name")
    if isinstance(own, str) and own:
        out[:] = [d for d in out if not (d.ecosystem == "pypi" and pep503_name(d.name) == pep503_name(own))]
    return out, notes


_NODE_EVAL_RE = re.compile(r"""\bnode(?:\.exe)?\s+(?:--?[\w-]+\s+)*(?:-e|--eval|-p|--print)\s+(["'])(.*?)\1""", re.S)


def _node_eval_reaches_network(cmd: str) -> bool:
    """A script command runs `node -e '<code>'` whose code imports or calls the network, read by the auditor's
    JavaScript rules."""
    from .no_egress_auditor import _js_expression_findings, _js_import_findings, _strip_js_comments
    for m in _NODE_EVAL_RE.finditer(cmd):
        code = m.group(2)
        src = _strip_js_comments(code)
        found = _js_import_findings(src, "", None) + _js_expression_findings(code, src, "")
        if any(f.kind in ("network-import", "network-call") for f in found):
            return True
    return False


def _remotes_from_package_json(text: str, rel: str) -> list[RemoteSource]:
    """Scripts that fetch, and dependencies installed from a URL or a repository."""
    try:
        data = load_json(text)
    except (json.JSONDecodeError, RecursionError):
        return []
    if not isinstance(data, dict):
        return []
    out: list[RemoteSource] = []
    scripts = data.get("scripts") or {}
    if isinstance(scripts, dict):
        for name, cmd in scripts.items():
            if not isinstance(cmd, str):
                continue
            from .no_egress_auditor import _blank_leading_options      # (the auditor imports this module)
            hit = _SCRIPT_NET_RE.search(cmd) or _SCRIPT_NET_RE.search(_blank_leading_options(cmd))
            if not hit and _node_eval_reaches_network(cmd):
                # `"prepare": "node -e \"require('https').get(...)\""`: the script runs JavaScript that does
                kind = "install-script" if name in _INSTALL_SCRIPTS else "script"
                when = "at install time" if name in _INSTALL_SCRIPTS else "when it is invoked"
                out.append(RemoteSource(rel, _line_of_quoted(text, str(name)), kind,
                                        f"npm script `{name}` runs JavaScript (`node -e`) that reaches the network "
                                        f"{when}"))
                continue
            if not hit:
                continue
            if name in _INSTALL_SCRIPTS:
                out.append(RemoteSource(rel, _line_of_quoted(text, str(name)), "install-script",
                                        f"npm lifecycle script `{name}` runs {' '.join(hit.group(1).split())!r} at install time"))
            else:
                out.append(RemoteSource(rel, _line_of_quoted(text, str(name)), "script",
                                        f"npm script `{name}` runs {' '.join(hit.group(1).split())!r} when it is invoked"))
    for field in ("dependencies", "devDependencies", "optionalDependencies", "peerDependencies"):
        block = data.get(field) or {}
        if not isinstance(block, dict):
            continue
        for name, ver in block.items():
            if isinstance(ver, str) and ((_NPM_REMOTE_RE.match(ver.strip()) and not ver.strip().lower().startswith(
                    "file:")) or (ver.strip()[:9].lower() == "file:////" and _share_location(ver.strip()))):
                out.append(RemoteSource(rel, _line_of_quoted(text, str(name)), "vcs-requirement",
                                        f"dependency {name!r} installed from {ver.strip()[:100]!r}, not from the registry"))
    # npm `overrides`, yarn `resolutions` and pnpm's `pnpm.overrides` replace a package anywhere in the tree with
    # what they name, which may be a URL or a repository
    pnpm = data.get("pnpm") if isinstance(data.get("pnpm"), dict) else {}
    for field, block in (("overrides", data.get("overrides")), ("resolutions", data.get("resolutions")),
                         ("pnpm.overrides", pnpm.get("overrides"))):
        stack = [block]
        while stack:
            node = stack.pop()
            if not isinstance(node, dict):
                continue
            for name, ver in node.items():
                if isinstance(ver, dict):
                    stack.append(ver)
                elif isinstance(ver, str) and _NPM_REMOTE_RE.match(ver.strip()) and not ver.strip().lower().startswith(
                        ("file:", "$")):
                    out.append(RemoteSource(rel, _line_of(text, ver.strip()), "vcs-requirement",
                                            f"{field} replaces {name!r} with {ver.strip()[:100]!r}, not from the "
                                            "registry"))
    return out


def _deps_from_pipfile(text: str, rel: str) -> tuple[list[DeclaredDep], list[RemoteSource]]:
    try:
        data = load_toml(text)
    except Exception as exc:
        return [], [ManifestError(rel, _toml_error_line(exc, text),
                                  "Pipfile could not be parsed as TOML, so the packages it declares were NOT read")]
    deps: list[DeclaredDep] = []
    remotes: list[RemoteSource] = []
    # `packages` and `dev-packages`, and every other table of packages: pipenv installs a category under any name
    # (`[docs]`, `pipenv install --categories docs`); `source`, `requires`, `scripts` and `pipenv` are its own
    sections = [("packages", "required", ""), ("dev-packages", "dev", "")]
    sections += [(str(k), "optional", str(k)) for k, v in data.items()
                 if isinstance(v, dict) and k not in ("packages", "dev-packages", "source", "requires", "scripts",
                                                      "pipenv")]
    for section, scope, extra in sections:
        block = data.get(section) or {}
        if isinstance(block, dict):
            for name, spec in block.items():
                # `{version = "==2.31.0", extras = [...]}`: the version is the requirement; the table is not
                version = spec.get("version") if isinstance(spec, dict) else None
                # (a TOML date or time in the table is written as its text, not refused by the JSON writer)
                shown = spec if isinstance(spec, str) else (version if isinstance(version, str)
                                                            else json.dumps(spec, sort_keys=True, default=str))
                line = _line_of_key(text, name, section=section)
                deps.append(DeclaredDep(file=rel, line=line, name=str(name), spec=f"{name} {shown}",
                                        ecosystem="pypi", scope=scope, extra=extra, source=_table_source(spec)))
                if isinstance(spec, dict):
                    for field in ("git", "hg", "svn", "file", "url", "path"):
                        loc = spec.get(field)
                        if isinstance(loc, str) and (_share_location(loc) if field == "path" else
                                                     (_URL_VALUE_RE.match(loc) or _share_location(loc))):
                            remotes.append(RemoteSource(rel, line, "vcs-requirement",
                                                        f"dependency {name!r} fetched from {loc[:120]}"))
    for src in _toml_list(data.get("source")):
        url = src.get("url", "") if isinstance(src, dict) else ""
        # the default index is the host `pypi.org`; the text `pypi.org` elsewhere in the address (a longer host
        # name, the path, the part before an `@`) does not make another host the default
        if isinstance(url, str) and url and _url_host(url) != "pypi.org":
            remotes.append(RemoteSource(rel, _line_of(text, url), "index-url", f"package source {url[:120]}"))
    return deps, remotes


def _subtable(table: dict, *keys: str) -> dict:
    """The table at `keys` under `table`, or an empty one where any step is missing or is not a table."""
    for key in keys:
        table = table.get(key) if isinstance(table, dict) else None
    return table if isinstance(table, dict) else {}


def _toml_error_line(exc: Exception, text: str = "") -> int:
    """The line a TOML parse error names. Read from its message (`(at line 3, column 8)`), which every Python from 3.11
    writes: the `lineno` attribute exists only from 3.14, so taking it gave another line on 3.11 to 3.13. An error at
    the end of the document (`(at end of document)`, a string or a list left open) is on the document's last line,
    counted as the parser counts it (a line feed ends a line), which is the line 3.14's `lineno` names; 1 otherwise."""
    m = re.search(r"\(at line (\d+), column \d+\)", str(exc))
    if m and int(m.group(1)) > 0:
        return int(m.group(1))
    if "(at end of document)" in str(exc) and text:
        return text.count("\n") + 1
    return 1


def _toml_list(value) -> list:
    """A TOML array of tables as a list; anything else a file may hold there (`source = 5`, `source = true`, one
    table) as an empty one, so a value of another type is never iterated."""
    return value if isinstance(value, list) else []


def _url_host(url: str) -> str:
    """The host a URL names, lower case; empty when it has none or cannot be read."""
    from urllib.parse import urlsplit
    try:
        return (urlsplit(url.strip()).hostname or "").lower()
    except ValueError:
        return ""


# Keys of a tool's own table that hold an address for people to read, not one the tool fetches from: metadata only
# at the top of the tool's table (`[tool.poetry]`) and of the tables where Pixi describes the project
# (`_TOOL_METADATA_TABLES`); inside a table of packages the same word is a package's name.
_TOOL_METADATA_TABLES = frozenset({("pixi", "project"), ("pixi", "workspace"), ("pixi", "package")})
_TOOL_METADATA_KEYS = frozenset({"homepage", "repository", "documentation", "urls", "readme", "authors", "maintainers",
                                 "license", "license-file", "description", "keywords", "classifiers", "changelog",
                                 "funding", "bug-tracker", "issues"})
_TOOL_INDEX_WORDS = ("index", "source", "channel", "find-links", "find_links", "pypi-options", "proxy", "mirror",
                     "registry")
# Keys anywhere under these tables that name where a package is uploaded, not where one is installed from (uv's
# `publish-url` and `check-url`), and tables that describe the project to people or configure an upload (Hatch's
# metadata hooks, which fill in `urls` and the readme, and its `publish` settings).
# Only where the tool reads them: in a table of packages (`[tool.pdm.resolution.overrides]`) the same word is a
# package's name, and what it names is a source.
_TOOL_NOT_SOURCES = frozenset({("hatch", "metadata"), ("hatch", "publish"), ("uv", "publish-url"), ("uv", "check-url"),
                               ("uv", "index", "publish-url")})


def _text_for_people(where: list[str]) -> tuple[str, ...]:
    """The keys of the table at `where` that hold text for people, decided by where the table stands: a PDM script
    or a Pixi task written as a table (`[tool.pdm.scripts.<name>]`, `[tool.pixi.tasks.<name>]`, a feature's or a
    target's tasks) has `help` and `description`, and a Hatch environment (`[tool.hatch.envs.<env>]`) has
    `description`. Anywhere else these words are keys of the tool's own (a package named `help` in a table of
    overrides is read)."""
    low = [p.lower() for p in where]
    if len(low) == 3 and low[:2] == ["pdm", "scripts"]:
        return ("help", "description")
    if len(low) >= 3 and low[0] == "pixi" and low[-2] == "tasks":
        # `[tool.pixi.tasks.<t>]`, `[tool.pixi.feature.<f>.tasks.<t>]`, `[tool.pixi.target.<p>.tasks.<t>]` and
        # `[tool.pixi.feature.<f>.target.<p>.tasks.<t>]`: a task table only where Pixi puts one
        between = low[1:-2]
        if not between or (len(between) == 2 and between[0] in ("feature", "target")) \
                or (len(between) == 4 and between[0] == "feature" and between[2] == "target"):
            return ("help", "description")
    if len(low) == 3 and low[:2] == ["hatch", "envs"]:
        return ("description",)
    return ()


def _this_machine(address: str) -> bool:
    """The address names this machine: `localhost` (or a name under it, a trailing dot allowed), an IPv4 address in
    127.0.0.0/8 in any form `inet_aton` takes (`127.1`, `0x7f.1`), the same mapped into IPv6
    (`[::ffff:127.0.0.1]`), `[::1]`, or the unspecified address (`0.0.0.0`, `[::]`). Decided here rather than by
    `ipaddress`'s properties, whose reading of a mapped address differs between Python versions."""
    host = _url_host(address).rstrip(".")
    if not host:
        return False
    if host == "localhost" or host.endswith(".localhost"):
        return True
    v4 = _ipv4_number(host)
    if v4 is not None:
        return v4 >> 24 == 127 or v4 == 0
    try:
        n = int(ipaddress.IPv6Address(host.split("%", 1)[0]))
    except ValueError:
        return False
    if n >> 32 == 0xFFFF:                       # ::ffff:a.b.c.d
        return (n & 0xFFFFFFFF) >> 24 == 127 or n & 0xFFFFFFFF == 0
    return n in (0, 1)


def _ipv4_number(host: str) -> int | None:
    """An IPv4 address written in one of the forms `inet_aton` takes (`127.0.0.1`, `127.1`, `2130706433`, `0x7f.1`,
    octal parts), as a number; None for a host that is not one."""
    parts = host.split(".")
    if not 1 <= len(parts) <= 4:
        return None
    nums = []
    for part in parts:
        m = re.fullmatch(r"0[xX]([0-9a-fA-F]{1,8})|(0[0-7]{0,11})|([1-9][0-9]{0,9})", part)
        if not m:
            return None
        nums.append(int(m.group(1), 16) if m.group(1) else int(m.group(2), 8) if m.group(2) else int(m.group(3)))
    *head, last = nums
    if any(n > 255 for n in head) or last >= 1 << (8 * (4 - len(head))):
        return None
    value = 0
    for n in head:
        value = value << 8 | n
    return value << (8 * (4 - len(head))) | last


def _tool_table_remotes(tool: dict, text: str, rel: str, known: set) -> list[RemoteSource]:
    """Every address in the tables of the tools that install packages (`[tool.uv]`, `[tool.poetry]`, `[tool.pdm]`,
    `[tool.pixi]`, `[tool.hatch]`) that is not reported already. Each tool has more keys that name where packages
    come from than a reader of named keys keeps up with: a list of sources where one was expected, `[tool.uv.pip]`,
    an override or a constraint, a Pixi `channel`, an index in an environment variable. So any string under these
    tables that is an address, or a requirement installed from one, is reported, wherever it stands; the keys
    that hold an address for people (`homepage`, `repository`, `urls`), the ones uv uploads to (`publish-url` and
    `check-url` in `[tool.uv]`, `publish-url` of an index), `[tool.hatch.publish]` and Hatch's `[tool.hatch.metadata]`
    are left out. Inside a command, an address on this machine (`localhost`, 127.0.0.0/8, `[::1]`, `0.0.0.0`) is not
    a source, and neither is the `help` or `description` of a task table or the comment of a `pattern`."""
    out: list[RemoteSource] = []
    tool_from = _tool_tables_start(text)
    starts: list[int] = []          # each line's offset, made once when a string over several lines is swept

    def line_of(value: str, where: list[str]) -> int:
        return _line_in_tool(text, value, _tool_key_line(text, ["tool"] + where) or tool_from)

    def kind_of(value: str, where: list[str], low: str) -> tuple[str, str]:
        if re.match(r"(?i)(?:git|hg|svn|bzr)\+", value) or where[-1:] == ["git"]:
            return "vcs-requirement", "repository"
        if any(word in low for word in _TOOL_INDEX_WORDS):
            return "index-url", "package index or source"
        return "url-requirement", "address"

    def sweep(value: str, where: list[str], low: str) -> None:
        """Each address written inside a string that is not one address (a command of `[tool.hatch...scripts]`,
        `[tool.pdm.scripts]` or `[tool.pixi.tasks]`), read as an install_command's are (`_command_addresses`), on the
        line that holds it: a string over several lines is searched from its first line, each address from where the
        one before it stood, so a string is read once however many addresses it holds."""
        swept = value
        if where[-1:] and where[-1].lower() in ("pattern", "regex"):
            # a regular expression's comment (`... # see https://...`) is text for people
            swept = re.sub(r"(?m)(?<!\\)#.*$", "", value)
        addresses = [a for a in _command_addresses(swept) if a not in known and not _this_machine(a)]
        if not addresses:
            return
        base = line_of(value, where)
        pos, end = -1, -1
        if "\n" in value or "\r" in value:
            if not starts:
                starts.extend([0] + [m.end() for m in _LINE_BREAK.finditer(text)])
            pos = starts[base - 1] if 0 < base <= len(starts) else -1
            # a value's text stands within this many characters of the string's start, escapes included
            end = pos + 10 * len(value) + 16
        key_path = ".".join(where)
        for a in addresses:
            if a in known:
                continue
            known.add(a)
            ln = base
            if pos >= 0:
                i = text.find(a, pos, end)
                if i >= 0:
                    ln = bisect.bisect_right(starts, i)
                    pos = i + 1
            kind, what = kind_of(a, where, low)
            out.append(RemoteSource(rel, ln, kind, f"`tool.{key_path}` names the {what} {a[:120]}"))

    def walk(node, where: list[str]) -> None:
        if isinstance(node, dict):
            # a key that holds an address for people is metadata only at the top of the tool's table or of a table
            # describing the project; in a table of packages it is a package's name
            metadata = len(where) == 1 or tuple(p.lower() for p in where) in _TOOL_METADATA_TABLES
            # a script or task written as a table, and a Hatch environment: their help and descriptions are text for
            # people, not part of a command
            for_people = _text_for_people(where)
            for k, v in node.items():
                key = str(k).lower()
                if key in for_people:
                    continue
                if not (metadata and key in _TOOL_METADATA_KEYS) and (
                        tuple(p.lower() for p in where) + (key,) not in _TOOL_NOT_SOURCES):
                    walk(v, where + [str(k)])
        elif isinstance(node, list):
            for v in node:
                walk(v, where)
        elif isinstance(node, str) and node.strip():
            value = node.strip()
            if value in known:
                return
            key_path = ".".join(where)
            # `sources` is uv's table of where single dependencies come from, not an index
            low = ".".join(part for part in where if part.lower() != "sources").lower()
            if _VCS_URL_RE.match(value) or (_URL_VALUE_RE.match(value) and not value.lower().startswith("file:")):
                known.add(value)
                kind, what = kind_of(value, where, low)
                out.append(RemoteSource(rel, line_of(value, where), kind,
                                        f"`tool.{key_path}` names the {what} {value[:120]}"))
                return
            if "depend" in low or "override" in low or "constraint" in low or "requires" in low:
                hit = _requirement_remote(value)
                if hit and value not in known:
                    known.add(value)
                    out.append(RemoteSource(rel, line_of(value, where), hit[0], hit[1]))
                    return
            sweep(value, where, low)

    for name in ("uv", "poetry", "pdm", "pixi", "hatch"):
        if isinstance(tool.get(name), dict):
            walk(tool[name], [name])
    return out


def _tool_tables_start(text: str) -> int:
    """The line of the first `[tool...]` or `[[tool...]]` table header, or 0 when the file has none (the tables may be
    written inline under `tool = {...}`)."""
    m = re.search(r"(?m)^[ \t]*\[\[?[ \t]*[\"']?tool[\"']?[ \t]*[.\]]", text)
    return text.count("\n", 0, m.start()) + 1 if m else 0


def _tool_key_line(text: str, parts: list[str]) -> int:
    """The line where the deepest key of `parts` that is written at the start of a line in its own table header
    stands (`[tool.uv.pip]` then `extra-index-url = [`), or 0. A value under it is on that line or after it."""
    by_section = _toml_key_lines(text)[1]
    for i in range(len(parts) - 1, 0, -1):
        at = by_section.get((tuple(parts[:i]), parts[i]))
        if at:
            return at
    # an array of tables has no key that names it (`[[tool.poetry.source]]`, `[[tool.uv.index]]`): its first header
    return _toml_header_lines(text).get(tuple(parts), 0)


def _toml_header_name(line: str, arrays: bool = True) -> str:
    """The name of a TOML table header (`[a.b]`, and `[[a.b]]` with `arrays`), white space off its ends, or "" for a
    line that is no such header. Read by position, in time in proportion to the line: the pattern this replaced, with a
    lazy group between two runs of white space, took the square of a long white-space run's length (a line holding
    `[`, many spaces and no `]`)."""
    s = line.strip()
    if not s.startswith("["):
        return ""
    double = s.startswith("[[")
    if double and not arrays:
        return ""
    body = s[2:] if double else s[1:]
    close = body.find("]]" if double else "]")
    if close < 0:
        return ""
    name, rest = body[:close].strip(), body[close + (2 if double else 1):].lstrip()
    if not name or "[" in name or "]" in name or (rest and not rest.startswith("#")):
        return ""
    return name


@functools.lru_cache(maxsize=8)
def _toml_headers(text: str) -> tuple[tuple[int, tuple], ...]:
    """(line, table name split at its dots) for every table header, `[a.b]` and `[[a.b]]`, in order, leaving out a
    line that stands inside a multi-line string (there `[x]` is text)."""
    from ._parse import _TOML_SKIP
    starts = [0] + [m.end() for m in _LINE_BREAK.finditer(text)]
    inside: list[tuple[int, int]] = []                     # (first, last) line a multi-line string covers past its opening
    for m in _TOML_SKIP.finditer(text):
        if m.group()[:3] in ('"""', "'''"):
            first, last = bisect.bisect_right(starts, m.start()), bisect.bisect_right(starts, m.end() - 1)
            if last > first:
                inside.append((first + 1, last))
    out, k = [], 0
    for i, line in enumerate(_physical_lines(text), 1):
        while k < len(inside) and inside[k][1] < i:
            k += 1
        if k < len(inside) and inside[k][0] <= i:
            continue
        name = _toml_header_name(line)
        if name:
            out.append((i, tuple(_unquote_key(p) for p in name.split("."))))
    return tuple(out)


@functools.lru_cache(maxsize=8)
def _toml_header_lines(text: str) -> dict[tuple, int]:
    """The first line of each table header, `[a.b]` or `[[a.b]]`, by the table's name split at its dots."""
    out: dict[tuple, int] = {}
    for i, table in _toml_headers(text):
        out.setdefault(table, i)
    return out


@functools.lru_cache(maxsize=8)
def _string_token_lines(text: str) -> dict[str, list[int]]:
    """For each one-line TOML string's text (white space taken off its ends), the lines it stands on, in order: one
    pass per file, so a file of many values is read in time in proportion to its length."""
    lines: dict[str, list[int]] = {}
    for line, content, _ in _toml_string_tokens(text):
        lines.setdefault(content.strip(), []).append(line)
    # multi-line strings too (`"""https://..."""`), on the line where each one opens: without them every such value
    # fell back to a search of the whole text, so a list of them took the square of the file's length
    from ._parse import _TOML_SKIP
    starts = [0] + [m.end() for m in _LINE_BREAK.finditer(text)]
    multi = False
    for m in _TOML_SKIP.finditer(text):
        tok = m.group()
        if tok[:3] in ('"""', "'''") and len(tok) >= 6 and tok.endswith(tok[:3]):
            try:
                value = load_toml("v = " + tok)["v"]
            except Exception:
                continue
            if isinstance(value, str):
                lines.setdefault(value.strip(), []).append(bisect.bisect_right(starts, m.start()))
                multi = True
    if multi:
        for found in lines.values():
            found.sort()
    return lines


def _line_in_tool(text: str, value: str, start: int) -> int:
    """The line of a string under the `[tool]` tables: the first one-line TOML string whose text is `value` at or after
    `start` (the line of its key, or of the first tool table), then anywhere, then the first line holding the text.
    The first line holding the text alone named an earlier line where the same address stands for something else
    (`[project.urls]`, a table this walk leaves out)."""
    tokens = _string_token_lines(text).get(value)
    if not tokens:
        return _line_of(text, value)
    # the first at or after `start` that stands in a `[tool...]` table: `[project.urls]` may sit between two elements of
    # an array of tables (`[[tool.poetry.source]]`) and hold the same address for people
    in_tool = _tool_token_lines(text).get(value)
    if in_tool:
        j = bisect.bisect_left(in_tool, start)
        if j < len(in_tool):
            return in_tool[j]
    k = bisect.bisect_left(tokens, start)
    return tokens[k] if k < len(tokens) else tokens[0]


@functools.lru_cache(maxsize=8)
def _tool_token_lines(text: str) -> dict[str, list[int]]:
    """`_string_token_lines` kept to the lines that stand under a `[tool...]` header: one pass per file."""
    headers = _toml_headers(text)
    lines = [line for line, _ in headers]
    out: dict[str, list[int]] = {}
    for value, found in _string_token_lines(text).items():
        kept = [n for n in found if (h := bisect.bisect_right(lines, n) - 1) >= 0 and headers[h][1][:1] == ("tool",)]
        if kept:
            out[value] = kept
    return out


def _flow_items(body: str) -> list[str]:
    """The items of a YAML flow list body (the text inside `[...]`), split at top-level commas only, so a nested
    `{pip: [a, b]}` stays one item."""
    items, depth, cur, quote, last, closed, tok, before = [], 0, "", "", "", False, "", ""
    k, n = 0, len(body)
    while k < n:
        ch = body[k]
        k += 1
        if quote:
            cur += ch
            if quote == '"' and ch == "\\" and k < n:
                cur += body[k]
                k += 1
            elif ch == quote:
                if quote == "'" and body[k:k + 1] == "'":
                    cur += "'"
                    k += 1
                else:
                    quote, last, closed = "", ch, True
            continue
        if ch in "\"'" and last in _YAML_SCALAR_START:
            quote = ch                  # a quote opens a scalar only at its start; inside `a'b` it is a character
        elif ch in "[{":
            depth += 1
        elif ch in "]}":
            depth -= 1
        elif ch == "," and depth == 0:
            items.append(cur.strip(_YAML_WHITE))
            cur, last, closed, tok = "", ",", False, ""
            continue
        if ch in _YAML_WHITE:
            last, tok = _yaml_after_token(tok, last, before), ""
        else:
            if not tok:
                before = last                    # where this token begins
            # a `:` that is part of a plain scalar (`a:'b`) is no indicator, so a quote after it opens nothing
            last = ch if ch != ":" or _yaml_flow_colon(body[k:k + 1], closed) else "a"
            closed = False
            tok = "" if ch in ",[]{}" else (tok + ch)[:2]
        cur += ch
    # (only YAML's white space is taken off an item: a no-break space at its start is text, so ` 'x` stays plain)
    if cur.strip(_YAML_WHITE):
        items.append(cur.strip(_YAML_WHITE))
    return [i.strip(_YAML_WHITE) for i in items if i.strip(_YAML_WHITE)]


# What may stand before a YAML scalar that opens with a quote, inside a flow collection: nothing yet, or an
# indicator. After any other character the quote is part of a plain scalar (`a'b`), as YAML reads it.
_YAML_SCALAR_START = ("", "[", "{", ",", ":")


# YAML's white space inside a line: a space and a tab, and nothing else (`str.isspace` also takes a no-break space,
# which to YAML is text, so `[a, 'x, ...]` after one opened a scalar YAML does not open)
_YAML_WHITE = " \t"


def _yaml_after_token(tok: str, last: str, before: str) -> str:
    """`last` once white space ends a token. A tag (`!!str`), an anchor (`&a`) or a `?` that begins a node (`before`,
    the `last` in force where the token began, is a place a scalar may start) is followed by the node's scalar, so a
    quote there opens one, as PyYAML reads `[!!str 'x # ', ...]`. Inside a plain scalar (`a !b 'q`) the same characters
    are text, and so is the quote after them; after any other token `last` stays."""
    return "" if (tok[:1] in ("!", "&") or tok == "?") and before in _YAML_SCALAR_START else last


def _yaml_flow_colon(nxt: str, after_quote: bool) -> bool:
    """Whether a `:` inside a YAML flow collection is the value indicator, as PyYAML reads it: when white space, a
    flow indicator or the end of the line follows it, or when it comes straight after a quoted key (`"a":"b"`).
    Otherwise it is part of a plain scalar, so in `a:'b` the quote opens nothing."""
    return after_quote or nxt == "" or nxt in " \t,[]{}"


def _yaml_without_comment(line: str, quote: str = "", last: str = "") -> tuple[str, str, str, int]:
    """(a line of a YAML flow collection without its comment, the quote still open at its end, the last character
    outside quotes that is not white space, and how many more brackets it opens than it closes outside quotes).
    `quote` and `last` are carried from the line before, since a quoted scalar may go on over lines. A comment is a
    `#` at the start of the line, after white space, or after `[`, `{` or `,` (as PyYAML reads it), outside a quoted
    scalar; a quote opens a scalar only at the scalar's start (`_YAML_SCALAR_START`), so in `a'b` it is a character;
    `''` is a quote inside single quotes and a backslash escapes the next character inside double quotes. Text after
    a comment is not YAML's."""
    k, n, depth, closed, tok, before = 0, len(line), 0, False, "", last
    while k < n:
        c = line[k]
        if quote:
            if quote == '"' and c == "\\":
                k += 2
                continue
            if c == quote:
                if quote == "'" and line[k + 1:k + 2] == "'":
                    k += 2
                    continue
                quote, last, closed = "", c, True
        elif c in "\"'" and last in _YAML_SCALAR_START:
            quote, tok = c, ""
        elif c == "#" and (k == 0 or line[k - 1] in " \t[{,"):     # PyYAML also reads `[a,# c` as a comment
            return line[:k].rstrip(), "", last, depth
        elif c in _YAML_WHITE:
            last, tok = _yaml_after_token(tok, last, before), ""
        else:
            if not tok:
                before = last                    # where this token begins
            depth += (c in "[{") - (c in "]}")
            # a `:` that is part of a plain scalar (`a:'b`) is no indicator, so a quote after it opens nothing
            last = c if c != ":" or _yaml_flow_colon(line[k + 1:k + 2], closed) else "a"
            closed = False
            tok = "" if c in ",[]{}" else (tok + c)[:2]
        k += 1
    # the line break is white space too: a tag at the end of a line lets a quote on the next one open
    return line, quote, (last if quote else _yaml_after_token(tok, last, before)), depth


def _expand_flow_lists(text: str, spans: dict[int, int] | None = None) -> list[tuple[int, str]]:
    """conda environment lines with YAML flow lists written out as block lists, line numbers kept:
    `dependencies: [python=3.11, requests]`, `- pip: [requests, httpx]` and `dependencies: [python, {pip: [x]}]`
    read the same as their block forms. Every item of a list is numbered with the list's first line; `spans`, when
    given, gets the last line of each list that runs over lines, by its first line."""
    out: list[tuple[int, str]] = []
    numbered = _reader_lines(text)
    lines = [ln for _, ln in numbered]
    i = 0
    while i < len(lines):
        number, line = numbered[i]
        m = re.match(r"^([ \t]*)(-[ \t]+)?([\w.-]+)[ \t]*:[ \t]*\[(.*)$", line)
        if not m:
            out.append((number, line))
            i += 1
            continue
        # a flow list may run over lines, and a comment may end any of them (`channels: [ # mirror`): YAML reads
        # the list without the comments, so each line's comment is taken off before the lines are joined. The
        # brackets outside quotes are counted as the lines are added, so a list that never closes is read in one pass
        part, quote, last, opened = _yaml_without_comment(m.group(4), "", "[")
        parts = [part]
        depth = 1 + opened
        while depth > 0 and i + 1 < len(lines):
            i += 1
            # (the file's own line, not the part with its white space off: `\` then a space escapes the space)
            escaped = quote == '"' and _odd_backslashes(lines[i - 1])
            part, quote, last, opened = _yaml_without_comment(lines[i].strip(_YAML_WHITE), quote, last)
            # a line break in double quotes is a space to YAML; after a backslash it is nothing (`"https:\` / `//x"`)
            if escaped:
                parts[-1] = parts[-1][:-1]
            parts.extend(("" if escaped else " ", part))
            depth += opened
        if spans is not None and numbered[i][0] != number:
            spans[number] = numbered[i][0]
        body = "".join(parts)
        inner = body[:body.rfind("]")] if "]" in body else body
        indent = m.group(1) + ("  " if m.group(2) else "")
        out.append((number, f"{m.group(1)}{m.group(2) or ''}{m.group(3)}:"))
        for item in _flow_items(inner):
            nested = re.match(r"^\{\s*([\w.-]+)\s*:\s*\[(.*)\]\s*\}$", item)
            if nested:                       # `{pip: [a, b]}`: a mapping item holding its own list
                out.append((number, f"{indent}  - {nested.group(1)}:"))
                out.extend((number, f"{indent}      - {x}") for x in _flow_items(nested.group(2)))
            else:
                out.append((number, f"{indent}  - {item}"))
        i += 1
    return out


def _detail_shows(detail: str, address: str) -> bool:
    """Whether a finding's text shows `address`: whole, or cut where the text's 120 characters end with the address's
    scheme and host still in it (`https://host/...`), as every finding's text is cut."""
    if address in detail:
        return True
    host = re.match(r"[A-Za-z][A-Za-z0-9+.-]*://[^/?#\\]*", address) or _SHARE_HOST_RE.match(address)
    least = host.end() if host else len(address)
    return any(detail.endswith(address[:n]) for n in range(min(len(address), len(detail)), least - 1, -1))


# the texts a conda file's findings begin with, each followed by at most 120 characters of what was found
_CONDA_DETAIL_LABELS = ("conda channel ", "conda package or channel from a URL ", "requirements file fetched from a URL: ",
                        "another address in the same item: ", "address in a file that was not fully read: ",
                        "requirement fetched from a URL: ", "requirement installed from a URL: ",
                        "package index or download location set in the manifest: ",
                        "requirement installed from a network share: ",
                        "requirement installed from a location the environment names: ",
                        "conda package or channel from a network share ")


_HOST_RE = re.compile(r"[A-Za-z][A-Za-z0-9+.-]*://[^/?#\\]*")
# the separators and host a network share starts with (`\\host`, `//host`, `\\?\UNC\host`)
_SHARE_HOST_RE = re.compile(r"(?:\\\\\?\\UNC\\|[\\/]{2})[^\\/\s]*", re.IGNORECASE)


class _Shown:
    """What a conda file's findings show, by line: each address whole, and the cut texts by their scheme and host. An
    address is shown by a finding that holds it whole, or by one whose 120 characters were all used and so cut, as a
    start of it that holds its scheme and host. A finding that was not cut and ends with a start of an address
    (`https://host/c` beside `https://host/c::numpy`) shows another address, not this one. Looked up by line and host,
    so a list of many findings on one line is read in time in proportion to its length."""

    def __init__(self) -> None:
        self.whole: dict[int, set[str]] = {}
        self.cut: dict[int, set[str]] = {}          # the cut texts, by line
        self.widths: dict[int, set[int]] = {}       # and their lengths, so a lookup tries each length once

    def add(self, line: int, detail: str) -> None:
        self.whole.setdefault(line, set()).update(_addresses(detail))
        field = next((detail[len(lab):] for lab in _CONDA_DETAIL_LABELS if detail.startswith(lab)), None)
        if field is not None and len(field) >= 120:
            tail = field[max(0, field.rfind(" ") + 1):]
            host = _HOST_RE.match(tail) or _SHARE_HOST_RE.match(tail)
            if host and host.end() < len(tail):       # the host whole, and the cut after it
                self.cut.setdefault(line, set()).add(tail)
                self.widths.setdefault(line, set()).add(len(tail))

    def shows(self, line: int, address: str) -> bool:
        if address in self.whole.get(line, ()):
            return True
        host = _HOST_RE.match(address) or _SHARE_HOST_RE.match(address)
        cut = self.cut.get(line)
        if not host or not cut:
            return False
        return any(w >= host.end() and address[:w] in cut for w in self.widths[line] if w <= len(address))


def _shown_text(text: str, n: int = 120) -> str:
    """Text as a finding shows it: its first `n` characters, or more where an address that begins in them has a
    scheme and host that run past them, so that every host the finding shows stands whole in it, with the character
    after it (a host longer than about 110 characters was cut, and the finding never named it). An address in the
    text's comment (a `#` at its start or after white space, as pip and YAML read it) names no source, so the cut
    stays where it is for it, and the finding's text stays as earlier versions wrote it."""
    if len(text) <= n:
        return text
    end = n
    comment = re.search(r"(?:^|\s)#", text)
    stop = min(n, comment.start()) if comment else n
    for m in _ANY_ADDRESS_RE.finditer(text):
        if m.start() >= stop:
            break
        host = _HOST_RE.match(m.group())
        if host:
            end = max(end, m.start() + host.end() + 1)
    for m in _UNC_RE.finditer(text) if ("\\" in text or "//" in text) else ():
        if m.start() >= stop:
            break
        host = _SHARE_HOST_RE.match(m.group())
        if host:
            end = max(end, m.start() + host.end() + 1)
    return text[:end]


# A network share named the way pip and conda take a path to one (`\\host\share\pkg.whl`, `//host/share/pkg.whl`): two
# slashes or backslashes at the start of a value (the start of the text, or after white space, `@`, `=`, or a flow
# list's `[` `,` or a quote), then a host and a separator. pip turns it into `file://host/share/...`, which is fetched
# from that host. `https://` is never one: a colon stands before its slashes.
_UNC_RE = re.compile(r"""(?<![^\s@=\[,'"(])(?:(?:[\\/]{2}[?.][\\/](?:(?:GLOBALROOT|Global|DosDevices|GLOBAL\?\?|\?\?)[\\/])*(?:UNC|Device[\\/](?:Mup|LanmanRedirector))[\\/]|[\\/]{2})[^\s\\/"'<>\[\]{},?.][^\s\\/"'<>\[\]{},]*[\\/]|\\\?\?\\(?:(?:GLOBALROOT|Global|DosDevices|GLOBAL\?\?|\?\?)\\)*(?:UNC|Device\\(?:Mup|LanmanRedirector))\\[^\s\\/"'<>\[\]{},?.][^\s\\/"'<>\[\]{},]*\\)"""
                     r"""[^\s"'<>\[\]{},]*""", re.IGNORECASE)


# After a device prefix (`//?/`, `//./`, `/??/`), the NT object-manager names that lead to a share's host.
_NT_SHARE_TAIL = r"(?:(?:globalroot|global|dosdevices|global\?\?|\?\?)/)*(?:unc|device/mup|device/lanmanredirector)/"


def _named_location(value: str) -> str:
    """The location of a requirement written `name @ location` (`x@file:////host/share/proj`), else the value."""
    m = re.match(r"[A-Za-z0-9][A-Za-z0-9._-]*\s*(?:\[[^\]]*\])?\s*@\s*", value)
    return value[m.end():] if m else value


def _share_location(location: str) -> bool:
    """Whether a requirement's location, as pip reads it, is a network share: a `file:` URL's escapes decoded
    (`%5C`; no other location's), and `\\` read as `/` (pip and Windows read both); a quote is taken off only where
    pip's shell-style split of an option takes it off, which `_pip_options` has done, then `//host/...` (after `//?/UNC/` or
    `//./UNC/` too, and the NT object names Windows opens for one: `//?/GLOBALROOT/Device/Mup/`,
    `//?/GLOBALROOT/Device/LanmanRedirector/`, `/??/UNC/`), `file://host/...`, `file:////host/...` or
    `file://localhost//host/...`. `file:///x`, `file://localhost/x` and `//?/C:/x` are this machine."""
    t = location.strip()
    if t[:5].lower() == "file:":
        t = urllib.parse.unquote(t)              # pip reads a `file:` URL's escapes (`%5C`), and no other location's
    t = t.replace("\\", "/")
    if t[:5].lower() == "file:":
        rest = t[5:]
        slashes = len(rest) - len(rest.lstrip("/"))
        path = rest[slashes:]
        if slashes == 2:
            host = path.split("/", 1)[0]
            if host.startswith("{"):
                return False                   # a tox substitution (`{toxinidir}`) is a path on this machine
            if host.lower() == "localhost":
                return _share_location(path[len(host):]) if path[len(host):].startswith("//") else False
            return bool(host)
        return slashes >= 4 and _share_location("//" + path)
    if t[:4] == "/??/":
        # `\??\UNC\host\`: the object manager's own name for `\\?\UNC\host`, which Windows opens only as written,
        # with backslashes (`/??/C:/x` and `\??/C:/x` are refused)
        return bool(re.match(r"\\\?\?\\" + _NT_SHARE_TAIL.replace("/", r"\\") + r"[^\\/\s][^\\/]*\\",
                             location.strip(), re.IGNORECASE))
    if not t.startswith("//"):
        return False
    rest = t[2:]
    device = re.match(r"[?.]/" + _NT_SHARE_TAIL, rest, re.IGNORECASE)
    if device:
        rest = rest[device.end():]
    elif rest[:2] in ("?/", "./"):
        return False                       # a device path to a drive of this machine (`//?/C:/x`)
    return bool(re.match(r"[^/\s][^/]*/", rest))


def _addresses(text: str) -> list[str]:
    """Every address in `text`: each URL, and each network share."""
    found = _ANY_ADDRESS_RE.findall(text)
    if "\\" in text or "//" in text:
        found += _UNC_RE.findall(text)
    return found


def _odd_backslashes(text: str) -> bool:
    """Whether `text` ends with an odd number of backslashes, so that in double quotes the line break after it is
    escaped."""
    return (len(text) - len(text.rstrip("\\"))) % 2 == 1


def _yaml_join(parts: list[str], breaks: list[bool] | None = None) -> str:
    """The lines of one block list item joined as YAML joins them: by a space, except where a double-quoted scalar
    ends a line with a backslash, which escapes the line break so that nothing stands between the two lines.
    `breaks`, when given, says for each line whether the file's own line ends with that backslash: a backslash
    with white space after it escapes a space, not the line break, and the white space is gone from `parts`."""
    first = parts[0].strip()
    first = first[1:].lstrip(_YAML_WHITE) if first.startswith("-") else first
    _, quote, last, _ = _yaml_without_comment(first)
    out = [parts[0]]
    for j, part in enumerate(parts[1:]):
        escaped = quote == '"' and (breaks[j] if breaks and j < len(breaks) else _odd_backslashes(out[-1]))
        if escaped:
            out[-1] = out[-1][:-1]
        out.extend(("" if escaped else " ", part))
        _, quote, last, _ = _yaml_without_comment(part, quote, last)
    return "".join(out)


# `- pip:` as a YAML key: plain or quoted, with a comment after it (a `#` after whitespace)
_PIP_KEY_RE = re.compile(r"""(?:pip|"pip"|'pip')\s*:(?:\s+#.*)?\s*""")


_YAML_ESCAPES = {"0": "\0", "a": "\a", "b": "\b", "t": "\t", "\t": "\t", "n": "\n", "v": "\v", "f": "\f", "r": "\r",
                 "e": "\x1b", " ": " ", '"': '"', "/": "/", "\\": "\\", "N": "\x85", "_": "\xa0", "L": " ",
                 "P": " "}


def _yaml_quoted(item: str) -> tuple[str, str] | None:
    """For text that starts with a quote: (the YAML scalar's text, what follows its closing quote). In single
    quotes `''` is one quote; in double quotes a backslash escape is the character it names (`\x20`, `\t`,
    `A`). None when the quote does not close on this line."""
    quote, out, k, n = item[0], [], 1, len(item)
    while k < n:
        c = item[k]
        if quote == "'":
            if c == "'":
                if item[k + 1:k + 2] != "'":
                    return "".join(out), item[k + 1:]
                k += 1
        elif c == '"':
            return "".join(out), item[k + 1:]
        elif c == "\\" and k + 1 < n:
            e = item[k + 1]
            width = {"x": 2, "u": 4, "U": 8}.get(e, 0)
            digits = item[k + 2:k + 2 + width]
            if e in _YAML_ESCAPES:
                out.append(_YAML_ESCAPES[e])
                k += 2
                continue
            if width and len(digits) == width and all(d in "0123456789abcdefABCDEF" for d in digits):
                out.append(chr(int(digits, 16)) if int(digits, 16) < 0x110000 else "�")
                k += 2 + width
                continue
        out.append(c)
        k += 1
    return None


# What a list item or a key's value starts with when it is YAML this line reader does not follow: a flow mapping
# or a flow list inside an item, an anchor, an alias, a tag, a block scalar, a complex key, a reserved indicator.
_YAML_NOT_FOLLOWED = {"{": "a flow mapping", "[": "a flow list inside an item", "&": "an anchor", "*": "an alias",
                      "!": "a tag", "|": "a block scalar", ">": "a block scalar", "?": "a complex key",
                      "@": "a reserved indicator", "`": "a reserved indicator", "%": "a directive"}
_YAML_COMMENT_RE = re.compile(r"\s*(?:#.*)?")
_ANY_ADDRESS_RE = re.compile(r"(?<![A-Za-z0-9+.-])[A-Za-z][A-Za-z0-9+.-]*://[^\s\"'<>\[\]{},]+")
# a document start or end marker alone on its line, a comment after it allowed
_YAML_MARKER_RE = re.compile(r"(?:---|\.\.\.)(?:\s+#.*)?")


def _deps_from_environment_yml(text: str, rel: str) -> tuple[list[DeclaredDep], list]:
    """conda environment files: `- name=version` under dependencies, a nested `- pip:` list,
    and channels given as a URL. The second list holds the remote sources and, for YAML the reader does not
    follow, a `ManifestError` saying the file was not fully read."""
    scan = _read_environment_yml(text, rel)
    return scan[0], scan[1] + scan[2]


def _read_environment_yml(text: str, rel: str) -> tuple[list[DeclaredDep], list[RemoteSource], list[ManifestError],
                                                        list[tuple[int, str]]]:
    """(dependencies, remote sources, what was not read, the `-r` / `-c` includes of the pip list) of a conda
    environment file.

    The file is read line by line as a block mapping of block lists, which is how these files are written. YAML
    has more ways to say the same thing than a line reader can follow (a flow mapping, an anchor and its alias, a
    block or folded scalar, a complex key), and a channel or a pip option written one of those ways is used by
    conda all the same. So a line in `channels` or `dependencies`, or a top-level key, that this reader does not
    follow is never passed over: it is reported as not read, and no result is clean over the file."""
    out: list[DeclaredDep] = []
    remotes: list[RemoteSource] = []
    errors: list[ManifestError] = []
    includes: list[tuple[int, str]] = []
    noted: set[int] = set()

    def not_read(line: int, what: str) -> None:
        if line not in noted:
            noted.add(line)
            errors.append(ManifestError(rel, line, f"YAML this reader does not follow ({what}), so the channels "
                                                   "and dependencies of this file were NOT fully read"))

    text = text.lstrip("\ufeff")          # (a second byte-order mark after the first is none of the first key)
    spans: dict[int, int] = {}
    lines = [(i, raw.rstrip()) for i, raw in _expand_flow_lists(text, spans)]
    content = [ln for _, ln in lines if ln.strip() and not ln.lstrip().startswith(("#", "%"))
               and not _YAML_MARKER_RE.fullmatch(ln.strip())]
    # a document whose top-level keys are all indented by the same amount is read without that indentation
    root = len(content[0]) - len(content[0].lstrip(" ")) if content else 0
    if root and all(ln.startswith(" " * root) for ln in content):
        lines = [(i, ln[root:] if ln.startswith(" " * root) else ln) for i, ln in lines]
    # a plain scalar may go on over the next lines (`- x @` and the URL below it): they are one item
    pieces: list[tuple[int, list[str], bool]] = []          # (line, the item's lines, whether more may be joined to it)
    unfolded: list[tuple[int, str]] = []                    # lines read as no item or key, swept for addresses below
    fold_owner: dict[int, int] = {}                         # a line joined to an item above it -> the item's line
    raw_of = dict(_reader_lines(text))
    breaks: dict[int, list[bool]] = {}                      # by item: whether each of its lines ends in an escaped break
    quoting: dict[int, tuple[str, str]] = {}                # by item: the quote still open after its last line, and `last`

    def fold(i: int, part: str) -> None:
        first = pieces[-1][0]
        pieces[-1][1].append(part)
        fold_owner[i] = first
        breaks.setdefault(first, [False]).append(_odd_backslashes(raw_of.get(i, part)))
        if first in quoting:
            quoting[first] = _yaml_without_comment(part, *quoting[first])[1:3]
            if not quoting[first][0]:
                del quoting[first]             # the quote closed: what follows on the item is not inside it

    for i, line in lines:
        stripped = line.strip()
        if stripped and pieces and pieces[-1][2] and quoting.get(pieces[-1][0], ("",))[0]:
            # inside a quoted text over lines every line is text, one that starts with `#` or `-` too, as YAML reads it
            fold(i, stripped)
            continue
        if not stripped or stripped.startswith("#"):
            continue
        if _YAML_MARKER_RE.fullmatch(stripped) and line[:1] in (" ", "\t"):
            # `---` or `...` indented is no document marker to YAML: under an item it goes on the item's plain text,
            # as YAML reads it; anywhere else this reader does not follow it
            if pieces and pieces[-1][2]:
                fold(i, stripped)
            else:
                not_read(i, "an indented document marker")
            continue
        if _YAML_MARKER_RE.fullmatch(stripped) or line.startswith("%"):
            if stripped.startswith("---") and pieces:
                not_read(i, "a second document")
            continue
        if line.startswith("--- ") or line.startswith("---\t"):
            # the document's first node written on the `---` line (`--- {channels: [...]}`, `--- !!map`)
            not_read(i, "text on the document start line")
            unfolded.append((i, line))
            continue
        if line.startswith((" ", "\t")) and not stripped.startswith("-") and pieces and pieces[-1][2]:
            fold(i, stripped)
            continue
        if re.fullmatch(r"-\s+#.*", stripped):
            # an item whose first line is only a comment (`- # mirror`): YAML reads the item from the lines below
            # it, so the comment is not part of it; with nothing below it, it is no item this reader names
            pieces.append((i, [line[:len(line) - len(line.lstrip())] + "-"], True))
            continue
        # an item is continued; a key (`- pip:`) and a top-level line are not
        item_line = stripped.startswith("-") and not re.search(r":(?:\s+#.*)?$", stripped)
        pieces.append((i, [line], item_line))
        breaks[i] = [_odd_backslashes(raw_of.get(i, line))]
        body = stripped[1:].lstrip(_YAML_WHITE)
        if item_line and body[:1] in ("\"", "'"):
            # in a block list a quote opens a scalar only at the item's start (`- a, 'b` is plain text with a quote in
            # it, `- "a` opens one): only an item that starts with a quote can be left open over lines
            state = _yaml_without_comment(body)[1:3]
            if state[0]:
                quoting[i] = state
    folded = [(i, _yaml_join(parts, breaks.get(i))) for i, parts, _ in pieces if parts[0].strip() != "-" or len(parts) > 1]

    # every address a finding below was made from, whole, by the finding's line: as YAML reads it and as it is written
    # (an escape such as `\x63` spells one address two ways), so the checks after the loop know what is accounted for
    named: dict[int, set[str]] = {}
    shown: dict[int, set[str]] = {}          # the addresses that stand whole in a finding's text, by line
    unshown: dict[int, dict[str, None]] = {}  # addresses of an item that its finding's text, cut short, does not show
    decoded: dict[int, list[str]] = {}       # the text of each quoted item as YAML reads it, by line

    def note(line: int, kind: str, detail: str, *sources: str) -> None:
        # (`sources` are the item as YAML reads it, never as written: an address the escapes of a quoted item spell
        # another way is matched by decoding it where it is looked up, in `accounted`)
        remotes.append(RemoteSource(rel, line, kind, detail))
        named.setdefault(line, set()).update(a for s in sources for a in _addresses(s))
        shown.setdefault(line, set()).update(_addresses(detail))
        for address in _addresses(sources[0]) if sources else ():
            if not _detail_shows(detail, address):
                unshown.setdefault(line, {})[address] = None

    section = ""
    in_pip = False
    pip_indent = 0               # the `- pip:` line's own indent: its list is what is indented further
    # where the reader stood on each line of a list it read: (section, False / True in a pip list / "key" for `- pip:`),
    # so that the plain form below can ask whether every item it sees was reached where it stands (a list joined
    # wrongly into another key's text is a line the reader never reached)
    seen: dict[int, dict] = {}

    def reached(i: int, where: tuple) -> None:
        counts = seen.setdefault(i, {})
        counts[where] = counts.get(where, 0) + 1

    for i, line in folded:
        stripped = line.strip()
        if not line.startswith((" ", "\t", "-")):
            # a top-level key
            in_pip = False
            if stripped[:1] in ("\"", "'"):
                got = _yaml_quoted(stripped)
                key, rest = (got[0], got[1].lstrip()) if got else (stripped, "")
                if not got or not rest.startswith(":"):
                    section = ""
                    not_read(i, "a top-level line that is not a plain key")
                    continue
                value = rest[1:].strip()
            elif stripped[:1] in _YAML_NOT_FOLLOWED or ":" not in stripped:
                section = ""
                not_read(i, _YAML_NOT_FOLLOWED.get(stripped[:1], "a top-level line that is not a key"))
                continue
            else:
                key, _, value = stripped.partition(":")
                value = value.strip()
            section = key.strip().lower()
            value = "" if value.startswith("#") else value
            if section == "<<":
                not_read(i, "a merge key")
            elif value[:1] in _YAML_NOT_FOLLOWED and (section in ("channels", "dependencies") or value[:1] == "*"):
                not_read(i, _YAML_NOT_FOLLOWED[value[:1]] + f" as the value of `{key.strip()}`")
            elif section == "channels" and value:
                # one channel written as the key's own value, where a list is expected
                got = _yaml_quoted(value) if value[:1] in ("\"", "'") else None
                channel = got[0].strip() if got else _block_without_comment(value).strip()
                if _URL_VALUE_RE.match(channel):
                    note(i, "index-url", f"conda channel {_shown_text(channel)}", channel)
            continue
        if section not in ("channels", "dependencies"):
            continue
        if not stripped.startswith("-"):
            not_read(i, "a line in the list that is not an item")
            continue
        item = stripped[1:].strip(_YAML_WHITE)
        quoted = item[:1] in ("\"", "'")
        if item[:1] in ("\"", "'"):
            # a YAML scalar in quotes (`- "numpy=1.26"`, `- "numpy=1.26"  # pinned`) is the text inside them, with
            # its escapes read; a comment after the closing quote is not part of it
            got = _yaml_quoted(item)
            if got is not None:
                decoded.setdefault(i, []).append(got[0])
            if got is None:
                not_read(i, "a quoted text that does not close on its line")
                item = item[1:]
            elif _YAML_COMMENT_RE.fullmatch(got[1]):                 # PyYAML takes `"x"#c` too
                item = got[0].strip()
            elif got[0] == "pip" and re.fullmatch(r"\s*:(?:\s+#.*)?\s*", got[1]):
                item = "pip:"                                        # the key in quotes, its escapes read (`"p\x69p":`)
            elif not _PIP_KEY_RE.fullmatch(item):
                not_read(i, "a quoted text with more text after it")
                continue
        elif item[:1] in _YAML_NOT_FOLLOWED:
            not_read(i, _YAML_NOT_FOLLOWED[item[:1]])
            continue
        elif not item:
            not_read(i, "an empty item or a nested list")
            continue
        elif re.match(r"-(?:[ \t]|$)", item):
            # `- - x`: a list inside the list, which conda does not read as a package and this reader does not follow
            not_read(i, "a list inside the list")
            continue
        # (whether an item is an address is asked of it with any white space off its ends, Unicode's included, as 1.1.5
        # asked it: a no-break space before `https://` is text to YAML, and the channel is no less a source for it)
        probe = item.strip()
        if section == "channels":
            reached(i, ("channels", False))
            # (a quoted item is one scalar whatever it holds: `- 'conda-forge: x'` is a channel name, not a mapping)
            if not quoted and not _URL_VALUE_RE.match(probe) and re.search(r":(?:\s|$)", _yaml_without_comment(item)[0]):
                # `- url: https://...` or `[a: 'b']`: a mapping where a channel name is expected, which this reader
                # does not follow, as for the dependency list
                not_read(i, "a mapping inside the channel list")
                continue
            if _URL_VALUE_RE.match(probe):
                # the channel as YAML reads it: a comment after it is not part of it, and an address in the comment
                # is no channel
                # (a quoted item holds no comment: its `#` is text)
                channel = probe if quoted else _block_without_comment(probe)
                note(i, "index-url", f"conda channel {_shown_text(channel)}", channel)
            elif _UNC_RE.match(probe) or _share_location(_block_without_comment(probe) if not quoted else probe):
                channel = probe if quoted else _block_without_comment(probe)
                note(i, "index-url", f"conda package or channel from a network share {_shown_text(channel)}", channel)
            continue
        indent = len(line) - len(line.lstrip())
        # the key may be quoted and carry a comment (`- pip:  # mirror`, `- "pip":`); missing either read the
        # pip list as conda packages and hid an index or a URL requirement in it
        if _PIP_KEY_RE.fullmatch(item):
            in_pip, pip_indent = True, indent
            reached(i, ("dependencies", "key"))
            continue
        if in_pip and indent <= pip_indent:
            in_pip = False                 # back at the level of `- pip:` (any indentation width), so conda again
        reached(i, ("dependencies", in_pip))
        if in_pip:
            if len(item.splitlines()) > 1:
                # a line break spelled by an escape (`"numpy\n-r more.txt"`): what pip reads of it is more than one
                # line, an option or an include among them, which this reader does not follow
                not_read(i, "a line break inside a pip item")
                continue
            target = _include_target(item)
            # (what pip reads of the item: a `#` at its start or after white space begins pip's comment)
            pip_text = re.sub(r"(?:^|\s)#.*", "", item)
            if target and _URL_INCLUDE_RE.match(target):
                note(i, "url-requirement", f"requirements file fetched from a URL: {_shown_text(item)}", pip_text, item)
                continue
            if target:
                includes.append((i, target))
                continue
            for hit in _requirement_remotes(item):
                note(i, hit[0], hit[1], pip_text, item)
            name = requirement_name(item)
        else:
            if re.search(r":(?:\s|$)", item.split(" #", 1)[0]):
                not_read(i, "a mapping inside the dependency list")
                continue
            if _URL_VALUE_RE.match(probe):
                # a package file or a channel given as a URL (`https://host/channel::numpy`)
                package = probe if quoted else _block_without_comment(probe)
                note(i, "index-url", f"conda package or channel from a URL {_shown_text(package)}", package)
            elif _UNC_RE.match(probe) or _share_location(_block_without_comment(probe) if not quoted else probe):
                package = probe if quoted else _block_without_comment(probe)
                note(i, "index-url", f"conda package or channel from a network share {_shown_text(package)}", package)
            name = re.split(r"[=<>!~ \[]", item, maxsplit=1)[0].strip() or None
            if name and "::" in name:
                name = name.split("::", 1)[1]
        if name:
            out.append(DeclaredDep(file=rel, line=i, name=name, spec=item, ecosystem="pypi" if in_pip else "conda"))
    # a flow list over lines, and a plain item over lines, name what they hold on their first line: a line inside one
    # looks there for what was named
    owner = {j: first for first, last in spans.items() for j in range(first, last + 1)}
    owner.update(fold_owner)
    members: dict[int, set[int]] = {}                       # an item's or a list's first line -> every line of it
    for j, first in owner.items():
        members.setdefault(first, {first}).add(j)

    def accounted(i: int, address: str) -> bool:
        if address in named.get(owner.get(i, i), ()) or address in named.get(i, ()):
            return True
        if "\\" in address:
            # the address as a double-quoted item's escapes spell it (`https://evil.example/\x63`), read as YAML reads it
            got = _yaml_quoted('"' + address + '"')
            return bool(got) and not got[1] and (got[0] in named.get(owner.get(i, i), ()) or got[0] in named.get(i, ()))
        return False

    decoded_addresses = {i: {a for t in texts for a in _ANY_ADDRESS_RE.findall(t)} for i, texts in decoded.items()}
    file_lines = _reader_lines(text)
    line_end: dict[int, int] = {}

    def joined(k: int, m: re.Match) -> bool:
        # the start of an address that escaped line breaks carry on over the next lines (`"https://evil.\`): the address
        # the reader made of those lines, named on the item's or the list's line, accounts for it
        i, raw = file_lines[k]
        address = m.group()
        if not _odd_backslashes(address) or k + 1 >= len(file_lines):
            return False
        if k not in line_end:
            line_end[k] = len(raw.rstrip())
        if m.end() != line_end[k]:
            return False
        whole = address[:-1]
        # shortcut: a chain of escaped breaks is followed over at most 64 lines; a longer one is named, not joined
        for j in range(k + 1, min(k + 65, len(file_lines))):
            rest = file_lines[j][1].lstrip()
            tail = re.match(r"[^\s\"'<>\[\]{},]*", rest).group()
            if not (_odd_backslashes(tail) and len(tail) == len(rest.rstrip())):
                whole += tail
                break
            whole += tail[:-1]
        return any(whole in table.get(j, ()) for table in (named, decoded_addresses) for j in (owner.get(i, i), i))

    # an item longer than its finding's text has every address in it named: one past the cut is named on its own row
    for i, addresses in unshown.items():
        for address in addresses:
            if address not in shown[i]:
                remotes.append(RemoteSource(rel, i, "index-url", f"another address in the same item: {_shown_text(address)}"))
                shown[i].add(address)

    # The plain form. The channel and dependency lists are read as fully read only when every line of them is written
    # the plain way this reader reads exactly as YAML does (`_plain_list_line`): one item to a line, plain or in quotes
    # that close on it (double quotes with no escape), at one indentation, a `- pip:` list one level in, a flow list on
    # one line. Any other line makes the file not fully read, so that whatever YAML a file uses that this reader does
    # not follow, it is named, not read wrongly in silence.
    #
    # The net under the line reader. An address in the channel or dependency list that no finding above was made from,
    # and that is not in a plain comment, is one this reader did not place: YAML it reads in a way of its own, or a form
    # of item it does not know (`numpy[url=https://...]`). It is never passed over in silence: the file is reported as
    # not fully read, and the sweep below names the address. This only adds to what the reader found. It asks this of
    # the lines as written and of each quoted item as YAML reads it, since an escape can spell an address (`https:\x2f/`)
    # that no line holds. A `file:` address with no host (`file:///`, `file://localhost/`) names a place on this
    # machine, as it does in a requirements file, and is no source of the network's; one with a host is.
    section = ""
    form: dict = {}
    plain = True                           # no line outside the plain form yet; the first one is named, once
    expected: dict[int, dict] = {}         # by line: what the plain form reads there, to hold the reader's counts to

    def expect(i: int, where: tuple, n: int = 1) -> None:
        if n:
            counts = expected.setdefault(i, {})
            counts[where] = counts.get(where, 0) + n

    def not_plain(i: int) -> bool:
        not_read(i, "a line written in a form this reader does not read exactly")
        return False

    for k, (i, raw) in enumerate(file_lines):
        s = raw.strip(" \t")
        if k == 0:
            s = s.lstrip("\ufeff")
        if not s or s.startswith("#"):
            continue
        if _YAML_MARKER_RE.fullmatch(s) and raw[:1] not in (" ", "\t"):
            continue                       # `---` and `...`: the line reader names a second document
        if re.match(r"%(?:YAML|TAG)[ \t]", raw):
            continue                       # a directive, read before the document as YAML reads it
        body = raw[root:] if root and raw.startswith(" " * root) else raw
        if k == 0:
            body = body.lstrip("\ufeff")
        # (every line of the file, not only those of the two lists: a block scalar, a quoted text or a flow list left
        # open under another key can carry YAML's reading of the lines below it, the lists among them)
        top = raw[:1] not in (" ", "\t", "-") or (root and len(raw) - len(raw.lstrip(" ")) == root and s[:1] != "-")
        if top:
            key = _top_key(s)
            if key:
                name = key
                got = _yaml_quoted(name) if name[:1] in ("\"", "'") else None
                section = (got[0] if got else name.strip("\"'")).strip().lower()
                form = {"section": section}
                if section in ("channels", "dependencies"):
                    if not _plain_list_key(body, form):
                        plain = plain and not_plain(i)
                    else:
                        flow = re.match(r"[^:]*:[ \t]*(\[.*)", body.rstrip(" \t"))
                        if flow:
                            expect(i, (section, False), _flow_count(flow.group(1)))
                elif not _plain_key_line(body, form):
                    plain = plain and not_plain(i)
            else:
                section, form = "", {}
                plain = plain and not_plain(i)
        elif section in ("channels", "dependencies"):
            if plain and not _plain_list_line(body, form):
                plain = not_plain(i)
            elif plain:
                # what the reader must reach on this line, where the plain form says it stands
                ind = len(body) - len(body.lstrip(" "))
                item = body.strip(" \t")[1:].lstrip(" \t")
                pip_flow = re.match(r"""(?:pip|"pip"|'pip')[ \t]*:[ \t]+(\[.*)""", item)
                if ind != form["list"]:
                    expect(i, ("dependencies", True))
                elif section == "dependencies" and re.match(r"""(?:pip|"pip"|'pip')[ \t]*:""", item):
                    expect(i, ("dependencies", "key"))
                    if pip_flow:
                        expect(i, ("dependencies", True), _flow_count(pip_flow.group(1)))
                else:
                    expect(i, (section, False))
        elif plain and not _plain_other_line(body, form):
            plain = not_plain(i)
        if section not in ("channels", "dependencies") or not plain:
            continue                       # (a file not fully read is swept whole below)
        if owner.get(i, i) != i and owner[i] in noted:
            continue                       # a line of an item or a list already named as not fully read
        comment = _plain_comment_at(body)
        comment = comment + len(raw) - len(body) if comment >= 0 else -1
        for m in [*_ANY_ADDRESS_RE.finditer(raw), *(_UNC_RE.finditer(raw) if "\\" in raw or "//" in raw else ())]:
            address = m.group()
            if _FILE_HERE_RE.match(address) or accounted(i, address) or 0 <= comment < m.start() or joined(k, m):
                continue
            not_read(i, "an address in the list that it does not read as a source or a comment")
            break
    if plain:
        # The reader reached each item the plain form reads, where it reads it, and nothing else: a line of another
        # key's text that the line reader took for the start of a quote or a flow list (`-"x`, a no-break space before
        # `[`) swallows the items after it, and is seen here as items missing, whatever that text is
        for i in sorted(set(expected) | set(seen)):
            if expected.get(i, {}) != seen.get(i, {}):
                plain = not_plain(i)
                break
    for i, texts in decoded.items():
        if any(j in noted for j in members.get(i, (i,))):
            continue                       # the item is already named as not fully read, on one of its lines
        if any(not accounted(i, a) and not _FILE_HERE_RE.match(a) for t in texts for a in _ANY_ADDRESS_RE.findall(t)):
            not_read(i, "an address in quoted text that it does not read as a source")

    if errors:
        # the file was not fully read: every address written in it outside a comment line is named, whatever YAML
        # stands around it. The file's own lines are swept, not the lines as this reader took them apart: a `#` it took
        # for a comment, or a list it cut at a `]`, hid an address there. An address already named, whole, on its line
        # (or its list's or item's first line) is not named again; another address on that line is, since a flow list
        # holds every item on one line.
        #
        # The sweep asks one question of each address: does a finding's text on its line (or its item's or list's first
        # line) show it? Not whether some finding was made from it: an item this reader joined wrongly is "made from"
        # every address in it while its text shows only the first. Where quotes open is not asked either, since that is
        # what this reader may have got wrong: every escape on a line is read as if in double quotes, and a run of lines
        # that end in a backslash is joined as an escaped line break joins them, both beside the line as written. That
        # can name an address twice in two spellings; it cannot pass one over.
        rows = _Shown()
        for r in remotes:
            rows.add(r.line, r.detail)

        def row_shows(i: int, address: str) -> bool:
            return rows.shows(i, address) or rows.shows(owner.get(i, i), address)

        def name(i: int, address: str) -> None:
            detail = f"address in a file that was not fully read: {_shown_text(address)}"
            remotes.append(RemoteSource(rel, i, "index-url", detail))
            rows.add(i, detail)

        # A line that starts with `#` is a comment unless a quoted text over lines holds it (`- "conda-forge` then
        # `# https://...`). Where quotes open is not trusted here, so comment lines are left out only in a file whose
        # other lines hold no quote at all; otherwise they are swept like any line.
        quotes = any(("\"" in ln or "'" in ln or _BLOCK_SCALAR_RE.search(ln)) and not ln.lstrip().startswith("#")
                     for _, ln in file_lines)
        n = len(file_lines)
        chain_found: list[str] = []
        chain_tails: set[str] = set()
        chain_end = -1
        for k, (i, line) in enumerate(file_lines):
            new_chain = False
            if k > chain_end:
                chain_found = []
                if _odd_backslashes(line):
                    # a run of lines joined by escaped line breaks (a backslash last on the line, as YAML reads it: one
                    # with white space after it escapes a space), read once from its first line, so a long run costs
                    # its length; what it spells is named on that line
                    # (and as pip joins a pip item that ends in a backslash to the next item's text, which conda
                    # writes on the next line: `- pkg @ https:\` then `- //host/p.whl`)
                    parts, items, end = [line[:-1]], [line[:-1]], k
                    while end + 1 < n:
                        end += 1
                        nxt = file_lines[end][1].lstrip(" \t")
                        item = re.sub(r"^-[ \t]+", "", nxt)
                        if _odd_backslashes(nxt):
                            parts.append(nxt[:-1])
                            items.append(item[:-1])
                            continue
                        parts.append(nxt)
                        items.append(item)
                        break
                    chain_found = list(dict.fromkeys(_addresses(_yaml_unescape_all("".join(parts)))
                                                     + _addresses("".join(items))))
                    chain_end, new_chain = end, True
                    chain_tails = {a[a.find("//"):] for a in chain_found if "//" in a}
            if not quotes and not new_chain and line.lstrip(" \t").startswith("#"):
                continue
            # (the start of the scheme by a fixed set of characters: `\b` follows the Unicode tables of the
            # Python that runs the tool, so a letter one version knows and another does not changed the result)
            candidates = _addresses(line)
            if "\\" in line:
                candidates += _addresses(_yaml_unescape_all(line))
            joined_here = chain_found if new_chain else []
            found = dict.fromkeys(joined_here)
            unique = dict.fromkeys(candidates)
            for address in unique:
                if address[:2] in ("//", "\\\\") and k <= chain_end and address in chain_tails:
                    continue                   # what an escaped line break carries on from the line above
                if "\\" in address:
                    cut = address.rstrip("\\")
                    if new_chain and cut != address and line.endswith(address) \
                            and any(a.startswith(cut) for a in joined_here):
                        continue               # the start of an address the escaped line break carries on
                    spelled = _yaml_unescape_all(address)
                    if spelled != address and spelled in unique:
                        continue               # the same address, spelled by its escapes
                found.setdefault(address, None)
            for address in found:
                if not row_shows(i, address):
                    name(i, address)
        # pip's own joins: conda writes the pip list one item to a line (YAML's comments and blank lines are not in
        # it), and pip joins a line that ends in a backslash to the next one, so every item of the file is read with
        # the items after it the way pip would read them, each value as YAML reads it (a quoted one with its escapes,
        # and split where YAML puts a line break in it, which gives pip a line of its own)
        def item_values(numbered: list[tuple[int, str]]) -> list[tuple[int, str]]:
            # (a line that is no item, no comment and not blank carries the item above it on, so that item's value does
            # not end where its first line does; it is folded in, so its backslash, if any, is the one YAML reads)
            pieces_of: list[tuple[int, str, list[str]]] = []   # (line, the item's first line, the lines it goes on to)
            for i, line in numbered:
                m = re.match(r"[ \t]*-[ \t]+(.*)", line)
                if not m:
                    if pieces_of and line.strip(" \t") and not line.lstrip(" \t").startswith("#"):
                        pieces_of[-1][2].append(line.strip(" \t"))
                    elif pieces_of and not line.strip(" \t") and pieces_of[-1][1][:1] in ("'", '"'):
                        pieces_of[-1][2].append("")
                    continue
                pieces_of.append((i, m.group(1), []))
            values: list[tuple[int, str]] = []
            for i, item, more in pieces_of:
                flow = re.match(r"""(?:[^\[\]{}:#'"]+:[ \t]*)?\[(.*)""", item)
                if flow and not more:
                    # a flow list on the item's line (`- pip: [pkg @ https:\, //host/p.whl]`): each item is a line to pip
                    inner = flow.group(1)
                    inner = inner[:inner.rfind("]")] if "]" in inner else inner
                    for x in _flow_items(inner):
                        x = x.strip(" \t")
                        got = _yaml_quoted(x) if x[:1] in ("'", '"') else None
                        values.extend((i, part) for part in ((got[0] if got else x).splitlines() or [""]))
                    continue
                if item[:1] in ("'", '"'):
                    # a quoted item over lines, joined as YAML joins it (an escaped line break joins with nothing between)
                    while more and not more[-1]:
                        more.pop()
                    parts = [item]
                    for part in more:
                        if not part:
                            parts.append("\n")            # a blank line inside quotes is a line break to YAML
                        elif item[:1] == '"' and _odd_backslashes(parts[-1]):
                            parts[-1] = parts[-1][:-1]
                            parts.append(part)
                        else:
                            parts.extend(("" if parts[-1] == "\n" else " ", part))
                    got = _yaml_quoted("".join(parts))
                    if got is not None:
                        values.extend((i, part) for part in (got[0].splitlines() or [""]))
                        continue
                block = re.fullmatch(r"([|>])[-+1-9]{0,2}(?:[ \t]+#.*)?", item.strip(" \t"))
                if block and more:
                    # a block scalar: a literal one gives pip a line for each of its lines; a folded one, one line
                    values.extend((i, part) for part in more if part)
                    continue
                values.extend((i, part) for part in (" ".join([_block_without_comment(item), *[m for m in more if m]]).splitlines() or [""]))
            return values

        included = {t for _, t in includes}

        def pip_joins(values: list[tuple[int, str]]) -> None:
            held: list[str] = []
            start = 0
            for i, value in values:
                if value.endswith("\\"):
                    if not held:
                        start = i
                    held.append(value.strip("\\"))
                    continue
                if not held:
                    # a line of its own to pip (an item, or a line a YAML line break made inside one): an include on
                    # it is followed, as the reader follows an item that is one
                    target = _include_target(value)
                    if target and not _URL_INCLUDE_RE.match(target) and target not in included:
                        included.add(target)
                        includes.append((i, target))
                    continue
                joined_text = "".join(held) + value
                held = []
                for address in dict.fromkeys(_addresses(joined_text)):
                    if not row_shows(start, address):
                        name(start, address)
                target = _include_target(joined_text)
                if target and not _URL_INCLUDE_RE.match(target) and target not in included:
                    included.add(target)
                    includes.append((start, target))

        pip_joins(item_values(file_lines))
        pip_joins(item_values([(k + 1, ln) for k, ln in enumerate(re.split(r"\r\n|\r|\n", text))]))
        # (and a dash alone with its item on the next line is the item, to YAML and so to pip)
        # and over the items as the line reader's flow expansion writes them out, so that pip's joins inside a flow list
        # over lines, a `{pip: [...]}` item, a quoted `"pip":` key or a flow list on the line after `pip:` are read too
        # (the lines are kept one for one, so each finding keeps its line)
        norm = [ln for _, ln in file_lines]
        for k in range(len(norm) - 1):
            key = re.fullmatch(r"([ \t]*(?:-[ \t]+)?)\?[ \t]+([\w.-]+)[ \t]*", norm[k])
            colon = re.match(r"[ \t]*:[ \t]*(.*)", norm[k + 1])
            if key and colon:
                norm[k], norm[k + 1] = f"{key.group(1)}{key.group(2)}: {colon.group(1)}", ""
            elif re.fullmatch(r"[ \t]*-[ \t]*", norm[k]) and norm[k + 1].strip(" \t") \
                    and not re.match(r"[ \t]*(?:#|-(?:[ \t]|$))", norm[k + 1]):
                norm[k], norm[k + 1] = norm[k].rstrip(" \t") + " " + norm[k + 1].strip(" \t"), ""
        for k, ln in enumerate(norm):
            ln = re.sub(r":[ \t]+(?:[&!][^\s\[{]*[ \t]+)+(?=[\[{])", ": ", ln)
            ln = re.sub(r"""^([ \t]*(?:-[ \t]+)?)\{?[ \t]*(["'])([\w.-]+)\2[ \t]*:""", r"\1\3:", ln)
            norm[k] = re.sub(r"^([ \t]*-[ \t]+)\{[ \t]*([\w.-]+)[ \t]*:", r"\1\2:", ln)
        for k in range(len(norm) - 1):
            if re.search(r":[ \t]*(?:#.*)?$", norm[k]) and norm[k + 1].lstrip(" \t").startswith("["):
                norm[k] = re.sub(r"[ \t]*(?:#.*)?$", "", norm[k]) + " " + norm[k + 1].strip(" \t")
                norm[k + 1] = ""
        numbers = [i for i, _ in file_lines]
        expanded = _expand_flow_lists("\n".join(norm))
        pip_joins(item_values([(numbers[min(n, len(numbers)) - 1] if numbers else n, ln) for n, ln in expanded]))
    return out, remotes, errors, includes


# a top-level key of a conda file, plain or quoted, with `:` then white space or the line's end after it
_YAML_TOP_KEY_RE = re.compile(r"""("[^"]*"|'[^']*'|[^\s#'"\-][^:]*?)\s*:(?:\s|$)""")


def _top_key(s: str) -> str | None:
    """The key of a top-level line (white space off its ends), as `_YAML_TOP_KEY_RE` takes it except on a line that
    starts with `:` (`:x:`), which gets no key here and is read as a line that is not a plain key: that only checks
    more. Found in time in proportion to the line: the regex's lazy key and white space before the colon took the
    square of a long run of spaces with no colon after it."""
    if s[:1] in ("\"", "'"):
        close = s.find(s[0], 1)
        if close < 0 or not re.match(r"\s*:(?:\s|$)", s[close + 1:]):
            return None
        return s[:close + 1]
    if not s or s[0].isspace() or s[0] in "#'\"-":
        return None
    colon = s.find(":")
    if colon < 0 or not (colon + 1 == len(s) or s[colon + 1].isspace()):
        return None
    return s[:colon].rstrip() or None


# a `file:` address with no host, which names a place on this machine (`file:///x`, `file://localhost/x`); one with a
# host (`file://host/share/x`) is a share on another machine to pip
_FILE_HERE_RE = re.compile(r"file://(?:localhost)?/(?![/\\])", re.IGNORECASE)
# YAML's indicators, which a plain item may not start with; `-` may, when text follows it at once (`--index-url`)
_YAML_INDICATORS = "'\"[]{}#&*!|>%@`?,:"


def _plain_item(item: str) -> bool:
    """Whether a list item (the text after `- `, a comment after it allowed) is written in the plain form this reader
    reads exactly: a plain scalar of printable text on its line, or text in quotes that close on the line (in double
    quotes, with no escape), with at most a comment after it."""
    if item[:1] in ("'", '"'):
        got = _yaml_quoted(item)
        if got is None or (item[0] == '"' and "\\" in item[:len(item) - len(got[1])]):
            return False
        return got[1] == "" or bool(re.fullmatch(r"[ \t]+#.*", got[1]))
    cut = re.search(r"[ \t]#", item)
    text = (item[:cut.start()] if cut else item).rstrip(" \t")
    if not text or text != text.strip() or not text.isprintable() or "\t" in text:
        return False
    if text[0] in _YAML_INDICATORS or (text[0] == "-" and text[1:2] in ("", " ")):
        return False
    if re.match(r"[\w.-]+\s*:\s*[\[{]", text):
        return False                       # `a:[b` is one plain text to YAML, and the line reader would open a list
    return not re.search(r":(?:[ \t]|$)", text)


_PLAIN_KEY_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_.-]*")


# a block scalar's indicator ending a line (`description: |`, `- >-`, `key: |2  # c`)
_BLOCK_SCALAR_RE = re.compile(r"(?:^|[\s:-])[|>][-+1-9]{0,2}[ \t]*(?:#.*)?$")
# a key of a line outside the two lists: in quotes that close on the line, or plain (no indicator first)
_OTHER_KEY_RE = re.compile(r"""("(?:[^"\\]|\\.)*"|'(?:[^']|'')*'|[^\s:#'"\[\]{},&*!|>%@`?-][^:]*?|-[^\s:][^:]*?)"""
                           r"""[ \t]*:(?=[ \t]|$)(.*)""")


def _other_value(value: str) -> bool:
    """Whether a value under a key other than `channels` and `dependencies` (after `key:`, after `- `, or a line of
    text) leaves nothing open that the line reader could carry onto the lines below it, or that YAML would: a quote
    left open (the reader folds every later line into such an item), or a flow collection left open
    (`_expand_flow_lists` joins the later lines into it). Text like that is what took the lists of a file away from the
    reader (`a: |` then `  b: [`). A block scalar, a quoted text with escapes, a flow collection closed on its line and
    plain text are taken: under these keys nothing is read, so only what they leave open matters. An anchor, an alias,
    a tag or a reserved indicator is not. Nested indicators (`- - x`, `? x`) and keys inside the value (`k: "abc`) are
    walked over to the value they hold, in one pass along it."""
    v = value.rstrip(" \t")
    pos, n = 0, len(v)
    hash_at = re.search(r"[ \t]#", v)
    comment = hash_at.start() if hash_at else n
    while True:
        if pos >= n or v[pos] == "#":
            return True
        nested = _NESTED_INDICATOR_RE.match(v, pos)
        if nested:
            pos = nested.end()
            continue
        c = v[pos]
        if c in ("'", '"'):
            got = _yaml_quoted(v[pos:])
            return got is not None and (not got[1].strip(" \t") or re.match(r"[ \t]+#", got[1]) is not None)
        if c in "[{":
            _, quote, _, depth = _yaml_without_comment(v[pos:])
            return not quote and depth == 0
        if c in "|>":
            return re.fullmatch(r"[|>][-+1-9]{0,2}(?:[ \t]+#.*)?", v[pos:]) is not None
        if c in "&*!%@`":
            return False
        colon = _VALUE_COLON_RE.search(v, pos)
        if not colon or colon.start() >= comment:
            return True
        pos = colon.end()


# the line breaks YAML can put in a value: each gives pip a line of its own
_YAML_BREAK_RE = re.compile(r"\r\n|[\n\r\x85\u2028\u2029]")
# a nested indicator at a value's start (`- `, `? `, `: `), and a key inside a value with its white space after it
_NESTED_INDICATOR_RE = re.compile(r"[-?:](?:[ \t]+|$)")
_VALUE_COLON_RE = re.compile(r":(?:[ \t]+|$|(?=[\[{]))")


def _plain_key_line(line: str, form: dict) -> bool:
    """Whether a key's line outside `channels` and `dependencies` is in the plain form: a key (in quotes that close on
    the line, or plain), then a value `_other_value` takes."""
    m = _OTHER_KEY_RE.fullmatch(line.rstrip(" \t"))
    return bool(m) and _other_value(m.group(2).lstrip(" \t"))


def _plain_other_line(line: str, form: dict) -> bool:
    """Whether an indented line under a key other than `channels` and `dependencies` is in the plain form: indented by
    spaces, and an item, a `name: value` line or a line of text whose value `_other_value` takes, at any depth."""
    if "section" not in form:
        return False
    rest = line.lstrip(" ")
    if rest[:1] == "\t":
        return False
    rest = rest.rstrip(" \t")
    if rest == "-" or rest.startswith(("- ", "-\t")):
        return _other_value(rest[1:].lstrip(" \t"))
    m = _OTHER_KEY_RE.fullmatch(rest)
    return _other_value(m.group(2).lstrip(" \t") if m else rest)


def _pip_item_continues(item: str) -> bool:
    """Whether a pip item, as YAML reads it, ends with a backslash: conda writes the pip list one item to a line, and
    pip joins a line that ends with a backslash to the next one (`- -\\` then `- r pins.txt` is `-r pins.txt`)."""
    if item[:1] in ("'", '"'):
        got = _yaml_quoted(item)
        return got is not None and got[0].endswith("\\")
    return _block_without_comment(item).endswith("\\")


def _plain_comment_at(line: str) -> int:
    """Where the comment of a line that is in the plain form begins (`_plain_list_key`, `_plain_list_line`), or -1. In
    the plain form a quote opens only at a value's start and closes on its line, and a flow list holds no `#`, so the
    comment is: after the closing quote, after the `]`, or at the first `#` after white space in a plain value."""
    ind = len(line) - len(line.lstrip(" "))
    pos, rest = ind, line[ind:]
    m = re.match(r"-[ \t]+", rest)
    if m:
        pos, rest = pos + m.end(), rest[m.end():]
    k = re.match(r"""(?:[A-Za-z_][A-Za-z0-9_.-]*|"pip"|'pip')[ \t]*:(?=[ \t]|$)""", rest)
    if k:
        pos, rest = pos + k.end(), rest[k.end():]
        white = len(rest) - len(rest.lstrip(" \t"))
        pos, rest = pos + white, rest[white:]
    if rest.startswith("#"):
        return pos
    if rest[:1] in ("'", '"'):
        got = _yaml_quoted(rest)
        if got is None:
            return -1
        h = got[1].find("#")
        return pos + len(rest) - len(got[1]) + h if h >= 0 else -1
    if rest[:1] == "[":
        h = rest.find("#", max(rest.find("]"), 0))
        return pos + h if h >= 0 else -1
    m = re.search(r"[ \t]#", rest)
    return pos + m.start() + 1 if m else -1


_YAML_ESCAPE_RE = re.compile(r"\\(x[0-9A-Fa-f]{2}|u[0-9A-Fa-f]{4}|U[0-9A-Fa-f]{8}|.)", re.S)


def _yaml_unescape_all(text: str) -> str:
    """Every backslash escape of YAML's double quotes read, wherever it stands in `text`, quoted or not. For the sweep
    of a file that was not fully read: where its quotes open is not known, so every escape is read as if it were inside
    double quotes. That can only add an address, never hide one, since the text as written is swept too."""
    def one(m: re.Match) -> str:
        e = m.group(1)
        if e[0] in "xuU" and len(e) > 1:
            n = int(e[1:], 16)
            return chr(n) if n < 0x110000 else "�"
        return _YAML_ESCAPES.get(e, m.group())
    return _YAML_ESCAPE_RE.sub(one, text)


def _plain_flow(value: str) -> bool:
    """Whether a key's value is a flow list on one line of plain or quoted items (`[conda-forge, 'defaults']`), with at
    most a comment after it."""
    m = re.fullmatch(r"\[([^\[\]{}]*)\](?:[ \t]+#.*)?", value.rstrip(" \t"))
    if not m:
        return False
    items = m.group(1).split(",")
    if items and not items[-1].strip(" \t"):
        items.pop()
    for x in (x.strip(" \t") for x in items):
        if x[:1] in ("'", '"'):
            got = _yaml_quoted(x)
            if got is None or got[1] or (x[0] == '"' and "\\" in x) or got[0].endswith("\\"):
                return False
        elif x.endswith("\\") or not (x and x == x.strip() and x.isprintable() and x[0] not in _YAML_INDICATORS
                  and not (x[0] == "-" and x[1:2] in ("", " "))
                  and not any(c in x for c in "#'\"") and not re.search(r":(?:[ \t]|$)", x)):
            return False
    return True


def _flow_count(value: str) -> int:
    """How many items a flow list in the plain form holds (`_plain_flow` has taken it): its items split at `,`, a
    trailing comma's empty item left out."""
    m = re.fullmatch(r"\[([^\[\]{}]*)\](?:[ \t]+#.*)?", value.rstrip(" \t"))
    if not m:
        return 0
    items = m.group(1).split(",")
    if items and not items[-1].strip(" \t"):
        items.pop()
    return len(items)


def _plain_list_key(line: str, form: dict | None = None) -> bool:
    """Whether the `channels:` or `dependencies:` line is written in the plain form: the key unquoted, then nothing, a
    comment, a plain item or a flow list on one line. `form` is told whether the key holds its value on its own line,
    after which no item may follow (`dependencies: numpy` then `- scipy` is one plain text to YAML)."""
    m = re.fullmatch(r"(channels|dependencies)[ \t]*:(.*)", line.rstrip(" \t"))
    if not m:
        return False
    value = m.group(2)
    if not value or re.fullmatch(r"[ \t]+#.*", value):
        return True
    if form is not None:
        form["value"] = True
    if value[:1] not in (" ", "\t"):
        return False
    value = value.lstrip(" \t")
    return _plain_flow(value) if value[:1] == "[" else _plain_item(value)


def _plain_list_line(line: str, form: dict) -> bool:
    """Whether a line under `channels:` or `dependencies:` is written in the plain form: `- item` with a plain item, at
    the list's one indentation, or (in `dependencies`) `- pip:` and its items one level further in, all at one
    indentation of their own. `form` carries the list's indentation and whether a pip list is open."""
    ind = len(line) - len(line.lstrip(" "))
    rest = line[ind:].rstrip(" \t")
    if not rest.startswith(("- ", "-\t")):
        return False
    item = rest[2:].lstrip(" \t")
    if not item:
        return False
    deps = form.get("section") == "dependencies"
    pip_key = deps and re.fullmatch(r"""(?:pip|"pip"|'pip')[ \t]*:(?:[ \t]+#.*)?""", item)
    pip_flow = deps and re.fullmatch(r"""(?:pip|"pip"|'pip')[ \t]*:[ \t]+(\[.*)""", item)
    if form.get("value"):
        return False                       # an item after a value on the key's own line
    if form.get("list") is None:
        form["list"] = ind
    if ind == form["list"]:
        form["pip"], form["pip_indent"] = bool(pip_key), None
        if pip_key:
            return True
        return _plain_flow(pip_flow.group(1)) if pip_flow else _plain_item(item)
    if ind > form["list"] and form.get("pip") and form.get("pip_indent") in (None, ind):
        form["pip_indent"] = ind
        return _plain_item(item) and not _pip_item_continues(item)
    return False






def _block_without_comment(text: str) -> str:
    """A plain scalar of a block without its comment: YAML's comment begins at a `#` after a space or a tab."""
    m = re.search(r"[ \t]#", text)
    return (text[:m.start()] if m else text).rstrip(" \t")




_SETUP_LIST_KEYWORDS = {"install_requires": "required", "setup_requires": "build", "tests_require": "dev"}


def _literal_strings(node: ast.AST) -> list[tuple[int, str]]:
    """(line, value) for the string constants of a list or tuple literal."""
    if not isinstance(node, (ast.List, ast.Tuple, ast.Set)):
        return []
    return [(e.lineno, e.value) for e in node.elts if isinstance(e, ast.Constant) and isinstance(e.value, str)]


_SETUP_MAX_ITEMS = 10_000      # requirements one expression of a setup.py is read to
_SETUP_MAX_CHARS = 10_000      # characters one string of it is read to
_SETUP_MAX_DEPTH = 200         # names followed through one another
_SETUP_MAX_WORK = 200_000      # values one setup.py is read through
_SETUP_TOO_MANY = (f"setup.py declares more than {_SETUP_MAX_ITEMS:,} requirements, so those past the first "
                   f"{_SETUP_MAX_ITEMS:,} were NOT read")


def _unread() -> ast.AST:
    """An expression that stands for a value not read (a change made with an operator other than `+`)."""
    return ast.Call(func=ast.Name(id="<not read>", ctx=ast.Load()), args=[], keywords=[])


def _setup_names(tree: ast.AST) -> set:
    """The names `setup` is called by in a setup.py: `setup`, and any it is imported as (`from setuptools import setup
    as s`)."""
    names = {"setup"}
    for n in ast.walk(tree):
        if isinstance(n, ast.ImportFrom) and (n.module or "").split(".")[0] in ("setuptools", "distutils"):
            names |= {a.asname for a in n.names if a.name == "setup" and a.asname}
    return names


def _setup_resolver(tree: ast.AST):
    """For a setup.py: `resolve(node)` gives (the (line, requirement) pairs an expression stands for, whether every
    piece of it was read, whether a list it names is changed as the file runs with something that is not read);
    `dict_of(name, node=None)` gives ({key: [value nodes]}, every binding a dict, a change not read); `derived_from(v,
    name)` says a value is built only from that dict (`sum(extras.values(), [])`), which adds nothing new.

    Every value assigned to a name at any depth counts (`extra = {...}` in each branch of an `if`), with what `.append`,
    `.extend`, `.insert`, `.add`, `+=` and slice assignment add to it and the items assigned into it
    (`kw["install_requires"] = reqs`), or added to an item (`kw["install_requires"].append(x)`,
    `extras.setdefault("aws", []).append(x)`). A `.remove` takes a literal out only when it runs whatever happens: a
    statement of the file's own body, after every line that adds to the list. One in a branch, or followed by an
    addition, leaves the value listed (it may be the one installed)."""
    assigned: dict[str, list] = {}
    additions: dict[str, list] = {}
    removals: dict[str, list] = {}
    items: dict[str, list] = {}
    body_calls = {id(s.value) for s in getattr(tree, "body", []) if isinstance(s, ast.Expr)}
    added_on: dict[str, int] = {}       # the last line that adds to a list or binds it

    def item_of(t: ast.AST):
        """(dict name, key) of `d["k"]` or `d.setdefault("k", ...)`; None for anything else."""
        if isinstance(t, ast.Subscript) and isinstance(t.value, ast.Name) and isinstance(t.slice, ast.Constant) \
                and isinstance(t.slice.value, str):
            return t.value.id, t.slice.value
        if isinstance(t, ast.Call) and isinstance(t.func, ast.Attribute) and t.func.attr == "setdefault" \
                and isinstance(t.func.value, ast.Name) and t.args and isinstance(t.args[0], ast.Constant) \
                and isinstance(t.args[0].value, str):
            return t.func.value.id, t.args[0].value
        return None

    def add_to(name: str, value, line: int) -> None:
        additions.setdefault(name, []).append(value)
        added_on[name] = max(added_on.get(name, 0), line)

    for n in ast.walk(tree):
        if isinstance(n, (ast.Assign, ast.AnnAssign)) and n.value is not None:
            for t in (n.targets if isinstance(n, ast.Assign) else [n.target]):
                if isinstance(t, ast.Name):
                    assigned.setdefault(t.id, []).append(n.value)
                    added_on[t.id] = max(added_on.get(t.id, 0), n.lineno)
                elif isinstance(t, ast.Subscript) and isinstance(t.value, ast.Name):
                    key = t.slice.value if isinstance(t.slice, ast.Constant) and isinstance(t.slice.value, str) else None
                    items.setdefault(t.value.id, []).append((key, n.value))
                    if isinstance(t.slice, ast.Slice):
                        add_to(t.value.id, n.value, n.lineno)                       # `deps[:0] = extra`
                    elif isinstance(t.slice, ast.Constant) and isinstance(t.slice.value, int):
                        add_to(t.value.id, ast.List(elts=[n.value]), n.lineno)      # `deps[0] = "x"`
        elif isinstance(n, ast.AugAssign) and isinstance(n.target, ast.Name):
            add_to(n.target.id, n.value if isinstance(n.op, (ast.Add, ast.BitOr)) else None, n.lineno)
        elif isinstance(n, ast.AugAssign) and item_of(n.target):
            # `kw["install_requires"] += [...]`: what is added to the item
            d, key = item_of(n.target)
            items.setdefault(d, []).append((key, n.value if isinstance(n.op, (ast.Add, ast.BitOr)) else _unread()))
        elif isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute) \
                and n.func.attr in ("append", "insert", "extend", "add") and n.args:
            arg = n.args[-1]
            value = arg if n.func.attr == "extend" else ast.List(elts=[arg])
            if isinstance(n.func.value, ast.Name):
                add_to(n.func.value.id, value, n.lineno)
            elif item_of(n.func.value):
                d, key = item_of(n.func.value)
                items.setdefault(d, []).append((key, value))
                if isinstance(n.func.value, ast.Call) and len(n.func.value.args) > 1:
                    items[d].append((key, n.func.value.args[1]))                    # setdefault's default
        elif isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute) and isinstance(n.func.value, ast.Name) \
                and n.func.attr == "remove" and n.args:
            # `deps.remove("boto3")`: a literal it takes out, when the statement always runs (one held in a name, or
            # one in a branch, is left listed)
            if isinstance(n.args[0], ast.Constant) and isinstance(n.args[0].value, str) and id(n) in body_calls:
                removals.setdefault(n.func.value.id, []).append((n.lineno, n.args[0].value))
        elif isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute) and isinstance(n.func.value, ast.Name) \
                and n.func.attr == "setdefault" and len(n.args) == 2 and isinstance(n.args[0], ast.Constant) \
                and isinstance(n.args[0].value, str):
            # `kw.setdefault("install_requires", deps)`: an item set as the file runs (when the key is not there yet)
            items.setdefault(n.func.value.id, []).append((n.args[0].value, n.args[1]))
        elif isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute) and isinstance(n.func.value, ast.Name) \
                and n.func.attr == "update":
            # `kw.update(install_requires=[...])`, `kw.update({...})`: items set as the file runs; a set's
            # `.update([...])` adds to it
            for k in n.keywords:
                items.setdefault(n.func.value.id, []).append((k.arg, k.value))
            for a in n.args:
                if isinstance(a, ast.Dict):
                    for k, val in zip(a.keys, a.values):
                        key = k.value if isinstance(k, ast.Constant) and isinstance(k.value, str) else None
                        items.setdefault(n.func.value.id, []).append((key, val))
                else:
                    items.setdefault(n.func.value.id, []).append((None, a))
                    add_to(n.func.value.id, a, n.lineno)

    def derived_from(v: ast.AST, name: str) -> bool:
        # built from the dict's own values and nothing else (`sum(extras.values(), [])`); a value that adds a literal
        # of its own (`R["base"] + ["rich"]`) is not
        names = {x.id for x in ast.walk(v) if isinstance(x, ast.Name)}
        if not (name in names and names <= {name, "list", "set", "sum", "sorted", "tuple"}):
            return False
        keys = {id(x.slice) for x in ast.walk(v) if isinstance(x, ast.Subscript)}
        return not any(isinstance(x, ast.Constant) and isinstance(x.value, str) and id(x) not in keys
                       for x in ast.walk(v))

    dicts: dict[str, tuple] = {}

    def dict_of(name: str, node: ast.AST | None = None):
        # each named dict once; one met again while it is being read (`K = {**K}`) holds nothing more
        if node is None:
            if name in dicts:
                return dicts[name]
            dicts[name] = ({}, True, [])
            dicts[name] = dict_items(name, None)
            return dicts[name]
        return dict_items(name, node)

    def dict_items(name: str, node: ast.AST | None):
        found: dict[str, list] = {}
        complete = True

        def take(v) -> bool:
            if isinstance(v, ast.Dict):
                ok = True
                for k, val in zip(v.keys, v.values):
                    if isinstance(k, ast.Constant) and isinstance(k.value, str):
                        found.setdefault(k.value, []).append(val)
                    elif k is None and isinstance(val, ast.Name) and val.id != name:
                        # `{**extras, "webdriver": [...]}`: the items of the dict unpacked here, then the others
                        inner, inner_ok, _ = dict_of(val.id)
                        for ik, ivals in inner.items():
                            # a value already taken (`{**D0, **D0}`) is taken once
                            have = found.setdefault(ik, [])
                            held = {id(x) for x in have}
                            new = [x for x in ivals if id(x) not in held]
                            if len(have) + len(new) > _SETUP_MAX_ITEMS:
                                return False
                            have.extend(new)
                        ok = ok and inner_ok
                    else:
                        ok = False
                return ok
            if isinstance(v, ast.Call) and getattr(v.func, "id", "") == "dict" and not v.args:
                ok = True
                for k in v.keywords:
                    if k.arg is None:
                        ok = False
                    else:
                        found.setdefault(k.arg, []).append(k.value)
                return ok
            if isinstance(v, ast.IfExp):
                return take(v.body) & take(v.orelse)
            return False
        values = [node] if node is not None else assigned.get(name, [])
        if not values:
            complete = False
        for v in values:
            complete = take(v) and complete
        changes = []                    # items set as the file runs: (key, value), the key None when it is not shown
        for key, val in (items.get(name, []) if node is None else []):
            changes.append((key, val))
            if key is not None:
                found.setdefault(key, []).append(val)
        return found, complete, changes

    def change_not_read(name: str, changes: list, keys=None) -> bool:
        # a change to one of `keys` (any key when None) that is not read: an item whose key is not shown, or a value
        # neither read nor built from the dict itself (`extras['all'] = make_all()`)
        def read(key, val) -> bool:
            if key == "extras_require" and keys is not None:
                # a dict of lists: read when every binding of it is a dict
                return dict_of(val.id)[1] if isinstance(val, ast.Name) else dict_of("", val)[1]
            return derived_from(val, name) or resolve(val, frozenset({name}))[1]
        return any((key is None and keys is None) or ((keys is None or key in keys) and key is not None
                   and not read(key, val)) for key, val in changes)

    # Each name is resolved once (a name met again while it is being resolved stands for nothing new), a list longer
    # than `_SETUP_MAX_ITEMS` or a string longer than `_SETUP_MAX_CHARS` is not read whole, and names are followed
    # `_SETUP_MAX_DEPTH` deep: a setup.py whose names double (`A1 = A0 + A0`) costs a bounded amount of work.
    # A value read while another it depends on was still being read (`a = b` and `b = a + [...]`) is partial: it is not
    # kept, so the answer does not depend on which keyword is read first. Every value read counts towards
    # `_SETUP_MAX_WORK`, past which the rest is not read.
    name_lists: dict[str, tuple] = {}
    item_lists: dict[tuple, tuple] = {}
    name_strings: dict[str, str | None] = {}
    depth = [0]
    reading: list = []          # the names and items being read, outermost first
    met_again: set = set()      # those met again while still being read
    work = [0]
    setup_names = _setup_names(tree)
    setup_line = min((n.lineno for n in ast.walk(tree) if isinstance(n, ast.Call) and (
        n.func.attr if isinstance(n.func, ast.Attribute) else getattr(n.func, "id", "")) in setup_names), default=None)

    def kept(key, memo: dict, result: tuple) -> tuple:
        """Keep a finished value unless it was read while one it depends on was still being read."""
        reading.pop()
        met_again.discard(key)
        if met_again & set(reading):
            del memo[key]
        else:
            memo[key] = result
        return result

    def string_value(v: ast.AST, seen: frozenset = frozenset()) -> str | None:
        """A string the expression always is: a literal, a name bound only to one, or strings added together."""
        if isinstance(v, ast.Constant):
            return v.value if isinstance(v.value, str) else None
        if isinstance(v, ast.BinOp) and isinstance(v.op, ast.Add):
            left = string_value(v.left, seen)
            right = string_value(v.right, seen) if left is not None else None
            if left is None or right is None or len(left) + len(right) > _SETUP_MAX_CHARS:
                return None
            return left + right
        if isinstance(v, ast.Name) and v.id in assigned and len(assigned[v.id]) == 1 and v.id not in additions:
            if v.id in name_strings:
                return name_strings[v.id]
            if depth[0] >= _SETUP_MAX_DEPTH:
                return None
            name_strings[v.id] = None           # met again while being read: not a string this can tell
            depth[0] += 1
            try:
                name_strings[v.id] = string_value(assigned[v.id][0], seen)
            finally:
                depth[0] -= 1
            return name_strings[v.id]
        return None

    def capped(out: list, complete: bool, bad: bool) -> tuple[list, bool, bool]:
        return (out[:_SETUP_MAX_ITEMS], False, bad) if len(out) > _SETUP_MAX_ITEMS else (out, complete, bad)

    def resolve(v: ast.AST, seen: frozenset = frozenset()) -> tuple[list, bool, bool]:
        work[0] += 1
        if work[0] > _SETUP_MAX_WORK:
            return [], False, False
        if isinstance(v, ast.Constant):
            if isinstance(v.value, str) and "\n" in v.value.strip():
                # `install_requires="""requests\nboto3"""`: setuptools reads a string one requirement a line
                return [(v.lineno + k, ln.strip()) for k, ln in enumerate(v.value.split("\n"))
                        if ln.strip() and not ln.strip().startswith("#")], True, False
            if isinstance(v.value, str):
                return [(v.lineno, v.value.strip())], True, False
            return [], v.value is None, False
        if isinstance(v, ast.Starred):
            return resolve(v.value, seen)
        if isinstance(v, (ast.List, ast.Tuple, ast.Set)):
            out, complete, bad = [], True, False
            for e in v.elts:
                got, c, b = resolve(e, seen)
                out.extend(got)
                complete, bad = complete and c, bad or b
                if len(out) > _SETUP_MAX_ITEMS:
                    break
            return capped(out, complete, bad)
        if isinstance(v, ast.BinOp) and isinstance(v.op, ast.Add):
            text = string_value(v)
            if text is not None:
                return [(v.lineno, text)], True, False      # `"ujson>=1.35" + env_dependency`: one string
            (lg, lc, lb) = resolve(v.left, seen)
            (rg, rc, rb) = resolve(v.right, seen) if len(lg) <= _SETUP_MAX_ITEMS else ([], False, False)
            return capped(lg + rg, lc and rc, lb or rb)
        if isinstance(v, ast.Call) and getattr(v.func, "id", "") in ("list", "set", "sorted", "tuple") and len(v.args) == 1:
            return resolve(v.args[0], seen)
        if isinstance(v, ast.IfExp):
            # either branch may be the one installed (`["pywin32"] if win else []`): both are declared
            (bg, bc, bb), (og, oc, ob) = resolve(v.body, seen), resolve(v.orelse, seen)
            return capped(bg + og, bc and oc, bb or ob)
        if isinstance(v, ast.Call) and isinstance(v.func, ast.Attribute) and v.func.attr == "split" and not v.args \
                and not v.keywords and isinstance(v.func.value, ast.Constant) and isinstance(v.func.value.value, str):
            return [(v.lineno, w) for w in v.func.value.value.split()], True, False      # `"requests boto3".split()`
        if isinstance(v, ast.ListComp) and len(v.generators) == 1 and not v.generators[0].ifs \
                and isinstance(v.generators[0].target, ast.Name) and isinstance(v.elt, ast.Name) \
                and v.elt.id == v.generators[0].target.id:
            return resolve(v.generators[0].iter, seen)      # `[p for p in [...]]`: the list itself
        if isinstance(v, ast.Subscript) and isinstance(v.value, ast.Name) and isinstance(v.slice, ast.Constant):
            memo = (v.value.id, repr(v.slice.value))
            if memo in seen or depth[0] >= _SETUP_MAX_DEPTH:
                return [], memo in seen, False      # an item met again while it is read adds nothing new
            if memo in item_lists:
                if memo in reading:
                    met_again.add(memo)
                return item_lists[memo]
            d, _, _ = dict_of(v.value.id)
            if v.slice.value not in d:
                return [], False, False
            item_lists[memo] = ([], True, False)        # met again while being read: it adds nothing new
            reading.append(memo)
            out, complete, bad = [], True, False
            depth[0] += 1
            try:
                for val in d[v.slice.value]:
                    if derived_from(val, v.value.id):
                        continue
                    got, c, b = resolve(val, seen | {memo})
                    out.extend(got)
                    complete, bad = complete and c, bad or b
                    if len(out) > _SETUP_MAX_ITEMS:
                        break
            finally:
                depth[0] -= 1
            return kept(memo, item_lists, capped(out, complete, bad))
        if isinstance(v, ast.Name):
            if v.id in name_lists:
                if v.id in reading:
                    met_again.add(v.id)
                return name_lists[v.id]
            if v.id not in assigned:
                return [], False, False
            if depth[0] >= _SETUP_MAX_DEPTH:
                return [], False, False
            name_lists[v.id] = ([], True, False)    # met again while being read: it adds nothing new
            reading.append(v.id)
            out, complete, bad = [], True, False
            depth[0] += 1
            try:
                for val in assigned[v.id]:
                    got, c, b = resolve(val, seen | {v.id})
                    out.extend(got)
                    complete, bad = complete and c, bad or b
                    if len(out) > _SETUP_MAX_ITEMS:
                        break
                for val in additions.get(v.id, []):
                    # a change to the list: one that is not read leaves what it adds unread
                    got, c, b = resolve(val, seen | {v.id}) if val is not None else ([], False, False)
                    out.extend(got)
                    complete, bad = complete and c, bad or b or not c
                    if len(out) > _SETUP_MAX_ITEMS:
                        break
            finally:
                depth[0] -= 1
            # a removal after the last line that adds to the list and before `setup()` is called, of one entry each
            for line, spec in removals.get(v.id, []):
                if line > added_on.get(v.id, 0) and (setup_line is None or line < setup_line):
                    at = next((k for k, (_l, s_) in enumerate(out) if s_ == spec), None)
                    if at is not None:
                        out = out[:at] + out[at + 1:]
            return kept(v.id, name_lists, capped(out, complete, bad))
        return [], False, False

    return resolve, dict_of, derived_from, change_not_read


def _deps_from_setup_py(text: str, rel: str) -> tuple[list[DeclaredDep], list[RemoteSource]]:
    """The literal keyword arguments of `setup(...)`: `install_requires`, `setup_requires`,
    `tests_require`, `extras_require` and `dependency_links`. Read from the syntax tree, so a
    requirement with an extras bracket is read whole. Lists computed at run time are not resolved."""
    try:
        tree = _parse_quietly(text)
    except (SyntaxError, ValueError, RecursionError, MemoryError):
        # (the auditor's Python pass reports the file as unparseable; this says what is lost for the inventory)
        return [], [ManifestError(rel, 1, SETUP_PY_UNPARSEABLE)]
    try:
        return _setup_py_declarations(tree, rel)
    except RecursionError:
        return [], [ManifestError(rel, 1, "setup.py nests its values too deeply to be read here, so the requirements "
                                          "it declares were NOT read")]


SETUP_PY_UNPARSEABLE = "setup.py does not parse as Python, so the requirements it declares were NOT read"


def _setup_py_declarations(tree: ast.AST, rel: str) -> tuple[list[DeclaredDep], list]:
    deps: list[DeclaredDep] = []
    remotes: list[RemoteSource] = []
    errors: list[ManifestError] = []

    def too_many(line: int) -> None:
        if not any(e.detail == _SETUP_TOO_MANY for e in errors):
            errors.append(ManifestError(rel, line, _SETUP_TOO_MANY))

    added: set = set()

    def add(line: int, spec: str, scope: str, extra: str = "") -> None:
        if (line, spec, scope, extra) in added:
            return              # one requirement written once, reached more than one way (`A1 = A0 + A0`)
        added.add((line, spec, scope, extra))
        if len(deps) >= _SETUP_MAX_ITEMS:
            too_many(line)
            return
        hit = _requirement_remote(spec)
        if hit:
            remotes.append(RemoteSource(rel, line, hit[0], hit[1]))
        name = requirement_name(spec)
        if name:
            deps.append(DeclaredDep(file=rel, line=line, name=name, spec=spec, ecosystem="pypi",
                                    scope=scope, extra=extra))

    resolve, dict_of, derived_from, change_not_read = _setup_resolver(tree)
    setup_names = _setup_names(tree)

    def changed(name: str, line: int) -> None:
        errors.append(ManifestError(rel, line, f"`{name}` is changed as setup.py runs with values this tool does not "
                                               "resolve, so what they add was NOT read"))

    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        fn = node.func
        if (fn.attr if isinstance(fn, ast.Attribute) else getattr(fn, "id", "")) not in setup_names:
            continue
        keywords: list[tuple[str, ast.AST, bool]] = []
        for kw in node.keywords:
            if kw.arg is not None:
                keywords.append((kw.arg, kw.value, True))
                continue
            # `setup(**kw)`: the keywords of a dict the file binds (`kw = dict(...)`, `kw = {...}`, items set later)
            d, complete, changes = (dict_of(kw.value.id) if isinstance(kw.value, ast.Name)
                                    else dict_of("", kw.value))
            bad = isinstance(kw.value, ast.Name) and change_not_read(
                kw.value.id, changes, set(_SETUP_LIST_KEYWORDS) | {"extras_require"})
            if not complete and not d:
                errors.append(ManifestError(rel, node.lineno, "setup() takes keyword arguments from `**` an expression "
                                                              "this tool does not resolve, so the requirements they may "
                                                              "declare were NOT read"))
                continue
            if bad:
                changed(kw.value.id if isinstance(kw.value, ast.Name) else "**", node.lineno)
            keywords += [(k, val, False) for k, vals in d.items() for val in vals]
        for arg, value, direct in keywords:
            if arg in _SETUP_LIST_KEYWORDS:
                pairs, complete, bad = resolve(value)
                if len(pairs) >= _SETUP_MAX_ITEMS and not complete:
                    too_many(value.lineno)
                for line, spec in pairs:
                    add(line, spec, _SETUP_LIST_KEYWORDS[arg])
                if arg != "install_requires":
                    continue                # test and build requirements are not the product's
                if bad:
                    changed(value.id if isinstance(value, ast.Name) else arg, value.lineno)
                # (an incomplete `install_requires`, written in setup() or given through `**`, is read from the file it
                # names, or recorded as not read, by `_setup_py_computed`)
            elif arg == "extras_require":
                if isinstance(value, ast.Name):
                    d, _, changes = dict_of(value.id)
                    bad = change_not_read(value.id, changes)
                elif isinstance(value, (ast.Dict, ast.Call, ast.IfExp)):
                    d, _, _ = dict_of("", value)
                    bad = False
                else:
                    continue
                for extra, vals in d.items():
                    for val in vals:
                        if isinstance(value, ast.Name) and derived_from(val, value.id):
                            continue
                        pairs, complete, b = resolve(val)
                        if len(pairs) >= _SETUP_MAX_ITEMS and not complete:
                            too_many(value.lineno)
                        bad = bad or b
                        for line, spec in pairs:
                            add(line, spec, "optional", extra)
                if bad:
                    changed(value.id if isinstance(value, ast.Name) else "extras_require", value.lineno)
            elif arg == "dependency_links":
                for line, url in _literal_strings(value):
                    remotes.append(RemoteSource(rel, line, "index-url", f"dependency link {url[:120]}"))
    return deps, remotes + errors


def _setup_py_computed(text: str) -> tuple[int, list[str], list[tuple[int, str]]] | None:
    """When `setup(install_requires=...)` is computed as setup.py runs (`install_requires=reqs()`): its line, the
    string literals in the file that may name the file it is read from, and the requirements a function of the file
    returns as a literal list (`def get_requires(): return ['a', 'b']`). None when it is a literal (or `None`), a name
    bound once to a literal, or absent."""
    try:
        tree = _parse_quietly(text)
    except (SyntaxError, ValueError, RecursionError, MemoryError):
        return None
    try:
        return _setup_install_computed(tree)
    except RecursionError:
        return None             # (`_deps_from_setup_py` records the file as not read)


def _setup_install_computed(tree: ast.AST):
    setup_names = _setup_names(tree)
    resolver = None
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        fn = node.func
        if (fn.attr if isinstance(fn, ast.Attribute) else getattr(fn, "id", "")) not in setup_names:
            continue
        resolver = resolver or _setup_resolver(tree)
        resolve, dict_of = resolver[:2]
        # `install_requires=...` written in setup(), or an item of a dict given as `**`
        values = [kw.value for kw in node.keywords if kw.arg == "install_requires"]
        for kw in node.keywords:
            if kw.arg is None:
                d = dict_of(kw.value.id)[0] if isinstance(kw.value, ast.Name) else dict_of("", kw.value)[0]
                values += d.get("install_requires", [])
        for v in values:
            read = resolve(v)
            if _returns_none(tree, v) or read[1] or len(read[0]) >= _SETUP_MAX_ITEMS:
                continue            # (a list read to the limit is recorded as such where it is read)
            names = [n.value for n in ast.walk(tree) if isinstance(n, ast.Constant) and isinstance(n.value, str)
                     and 0 < len(n.value) < 200 and "\n" not in n.value and not n.value.endswith((".py", ".md", ".rst"))]
            return v.lineno, names, _literal_list_returned(tree, v)
    return None


def _returns_none(tree: ast.AST, call: ast.AST) -> bool:
    """`call` calls a function of the file, with no arguments, whose only return gives `None`: it declares nothing."""
    if not (isinstance(call, ast.Call) and isinstance(call.func, ast.Name) and not call.args and not call.keywords):
        return False
    fn = next((f for f in getattr(tree, "body", []) if isinstance(f, ast.FunctionDef) and f.name == call.func.id), None)
    returns = [r for r in ast.walk(fn) if isinstance(r, ast.Return)] if fn is not None else []
    return len(returns) == 1 and (returns[0].value is None or (isinstance(returns[0].value, ast.Constant)
                                                               and returns[0].value.value is None))


def _literal_list_returned(tree: ast.AST, call: ast.AST) -> list[tuple[int, str]]:
    """(line, value) of the strings a function of the file returns as a list literal, when `call` calls it with no
    arguments: `return [...]`, or a name bound to a list literal in the function and returned."""
    if not (isinstance(call, ast.Call) and isinstance(call.func, ast.Name) and not call.args and not call.keywords):
        return []
    fn = next((f for f in getattr(tree, "body", []) if isinstance(f, ast.FunctionDef) and f.name == call.func.id), None)
    if fn is None:
        return []
    returns = [r for r in ast.walk(fn) if isinstance(r, ast.Return)]
    if len(returns) != 1 or returns[0].value is None:
        return []
    # what it returns, read as the file's other values are (a list it appends to included); all of it, or nothing
    pairs, complete, _ = _setup_resolver(fn)[0](returns[0].value)
    return pairs if complete else []


def _requirement_lines_only(text: str) -> bool:
    """Is every line of `text` a requirement, an option, a comment or blank: a requirements file under any name?"""
    lines = [ln.strip() for _, ln in _reader_lines(text) if ln.strip() and not ln.strip().startswith("#")]
    return bool(lines) and all(ln.startswith("-") or requirement_name(ln) for ln in lines)


# What `String.prototype.trim` and `\s` take as white space in JavaScript, which is what npm's ini reader strips.
_JS_SPACE = ("\t\n\v\f\r \xa0            "
             "    　﻿")
_NPM_SECTION_RE = re.compile(r"\[[^\]]*\][" + re.escape(_JS_SPACE) + r"]*")


def _no_json_constant(name: str):
    raise ValueError(name)      # `NaN` and `Infinity` are not JSON; JavaScript's JSON.parse refuses them


def _js_text(value) -> str:
    """A value `JSON.parse` returned, as JavaScript writes it when it is used as a key or as text."""
    if isinstance(value, str):
        return value
    if value is True:
        return "true"
    if value is False:
        return "false"
    if value is None:
        return "null"
    if isinstance(value, list):
        return ",".join("" if v is None else _js_text(v) for v in value)
    if isinstance(value, dict):
        return "[object Object]"
    return str(value)


def _npm_ini_text(raw: str):
    """One key or value of an `.npmrc` line as npm's ini reader takes it: white space trimmed; a quoted text read
    as JSON when it parses (so `"registry"` and `'registry'` are the key `registry`); otherwise cut at the first
    `;` or `#` no backslash stands before."""
    val = raw.strip(_JS_SPACE)
    if val and ((val[0] == '"' and val[-1] == '"') or (val[0] == "'" and val[-1] == "'")):
        if val[0] == "'":
            val = val[1:-1]
        try:
            return json.loads(val, parse_constant=_no_json_constant)
        except (ValueError, RecursionError):
            return val
    out, escaped = [], False
    for c in val:
        if escaped:
            out.append(c if c in "\\;#" else "\\" + c)
            escaped = False
        elif c in ";#":
            break
        elif c == "\\":
            escaped = True
        else:
            out.append(c)
    if escaped:
        out.append("\\")
    return "".join(out).strip(_JS_SPACE)


def _npmrc_registries(text: str) -> list[tuple[int, str, str]]:
    """(line, value, what) of each `registry` and `<scope>:registry` key of an `.npmrc`, and of the `proxy` and
    `https-proxy` keys every request then goes through, read as npm's ini reader reads the file: lines broken at
    LF and CR, a line whose first character after white space is `;` or `#` passed over, the key everything
    before the first `=`. The scope may be written with `${NAME}`, which npm fills in from the environment, so any
    key ending in `:registry` is one."""
    out: list[tuple[int, str, str]] = []
    for i, line in enumerate(_physical_lines(text), 1):
        if not line.strip(_JS_SPACE) or line.lstrip(_JS_SPACE)[:1] in (";", "#") or _NPM_SECTION_RE.fullmatch(line):
            continue
        key_raw, eq, value_raw = line.partition("=")
        if not key_raw or not eq:
            continue
        key = _js_text(_npm_ini_text(key_raw))
        if len(key) > 2 and key.endswith("[]"):
            key = key[:-2]
        if key in ("proxy", "https-proxy"):
            what = "npm proxy set to"
        elif key == "registry" or key.endswith(":registry"):
            what = "npm registry set to"
        else:
            continue
        value = _npm_ini_text(value_raw)
        if value is None or isinstance(value, bool):
            continue
        value = _js_text(value)
        if value and value not in ("true", "false", "null"):
            out.append((i, value, what))
    return out


# pip's options that name where packages come from, and whether pip splits the value at white space (an option
# that may be given more than once) or takes it whole. `pypi-url` is pip's other name for `index-url`.
_PIP_INDEX_KEYS = {"index-url": False, "pypi-url": False, "extra-index-url": True, "find-links": True,
                   "proxy": False}
_INI_SECTION_RE = re.compile(r"\[.+\]")
_INI_OPTION_RE = re.compile(r"(.*?)\s*[=:]\s*(.*)$")


def _pip_conf_indexes(text: str) -> list[tuple[int, str, str]]:
    """(line, value, what) of each package index a `pip.conf` or `pip.ini` sets, and of the `proxy` every request
    then goes through, read as `configparser.RawConfigParser` reads the file for pip: `=` or `:` after the key, the
    key in any case with `_` for `-`, and a value that goes on over the lines indented deeper than its key. Where
    configparser stops at an error (a key before any section, a section or a key given twice) this goes on, so
    nothing after the error is left out."""
    options: list[tuple[str, list[tuple[int, str]]]] = []
    current: list[tuple[int, str]] | None = None
    indent = 0
    for i, line in enumerate(_physical_lines(text), 1):
        value = line.strip()
        if not value or value[0] in "#;":
            continue
        here = len(line) - len(line.lstrip())
        if current is not None and here > indent:
            current.append((i, value))
            continue
        indent = here
        if _INI_SECTION_RE.match(value):
            current = None
            continue
        m = _INI_OPTION_RE.match(value)
        if not m:
            continue
        name = m.group(1).rstrip().lower()
        current = [(i, m.group(2).strip())]
        if name:
            options.append((name, current))
        else:
            current = None
    out: list[tuple[int, str, str]] = []
    for name, pieces in options:
        key = name.replace("_", "-").removeprefix("--")
        if key not in _PIP_INDEX_KEYS:
            continue
        what = "pip proxy set to" if key == "proxy" else "pip index set to"
        # every word of the value that can name a place: pip splits the options that may be given more than once at
        # white space, and hands the others on whole, so a second address in one of those is still part of what pip
        # is given. configparser keeps a comment after the value as part of it (pip reads no inline comments), so past
        # the value's first word only a word with a `/` or `\` in it is reported, as an address or a path has one:
        # `#`, `default`, `e.g.`, `see:` or a key written on a continued line names no index or proxy pip would use
        words = [(n, word) for n, piece in pieces for word in piece.split()]
        out += [(n, word, what) for k, (n, word) in enumerate(words) if k == 0 or _PLACE_CHARS.intersection(word)]
    return out


_PLACE_CHARS = frozenset("/\\")


def _gitconfig_urls(text: str) -> list[tuple[int, str, str]]:
    """(line, value, what) of each `url` variable of a `.gitmodules`, read as git's configuration parser reads the file:
    the name in any case, on the section's own line or a later one, the value with its quotes and backslash
    escapes taken away, a backslash at the end of a line joining the next line to it, and a `#` or `;` outside
    quotes starting a comment. git stops at the first line it cannot read; this passes over that line and goes on."""
    starts = [0] + [m.end() for m in _LINE_BREAK.finditer(text)]
    n = len(text)
    pos = 1 if text[:1] == "﻿" else 0
    last = ""
    out: list[tuple[int, str, str]] = []

    def nxt() -> str:
        nonlocal pos, last
        if pos >= n:
            pos = n + 1
            last = "\n"             # git reads the end of the file as the end of a line
            return last
        c = text[pos]
        pos += 1
        if c == "\r" and pos < n and text[pos] == "\n":
            pos += 1
            c = "\n"
        last = c
        return c

    def rest_of_line() -> None:
        while last != "\n":
            nxt()

    def header() -> bool:
        """The rest of a `[section]` or `[section "subsection"]` header; False where git would stop."""
        while True:
            c = nxt()
            if c == "]":
                return True
            if c in " \t\r\n":
                while c in " \t\r":
                    c = nxt()
                if c != '"':
                    return False
                while True:
                    c = nxt()
                    if c == "\n":
                        return False
                    if c == '"':
                        return nxt() == "]"
                    if c == "\\" and nxt() == "\n":
                        return False
            elif not (c.isascii() and (c.isalnum() or c in "-.")):
                return False

    def value() -> str | None:
        got: list[str] = []
        quoted = comment = False
        trim = 0
        while True:
            c = nxt()
            if c == "\n":
                if quoted:
                    return None
                return "".join(got[:trim] if trim else got)
            if comment:
                continue
            if c in " \t\r" and not quoted:
                if not trim:
                    trim = len(got)
                if got:
                    got.append(c)
                continue
            if not quoted and c in ";#":
                comment = True
                continue
            trim = 0
            if c == "\\":
                c = nxt()
                if c == "\n":
                    continue
                c = {"t": "\t", "b": "\b", "n": "\n", "\\": "\\", '"': '"'}.get(c)
                if c is None:
                    return None
                got.append(c)
            elif c == '"':
                quoted = not quoted
            else:
                got.append(c)

    comment = False
    while pos < n:
        c = nxt()
        if c == "\n":
            comment = False
            continue
        if comment or c in " \t\r":
            continue
        if c in "#;":
            comment = True
            continue
        if c == "[":
            if not header():
                rest_of_line()
            continue
        if not (c.isascii() and c.isalpha()):
            rest_of_line()
            continue
        at = pos - 1
        letters = [c.lower()]
        while True:
            c = nxt()
            if not (c.isascii() and (c.isalnum() or c == "-")):
                break
            letters.append(c.lower())
        name = "".join(letters)
        while c in " \t":
            c = nxt()
        if c == "\n":
            continue                # a name with no `=`: git reads it as true
        if c != "=":
            rest_of_line()
            continue
        got = value()
        if got is None:
            rest_of_line()
        elif name == "url" and got.strip():
            out.append((bisect.bisect_right(starts, at), got, "git submodule from"))
    return out


# The control characters and the line and paragraph separators, by code point: a fixed set, where `str.isprintable`
# answers from the Unicode tables of the Python that runs the tool, which differ between versions.
_CONTROL_RE = re.compile(r"[\x00-\x1f\x7f-\x9f\u2028\u2029]")


def _remotes_from_config(text: str, rel: str, low: str) -> list[RemoteSource]:
    """The remote sources `.gitmodules`, `.npmrc`, `pip.conf` and `pip.ini` name. Each file is read twice: line by
    line for the plain `key = value` spelling, and as its own reader reads it (git's configuration parser, npm's
    ini reader, configparser for pip), which also sees the key in another case or in quotes, a `:` for the `=`, a
    key on a section's line and a value that goes on over more lines. A source either reading finds is reported,
    once."""
    kind, words = {".gitmodules": ("submodule", "git submodule from"),
                   ".npmrc": ("registry", "npm registry set to")}.get(low, ("index-url", "pip index set to"))
    found: list[tuple[int, str, str]] = []
    reader = {".gitmodules": _gitconfig_urls, ".npmrc": _npmrc_registries}.get(low, _pip_conf_indexes)
    read = reader(text)
    # a `url` line that git continues on the next one (it ends in `\`) holds only the first part of the value: where
    # git's own reading gives the joined value on that line, the part is not reported beside it
    git_lines = {i for i, _, _ in read} if low == ".gitmodules" else set()
    # npm and configparser split these files at LF, CR LF and CR only (git at LF and CR LF, and its own reading below
    # follows that); splitting at a form feed as well put `registry=<FF>https://...` on two lines and hid the registry
    for i, raw in enumerate(_physical_lines(text), 1):
        line = raw.strip()
        if not line or line.startswith(("#", ";")):
            continue
        if low == ".gitmodules":
            m = re.match(r"url\s*=\s*(\S+)", line)
        elif low == ".npmrc":
            # the scope as any text without white space, `:` or `=`: `\w` follows the Unicode tables of the Python
            # that runs the tool, so a scope in a newer script was matched here on one version and not on another
            m = re.match(r"(?:@[^\s:=]+:)?registry\s*=\s*(\S+)", line)
        else:  # pip.conf / pip.ini
            m = re.match(r"(?:extra-)?index-url\s*=\s*(\S+)|find-links\s*=\s*(\S+)", line, re.IGNORECASE)
        if m and not (i in git_lines and (len(line) - len(line.rstrip("\\"))) % 2):
            found.append((i, m.group(1) or m.group(2), words))
    # what is already reported on each line, in the spellings a second reading of it may give: kept by line, so a
    # file of many values is read in time proportional to its length
    shown: dict[int, set[str]] = {}

    def note(i: int, seen: str) -> None:
        shown.setdefault(i, set()).update((seen, seen.strip("\"'"), re.split("[;#]", seen)[0]))

    for i, seen, _ in found:
        note(i, seen)
    for i, value, what in read:
        # one line of text in the report whatever the value holds (git's `\n` escape puts a line break in a value)
        value = " ".join(_CONTROL_RE.sub(" ", value).split())
        if value and value not in shown.get(i, ()):
            found.append((i, value, what))
            note(i, value)
    return [RemoteSource(rel, i, kind, f"{what} {value[:120]}")
            for i, value, what in sorted(found, key=lambda f: f[0])]


def _deps_from_package_json(text: str, rel: str) -> tuple[list[DeclaredDep], list[ManifestError]]:
    try:
        data = load_json(text)
    except (json.JSONDecodeError, RecursionError):
        return [], [ManifestError(rel, 1, "package.json could not be parsed")]
    if not isinstance(data, dict):
        return [], []
    out: list[DeclaredDep] = []
    used: set = _UsedLines()   # a package named in two blocks is reported at each place
    # devDependencies carry scope "dev": the egress auditor reports a network package among
    # them, and the SBOM leaves them out (a product inventory that mixes test tooling with
    # run-time dependencies misdescribes the product). Disclosed in the SBOM scope statement.
    for field, scope in (
        ("dependencies", "required"),
        ("optionalDependencies", "optional"),
        ("peerDependencies", "optional"),
        ("devDependencies", "dev"),
    ):
        block = data.get(field) or {}
        if not isinstance(block, dict):
            continue
        for name, ver in block.items():
            spec = f"{name}@{ver}" if ver is not None else str(name)
            out.append(DeclaredDep(
                file=rel, line=_line_of_quoted(text, str(name), used=used),
                name=str(name), spec=spec, ecosystem="npm", scope=scope,
            ))
    return out, []


def _setup_cfg_files(text: str) -> list[tuple[int, str, str]]:
    """(line, file, scope) for each requirements file a setup.cfg names with `file:` (`install_requires = file:
    requirements.in`, an extra's `file: a.txt, b.txt`), which setuptools reads the requirements from."""
    parser = configparser.RawConfigParser(strict=True, interpolation=None)
    parser.optionxform = lambda o: o.lower().replace("-", "_")     # `install-requires`, as setuptools reads it
    try:
        parser.read_string(text)
    except configparser.Error:
        return []
    out: list[tuple[int, str, str]] = []

    def take(value: str, scope: str) -> None:
        value = value.strip()
        if value.startswith("file:"):
            for f in value[len("file:"):].split(","):
                if f.strip():
                    out.append((_line_of(text, value.splitlines()[0]), f.strip(), scope))

    if parser.has_section("options"):
        for key, scope in (("install_requires", "required"), ("setup_requires", "build"), ("tests_require", "dev")):
            if parser.has_option("options", key):
                take(parser.get("options", key), scope)
    if parser.has_section("options.extras_require"):
        for _extra, value in parser.items("options.extras_require"):
            take(value, "optional")
    return out


# The names PEP 508 gives a marker's left side: what follows a `;` in a requirement when it is not another requirement.
_MARKER_NAMES = frozenset({"python_version", "python_full_version", "os_name", "sys_platform", "platform_release",
                           "platform_system", "platform_version", "platform_machine", "platform_python_implementation",
                           "implementation_name", "implementation_version", "extra"})


def _deps_from_setup_cfg(text: str, rel: str) -> tuple[list[DeclaredDep], list[RemoteSource]]:
    """`[options]` install_requires / setup_requires / tests_require / dependency_links and every
    `[options.extras_require]` entry, on one line or continued over several."""
    deps: list[DeclaredDep] = []
    remotes: list[RemoteSource] = []
    # strict, as setuptools reads it: a section or an option written twice is refused, not read by its last value
    parser = configparser.RawConfigParser(strict=True, interpolation=None)
    parser.optionxform = lambda o: o.lower().replace("-", "_")     # `install-requires`, as setuptools reads it
    try:
        parser.read_string(text)
    except (configparser.DuplicateSectionError, configparser.DuplicateOptionError) as exc:
        return deps, [ManifestError(rel, _ini_error_line(exc),
                                    "setup.cfg writes a section or an option twice, which setuptools refuses, so the "
                                    "requirements it declares were NOT read")]
    except configparser.Error as exc:
        return deps, [ManifestError(rel, _ini_error_line(exc),
                                    "setup.cfg could not be parsed, so the requirements it declares were NOT read")]

    def add(spec: str, scope: str, extra: str = "", line: int | None = None) -> None:
        spec = spec.split(" #", 1)[0].strip()
        if not spec or spec.startswith("file:"):
            return                  # `file: requirements.in` names where the requirements are: read there
        line = line or _line_of(text, spec)
        hit = _requirement_remote(spec)
        if hit:
            remotes.append(RemoteSource(rel, line, hit[0], hit[1]))
        name = requirement_name(spec)
        if name:
            deps.append(DeclaredDep(file=rel, line=line, name=name, spec=spec, ecosystem="pypi",
                                    scope=scope, extra=extra))

    def lines(value: str) -> list[str]:
        return [ln.strip() for ln in value.splitlines() if ln.strip() and not ln.strip().startswith("#")]

    def requirements(value: str) -> list[tuple[str, int | None]]:
        """A requirements list as setuptools splits it: by lines when it has more than one, else at `;`
        (`_parse_list_semicolon`), so `wheel; x @ https://host/x.whl` on one line is two requirements. The first
        part keeps its marker (`requests; python_version < "3.9"` is one requirement to every reader of this
        file but setuptools); a later part is added when it is a requirement of its own and not a marker, on the
        line the value is written on, which is looked up once for the whole value."""
        if "\n" in value.strip():
            return [(ln, None) for ln in lines(value)]
        whole = value.strip()
        out: list[tuple[str, int | None]] = [(whole, None)] if whole and not whole.startswith("#") else []
        at: int | None = None
        for part in whole.split(";")[1:]:
            part = part.strip()
            name = requirement_name(part)
            if part and (_requirement_remote(part) or (name and name.lower() not in _MARKER_NAMES
                                                       and not re.match(r"[\w.]+\s*(?:[<>=!~]=?|\bin\b|\bnot\b)\s*[\"']",
                                                                        part))):
                if at is None:
                    at = _line_of(text, whole.split(" #", 1)[0].strip())
                out.append((part, at))
        return out

    if parser.has_section("options"):
        for key, scope in (("install_requires", "required"), ("setup_requires", "build"), ("tests_require", "dev")):
            if parser.has_option("options", key):
                for spec, line in requirements(parser.get("options", key)):
                    add(spec, scope, line=line)
        if parser.has_option("options", "dependency_links"):
            for url in lines(parser.get("options", "dependency_links")):
                remotes.append(RemoteSource(rel, _line_of(text, url), "index-url", f"dependency link {url[:120]}"))
    if parser.has_section("options.extras_require"):
        for extra, value in parser.items("options.extras_require"):
            for spec, line in requirements(value):
                add(spec, "optional", extra, line)
    # `[easy_install]` sets where setup.py's own installs fetch from
    if parser.has_section("easy_install"):
        for key in ("index_url", "index-url", "find_links", "find-links"):
            if parser.has_option("easy_install", key):
                for url in lines(parser.get("easy_install", key).replace(" ", "\n")):
                    remotes.append(RemoteSource(rel, _line_of(text, url), "index-url",
                                                f"easy_install package index {url[:120]}"))
    return deps, remotes


def _included_rel(rel: str, inc: str) -> str | None:
    """The path inside the tree that `-r inc` in the file `rel` names, or None when it leaves the tree."""
    joined = posixpath.normpath(posixpath.join(posixpath.dirname(rel), inc.replace("\\", "/")))
    if joined == ".." or joined.startswith(("../", "/")) or posixpath.isabs(joined) or re.match(r"^[A-Za-z]:", joined):
        return None
    return unicodedata.normalize("NFC", joined)


# An include option whose value is written with a backslash (`-r a\b\r.txt`, `--requirement=a\b\r.txt`,
# `-r{toxinidir}\ci\r.txt`): the words of a line are read left to right, once each. A word starts after white space, a
# quote, `[` or `,` (or after `deps =` at the start of a tox line); an option word is `-r`/`-c` with its value joined or
# after spaces, or `--name=value` / `--name value`; its value runs to white space or a quote, and the words inside a
# value are not read again as options.
_INCLUDE_WORD_RE = re.compile(r"[^\s\"'\[,]+")
_INCLUDE_OPTION_RE = re.compile(r"-[rc]|--[a-z-]+", re.IGNORECASE)
_INCLUDE_VALUE_RE = re.compile(r"[^\s\"']*")
_TOX_DEPS_KEY_RE = re.compile(r"[ \t]*deps[ \t]*=", re.IGNORECASE)
_INCLUDE_SPACES_RE = re.compile(r"[ \t]*")


@functools.lru_cache(maxsize=64)
def _escaped_includes(text: str) -> dict[str, tuple[str, int]]:
    """For each include option of `text` whose value is written with `\\`: the path pip reads from it (a `\\` in a
    requirements line's options is an escape character to pip, which splits them as a POSIX shell does, so
    `a\\b\\r.txt` names `abr.txt`), mapped to the value as written and its line. The first spelling of each path is
    kept. Each character of the text is read a bounded number of times."""
    out: dict[str, tuple[str, int]] = {}
    for number, line in enumerate(text.split("\n"), 1):
        if "\\" not in line:
            continue
        start = 0
        key = _TOX_DEPS_KEY_RE.match(line)
        if key:
            start = key.end()           # `deps=-r{toxinidir}\r.txt`: the option starts after the key
        skip = 0                        # the end of the last value read: words before it are inside that value
        for m in _INCLUDE_WORD_RE.finditer(line, start):
            if m.start() < skip:
                continue
            if line[m.start()] == "#" and (m.start() == start or line[m.start() - 1] in " \t"):
                break                   # a comment: pip takes it off the line before reading its options
            option = _INCLUDE_OPTION_RE.match(line, m.start(), m.end())
            if not option:
                continue
            at = option.end()
            if option.group().startswith("--"):
                if at < len(line) and line[at] == "=":
                    at += 1
                elif at < len(line) and line[at] in " \t" and at == m.end():
                    takes = _pip_option_takes_value(option.group()[2:])
                    after = _INCLUDE_SPACES_RE.match(line, at).end()
                    if takes is False or (takes is None and line[after:after + 1] == "-"):
                        # a flag with no value (`--pre`, `--no-deps -r a\b.txt`): the next word is read as an option
                        continue
                    at = after
                else:
                    continue            # `--name` followed by neither `=` nor a space is not an option with a value
            else:
                at = _INCLUDE_SPACES_RE.match(line, at).end() if at == m.end() else at
            value = _INCLUDE_VALUE_RE.match(line, at).group()
            skip = at + len(value)
            if "\\" not in value:
                continue
            for form in (value, value.replace("\\\\", "\\")):
                try:
                    read = "".join(_shell_split(form))     # pip's reading, in time in proportion to the word
                except ValueError:
                    continue
                out.setdefault(read, (value, number))
    return out


# tox's substitutions for the folder that holds its configuration, which name one folder of the tree: `{toxinidir}`
# (tox 3 and 4) and `{tox_root}` (tox 4, the configuration's folder unless `--root` names another when tox runs).
# `{/}` is the path separator in both.
_TOX_HERE_DIRS = ("{toxinidir}", "{tox_root}")
# tox's substitutions for folders tox makes or chooses when it runs (tox 3's names, then tox 4's): no file of the tree.
_TOX_RUN_DIRS = frozenset({"{toxworkdir}", "{envdir}", "{envtmpdir}", "{envlogdir}", "{envbindir}",
                           "{envsitepackagesdir}", "{distdir}", "{distshare}", "{homedir}", "{work_dir}", "{temp_dir}",
                           "{env_dir}", "{env_tmp_dir}", "{env_log_dir}", "{env_bin_dir}", "{env_site_packages_dir}"})


def _missing_include_note(rel: str, inc: str, text: str, walked) -> str:
    """The note for a requirements include of `rel` that names no file the walk reads. Where the include is written
    with a backslash, the note names it as written and says what pip reads it as, and a file at the path the
    backslashes would separate is named if the tree holds one: pip does not read it from this line."""
    written = _escaped_includes(text).get(inc) if "\\" in text else None
    if not written:
        return f"included requirements file {inc!r} was not read: it is outside the tree, a link, in a skipped " \
               "directory, or missing"
    note = (f"included requirements file '{written[0]}' was not read: pip reads a backslash in a requirements line's "
            f"options as an escape character, so the line names {inc!r}, which is outside the tree, a link, in a "
            "skipped directory, or missing")
    slashed = _included_rel(rel, written[0].replace("\\", "/"))
    if slashed in walked:
        note += f"; the tree holds {slashed!r}, which pip does not read from this line"
    return note


def _tox_include_path(inc: str) -> tuple[str | None, str]:
    """The path a tox `-r` or `-c` include names beside the tox file, its folder substitutions put in place
    (`{toxinidir}/r.txt` and `{tox_root}{/}r.txt` are `./r.txt`), and "" ; or None and why it is not looked up in the
    tree: a folder tox makes when it runs, a variable, or another substitution."""
    s = inc.replace("{/}", "/")
    for here in _TOX_HERE_DIRS:
        if s == here or (s.startswith(here) and s[len(here):len(here) + 1] in ("/", "\\")):
            s = "." + s[len(here):]
            break
    if "${" in s:
        return None, "its path is filled in from an environment variable (`{env:...}`) when tox runs, so it is not " \
                     "looked up in the tree"
    m = re.search(r"\{[^{}]*\}", s)
    if m and m.group() in _TOX_RUN_DIRS:
        return None, f"it is in a folder tox makes or chooses when it runs ({m.group()}), not a file of the tree"
    if m:
        return None, f"its path holds the tox substitution {m.group()}, which this reader does not resolve"
    return s, ""


def _ini_error_line(exc: Exception) -> int:
    """The line an INI parse error names, or 1."""
    line = getattr(exc, "lineno", None)
    if not line and getattr(exc, "errors", None):
        line = exc.errors[0][0]
    return line if isinstance(line, int) and line > 0 else 1


def _deps_from_tox_ini(text: str, rel: str) -> list:
    """The requirements each `[testenv...]` section of tox.ini, and `[pkgenv]`, installs (`deps =`), factor prefixes (`py312: x`) set
    aside; includes, substitutions and local paths are not packages."""
    parser = configparser.RawConfigParser(strict=False, interpolation=None)
    try:
        parser.read_string(text)
    except configparser.Error as exc:
        return [ManifestError(rel, _ini_error_line(exc),
                              "tox.ini could not be parsed, so the requirements its environments install were NOT read")]
    out: list[DeclaredDep] = []
    used: set = set()
    named: set = set()          # a test matrix names one package in many environments: each package once, at first
    for section in parser.sections():
        if not (section.startswith("testenv") or section == "pkgenv") or not parser.has_option(section, "deps"):
            continue
        for raw in parser.get(section, "deps").splitlines():
            spec = _TOX_FACTOR_RE.sub("", raw.split(" #", 1)[0].strip())
            if not spec or spec.startswith(("-", "{", ".", "/", "#")) or "{" in spec:
                continue
            name = requirement_name(spec)
            if name and pep503_name(name) not in named:
                named.add(pep503_name(name))
                out.append(DeclaredDep(file=rel, line=_line_of(text, spec, used=used), name=name, spec=spec,
                                       ecosystem="pypi", scope="dev", extra=section))
    out += _tox_remotes(parser, rel, text)
    return out


_TOX_FACTOR_RE = re.compile(r"^[\w,.!{}-]+:\s+")
_TOX_ENV_RE = re.compile(r"\{env:([A-Za-z0-9_]+)(?::([^{}]*))?\}")
# The variables through which an index or find-links reaches pip, and uv through tox-uv.
_TOX_INDEX_VARS = ("PIP_INDEX_URL", "PIP_EXTRA_INDEX_URL", "PIP_FIND_LINKS", "UV_INDEX_URL", "UV_EXTRA_INDEX_URL",
                   "UV_DEFAULT_INDEX", "UV_INDEX", "UV_FIND_LINKS")
_TOX_PIP_ENV_RE = re.compile(r"^\s*([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.+?)\s*$")
_TOX_HEADER_RE = re.compile(r"^\s*\[\s*([^\]]+?)\s*\]")
# A section name holds no bracket or brace, so text full of `{[` with no `]` is passed over in time in proportion.
_TOX_REF_RE = re.compile(r"\{\[([^\]\[{}\r\n]+)\]([\w-]+)\}")
_TOX_LINE_BUDGET = 200_000        # lines a configuration's substitutions may produce
_TOX_CHAR_BUDGET = 8_000_000      # characters they may produce, whole-line copies and inside lines alike
_FIND_WORK_LIMIT = 4_000_000_000  # characters a file's line searches may cover (a few seconds) before only whole lines
                                  # and line values are looked up
# Variables that name a requirements or constraints file, and a proxy, for pip or uv.
_TOX_FILE_VARS = ("PIP_CONSTRAINT", "PIP_REQUIREMENT", "PIP_BUILD_CONSTRAINT", "UV_CONSTRAINT", "UV_BUILD_CONSTRAINT",
                  "UV_OVERRIDE")
_TOX_PROXY_VARS = ("PIP_PROXY", "HTTPS_PROXY", "HTTP_PROXY", "ALL_PROXY")



class _LineFinder:
    """The line of each text in a file. Every occurrence of a text on a line that is not a comment is found once, by
    a search of the whole file, and kept; a text is then given its next unused line from a start (its section's
    header), then its first line from there, then its first line anywhere. Repeating a text costs nothing more."""

    def __init__(self, text: str) -> None:
        self.text = text
        self.lines = _physical_lines(text)
        self.joined = "\n".join(self.lines)
        self.starts: list[int] = []
        pos = 0
        for ln in self.lines:
            self.starts.append(pos)
            pos += len(ln) + 1
        self.occ: dict[str, list[int]] = {}
        self.next_from: dict[tuple, int] = {}
        self.headers: dict[str, int] = {}
        # each whole line, for a file whose searches have passed `_FIND_WORK_LIMIT` characters
        self.exact: dict[str, list[int]] = {}
        self.work = 0
        for i, ln in enumerate(self.lines):
            m = _TOX_HEADER_RE.match(ln)
            if m and m.group(1) not in self.headers:
                self.headers[m.group(1)] = i
            s = ln.strip()
            if s and not s.startswith("#"):
                # the line, its value after `=` (`deps = -i URL`), and either with a TOML string's quotes and comma off
                forms = {s}
                if "=" in s:
                    forms.add(s.split("=", 1)[1].strip())
                    forms.add(s.split("=", 1)[0].strip())       # the key, so a key's line is found past the limit
                forms |= {f.strip().strip(",").strip().strip("\"'[]").strip() for f in list(forms)}
                for f in forms:
                    if f:
                        self.exact.setdefault(f, []).append(i)

    def start(self, section: str | None) -> int:
        return self.headers.get(section, 0) if section else 0

    def _occurrences(self, needle: str) -> list[int]:
        got = self.occ.get(needle)
        if got is None and self.work > _FIND_WORK_LIMIT:
            # past the limit (a file of very many distinct lines): a text that is a whole line is found by its line
            # alone, and any other is not looked for, so the time stays in proportion; ordinary files never get here
            got = self.occ[needle] = self.exact.get(needle, [])
        if got is None:
            got = []
            self.work += len(self.joined)
            if needle and "\n" not in needle:
                i = self.joined.find(needle)
                while i != -1:
                    k = bisect.bisect_right(self.starts, i) - 1
                    if not self.lines[k].lstrip().startswith("#"):
                        got.append(k)
                    if k + 1 >= len(self.starts):
                        break
                    i = self.joined.find(needle, self.starts[k + 1])
            self.occ[needle] = got
        return got

    def has(self, needle: str) -> bool:
        return bool(self._occurrences(needle))

    def line(self, needle: str, start: int = 0) -> int | None:
        occ = self._occurrences(needle)
        if not occ:
            return None
        key = (needle, start)
        j = self.next_from.get(key)
        if j is None:
            j = bisect.bisect_left(occ, start)
        if j < len(occ):
            self.next_from[key] = j + 1
            return occ[j] + 1
        j = bisect.bisect_left(occ, start)
        return occ[j] + 1 if j < len(occ) else occ[0] + 1

    def first(self, needle: str, start: int = 0) -> int | None:
        """The first line holding `needle` from `start`, else anywhere: for a copy of a value a substitution made,
        which stands on the value's own line however many times it is copied."""
        occ = self._occurrences(needle)
        if not occ:
            return None
        j = bisect.bisect_left(occ, start)
        return occ[j] + 1 if j < len(occ) else occ[0] + 1

    def after(self, line: int, needles: list[str], limit: int = 50) -> int | None:
        """The first line from `line` (1-based) within `limit` lines that holds one of `needles`."""
        best = None
        for n in needles:
            occ = self._occurrences(n)
            j = bisect.bisect_left(occ, line - 1)
            if j < len(occ) and occ[j] < line - 1 + limit and (best is None or occ[j] < best):
                best = occ[j]
        return None if best is None else best + 1


def _tox_env_forms(text: str) -> list[str]:
    """`{env:NAME:default}` read both as the variable (`${NAME}`) and as its default, a default holding another
    `{env:...}` included."""
    if "{env:" not in text:
        return [text]
    variable, default = text, text
    for _ in range(10):
        v2 = _TOX_ENV_RE.sub(lambda m: "${" + m.group(1) + "}", variable)
        d2 = _TOX_ENV_RE.sub(lambda m: m.group(2) if m.group(2) is not None else "${" + m.group(1) + "}", default)
        if v2 == variable and d2 == default:
            break
        variable, default = v2, d2
    return [variable] if variable == default else [variable, default]


def _tox_specs(raw: str) -> list[str]:
    """What pip is given for one tox `deps` line: the factor condition taken off (`py312:`, `py{311,312}:`), and a
    location tox fills in from the environment read both as the variable (`{env:URL}` as `${URL}`) and as its default."""
    spec = _TOX_FACTOR_RE.sub("", _tox_uncomment(str(raw)).strip())
    return _tox_env_forms(spec) if spec else []


def _tox_uncomment(line: str) -> str:
    """A line of a tox value without its comment, as tox reads it: a line starting with `#` is empty, and ` #` ends
    the rest."""
    return "" if line.lstrip().startswith("#") else line.split(" #", 1)[0]


def _toml_escaped(s: str) -> str:
    return s.replace("\\", "\\\\")


class _ToxExpander:
    """tox's `{[section]key}` substitutions. A whole-line substitution is the referenced value's lines; each value is
    expanded once, a value that names itself (at any remove) is left as written, as tox refuses it, and ten levels at
    most. Inside a line, a substitution whose value is one line is made in place, once, from the value already
    expanded, its comment taken off; a value of several lines is read as its own lines, reported on the line holding
    the substitution, and never joined into one. Every copy is charged, its lines and its characters, before it is
    made: past `_TOX_LINE_BUDGET` lines, `_TOX_CHAR_BUDGET` characters or ten levels, `over` is set and the lines as
    written are read, so the file is reported as not fully read rather than a source passed over. Each line comes back
    as (text, its section, the file's line it came from when the text is in none)."""

    def __init__(self, parser) -> None:
        self.parser = parser
        self.memo: dict[tuple, list] = {}
        self.memo_chars: dict[tuple, int] = {}
        self.memo_written: dict[tuple, tuple] = {}     # (lines that are not empty, the first of them), once per value
        self.busy: set = set()
        self.lines_left = _TOX_LINE_BUDGET
        self.chars_left = _TOX_CHAR_BUDGET
        self.over = False

    def value(self, section: str, key: str, depth: int = 0) -> list | None:
        k = (section, key)
        if k in self.memo:
            return self.memo[k]
        if k in self.busy or not self.parser.has_option(section, key):
            return None
        if depth >= 10:
            self.over = True
            return None
        self.busy.add(k)
        out: list = []
        for raw in self.parser.get(section, key).splitlines():
            out.extend(self.line(raw, section, depth + 1))     # once over, each later line is read as written
        self.busy.discard(k)
        self.memo[k] = out
        self.memo_chars[k] = sum(len(t) + 1 for t, _, _ in out)
        written = [t for t, _, _ in out if t.strip()]
        self.memo_written[k] = (len(written), written[0] if written else "")
        return out

    def _take(self, lines: int, chars: int) -> bool:
        """Charge a copy before it is made; False (and `over`) when it would pass a budget."""
        self.lines_left -= lines
        self.chars_left -= chars
        if self.lines_left < 0 or self.chars_left < 0:
            self.over = True
        return not self.over

    def line(self, raw: str, section: str, depth: int) -> list:
        text = _tox_uncomment(raw)
        if "{[" not in text or self.over:
            return [(text, section, None)]
        refs = list(_TOX_REF_RE.finditer(text))
        if not refs:
            return [(text, section, None)]
        if len(refs) == 1 and refs[0].group(0) == text.strip():
            k = (refs[0].group(1), refs[0].group(2))
            got = self.value(k[0], k[1], depth)
            if got is None or not self._take(len(got), self.memo_chars.get(k, 0)):
                return [(text, section, None)]
            return got
        values = {}
        for m in refs:
            k = (m.group(1), m.group(2))
            if k not in values:
                values[k] = self.value(k[0], k[1], depth)
        # a value written on the line after its key (`idx =` then the URL) is one line once its empty line is set aside
        written = {k: self.memo_written[k] for k, v in values.items() if v is not None}
        # a one-line value is put in place with its own factor condition taken off, as every deps line's is
        single = {k: _TOX_FACTOR_RE.sub("", w[1].strip()) for k, w in written.items() if w[0] == 1}
        cost = len(text) + sum(len(single.get((m.group(1), m.group(2)), "")) for m in refs)
        if not self._take(1, cost):
            return [(text, section, None)]
        origin = raw.strip()
        made = _TOX_REF_RE.sub(lambda m: single.get((m.group(1), m.group(2)), m.group(0)), text)
        out = [(made, section, origin if made != text else None)]
        for k, v in values.items():
            if v is not None and k not in single and written.get(k, (0, ""))[0] > 1:
                if not self._take(len(v), self.memo_chars.get(k, 0)):
                    return [(text, section, None)]
                out += [(t, s, origin) for t, s, _ in v]
        return out

    def lines(self, section: str, option: str) -> list:
        got = self.value(section, option)
        if got is None:
            return [(ln, section, None) for ln in self.parser.get(section, option).splitlines()] \
                if self.parser.has_option(section, option) else []
        return got


def _tox_deps_lines(parser, section: str, option: str = "deps", expander: "_ToxExpander | None" = None) -> list:
    """A section's `deps` (or `requires`, `setenv`, `install_command`) lines, its substitutions read (`_ToxExpander`)."""
    return (expander or _ToxExpander(parser)).lines(section, option)


def _tox_where(finder: _LineFinder, candidates: list, start: int) -> int:
    """The line of a tox value: the first candidate written on a line of the file that is not a comment (the spec as
    given, the line as tox reads it, the line of the file a substitution came from, a TOML string's escaped
    spelling, an address it names)."""
    for c in candidates:
        if c and finder.has(c):
            return finder.line(c, start)
    return 1


def _tox_line_remotes(items, rel: str, text: str, finder: "_LineFinder | None" = None) -> list[RemoteSource]:
    """The sources tox's `deps` lines name, each read as pip reads a requirements file's line (a VCS or URL
    requirement, an editable, an index or find-links option, a share): tox hands them to pip as they are. An include on
    such a line is a requirements file fetched from a URL when it is one; the files it names in the tree are followed by
    `collect_manifests` (`_tox_includes`). An item is a line, or (line, section, the file's line it came from)."""
    out: list[RemoteSource] = []
    finder = finder or _LineFinder(text)
    read: dict[str, list] = {}         # a spec's findings, read once however many times it is copied
    placed: dict[int, int] = {}        # an item's line, once: a copy of a value stands on the value's own line
    for item in items:
        raw, section, origin = item if isinstance(item, tuple) else (item, None, None)
        found = []
        for spec in _tox_specs(raw):
            hits = read.get(spec)
            if hits is None:
                hits = _requirement_remotes(spec)
                target = _include_target(spec)
                if target and _URL_INCLUDE_RE.match(target):
                    hits = [("url-requirement", f"requirements file fetched from a URL: {_shown_text(spec)}")] + hits
                read[spec] = hits
            if hits:
                found.append((spec, hits))
        if not found:
            continue
        ln = placed.get(id(item)) if isinstance(item, tuple) else None
        if ln is None:
            # one line for the item, whichever of its forms (`${NAME}` and the default) gives a finding
            bare = _tox_uncomment(str(raw)).strip()
            candidates = ([origin] if origin else []) + [bare, _toml_escaped(bare)]
            for spec, _ in found:
                candidates += [spec] + _addresses(spec)
            ln = _tox_where(finder, candidates, finder.start(section))
            if isinstance(item, tuple):
                placed[id(item)] = ln
        for _, hits in found:
            for kind, detail in hits:
                out.append(RemoteSource(rel, ln, kind, detail))
    return out


def _is_place(value: str) -> bool:
    """A URL whose scheme is not a local `file:` one, or a share: a place other than this machine."""
    v = value.strip().strip("'\"")
    if _share_location(v):
        return True
    m = re.match(r"([A-Za-z][A-Za-z0-9+.-]*)://", v)
    return bool(m) and m.group(1).lower().split("+")[-1] != "file"


# A URL whose scheme reaches another machine, wherever it stands in a word (`-ihttps://...`, `NAME=https://...`,
# `${X:-https://...}`), a variable or brackets inside it included (`https://__token__:${TOKEN}@host/`,
# `https://[2001:db8::1]/`); and the two forms with no `//` that pip clones from (`bzr+lp:x`, `git+git@host:org/r`).
# A `file:` location is a share only when `_share_location` says so.
_CMD_URL_RE = re.compile(r"(?:(?:git|hg|svn|bzr)\+)?(?:https?|static-http|ftp|sftp|ssh|git|svn|socks5h?|socks4a?|s3|gs)"
                         r"://[^\s\"'<>(),;]+|bzr\+lp:[^\s\"'<>(),;]+|git\+[\w.-]+@[\w.-]+:[^\s\"'<>(),;]+",
                         re.IGNORECASE)
# Where a share can start inside a word: two slashes or backslashes, `file:`, or `\??\`, but never the `//` of a URL.
_CMD_SHARE_START_RE = re.compile(r"(?<![:/\\])(?:[\\/]{2}|file:|\\\?\?\\)", re.IGNORECASE)
_CMD_TRAIL = "}'\")],;"
# The characters after which a place can be written: an `=`, a quote, `(`, `@` (`pkg@file://`), and a shell
# default's `-`, `+` or `=` (`${X:-//host}`, `${X:+//host}`).
_CMD_BEFORE = "='\"(@-+[,"


def _command_addresses(command: str) -> list[str]:
    """Every address written in a command, `{env:NAME:default}` defaults included: each URL that reaches another
    machine and each share, wherever it stands in a word (at its start, after an option or a group of option letters,
    an `=`, a quote, `@` or a shell default). In time in proportion to the command: a word is searched once for URLs,
    and a share is looked for only where one can be written, at most 64 times a word."""
    out: list[str] = []
    seen: set = set()
    for form in _tox_env_forms(command):
        for raw in form.split():
            word = raw.strip("'\"")
            for m in _CMD_URL_RE.finditer(word):
                address = m.group(0).rstrip(_CMD_TRAIL)
                if address not in seen:
                    seen.add(address)
                    out.append(address)
            tried = 0
            for m in _CMD_SHARE_START_RE.finditer(word):
                i = m.start()
                if i and word[i - 1] not in _CMD_BEFORE and not re.fullmatch(r"-[A-Za-z]+", word[:i]):
                    continue            # inside a path (`/usr//lib`), not where a place is written
                tried += 1
                if tried > 64:
                    break
                address = word[i:].rstrip(_CMD_TRAIL)
                if re.match(r"file:[\\/]*[${]", address, re.IGNORECASE):
                    continue            # a `file:` location on a variable's host (`file://${HOME}/x`) names this machine
                if address not in seen and _share_location(address):
                    seen.add(address)
                    out.append(address)
    return out


def _install_command_remotes(command: str, rel: str, finder: _LineFinder, key_line: int | None,
                             read: dict | None = None) -> list[RemoteSource]:
    """Every address an `install_command` names (`_command_addresses`), each a finding on the line it is written on.
    Which option or variable takes it is not told apart: a URL written there is an address the file names, whether
    pip fetches it (an index, a requirement, a constraints file) or not (`-t`, `--log`). `read` holds the file's
    commands already read, so one command in many sections is read once."""
    key_line = key_line or 1
    addresses = read.get(command) if read is not None else None
    if addresses is None:
        addresses = _command_addresses(command)
        if read is not None:
            read[command] = addresses
    return [RemoteSource(rel, finder.after(key_line, [a, _toml_escaped(a)]) or key_line, "index-url",
                         f"address an install_command names: {_shown_text(a, 100)}") for a in addresses]


def _env_var_class(name: str) -> str:
    """What a variable set for pip or uv names: an index or find-links, a requirements or constraints file, a proxy,
    or nothing this reader reads."""
    n = name.upper()
    return "index" if n in _TOX_INDEX_VARS else "file" if n in _TOX_FILE_VARS else "proxy" if n in _TOX_PROXY_VARS else ""


def _env_var_finding(name: str, place: str) -> tuple:
    """(kind, detail) for a place a variable set for pip or uv names."""
    shown = f"{name}={_shown_text(place.strip(), 100)}"
    cls = _env_var_class(name)
    if cls == "file":
        how = "read from a network share" if _share_location(place.strip().strip("'\"")) else "fetched from a URL"
        return "url-requirement", f"requirements file {how}: {shown}"
    if cls == "proxy":
        return "index-url", f"network location set in the manifest: {shown}"
    return "index-url", f"package index or download location set in the manifest: {shown}"


def _env_index_value(value) -> list[str]:
    """The places a `set_env` value can give: each word of the text (a list of find-links; uv's `name=URL`), with
    `{env:NAME:default}` read as its default too, and TOML's `{replace = "env", default = ...}`."""
    if isinstance(value, dict):
        value = value.get("default")
    if not isinstance(value, str):
        return []
    out: list[str] = []
    for form in _tox_env_forms(value):
        for word in form.split():
            out.append(word)
            if "=" in word and not _is_place(word):
                out.append(word.split("=", 1)[1])
    return out


def _tox_env_remotes(env: dict, rel: str, finder: _LineFinder, start: int, read: dict | None = None) -> list:
    """An index or find-links set for pip (or for uv through tox-uv) in a native TOML tox environment: `set_env`'s
    variables (`_TOX_INDEX_VARS`, a URL or a share, a default included), and `install_command`."""
    out: list[RemoteSource] = []
    set_env = env.get("set_env", env.get("setenv"))
    if isinstance(set_env, dict):
        for key, value in set_env.items():
            if not (isinstance(key, str) and _env_var_class(key)):
                continue
            key_line = finder.line(key, start) or 1
            for place in _env_index_value(value):
                if _is_place(place):
                    ln = finder.after(key_line, [place, _toml_escaped(place)]) or key_line
                    out.append(RemoteSource(rel, ln, *_env_var_finding(key, place)))
    command = env.get("install_command")
    if isinstance(command, list):
        command = " ".join(c for c in command if isinstance(c, str))
    if isinstance(command, str):
        out += _install_command_remotes(command, rel, finder, finder.line("install_command", start), read)
    return out


def _tox_sections(parser) -> list[str]:
    """The environment sections tox reads `deps` and the rest from: each `[testenv...]` (and setup.cfg's
    `[tox:testenv...]`), and `[pkgenv]`, tox 4's base of the packaging environments."""
    return [s for s in parser.sections() if s.startswith("testenv") or s.startswith("tox:testenv") or s == "pkgenv"]


def _tox_remotes(parser, rel: str, text: str) -> list:
    """`_tox_line_remotes` for every `[testenv...]` section of a tox configuration parsed by configparser, its
    substitutions read; `requires` of `[tox]` (or `[tox:tox]`), which tox installs with pip too; an index or find-links
    set through `setenv` (a share; a URL there is reported as an address the file names) and `install_command`. A
    `ManifestError` when the substitutions go past their limits."""
    finder = _LineFinder(text)
    expander = _ToxExpander(parser)
    items: list = []
    for section in _tox_readers(parser, "deps"):
        items += _tox_deps_lines(parser, section, expander=expander)
    for section in ("tox", "tox:tox"):
        if parser.has_section(section):
            items += _tox_deps_lines(parser, section, "requires", expander)
    out: list = _tox_line_remotes(items, rel, text, finder)
    for option in ("setenv", "set_env"):
        for section in _tox_readers(parser, option):
            for line, sec, origin in _tox_deps_lines(parser, section, option, expander):
                m = _TOX_PIP_ENV_RE.match(line)
                if not (m and _env_var_class(m.group(1))):
                    continue
                start = finder.start(sec)
                # a value copied by a substitution stands on its own line however many sections copy it
                copied = sec != section or origin is not None
                look = finder.first if copied else finder.line
                key_line = (look(origin, start) if origin and finder.has(origin) else None) \
                    or look(m.group(1), start) or 1
                for place in _env_index_value(m.group(2)):
                    if _share_location(place.strip().strip("'\"")):
                        ln = finder.after(key_line, [place.strip()]) or key_line
                        out.append(RemoteSource(rel, ln, *_env_var_finding(m.group(1), place.strip())))
    read: dict = {}
    for section in _tox_readers(parser, "install_command"):
        command = " ".join(t for t, _, _ in _tox_deps_lines(parser, section, "install_command", expander))
        out += _install_command_remotes(command, rel, finder, finder.line("install_command", finder.start(section)), read)
    if expander.over:
        out.append(ManifestError(rel, 1, f"{rel} goes past what is read of a tox configuration ({{[section]key}} "
                                         f"substitutions ten levels deep or making {_TOX_LINE_BUDGET:,} lines or "
                                         f"{_TOX_CHAR_BUDGET:,} characters), so the sources it names were NOT all "
                                         f"read; what lies within those limits was read"))
    return out


def _tox_readers(parser, option: str) -> list[str]:
    """The sections whose `option` is read: each `[testenv...]` section that has its own, and `[DEFAULT]` once when it
    has one, rather than once for every section configparser copies it into."""
    defaults = parser.defaults()
    key = parser.optionxform(option)
    own = getattr(parser, "_sections", {})
    sections = _tox_sections(parser)
    out = [s for s in sections if parser.has_option(s, option) and (key not in defaults or key in own.get(s, {}))]
    # `[DEFAULT]` once, and only when some environment takes it (one with no value of its own)
    if key in defaults and any(key not in own.get(s, {}) for s in sections):
        out.append(parser.default_section)
    return out


def _tox_includes(parser) -> list[str]:
    """The files `-r` and `-c` name in a tox configuration's `deps`, as pip reads each line, URLs left out."""
    out: list[str] = []
    expander = _ToxExpander(parser)
    for section in _tox_readers(parser, "deps"):
        for raw, _, _ in _tox_deps_lines(parser, section, expander=expander):
            for spec in _tox_specs(raw):
                target = _include_target(spec)
                if target and not _URL_INCLUDE_RE.match(target):
                    out.append(target)
    return out


def _toml_env_start(finder: _LineFinder, name: str) -> int:
    """The header line of a TOML tox environment's table (`[env_run_base]`, `[env.lint]`, under `[tool.tox]` too), so its
    keys are looked for there; 0 when it has none of its own (an inline table). The headers are sorted once per file,
    so that the headers of a table and its subtables (`[env.lint.set_env]`) are found by a search, not by a pass over
    every header for every environment."""
    ordered = getattr(finder, "sorted_headers", None)
    if ordered is None:
        ordered = finder.sorted_headers = sorted(finder.headers.items())
    for prefix in ("", "tool.tox."):
        full = prefix + name
        found = [finder.headers[full]] if full in finder.headers else []
        # every `full.` header sorts between `full.` and `full/`, the next character after `.`
        lo = bisect.bisect_left(ordered, (full + ".",))
        hi = bisect.bisect_left(ordered, (full + "/",))
        found += [i for _, i in ordered[lo:hi]]
        if found:
            return min(found)
    return 0


# tox's native TOML environments: the base of the run environments, the base of the packaging environments, and
# each named one under `env`
_TOX_TOML_BASES = ("env_run_base", "env_pkg_base")


def _tox_toml_envs(table: dict) -> list[tuple[str, object]]:
    named = [(base, table.get(base)) for base in _TOX_TOML_BASES]
    if isinstance(table.get("env"), dict):
        named += [(f"env.{n}", v) for n, v in table["env"].items()]
    return named


def _tox_toml_list(value) -> bool:
    """A TOML tox `deps` or `requires` as tox reads it: a list of strings and `{replace = "ref", ...}` tables, which
    copy another list read where it is written."""
    return isinstance(value, list) and all(
        isinstance(v, str) or (isinstance(v, dict) and v.get("replace") == "ref") for v in value)


def _tox_toml_remotes(table: dict, rel: str, text: str) -> list:
    """The sources of tox's native TOML configuration (tox.toml, or `[tool.tox]` in pyproject.toml): `deps` of
    `env_run_base`, of `env_pkg_base` and of each `env.<name>`, `requires`, `set_env` and `install_command`, and a
    `legacy_tox_ini` string read as tox.ini. A `deps` or `requires` that is not a list of strings is recorded as not
    read."""
    out: list = []
    finder = _LineFinder(text)
    legacy = table.get("legacy_tox_ini")
    if isinstance(legacy, str):
        parser = configparser.RawConfigParser(strict=False, interpolation=None)
        try:
            parser.read_string(legacy)
            out += _tox_remotes(parser, rel, text)
        except configparser.Error:
            pass
    named = _tox_toml_envs(table)
    requires = table.get("requires")
    lines: list[str] = [d for d in requires if isinstance(d, str)] if isinstance(requires, list) else []
    if requires is not None and not _tox_toml_list(requires):
        out.append(ManifestError(rel, finder.first("requires") or 1,
                                 f"{rel} gives tox's `requires` as something other than a list of strings, so it "
                                 "was NOT read"))
    for name, env in named:
        deps = env.get("deps") if isinstance(env, dict) else None
        if isinstance(deps, list):
            lines += [d for d in deps if isinstance(d, str)]
        if deps is not None and not _tox_toml_list(deps):
            out.append(ManifestError(rel, finder.first("deps", _toml_env_start(finder, name)) or 1,
                                     f"{rel} gives `deps` of tox's `{name}` as something other than a list of "
                                     "strings, so it was NOT read"))
    out += _tox_line_remotes(lines, rel, text, finder)
    read: dict = {}
    for name, env in named:
        if isinstance(env, dict):
            out += _tox_env_remotes(env, rel, finder, _toml_env_start(finder, name), read)
    return out


def _tox_toml_includes(table: dict) -> list[str]:
    out: list[str] = []
    legacy = table.get("legacy_tox_ini")
    if isinstance(legacy, str):
        parser = configparser.RawConfigParser(strict=False, interpolation=None)
        try:
            parser.read_string(legacy)
            out += _tox_includes(parser)
        except configparser.Error:
            pass
    for _, env in _tox_toml_envs(table):
        deps = env.get("deps") if isinstance(env, dict) else None
        for raw in deps if isinstance(deps, list) else []:
            for spec in _tox_specs(raw) if isinstance(raw, str) else []:
                target = _include_target(spec)
                if target and not _URL_INCLUDE_RE.match(target):
                    out.append(target)
    return out


def _tox_into(scan, items: list) -> None:
    """A tox reader's sources into the scan's sources, and its errors into the scan's errors."""
    scan.remotes += [r for r in items if isinstance(r, RemoteSource)]
    scan.errors += [e for e in items if isinstance(e, ManifestError)]


def _deps_from_noxfile(text: str, rel: str) -> list[DeclaredDep]:
    """The packages a noxfile's sessions install by name: `session.install("httpx", "pytest>=8")`."""
    try:
        tree = _parse_quietly(text)
    except (SyntaxError, ValueError, RecursionError, MemoryError):
        return []
    out: list[DeclaredDep] = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr in (
                "install", "conda_install"):
            for a in node.args:
                if isinstance(a, ast.Constant) and isinstance(a.value, str) and not a.value.startswith(("-", ".", "/")):
                    name = requirement_name(a.value)
                    if name:
                        out.append(DeclaredDep(file=rel, line=a.lineno, name=name, spec=a.value,
                                               ecosystem="conda" if node.func.attr == "conda_install" else "pypi",
                                               scope="dev"))
    return out


def collect_manifests(target: Path) -> ManifestScan:
    """Every declared dependency, parse error, remote source and manifest file under target.

    `-r other.txt` and `-c other.txt` lines in a requirements file are followed when the
    file is inside the target; what they include is attributed to the included file."""
    target = Path(target)
    scan = ManifestScan(deps=[], errors=[], files=[], remotes=[])
    seen: set[str] = set()
    # An include is followed only to a file the walk reads, named by its path inside the tree: never through a link,
    # into a skipped directory or out of the tree, so the same tree gives the same answer on every system.
    walked = {rel: p for rel, p in tree_files(target).files}

    texts: dict[str, str] = {}      # each requirements file's text, for what a note says of an include in it

    def read_one(rel: str, text: str, scope: str | None) -> list[tuple[int, str]]:
        seen.add(rel)
        texts[rel] = text
        scan.deps.extend(_deps_from_requirements(text, rel, scope))
        scan.paths.extend(_path_requirements(text, rel))
        scan.errors.extend(_requirement_errors(text, rel))
        scan.remotes.extend(_remotes_from_requirements(text, rel))
        return _requirements_includes(text)

    def read_requirements(p: Path, rel: str, text: str, scope: str | None = None) -> None:
        if rel in seen:
            if scope:
                # read already, in the scope its name gives it: a manifest names it as where its dependencies come
                # from, so they are in that manifest's scope
                scan.deps[:] = [replace(d, scope=scope) if d.file == rel and d.scope in ("dev", "constraint") else d
                                for d in scan.deps]
            return
        # each include is read where it stands, depth first, from a list of the files being read rather than by a
        # call per include, so a chain of any length is followed and a cycle ends at a file already read
        stack = [(rel, iter(read_one(rel, text, scope)))]
        while stack:
            cur, includes = stack[-1]
            nxt = next(includes, None)
            if nxt is None:
                stack.pop()
                continue
            line, inc = nxt
            q_rel = _included_rel(cur, inc)
            if q_rel not in walked:
                note = _missing_include_note(cur, inc, texts.get(cur, ""), walked)
                scan.errors.append(ManifestError(cur, line, note))
                continue
            if q_rel in seen:
                continue
            q = walked[q_rel]
            try:
                included = _reads.read_requirements_text(q)
            except OSError as exc:
                seen.add(q_rel)
                scan.errors.append(_unreadable(q_rel, exc))
                continue
            scan.files.append((q, q_rel))
            stack.append((q_rel, iter(read_one(q_rel, included, None))))

    def read_named(owner: str, line: int, f: str, scope: str) -> None:
        """Read the requirements file `f`, named by the manifest `owner` as where its dependencies (`scope`) come
        from, by its path beside that manifest."""
        q_rel = posixpath.normpath(posixpath.join(owner.rpartition("/")[0], f.strip()))
        what = {"required": "dependencies", "optional": "optional dependencies", "build": "build requirements",
                "dev": "test requirements"}.get(scope, "requirements")
        if q_rel not in walked:
            scan.errors.append(ManifestError(owner, line, f"the {what} are read from {f!r}, which was not read: "
                                                          "it is outside the tree, a link, in a skipped directory, "
                                                          "or missing"))
            return
        if q_rel in seen:
            read_requirements(walked[q_rel], q_rel, "", scope)
            return
        try:
            named_text = _reads.read_requirements_text(walked[q_rel])
        except OSError as exc:
            seen.add(q_rel)
            scan.errors.append(_unreadable(q_rel, exc))
            return
        scan.files.append((walked[q_rel], q_rel))
        read_requirements(walked[q_rel], q_rel, named_text, scope)

    for p, rel, text in _manifest_texts(target):
        if isinstance(text, OSError):
            if rel not in seen:
                seen.add(rel)
                scan.errors.append(_unreadable(rel, text))
            continue
        low = p.name.lower()
        if low == "pyproject.toml":
            scan.files.append((p, rel))
            d, notes = _deps_from_pyproject(text, rel)
            scan.deps += d
            scan.errors += [n for n in notes if isinstance(n, ManifestError)]
            scan.remotes += [n for n in notes if isinstance(n, RemoteSource)]
            # `dynamic = ["dependencies"]`: the requirement files the build backend reads them from
            files, unresolved = _dynamic_requirement_files(text)
            for f, scope in files:
                read_named(rel, 1, f, scope)
            base = rel.rpartition("/")[0]
            if not any((f"{base}/{n}" if base else n) in walked for n in ("setup.py", "setup.cfg")):
                # (setuptools also takes them from a `setup.py` or `setup.cfg` beside it, which are read)
                for field_name in unresolved:
                    scan.errors.append(ManifestError(rel, 1, f"the {field_name.replace('-', ' ')} are dynamic "
                                                             f"(`dynamic = [\"{field_name}\"]`) and the source the build "
                                                             "backend reads them from is not one this tool reads, so "
                                                             "they were NOT read"))
        elif low == "package.json":
            scan.files.append((p, rel))
            d, e = _deps_from_package_json(text, rel)
            scan.deps += d
            scan.errors += e
            scan.remotes += _remotes_from_package_json(text, rel)
        elif low == "setup.cfg":
            scan.files.append((p, rel))
            d, r = _deps_from_setup_cfg(text, rel)
            scan.deps += d
            scan.errors += [n for n in r if isinstance(n, ManifestError)]
            scan.remotes += [n for n in r if isinstance(n, RemoteSource)]
            for line, f, scope in _setup_cfg_files(text):
                read_named(rel, line, f, scope)
        elif low == "setup.py":
            scan.files.append((p, rel))
            d, r = _deps_from_setup_py(text, rel)
            scan.deps += d
            scan.errors += [n for n in r if isinstance(n, ManifestError)]
            scan.remotes += [n for n in r if isinstance(n, RemoteSource)]
            computed = _setup_py_computed(text)
            if computed:
                # `install_requires=reqs()`: read the requirements file the script names, when it names one beside
                # it; otherwise the list is computed as setup.py runs and is NOT shown here
                line, names, returned = computed
                base = rel.rpartition("/")[0]
                # a name the script uses for a folder of the tree (`os.path.join('requirements', *f)`)
                folders = [n.strip("/") for n in dict.fromkeys(names) if "://" not in n and any(
                    w.startswith(posixpath.normpath(posixpath.join(base, n.strip("/"))) + "/") for w in walked)]
                named = []
                for n in dict.fromkeys(names):
                    if "://" in n:
                        continue
                    for cand in [n] + [f"{d}/{n}" for d in folders]:
                        q_rel = posixpath.normpath(posixpath.join(base, cand))
                        if q_rel in walked and q_rel != rel and cand not in named:
                            try:
                                if _requirement_lines_only(_reads.read_requirements_text(walked[q_rel])):
                                    named.append(cand)
                                    break
                            except OSError:
                                # only asked whether a name the script holds is a requirements file: one that cannot
                                # be opened is not taken for one (a package file by name was reported above), and
                                # the list is then reported as computed and not read unless another name is one
                                pass
                for n in named:
                    read_named(rel, line, n, "required")
                for spec_line, spec in returned:
                    name = requirement_name(spec)
                    if name:
                        scan.deps.append(DeclaredDep(file=rel, line=spec_line, name=name, spec=spec, ecosystem="pypi",
                                                     scope="required"))
                if not named and not returned:
                    scan.errors.append(ManifestError(rel, line, "`install_requires` is computed when setup.py runs, "
                                                                "from no source this tool could tie to a file in the "
                                                                "tree, so the requirements it declares were NOT read"))
        elif low == "pipfile":
            scan.files.append((p, rel))
            d, r = _deps_from_pipfile(text, rel)
            scan.deps += d
            scan.errors += [n for n in r if isinstance(n, ManifestError)]
            scan.remotes += [n for n in r if isinstance(n, RemoteSource)]
        elif low in ("environment.yml", "environment.yaml"):
            scan.files.append((p, rel))
            d, r, not_followed, env_includes = _read_environment_yml(text, rel)
            scan.deps += d
            scan.remotes += r
            scan.errors += not_followed
            for inc_line, inc in env_includes:
                # `- -r more.txt` in the pip list: pip reads it beside the environment file
                q_rel = _included_rel(rel, inc)
                if q_rel not in walked:
                    scan.errors.append(ManifestError(
                        rel, inc_line, f"included requirements file {inc!r} was not read: it is outside the tree, a "
                                       "link, in a skipped directory, or missing"))
                elif q_rel not in seen:
                    try:
                        included = _reads.read_requirements_text(walked[q_rel])
                    except OSError as exc:
                        seen.add(q_rel)
                        scan.errors.append(_unreadable(q_rel, exc))
                        continue
                    scan.files.append((walked[q_rel], q_rel))
                    read_requirements(walked[q_rel], q_rel, included)
        elif low in (".gitmodules", ".npmrc", "pip.conf", "pip.ini"):
            scan.files.append((p, rel))
            scan.remotes += _remotes_from_config(text, rel, low)
        elif is_requirements_path(rel):
            if rel in seen:
                continue
            scan.files.append((p, rel))
            read_requirements(p, rel, text)
    def follow_tox_includes(rel: str, text: str, targets: list[str]) -> None:
        # a `-r` or `-c` in tox's deps names a file tox's directory holds: followed as a requirements file's include is,
        # only to a file the walk reads, and named as not read otherwise (a share, a path out of the tree, a missing file)
        for inc in dict.fromkeys(targets):
            path, why = _tox_include_path(inc)
            written = _escaped_includes(text).get(inc) if "\\" in text else None
            if written and (path is None or _included_rel(rel, path) not in walked):
                # pip reads a backslash in an include's path as an escape character; what tox hands it after its
                # substitutions, on each system, is not read here, so the include is named as written
                scan.errors.append(ManifestError(
                    rel, written[1], f"included requirements file '{written[0]}' was not read: its path is written "
                                     "with a backslash, which a requirements line reads as an escape character (pip "
                                     f"reads it as {inc!r}), so which file tox installs from is not decided here"))
                continue
            line = _line_of(text, inc, 0)
            var = re.search(r"\$\{(\w+)\}", inc) if not line else None
            # an include read through `{env:NAME}` is written that way in the file, where `${NAME}` stands for it here
            line = line or (_line_of(text, "{env:" + var.group(1)) if var else 1)
            if path is None:
                scan.errors.append(ManifestError(rel, line, f"included requirements file {inc!r} was not read: {why}"))
                continue
            q_rel = _included_rel(rel, path)
            if q_rel not in walked:
                # a path tox's substitutions were put in place in says what was looked for
                place = q_rel or posixpath.normpath(posixpath.join(posixpath.dirname(rel), path.replace("\\", "/")))
                looked = "" if path == inc else f"it was looked for as {place!r}, and "
                scan.errors.append(ManifestError(
                    rel, line, f"included requirements file {inc!r} was not read: {looked}it is outside the tree, a "
                               "link, in a skipped directory, or missing"))
                continue
            if q_rel in seen:
                continue
            try:
                included = _reads.read_requirements_text(walked[q_rel])
            except OSError as exc:
                seen.add(q_rel)
                scan.errors.append(_unreadable(q_rel, exc))
                continue
            scan.files.append((walked[q_rel], q_rel))
            read_requirements(walked[q_rel], q_rel, included, "dev")

    # Test runners' own installs: `deps =` in tox.ini and `session.install(...)` in a noxfile. They are read as a script
    # and as Python too, so they are not listed as manifest files; their declarations are added here.
    for rel, p in walked.items():
        name = rel.rsplit("/", 1)[-1].lower()
        if name in ("tox.toml", "setup.cfg", "pyproject.toml"):
            # tox's other configurations: tox.toml, setup.cfg's `[tox:...]` sections, pyproject's `[tool.tox]`
            try:
                text = _reads.read_text(p)
            except OSError as exc:
                # setup.cfg and pyproject.toml are package files read above, which report one that cannot be opened
                if name == "tox.toml" and rel not in seen:
                    seen.add(rel)
                    scan.errors.append(_unreadable(rel, exc, "the requirements its environments install"))
                continue
            if name == "setup.cfg":
                parser = configparser.RawConfigParser(strict=False, interpolation=None)
                try:
                    parser.read_string(text)
                    _tox_into(scan, _tox_remotes(parser, rel, text))
                    follow_tox_includes(rel, text, _tox_includes(parser))
                except configparser.Error:
                    pass
                continue
            try:
                data = load_toml(text)
            except Exception:
                if name == "tox.toml":
                    scan.errors.append(ManifestError(rel, 1, "tox.toml could not be parsed as TOML, so the "
                                                             "requirements its environments install were NOT read"))
                continue
            table = data if name == "tox.toml" else _subtable(data, "tool", "tox")
            _tox_into(scan, _tox_toml_remotes(table, rel, text))
            follow_tox_includes(rel, text, _tox_toml_includes(table))
            if name == "tox.toml" and rel not in seen:
                seen.add(rel)
                scan.files.append((p, rel))
            continue
        if name in ("tox.ini", "noxfile.py"):
            try:
                text = _reads.read_text(p)
            except OSError as exc:
                if name == "tox.ini":           # a noxfile is Python: the source pass reports it
                    scan.errors.append(_unreadable(rel, exc, "the requirements its environments install"))
                continue
        if name == "tox.ini":
            tox = _deps_from_tox_ini(text, rel)
            scan.deps += [d for d in tox if isinstance(d, DeclaredDep)]
            scan.errors += [e for e in tox if isinstance(e, ManifestError)]
            scan.remotes += [r for r in tox if isinstance(r, RemoteSource)]
            parser = configparser.RawConfigParser(strict=False, interpolation=None)
            try:
                parser.read_string(text)
                follow_tox_includes(rel, text, _tox_includes(parser))
            except configparser.Error:
                pass
        elif name == "noxfile.py":
            scan.deps += _deps_from_noxfile(text, rel)
    # One order on every operating system, whatever order the includes were met in.
    scan.files.sort(key=lambda item: _sort_key(item[1]))
    return scan


def collect_declared_deps(target: Path) -> tuple[list[DeclaredDep], list[ManifestError], list[tuple[Path, str]]]:
    """All declared deps, parse errors, and (path, rel) of manifests read."""
    scan = collect_manifests(target)
    return scan.deps, scan.errors, scan.files

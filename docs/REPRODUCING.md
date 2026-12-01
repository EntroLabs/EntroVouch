# Reproducing a report

## The three values on a report

| Field | Reproduces? | What it answers |
|---|---|---|
| `findings_digest` | yes, across runs, processes and machines, under one Python version (see [One tree, one report](#one-tree-one-report)) | *Does this tool, on this tree, still say this?* |
| `subject_digest` | yes, per tree and tool | *Which tree was audited?* |
| `content_hash` | no for egress, CBOM and SBOM, by design; yes for `key_provenance` with the same label and tree on one Python version (the report does not record which) and the same number of files in each skipped folder; between Python versions it can differ (see [One tree, one report](#one-tree-one-report)) | *Is this the exact artifact I was handed?* |

All three are printed on the report, each labelled. On the egress, CBOM and SBOM reports `content_hash` covers the time
the report was issued, so it differs between runs issued at different times. The time is as fine as the system
clock: on Windows before Python 3.13 it moves about every 15.6 ms, and two runs of a small tree inside one tick give
the same report. Two reports with the same findings digest and different content hashes are the same result,
issued twice. `key_provenance` has no findings digest and no subject digest: re-run it and read the findings. Its `content_hash` has no issue time, but
it matches only when the label, the files read (line endings aside) and the number of files in each
skipped folder (`.git/`, caches) are the same.

`subject_digest` is an order-independent SHA3-256 over every file the audit read (each tool reads its own files, so the value can differ between tools on one tree), also carried as the in-toto
`subject`. Files the audit did not read (a skipped directory, a link, a file type it has no reader for) are not
covered by it.

## The label

`--label` names the subject inside the signed body, so `findings_digest` covers it. `findings_digest` also covers
`subject_digest`, so any change to a file the audit read, other than its line endings, changes it. Pass our label to reproduce our value. Pass your own
(`org/repo@commit`) when you audit your own code, and expect a different digest. If you leave `--label` out, the
report names the directory (`sample_service`) and gives a valid digest that will not match our table.

A signature over a free-text label attests the label as written. It does not prove that the label describes the tree,
so compare digests on the same tree with the same label.

## One tree, one report

Six things that differ between machines are taken out of the result.

- **Where the tree sits.** Directories are skipped by their path inside the tree, never by the folders above it.
- **How the tree's path was typed.** The tree is known by the name its folder is stored under, read from the
  listing of the folder above it. On a file system that ignores case (Windows, macOS), `REQUESTS` and `requests`
  reach one folder, and both give the report for the stored name.
- **File order.** Paths use forward slashes, are normalised to Unicode NFC and are ordered by their UTF-8 bytes, so
  Windows (which sorts without regard to case) and Linux give one order. NFC follows the Unicode version of the Python
  that runs the tool (14.0 on 3.11, 16.0 on 3.14), so a name holding a character that only a newer version composes
  can normalise differently between them. The same holds where a reader tells a letter or a digit from other text
  (a name in source code, a package name, a program named in a script): a character only a newer Unicode version
  knows as a letter can be read differently by 3.11 and 3.14. The address sweep of a conda file that was not fully
  read and the `@scope` of an `.npmrc` registry line use a fixed set of characters instead. On Windows, a file or directory whose name ends in a dot or a space is read by its
  extended path, as it is read everywhere else.
- **Line endings.** The subject digest folds CRLF to LF in text files, so a checkout that converted line endings
  matches one that did not. A binary file is hashed byte for byte. A file git treats as text by its own test (no NUL
  byte, no lone CR, few control bytes, such as Cython source or a protocol-0 pickle) is folded as text, at any size.
- **How deep the parser goes.** Python 3.11 to 3.14 accept different nesting depths, and 3.14's depends on the
  stack it finds. Every tool applies one lower limit (1,000 levels of Python expressions, 900 of JSON, 100 of TOML
  arrays or inline tables, and Python source of at most 4,194,304 characters), so a file past it is reported as not
  read on every version and machine. Details:
  [WHAT_IS_READ.md](WHAT_IS_READ.md). The auditor reports a Python file it does not parse at line 0, with one of four
  reasons it decides from the file: it holds a NUL byte; its bytes, with CRLF folded to LF, do not decode as Python
  decodes them; it is longer than 4,194,304 characters; or it is not valid Python or nests deeper than 1,000 levels.
  Valid Python is what the parser accepts: a file the compiler would still refuse for a reason of scope (`import *`
  inside a class or a function) is read, not reported as not parsed. Which exception the interpreter raised, and the
  line that exception names, are not in the report, so the finding does not depend on them or on the file's line
  endings.
- **Which Python ran the audit.** Whether an import is standard library is read from a fixed list, the union of the
  module names of Python 3.11 to 3.15, not from the Python that runs the tool. A module one version added (`tomllib`,
  `profiling`) or removed (`asyncore`) is standard library on every version. The private modules
  (`_ssl`, `_socket`) are a second fixed list from the same five versions, with `_winreg`, `_dummy_thread` and
  `_typeshed`: an import of one is not listed in `unlisted_imports`, and an import of any other name starting with an
  underscore is.

Each file is read as one version for the whole run. If it changes while it is being read, the run stops with exit 2
rather than report on two versions.

Some differences between Python versions stay in the result. A file in syntax newer than the running Python, or
with a letter added to Unicode after the running Python's Unicode version, is read differently by different Pythons
([WHAT_IS_READ.md](WHAT_IS_READ.md), "The audit is as new as the Python that runs it"). Another is where Python 3.11
places the parts of an f-string. Python 3.11 gives every text part and format spec of an f-string the position of
the whole f-string; 3.12 and later give each part its own. Text with no field between it, a plain string joined to
the f-string included, is one text part. So on 3.11 `key_provenance` reports a credential shape in a text part of an
f-string over several lines at the first line of that f-string where text of that kind of shape is written as it
stands and is not a mask, a field's brace ending a run there as white space does (text in a field or a format spec
included; a doubled brace, a brace of a plain string joined to the f-string and a brace inside a string in a field
are text), or at the f-string's first line when there is none, so two shapes of one kind in
two of its parts are one finding there, where 3.12 and later report each at its own line. The verdict of such a file
is the same on every version, but its findings and its `key_provenance` `content_hash` can differ between 3.11 and
later.

What sits inside a skipped directory (`.git/`, a cache, `node_modules/`) is listed in the report and left out of
`findings_digest`, so a fresh clone of the commit gives the auditor's digest. The folders a build, a notebook or a
coverage run leaves (`*.egg-info/`, `.eggs/`, `.ipynb_checkpoints/`, `htmlcov/`, `_build/` and others) are skipped.
A folder this tool does not know is read, so output another tool leaves in a used checkout can still make the digest
differ from a fresh clone's.

What the account running the audit may read is not taken out of the result, and cannot be: a file it may not open or
a folder it may not list is reported as not read (an `unparseable-source` finding naming it, and in `cbom`,
`key_provenance` and `sbom` the files not parsed or the unknown fields), so the report says it covers less than the
tree and is never clean over it, and the same tree read by an account that may read everything gives another
report. Audit with an account that can read the whole tree.

A report covers the files that are on disk, and a file the checkout did not write is not in it. On Windows, git
without `core.longpaths=true` cannot create a file whose full path, the folders above the tree included, is longer
than 260 characters: the clone ends with "Clone succeeded, but checkout failed" and exit status 128, and that file,
and others the checkout had not reached, are missing. The tool reads the folder, not git's index, so it cannot tell a
file that was never written from one the tree does not have, and its report and digests then describe the smaller
tree. Before an audit on Windows, clone with `git -c core.longpaths=true clone ...` (or set `core.longpaths` once in
git's global configuration), and check that `git status` lists no deleted files. A digest that differs from one made
from the same commit on Linux or macOS can mean a file was not checked out.

A link is counted and not read. Where git checks a link out as a text file, that file counts as the link when its text
is only a path (no space, quote or other character a command needs) naming a file in the tree or a place outside it.
A stand-in of any other shape is read, so on Windows it can add a finding but never hide one. The files alone decide
this; git's index, which the tree's author writes, does not.

The rules are tested on Windows and on Linux (Ubuntu 24.04, ext4). The suite was also run by hand on an ext4
folder set to ignore case, which keeps a path's typed case as macOS does; no automated test creates one. A test pins the digests of one tree, and every system it has run on
gives the same values. The authors have not run macOS on a machine of their own. The test workflow runs the suite, including that
pinned-digest test, on macOS with Python 3.11, 3.12, 3.13 and 3.14 for every push to `main` and every pull request;
its [run history](https://github.com/EntroLabs/EntroVouch/actions/workflows/tests.yml) is the record for each version. If a digest ever differs between
systems, check the operating system first.

## The package itself

A wheel built twice from one commit with the same `SOURCE_DATE_EPOCH` and the same setuptools came out
byte-identical when the maintainers built it, and again when an outside reader did (no test pins this);
without `SOURCE_DATE_EPOCH` only the timestamps inside the zip differ. Every report names the version that
produced it (`tool_version`), and from 1.1.0 on the version changes whenever a report on some tree can change,
so compare digests between reports of one version. [CHANGELOG.md](../CHANGELOG.md) says, for each version, what can make
its reports differ from the version before.

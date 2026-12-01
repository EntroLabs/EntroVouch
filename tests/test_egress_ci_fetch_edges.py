"""The edges of the CI fetch forms and of the pipeline value patterns. A `.groovy` file is read only when it is named as
a Jenkinsfile. A value with a long run of spaces inside it is read in time linear in the line, with the same reading
as before. A step's `uses:` after its first key `- with:` is read; a quoted `uses` key and a reference alone on the
next line are read, an input named `uses` is not. A quoted GitLab `include` key, an entry's value on the next line
and the `include:` value on the next line are read; a CI variable named `include` is not an include. A Jenkins
`library` step with simple named arguments before `identifier:`, or with its arguments on the lines after
`library(`, is read, and a `@Library([` list over several lines is shown with its names. A `RUN --network=none`
here-document with no terminator line holds no later instruction. Every row has the neighbour that must stay."""
import ast
import itertools
import random
import re
import subprocess
import sys
from pathlib import Path

import pytest

import entrovouch.no_egress_auditor as nea
from entrovouch.no_egress_auditor import audit

U = "https://evil.example.com/ci.yml"
SRC = "declared-remote-source"
NET = "script-network-command"
URL = "external-url"
WF = ".github/workflows/ci.yml"
GL = ".gitlab-ci.yml"
J = "Jenkinsfile"
D = "Dockerfile"
H = "on: push\njobs:\n  t:\n    runs-on: ubuntu-latest\n    steps:\n"


@pytest.fixture(autouse=True, scope="module")
def _module_caches_as_found():
    # the audits here fill the module's per-set prefix cache; it is left as these tests found it, so a test elsewhere
    # that counts how often a set is read starts from the same cache whatever runs before it
    before = dict(nea._PREFIX_DEPTH)
    yield
    nea._PREFIX_DEPTH.clear()
    nea._PREFIX_DEPTH.update(before)


def _report(tmp_path, files):
    for name, text in files.items():
        p = tmp_path / name
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(text.encode("utf-8"))
    return audit(tmp_path)


def _get(f, k):
    return f[k] if isinstance(f, dict) else getattr(f, k)


def _found(tmp_path, files):
    return sorted((_get(f, "file"), _get(f, "line"), _get(f, "kind"), _get(f, "detail"))
                  for f in _report(tmp_path, files).findings)


def _kinds(tmp_path, name, text):
    return [(line, kind) for _, line, kind, _ in _found(tmp_path, {name: text})]


def _details(tmp_path, name, text, kind=SRC):
    """(line, what is fetched) for each finding of `kind`: the detail up to the sentence that says when."""
    return [(line, detail.split(": the ", 1)[0]) for _, line, k, detail in _found(tmp_path, {name: text}) if k == kind]


# --- which `.groovy` files are read -----------------------------------------------------------------------------------

GROOVY = "@Library('corp@1.0') _\nnode { sh 'curl https://example.com/a' }\n"


@pytest.mark.parametrize("name", ["Jenkinsfile.groovy", "jenkinsfile.groovy", "ci/Jenkinsfile.prod.groovy"])
def test_a_groovy_file_named_as_a_jenkinsfile_is_read_as_one(tmp_path, name):
    assert _kinds(tmp_path, name, GROOVY) == [(1, SRC), (2, NET)]


@pytest.mark.parametrize("name", ["vars/deploy.groovy", "Jenkinsfile-prod.groovy", "src/org/corp/Build.groovy"])
def test_any_other_groovy_file_is_not_read(tmp_path, name):
    report = _report(tmp_path, {name: GROOVY})
    assert report.findings == [] and report.verdict == "NOT-ANALYSED"


# --- the value patterns: the same reading, in linear time -------------------------------------------------------------

# each rewritten pattern in its lazy form (a lazy value before `\s*$`, or two runs of white space side by side): the
# reading the pattern must still give, line for line
OLD = dict([
    ("_YAML_RUN_LINE_RE", r"""^(\s*(?:-\s+)?)run\s*:\s*(?:([|>][-+0-9]*)\s*(?:#.*)?|(\S.*?))\s*$"""),
    ("_YAML_PLAIN_KEY_RE", r"""^(\s*(?:-\s+)?)([\w.-]+)\s*:\s*([^\s|>'"#&*!%@`{\[][^#]*?)\s*$"""),
    ("_YAML_PLAIN_ITEM_RE", r"""^(\s*)-\s+(?![\w.-]+\s*:(?:\s|$))([^\s|>'"#&*!%@`{\[-][^#]*?)\s*$"""),
    ("_CI_IMAGE_RE", r"""^\s*(?:-\s+)?(?:image|container)\s*:\s*(?!(?:&\S++\s*+(?:!\S*+\s*+)?|!\S*+\s*+(?:&\S++\s*+)?)?[|>][-+1-9]{0,2}(?:\s+#.*)?\s*$)(?!#)(\S.*?)\s*(?:\s#.*)?$"""),
    ("_GITLAB_INCLUDE_KEY_RE", r"""^\s*(['"]?)([\w-]+)\1\s*:(?:\s+(.*?))?\s*$"""),
    ("_YAML_SHELL_RE", r"""^\s*(?:-\s+)?shell\s*:\s*['"]?([^'"#\n]*?)['"]?\s*(?:#.*)?$"""),
    ("_AZURE_TEMPLATE_RE", r"""^\s*(?:-\s+)?\{?\s*template\s*:\s*['"]?([^'"\s#@,}]+\.ya?ml)(?:@([^\s,}'"]+))?['"]?\s*"""
                           r"""[,}]?.*$"""),
    ("_ASSIGN_MAGIC_RE", r"(\s*)(?:[A-Za-z_]\w*(?:\.\w+)*\s*,\s*)*[A-Za-z_]\w*(?:\.\w+)*\s*,?\s*=\s*(?=[!%])"),
])
# `include` written quoted is read too: the old reading, with the key unquoted
OLD_INCLUDE = r"^(\s*)include\s*:(?:\s+(.*?))?\s*$"
KEYS = {"_YAML_RUN_LINE_RE": ["run", "- run"], "_YAML_PLAIN_KEY_RE": ["script", "- run", "a.b"],
        "_YAML_PLAIN_ITEM_RE": ["- ", "  - ", "-"], "_CI_IMAGE_RE": ["image", "- container"],
        "_GITLAB_INCLUDE_KEY_RE": ["file", "'remote'", "- local"], "_YAML_SHELL_RE": ["shell", "- shell"],
        "_AZURE_TEMPLATE_RE": ["template", "- { template", "{template"], "_ASSIGN_MAGIC_RE": ["a", " x.y", "a, b"],
        "_GITLAB_INCLUDE_RE": ["include", "  include"]}
ATOMS = [" ", "  ", "\t", "\u00a0", "\x0c", "\u2028", "#", "'", '"', "|", ">", "-", ":", ": ", "&", "{", "[", "a",
         "1", "x y", "*", "!", "%", "@v", ",", "}", ".yml", "=", " #c", "a#b"]


# lines each pattern turns on that random lines seldom hold
EXTRA = {"_ASSIGN_MAGIC_RE": ["a, = !ls", "a ,  = %env", "a.b,c  ,  = !x", "a , b , = %y", "a,=!z", "a , \t= !q"],
         "_CI_IMAGE_RE": ["image: a  #b", "image: a#b c", "image: 'a b' # c", "container: x  y  # z"],
         "_YAML_SHELL_RE": ["shell: bash '", "shell: ' x'", "shell: 'py thon'  # c", "shell: a 'b"]}


def _lines(name, n=4000, seed=20261128):
    rng = random.Random(seed)
    out = [k + sep + "".join(t) for k in KEYS[name] for sep in (":", ": ", "")
           for size in range(4) for t in itertools.product([" ", "#", "a", "'", "|", "="], repeat=size)]
    out += EXTRA.get(name, [])
    for _ in range(n):
        out.append(rng.choice(["", " ", "  "]) + rng.choice(KEYS[name]) + rng.choice([":", ": ", "", " : "])
                   + "".join(rng.choice(ATOMS) for _ in range(rng.randint(0, 9))))
    return out


def _same(p, q, s):
    a, b = p.match(s), q.match(s)
    return (a is None) == (b is None) and (a is None or (a.span() == b.span() and a.groups() == b.groups()))


@pytest.mark.parametrize("name", sorted(OLD))
def test_a_value_pattern_reads_every_line_as_before(name):
    old, new = re.compile(OLD[name]), getattr(nea, name)
    assert [s for s in _lines(name) if not _same(old, new, s)] == []


def test_the_include_key_reads_every_line_as_before_and_reads_a_quoted_key():
    old, new = re.compile(OLD_INCLUDE), nea._GITLAB_INCLUDE_RE
    assert [s for s in _lines("_GITLAB_INCLUDE_RE") if not _same(old, new, s)] == []
    assert new.match("'include': x").group(2) == "x" and new.match('"include":').group(2) is None
    assert new.match("'include\": x") is None and new.match("xinclude: x") is None


# a line of about 2 MB shaped for each pattern: a value, then a long run of spaces, then one more character
SPACES = " " * (2 << 20)
LONG = {
    "_YAML_RUN_LINE_RE": ["run: a" + SPACES + "b", "- run: |" + SPACES + "x"],
    "_YAML_PLAIN_KEY_RE": ["  script: a" + SPACES + "b", "  script: a" + SPACES + "#"],
    "_YAML_PLAIN_ITEM_RE": ["    - a" + SPACES + "b"],
    "_CI_IMAGE_RE": ["  image: a" + SPACES + "b", "  image: a" + SPACES + "#b"],
    "_GITLAB_INCLUDE_RE": ["include: a" + SPACES + "b"],
    "_GITLAB_INCLUDE_KEY_RE": ["    file: a" + SPACES + "b"],
    "_YAML_SHELL_RE": ["  shell: a" + SPACES + "b", "  shell: a" + SPACES + "x'y"],
    "_AZURE_TEMPLATE_RE": ["  - " + SPACES + "x"],
    "_ASSIGN_MAGIC_RE": ["a" + SPACES + "x"],
}
# (run in a child process, the package's folder first on its path, so a regression fails here instead of holding the
# suite)
CHILD = """
import sys, time
sys.path.insert(0, sys.argv[1])
import entrovouch.no_egress_auditor as m
p = getattr(m, sys.argv[2])
line = sys.argv[3].replace("<S>", " " * (2 << 20))
t = time.perf_counter()
p.match(line)
print(time.perf_counter() - t)
"""


@pytest.mark.parametrize("name, k", [(n, k) for n in sorted(LONG) for k in range(len(LONG[n]))])
def test_a_value_pattern_is_linear_in_a_run_of_spaces(name, k):
    shape = LONG[name][k].replace(SPACES, "<S>")
    root = str(Path(nea.__file__).resolve().parent.parent)
    try:
        r = subprocess.run([sys.executable, "-c", CHILD, root, name, shape], capture_output=True, text=True, timeout=30)
    except subprocess.TimeoutExpired:
        pytest.fail(f"{name} on a 2 MB line of spaces did not finish in 30 s")
    assert r.returncode == 0, r.stderr
    assert float(r.stdout.split()[-1]) < 2.0, "a 2 MB line is matched in well under 2 s"


@pytest.mark.parametrize("name, text", [
    (GL, "build:\n  image: a" + " " * (1 << 20) + "b\n  script: make\n"),
    (GL, "build:\n  script: a" + " " * (1 << 20) + "b\n"),
    (GL, "build:\n  script:\n    - a" + " " * (1 << 20) + "b\n"),
    (WF, H + "      - run: a" + " " * (1 << 20) + "b\n"),
    (WF, H + "      - uses: a/b@v1" + " " * (1 << 20) + "x\n"),
    (WF, H + "      - shell: a" + " " * (1 << 20) + "b\n        run: make\n"),
    (GL, "include: a" + " " * (1 << 20) + "b\n"),
    (GL, "include:\n  - project: g/p\n    file: a" + " " * (1 << 20) + "b\n"),
], ids=["image", "plain-key", "plain-item", "run", "uses-value", "shell", "include", "include-entry-key"])
def test_a_file_with_a_long_run_of_spaces_in_a_value_is_linear(tmp_path, name, text):
    (tmp_path / "t" / name).parent.mkdir(parents=True, exist_ok=True)
    (tmp_path / "t" / name).write_text(text, encoding="utf-8", newline="\n")
    root = str(Path(nea.__file__).resolve().parent.parent)
    code = ("import sys, time; sys.path.insert(0, sys.argv[1]); import entrovouch.no_egress_auditor as m; "
            "t = time.perf_counter(); m.audit(sys.argv[2]); print(time.perf_counter() - t)")
    try:
        r = subprocess.run([sys.executable, "-c", code, root, str(tmp_path / "t")], capture_output=True, text=True,
                           timeout=60)
    except subprocess.TimeoutExpired:
        pytest.fail("a 1 MB file with one long run of spaces in a value did not finish in 60 s")
    assert r.returncode == 0, r.stderr
    assert float(r.stdout.split()[-1]) < 15, "about 1 MB takes under 15 s"


# --- GitHub Actions: a step whose first key hands values on, a quoted key, the reference on the next line --------------

@pytest.mark.parametrize("text, kinds", [
    (H + "      - with:\n          fetch-depth: 0\n        uses: actions/checkout@v4\n", [(8, SRC)]),
    (H + "      - env:\n          A: b\n        uses: some-org/act@v1\n", [(8, SRC)]),
    (H + "      -   with:\n            a: 1\n          uses: actions/checkout@v4\n", [(8, SRC)]),
    (H + "      - with:\n          a:\n            b: 1\n          c: 2\n        uses: actions/checkout@v4\n", [(10, SRC)]),
    ("on: push\njobs:\n  t:\n    runs-on: x\n    steps:\n    - with:\n        a: 1\n      uses: actions/checkout@v4\n",
     [(8, SRC)]),
    (H + "      - name: x\n        with:\n          a: 1\n        uses: some-org/act@v1\n", [(9, SRC)]),
    (H + "      - 'env':\n          A: b\n        uses: actions/checkout@v4\n", [(8, SRC)]),
    (H + '      - "uses": actions/checkout@v4\n', [(6, SRC)]),
    (H + "      - 'uses': actions/checkout@v4\n", [(6, SRC)]),
    (H + "      - uses:\n          actions/checkout@v4\n", [(7, SRC)]),
    (H + "      - uses:\n          'actions/checkout@v4'  # pinned\n", [(7, SRC)]),
    (H + "      - uses:\n          # pinned\n          actions/checkout@v4\n", [(8, SRC)]),
    (H + '      - "uses":\n          actions/checkout@v4\n', [(7, SRC)]),
], ids=["with-first", "env-first", "spaces-after-the-dash", "nested-input", "steps-at-the-key-column", "name-with-uses",
        "quoted-env-first", "double-quoted-key", "single-quoted-key", "next-line", "next-line-quoted",
        "comment-between", "quoted-key-next-line"])
def test_a_step_uses_is_read_in_these_forms(tmp_path, text, kinds):
    assert _kinds(tmp_path, WF, text) == kinds


@pytest.mark.parametrize("text, kinds", [
    (H + "      - with:\n          uses: other/act@v1\n        uses: actions/checkout@v4\n", [(8, SRC)]),
    (H + "      - uses: actions/github-script@v7\n        with:\n          uses: some-org/act@v1\n", [(6, SRC)]),
    (H + "      - uses: actions/github-script@v7\n        \"with\":\n          uses: x/y@v1\n", [(6, SRC)]),
    (H + "      - uses: actions/github-script@v7\n        with:\n          'uses': x/y@v1\n", [(6, SRC)]),
    (H + "      - uses: actions/github-script@v7\n        with:\n          uses:\n            x/y@v1\n", [(6, SRC)]),
    (H + "      - env:\n          A: b\n        with:\n          uses: x/y@v1\n        uses: actions/checkout@v4\n",
     [(10, SRC)]),
    (H + "      - env:\n        - uses: a/b@v1\n", []),
    (H + "      - uses:\n        with:\n          a: 1\n", []),
    (H + "      - uses:\n          ./local/action\n", []),
    (H + "      - uses:\n      - name: actions/checkout@v4\n", []),
    (H + "      - uses:\n        actions/checkout@v4\n", []),
    (H + "      - uses: &co actions/checkout@v4\n      - uses: *co\n", []),
    (H + "      - run: |\n          'uses': actions/checkout@v4\n", []),
    (H + "      - run: |\n          uses:\n            actions/checkout@v4\n", []),
    (H + "      - uses: checkout@v4\n", []),
    (H + "      - name:\n          actions/checkout@v4\n", []),
    (H + "      - uses:\n        name: x\n          actions/checkout@v4\n", []),
], ids=["input-inside-with-first", "input-after-uses", "quoted-with", "quoted-input", "input-value-next-line",
        "env-then-with", "a-list-at-the-key-column", "no-value", "local-next-line", "less-indented", "at-the-key-column",
        "anchor-and-alias", "quoted-key-in-a-block", "next-line-in-a-block", "no-owner", "another-key-next-line",
        "a-value-under-the-next-key"])
def test_what_stays_unreported_beside_them(tmp_path, text, kinds):
    assert _kinds(tmp_path, WF, text) == kinds


def test_a_comment_line_left_of_an_input_block_does_not_end_it(tmp_path):
    text = H + "      - uses: actions/github-script@v7\n        with:\n# a note\n          uses: x/y@v1\n"
    assert _kinds(tmp_path, WF, text) == [(6, SRC)]


def test_two_steps_each_with_their_own_uses(tmp_path):
    text = (H + "      - with:\n          a: 1\n        uses: actions/checkout@v4\n      - uses: x/y@v2\n"
            "        with:\n          uses: n/o@v1\n")
    assert _kinds(tmp_path, WF, text) == [(8, SRC), (9, SRC)]


@pytest.mark.parametrize("opener", ["run: |2", "run: >-", "run: |+", "run: >2-"])
def test_a_block_with_an_indicator_holds_its_lines(tmp_path, opener):
    text = H + f"      - {opener}\n          echo\n          uses: actions/checkout@v4\n"
    assert _kinds(tmp_path, WF, text) == []


def test_a_blank_line_does_not_end_a_block(tmp_path):
    text = H + "      - run: |\n          echo\n\n          uses: actions/checkout@v4\n      - uses: a/b@v1\n"
    assert _kinds(tmp_path, WF, text) == [(10, SRC)]


def test_a_block_holds_only_the_lines_indented_past_its_key(tmp_path):
    text = H + "      - run: |\n          echo\n        uses: actions/checkout@v4\n"
    assert _kinds(tmp_path, WF, text) == [(8, SRC)]


def test_findings_come_in_line_order(tmp_path):
    text = H + "      - uses: actions/checkout@v4\n      - run: curl https://example.com/a\n"
    report = _report(tmp_path, {WF: text})
    assert [(_get(f, "line"), _get(f, "kind")) for f in report.findings] == [(6, SRC), (7, NET)]


# --- GitLab -----------------------------------------------------------------------------------------------------------

@pytest.mark.parametrize("text, kinds", [
    (f"'include':\n  - remote: '{U}'\n", [(2, SRC)]),
    (f'"include": \'{U}\'\n', [(1, SRC)]),
    (f"include:\n  - remote:\n      {U}\n", [(3, SRC)]),
    (f"include:\n  remote:\n    '{U}'\n", [(3, SRC)]),
    ("include:\n  - project:\n      grp/proj\n    file: ci.yml\n", [(3, SRC)]),
    (f"include:\n  '{U}'\n", [(2, SRC)]),
    (f"include:\n  [{{project: g/p, file: x.yml}}, '{U}']\n", [(2, SRC), (2, SRC)]),
    (f"include:\n  - remote:\n      '{U}'  # shared\n", [(3, SRC)]),
    (f"variables:\n  A: b\ninclude:\n  - remote: '{U}'\n", [(4, SRC)]),
    ("include: # shared\n  - project: g/p\n    file: x.yml\n", [(2, SRC)]),
], ids=["quoted-key", "double-quoted-key", "remote-next-line", "mapping-remote-next-line", "project-next-line",
        "include-next-line", "flow-list-next-line", "next-line-with-a-comment", "after-variables", "comment-on-the-key"])
def test_a_gitlab_include_is_read_in_these_forms(tmp_path, text, kinds):
    assert _kinds(tmp_path, GL, text) == kinds


@pytest.mark.parametrize("text, kinds", [
    (f"job:\n  variables:\n    include: '{U}'\n  script: [make]\n", [(3, URL)]),
    (f"variables:\n  include: '{U}'\n", [(2, URL)]),
    (f"variables:\n  include:\n    value: '{U}'\n    description: where\n", [(3, URL)]),
    (f"child:\n  variables:\n    include: '{U}'\n  trigger:\n    include:\n      - project: g/p\n        file: x.yml\n",
     [(3, URL), (6, SRC)]),
    (".defs: &inc\n  project: g/p\n  file: x.yml\ninclude:\n  - *inc\n", []),
    ("include:\n  - local:\n      ci/build.yml\n", []),
    ("include:\n  - remote:\n      rules: x\n", []),
    ("include:\n  - remote:\n  - project: g/p\n    file: x.yml\n", [(3, SRC)]),
    (f"include:\n  - remote:\n    {U}\n", [(3, URL)]),
    (f"'variables':\n  include: '{U}'\n", [(2, URL)]),
], ids=["job-variable", "top-level-variable", "variable-with-value", "variable-beside-a-trigger", "alias",
        "local-next-line", "a-key-is-not-a-value", "empty-remote", "not-indented-past-the-key", "quoted-variables-key"])
def test_what_is_not_a_gitlab_include_beside_them(tmp_path, text, kinds):
    assert _kinds(tmp_path, GL, text) == kinds


def test_a_gitlab_flow_list_of_two_entries_gives_two_rows(tmp_path):
    text = f"include: [{{project: g/p, file: x.yml}}, {{remote: '{U}'}}]\n"
    assert sorted(_details(tmp_path, GL, text)) == [
        (1, "include: project g/p, file x.yml"), (1, f"include: remote {U}")]


def test_a_project_without_a_ref_shows_no_ref(tmp_path):
    found = [d for _, _, k, d in _found(tmp_path, {GL: "include:\n  - project: g/p\n    file: x.yml\n"}) if k == SRC]
    assert len(found) == 1 and found[0].startswith("include: project g/p, file x.yml: ")


def test_an_azure_template_include_is_a_branch_filter(tmp_path):
    files = {"azure-pipelines.yml": "extends:\n  template: tmpl.yml\n",
             "tmpl.yml": "trigger:\n  branches:\n    include:\n      - https://x.example.com/a\n"}
    assert [(f, k) for f, _, k, _ in _found(tmp_path, files)] == [("tmpl.yml", URL)]


# --- Jenkins ----------------------------------------------------------------------------------------------------------

RETRIEVER = "retriever: modernSCM([$class: 'GitSCMSource', remote: 'https://git.example.com/lib.git'])"


@pytest.mark.parametrize("text, shown", [
    (f"library(changelog: false, identifier: 'corp@1', {RETRIEVER})\n", [(1, "library corp@1")]),
    ("library changelog: false, identifier: 'corp@1'\n", [(1, "library corp@1")]),
    ("library(changelog: 'x', identifier: \"corp@2\")\n", [(1, "library corp@2")]),
    ("library(\n  identifier: 'corp@1',\n  retriever: legacySCM(scm))\n", [(1, "library corp@1")]),
    ("library(\n  'corp@1')\n", [(1, "library corp@1")]),
    ("library(\n  changelog: false,\n  identifier: 'corp@3')\n", [(1, "library corp@3")]),
    ("library(\n\n  identifier: 'corp@4')\n", [(1, "library corp@4")]),
    ("library(\n  changelog: 'a)', identifier: 'corp@5')\n", [(1, "library corp@5")]),
    ("@Library([\n  'a@1',\n  'b'\n]) _\nnode { sh 'make' }\n", [(1, "@Library a@1, b")]),
    ("@Library(\n  'corp'\n) _\n", [(1, "@Library corp")]),
    ("@Library([\n  'a',\n  'b',\n@Library('c') _\n", [(1, "@Library a, b"), (4, "@Library c")]),
    ("def a = 'x' \\\nlibrary 'corp@1'\nnode { sh 'make' }\n", [(2, "library corp@1")]),
    ("@Library([\n  'a',\n  'b']); def x = 'y'\n", [(1, "@Library a, b")]),
    ("@Library(lib('a')) _\nnode { sh 'make' }\n", [(1, "@Library (lib)")]),
    ("library(\n\n\n\n\n\n  identifier: 'corp@1')\n", [(1, "library corp@1")]),
], ids=["named-argument-first", "no-parentheses", "quoted-named-argument", "arguments-on-the-next-lines",
        "name-on-the-next-line", "named-argument-on-the-next-line", "blank-line-first", "a-parenthesis-in-a-value",
        "annotation-over-lines", "annotation-name-next-line", "names-stop-at-the-next-annotation",
        "after-a-continued-line", "a-quote-after-the-close", "a-call-inside-the-annotation", "blank-lines-first"])
def test_a_jenkins_library_is_read_in_these_forms(tmp_path, text, shown):
    found = [(line, d.split(":", 1)[0]) for _, line, k, d in _found(tmp_path, {J: text}) if k == SRC]
    assert found == shown


@pytest.mark.parametrize("text, kinds", [
    (f"library({RETRIEVER}, identifier: 'corp@1')\n", [(1, URL)]),
    ("library(\n)\nnode { sh 'make' }\n", []),
    ("echo \"library(\"\necho 'corp@1'\n", []),
    ("// library(\n  identifier: 'corp@1'\n", []),
    ("this.library(\n  'corp@1')\n", []),
    ("/* @Library([\n  'a@1'\n]) */\nnode { sh 'make' }\n", []),
    ("library(\nsh 'curl https://example.com/a'\n", [(2, NET)]),
    ("library(\n  a: 1,\n  b: 2,\n  c: 3,\n  d: 4,\n  e: 5,\n  identifier: 'corp@1')\n", []),
    ('echo """\nlibrary(\n  \'corp@1\')\n"""\n', []),
], ids=["retriever-first", "no-arguments", "in-a-string", "in-a-comment", "a-method-of-an-object",
        "annotation-in-a-comment", "a-step-after-an-open-library", "past-the-first-five-lines",
        "inside-a-string-over-lines"])
def test_what_is_not_a_jenkins_library_beside_them(tmp_path, text, kinds):
    assert _kinds(tmp_path, J, text) == kinds


# --- Dockerfile: `RUN --network=none` -----------------------------------------------------------------------------------

@pytest.mark.parametrize("text, kinds", [
    ("FROM alpine:3.19\nRUN --network=none <<EOF\ncurl https://example.com/a\nRUN curl https://example.com/b\n",
     [(1, SRC), (4, NET)]),
    ("FROM alpine:3.19\nRUN --network=none <<EOF\ncurl https://example.com/a\nrun curl https://example.com/b\n",
     [(1, SRC), (4, NET)]),
    ("FROM alpine:3.19\nRUN --network=none <<EOF\necho hi\nADD https://example.com/x.tgz /x\n", [(1, SRC), (4, NET)]),
    ("FROM alpine:3.19\nRUN --network=none <<EOF\ncurl https://example.com/a\n  RUN curl https://example.com/b\n",
     [(1, SRC), (4, NET)]),
    ("FROM alpine:3.19\nRUN --network=none <<EOF\ncurl https://example.com/a\nwget https://example.com/c\n", [(1, SRC)]),
    ("FROM alpine:3.19\nRUN --network=none <<EOF\ncurl https://example.com/a\nEOF\nRUN curl https://example.com/b\n",
     [(1, SRC), (5, NET)]),
    ("FROM alpine:3.19\nRUN --network=none <<EOF\nrun curl https://example.com/a\nEOF\n", [(1, SRC)]),
    ("FROM alpine:3.19\nRUN <<EOF\ncurl https://example.com/a\nRUN curl https://example.com/b\n",
     [(1, SRC), (3, NET), (4, NET)]),
    ("FROM alpine:3.19\nRUN --network=none <<EOF\nruntime curl https://example.com/a\n", [(1, SRC)]),
], ids=["a-later-run", "a-later-run-in-lower-case", "a-later-add", "an-indented-later-run", "no-later-instruction",
        "a-terminated-body", "an-instruction-word-inside-a-terminated-body", "with-the-network",
        "a-longer-word-is-no-instruction"])
def test_a_body_with_no_terminator_holds_no_later_instruction(tmp_path, text, kinds):
    assert _kinds(tmp_path, D, text) == kinds


PY_BODY = {
    "network-call": "import urllib.request\nurllib.request.urlopen('https://example.com')",
    "network-import": "import requests",
    "network-target": "import pandas as pd\npd.read_csv('s3://bucket/x.csv', text='x')",
    "network-dependency": "from requests.adapters import HTTPAdapter",
    "git-remote": "import subprocess\nsubprocess.run(['git', 'fetch', 'origin'])",
    "subprocess-net-binary": "import subprocess\nsubprocess.run(['curl', 'https://example.com'])",
}
LINE_BODY = {
    "external-url": "git remote add origin https://example.com/r.git",
    "script-network-word": "echo use wget later",
    "unresolved-call": "$INSTALLER install requests",
}


@pytest.mark.parametrize("kind", sorted(PY_BODY))
def test_a_python_body_run_with_no_network_reaches_none(tmp_path, kind):
    body = f"RUN python3 - <<EOF\n{PY_BODY[kind]}\nEOF\n"
    assert kind in {k for _, k in _kinds(tmp_path / "a", D, "FROM python:3.12\n" + body)}
    assert _kinds(tmp_path / "b", D, "FROM python:3.12\n" + body.replace("RUN ", "RUN --network=none ")) == [(1, SRC)]


@pytest.mark.parametrize("kind", sorted(LINE_BODY))
def test_a_run_line_with_no_network_reaches_none(tmp_path, kind):
    assert _kinds(tmp_path / "a", D, f"FROM alpine:3.19\nRUN {LINE_BODY[kind]}\n") == [(1, SRC), (2, kind)]
    assert _kinds(tmp_path / "b", D, f"FROM alpine:3.19\nRUN --network=none {LINE_BODY[kind]}\n") == [(1, SRC)]


# --- the curl rule's local-file pattern ---------------------------------------------------------------------------------

def test_the_local_file_pattern_of_the_curl_rule_is_as_written():
    tree = ast.parse(Path(nea.__file__).read_text(encoding="utf-8"))
    found = [n.value for n in ast.walk(tree) if isinstance(n, ast.Constant) and isinstance(n.value, str)
             and n.value.endswith("file://(?:localhost|[A-Za-z][:|]|\\.|\\$\\{?(?:HOME|PWD|TMPDIR|USERPROFILE)\\}?)?/")]
    assert found == [r"""['"]?file://(?:localhost|[A-Za-z][:|]|\.|\$\{?(?:HOME|PWD|TMPDIR|USERPROFILE)\}?)?/"""]
    assert re.compile(found[0]).pattern == r"""['"]?file://(?:localhost|[A-Za-z][:|]|\.|\$\{?(?:HOME|PWD|TMPDIR|USERPROFILE)\}?)?/"""

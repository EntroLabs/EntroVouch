"""What a CI service fetches from elsewhere and runs is a declared source, as an image it pulls is: a GitHub Actions
step's or job's `uses: owner/repo@ref`, a GitLab `include:` of another project, a component, a template or an address,
and a Jenkins shared library. A reference to the repository's own files is not one. A Dockerfile `RUN --network=none`
runs with no network, so its commands are not reported as reaching it. Every reading is pinned with the neighbour
that must stay as it is."""
import time

import pytest

from entrovouch.no_egress_auditor import audit
from _speed import SLOW

U = "https://evil.example.com/x"
SRC = "declared-remote-source"
NET = "script-network-command"
URL = "external-url"
WF = ".github/workflows/ci.yml"
GL = ".gitlab-ci.yml"
J = "Jenkinsfile"
D = "Dockerfile"


def _found(tmp_path, files):
    for name, text in files.items():
        p = tmp_path / name
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(text.encode("utf-8"))
    get = lambda f, k: f[k] if isinstance(f, dict) else getattr(f, k)   # noqa: E731
    return sorted((get(f, "file"), get(f, "line"), get(f, "kind"), get(f, "detail"))
                  for f in audit(tmp_path).findings)


def _kinds(tmp_path, name, text):
    return [(line, kind) for _, line, kind, _ in _found(tmp_path, {name: text})]


def steps(*lines):
    return "on: push\njobs:\n  b:\n    runs-on: ubuntu-latest\n    steps:\n" + "".join(f"      {x}\n" for x in lines)


def job(*body):
    return "build:\n  script:\n    - make\n" + "".join(f"{x}\n" for x in body)


# --- GitHub Actions --------------------------------------------------------------------------------------------------

@pytest.mark.parametrize("name, text, kinds", [
    (WF, steps("- uses: actions/checkout@v4"), [(6, SRC)]),
    (WF, steps("- uses: 'some-org/some-action@v1'"), [(6, SRC)]),
    (WF, steps('- uses: "o/r@b4ffde65f46336ab88eb53be808477a3936bae11" # v4.1.1'), [(6, SRC)]),
    (WF, steps("- uses: o/r/sub/dir@v2"), [(6, SRC)]),
    (WF, steps("- name: get", "  uses: actions/checkout@v4", "  with:", "    fetch-depth: 0"), [(7, SRC)]),
    (".github/workflows/x.yaml", steps("- uses: actions/setup-python@v5"), [(6, SRC)]),
    (WF, "on: push\njobs:\n  call:\n    uses: org/repo/.github/workflows/x.yml@main\n    secrets: inherit\n",
     [(4, SRC)]),
    ("action.yml", "runs:\n  using: composite\n  steps:\n    - uses: actions/cache@v4\n", [(4, SRC)]),
    ("sub/action.yaml", "runs:\n  using: composite\n  steps:\n    - uses: actions/cache@v4\n", [(4, SRC)]),
    (WF, steps("- uses: docker://alpine:3.19"), [(6, SRC)]),
    (WF, steps("- uses: a/b@v1", "  with:", "    x: 1", "- uses: c/d@v2", "  env:", "    Y: 2", "- uses: e/f@v3"),
     [(6, SRC), (9, SRC), (12, SRC)]),
], ids=["step", "single-quoted", "sha-and-comment", "action-in-a-folder", "after-the-name", "yaml-extension",
        "reusable-workflow", "composite-action", "composite-action-in-a-folder", "docker-image-unchanged",
        "steps-after-inputs"])
def test_an_action_or_workflow_from_another_repository_is_a_declared_source(tmp_path, name, text, kinds):
    assert _kinds(tmp_path, name, text) == kinds


def test_the_reference_is_reported_as_written(tmp_path):
    found = _found(tmp_path, {WF: steps("- uses: actions/checkout@v4") +
                              "  call:\n    uses: org/repo/.github/workflows/x.yml@main\n"})
    assert [d for *_, d in found] == [
        "uses: actions/checkout@v4: the action is fetched from its repository and run when the job runs",
        "uses: org/repo/.github/workflows/x.yml@main: a reusable workflow, fetched from its repository and run when the "
        "workflow runs"]


@pytest.mark.parametrize("name, text, kinds", [
    (WF, steps("- uses: ./local/action"), []),
    (WF, steps("- uses: ./tools/x@v1"), []),
    (WF, steps("- uses: ../x/y@v1"), []),
    (WF, steps("- uses: ./"), []),
    (WF, "on: push\njobs:\n  call:\n    uses: ./.github/workflows/x.yml\n", []),
    (WF, steps("- run: |", "    echo 'uses: a/b@v1'", "    uses: a/b@v1"), []),
    (WF, steps("- uses: ./x", "  with:", "    uses: a/b@v1"), []),
    (WF, steps("# - uses: a/b@v1", "- run: make"), []),
    (WF, steps("- name: 'uses: a/b@v1'"), []),
    (WF, "on: push\njobs:\n  b:\n    strategy:\n      matrix:\n        include:\n          - uses: a/b@v1\n", []),
    (WF, steps("- uses: actions/checkout"), []),
    ("config/settings.yml", "uses: a/b@v1\n", []),
    (".gitlab-ci.yml", job("uses: a/b@v1"), []),
], ids=["local-action", "local-action-named-with-an-at", "a-path-above", "the-repository-itself", "local-reusable-workflow", "text-of-a-block", "an-actions-input",
        "a-comment", "a-step-name", "a-matrix-entry", "no-ref", "not-a-workflow", "not-a-github-file"])
def test_what_is_not_an_action_from_another_repository(tmp_path, name, text, kinds):
    assert _kinds(tmp_path, name, text) == kinds


# --- GitLab ----------------------------------------------------------------------------------------------------------

@pytest.mark.parametrize("text, kinds", [
    ("include:\n  - project: 'grp/proj'\n    ref: main\n    file: '/t.yml'\n" + job(), [(2, SRC)]),
    ("include:\n  - project: grp/proj\n    file:\n      - /a.yml\n      - /b.yml\n" + job(), [(2, SRC)]),
    ("include:\n  - project: grp/proj\n    file: ['/a.yml', '/b.yml']\n" + job(), [(2, SRC)]),
    ("include:\n  project: grp/proj\n  file: /a.yml\n" + job(), [(2, SRC)]),
    ("include:\n- project: grp/proj\n  file: /a.yml\n" + job(), [(2, SRC)]),
    ("include:\n  - {project: 'grp/proj', file: '/a.yml', ref: v1}\n" + job(), [(2, SRC)]),
    ("include:\n  - component: $CI_SERVER_FQDN/org/comp/secret@1.0\n    inputs:\n      stage: test\n" + job(),
     [(2, SRC)]),
    ("include:\n  - template: Auto-DevOps.gitlab-ci.yml\n" + job(), [(2, SRC)]),
    (f"include:\n  - remote: '{U}.yml'\n    integrity: 'sha256-abc'\n" + job(), [(2, SRC)]),
    (f"include: '{U}.yml'\n" + job(), [(1, SRC)]),
    (f"include:\n  - '{U}.yml'\n  - 'ci/local.yml'\n" + job(), [(2, SRC)]),
    (f"include: ['{U}.yml', 'ci/local.yml']\n" + job(), [(1, SRC)]),
    ("include:\n  - local: ci/a.yml\n  - project: g/p\n    file: x.yml\n    rules:\n      - if: $X\n"
     "  - template: Jobs/SAST.gitlab-ci.yml\n" + job(), [(3, SRC), (7, SRC)]),
    ("child:\n  trigger:\n    include:\n      - project: g/p\n        file: child.yml\n", [(4, SRC)]),
    ("include:\n  - local: a.yml\nchild:\n  trigger:\n    include:\n      - project: g/p\n", [(6, SRC)]),
    ("include:\n  - project: g/p\n    file: a.yml\n  - project: h/q\n    file: b.yml\n" + job(), [(2, SRC), (4, SRC)]),
], ids=["project-ref-file", "project-files-in-a-list", "project-files-in-a-flow-list", "one-mapping",
        "list-at-the-key-margin", "flow-map", "component", "template", "remote", "short-form-address",
        "address-in-a-list", "address-in-a-flow-list", "beside-a-local-include", "child-pipeline",
        "a-second-include-later", "two-projects"])
def test_a_gitlab_include_from_outside_the_repository_is_a_declared_source(tmp_path, text, kinds):
    assert _kinds(tmp_path, GL, text) == kinds


def test_a_gitlab_include_is_reported_as_written_and_an_address_once(tmp_path):
    found = _found(tmp_path, {GL: f"include:\n  - remote: '{U}.yml'\n  - project: 'grp/proj'\n    ref: main\n"
                                  "    file:\n      - /a.yml\n      - /b.yml\n" + job()})
    assert [(n, k, d) for _, n, k, d in found] == [
        (2, SRC, f"include: remote {U}.yml: the configuration is fetched from that address when the pipeline is "
                 "created"),
        (3, SRC, "include: project grp/proj, ref main, file /a.yml, /b.yml: the pipeline's configuration is fetched "
                 "from that project when the pipeline is created")]


def test_a_file_a_gitlab_pipeline_includes_by_path_is_read_for_includes_too(tmp_path):
    found = _found(tmp_path, {GL: "include:\n  - local: ci/build.yml\n" + job(),
                              "ci/build.yml": "include:\n  - project: g/p\n    file: x.yml\n"})
    assert [(f, n, k) for f, n, k, _ in found] == [("ci/build.yml", 2, SRC)]


@pytest.mark.parametrize("name, text, kinds", [
    (GL, "include:\n  - local: ci/a.yml\n" + job(), []),
    (GL, "include: 'ci/a.yml'\n" + job(), []),
    (GL, "include:\n  - '/ci/a.yml'\n  - local: '/b.yml'\n" + job(), []),
    (GL, "child:\n  trigger:\n    include:\n      - artifact: gen.yml\n        job: g\n", []),
    (GL, "build:\n  script: |\n    cat > x.yml <<EOF\n    include:\n      - project: g/p\n    EOF\n", []),
    (GL, f"build:\n  script:\n    - echo '{U}'\n", [(3, URL)]),
    (WF, "on: push\njobs:\n  b:\n    strategy:\n      matrix:\n        include:\n          - project: g/p\n", []),
    ("azure-pipelines.yml", "trigger:\n  branches:\n    include:\n      - project: main\n", []),
], ids=["local", "local-short-form", "paths-in-a-list", "artifact-of-this-pipeline", "text-of-a-script",
        "an-address-elsewhere-unchanged", "a-github-matrix", "an-azure-filter"])
def test_what_is_not_a_gitlab_include_from_outside(tmp_path, name, text, kinds):
    assert _kinds(tmp_path, name, text) == kinds


# --- Jenkins ---------------------------------------------------------------------------------------------------------

def pipeline(head):
    return head + "\npipeline {\n  agent any\n  stages {\n    stage('a') { steps { sh 'make' } }\n  }\n}\n"


@pytest.mark.parametrize("text, kinds", [
    (pipeline("@Library('corp-lib') _"), [(1, SRC)]),
    (pipeline("@Library('corp-lib@1.0') _"), [(1, SRC)]),
    (pipeline("@Library(['a', 'b@main']) _"), [(1, SRC)]),
    (pipeline("@Library(value='a@1', changelog=false) _"), [(1, SRC)]),
    (pipeline("@Library('a') import com.corp.Tool"), [(1, SRC)]),
    ("library 'corp-lib@1.0'\nnode { sh 'make' }\n", [(1, SRC)]),
    ("library('corp-lib')\nnode { sh 'make' }\n", [(1, SRC)]),
    ('library "corp-lib"\nnode { sh \'make\' }\n', [(1, SRC)]),
    ("def lib = library('x@v1').com.corp\nnode { sh 'make' }\n", [(1, SRC)]),
    ("library identifier: 'custom-lib@master', retriever: modernSCM(\n"
     f"  [$class: 'GitSCMSource', remote: '{U}.git'])\nnode {{ sh 'make' }}\n", [(1, SRC), (2, URL)]),
    ("node {\n  library(identifier: 'x@y', retriever: legacySCM(scm))\n  sh 'make'\n}\n", [(2, SRC)]),
], ids=["annotation", "annotation-with-ref", "annotation-list", "annotation-named-value", "annotation-on-an-import",
        "step", "step-in-brackets", "step-double-quoted", "step-as-a-value", "identifier-and-retriever",
        "identifier-in-brackets"])
def test_a_jenkins_shared_library_is_a_declared_source(tmp_path, text, kinds):
    assert _kinds(tmp_path, J, text) == kinds


def test_a_jenkins_library_is_reported_as_written(tmp_path):
    found = _found(tmp_path, {J: pipeline("@Library(['a', 'b@main']) _") + "library 'c@1'\n"})
    assert [d for *_, d in found] == [
        "@Library a, b@main: a Jenkins shared library, fetched from the source Jenkins is configured to retrieve it "
        "from and run when the pipeline is compiled",
        "library c@1: a Jenkins shared library, fetched from the source the step or Jenkins names and loaded when the "
        "step runs"]


@pytest.mark.parametrize("text, kinds", [
    (pipeline("// @Library('corp-lib') _"), []),
    (pipeline("/* @Library('corp-lib') _ */"), []),
    ("node {\n  echo \"@Library('corp-lib') _\"\n}\n", []),
    ("node {\n  echo 'library \"corp-lib\"'\n}\n", []),
    ("node {\n  sh 'echo library x'\n}\n", []),
    ("def library = 'x'\nnode { sh 'make' }\n", []),
    ("node {\n  tools.library 'x'\n}\n", []),
    ("node {\n  def cfg = libraryResource 'cfg.json'\n}\n", []),
], ids=["line-comment", "block-comment", "in-a-string", "step-in-a-string", "in-a-step", "a-variable", "a-method",
        "a-library-resource"])
def test_what_is_not_a_jenkins_shared_library(tmp_path, text, kinds):
    assert _kinds(tmp_path, J, text) == kinds


# --- Dockerfile `RUN --network=none` ---------------------------------------------------------------------------------

@pytest.mark.parametrize("text, kinds", [
    (f"FROM scratch\nRUN --network=none curl -sf {U}\n", []),
    (f"FROM scratch\nrun --network=none wget {U}\n", []),
    (f"FROM scratch\nONBUILD RUN --network=none curl -sf {U}\n", []),
    (f"FROM scratch\nRUN --network=none \\\n  curl -sf {U}\n", []),
    (f"FROM scratch\nRUN --network=none <<EOF\ncurl -sf {U}\ngit pull\nEOF\n", []),
    ("FROM scratch\nRUN --network=none --mount=type=cache,target=/c pip install requests\n", []),
    (f"FROM scratch\nRUN --network=host --network=none curl -sf {U}\n", []),
], ids=["curl", "lower-case", "onbuild", "continued", "here-document", "with-a-cache-mount", "last-flag-wins"])
def test_a_run_with_no_network_is_not_reported_as_reaching_it(tmp_path, text, kinds):
    assert _kinds(tmp_path, D, text) == kinds


@pytest.mark.parametrize("text, kinds", [
    (f"FROM scratch\nRUN --network=host curl -sf {U}\n", [(2, NET)]),
    (f"FROM scratch\nRUN --network=default curl -sf {U}\n", [(2, NET)]),
    (f"FROM scratch\nRUN --mount=type=cache,target=/c curl -sf {U}\n", [(2, NET)]),
    (f"FROM scratch\nRUN --network=none --network=host curl -sf {U}\n", [(2, NET)]),
    (f"FROM scratch\nRUN --network=none true\nRUN curl -sf {U}\n", [(3, NET)]),
    (f"FROM scratch\nRUN echo --network=none && curl -sf {U}\n", [(2, NET)]),
    (f"FROM scratch\nRUN --network=none cat > /x.sh <<EOF\ncurl -sf {U}\nEOF\nRUN sh /x.sh\n", [(3, NET)]),
    ("FROM scratch\nRUN --network=none --mount=type=bind,from=nginx:latest,target=/m true\n", [(2, SRC)]),
    ("FROM python:3.12\nRUN --network=none true\n", [(1, SRC)]),
], ids=["host", "default", "cache-mount-only", "last-flag-wins", "the-next-run", "not-a-flag", "a-script-written-for-later",
        "an-image-mounted", "the-base-image"])
def test_other_runs_still_reach_the_network(tmp_path, text, kinds):
    assert _kinds(tmp_path, D, text) == kinds


@pytest.mark.parametrize("name, text, kinds", [
    ("run.sh", f"RUN --network=none curl -sf {U}\n", [(1, NET)]),
    ("Makefile", f"b:\n\tRUN --network=none curl -sf {U}\n", [(2, NET)]),
], ids=["a-script", "a-makefile"])
def test_the_flag_is_read_only_in_a_dockerfile(tmp_path, name, text, kinds):
    assert _kinds(tmp_path, name, text) == kinds


# --- timing ----------------------------------------------------------------------------------------------------------

@pytest.mark.parametrize("name, text, count", [
    (WF, steps(*["- uses: actions/checkout@v4"] * 30_000), 30_000),
    (WF, steps("- run: |", *["    uses: a/b@v1"] * 50_000), 0),
    (WF, "on: push\njobs:\n" + "".join(f"  j{n}:\n    uses: o/r/.github/workflows/x.yml@v1\n" for n in range(20_000)),
     20_000),
    (GL, "include:\n" + "  - project: g/p\n    file:\n" + "      - /a.yml\n" * 60_000 + job(), 1),
    (GL, "include:\n" + "  - project: g/p\n    file: x.yml\n" * 30_000 + job(), 30_000),
    (GL, f"include: [{', '.join([repr(U)] * 32_000)}]\n" + job(), 1),
    (GL, "include:\n" + "  - local: a.yml\n" * 60_000 + job(), 0),
    (J, "@Library(['" + "a', '" * 200_000 + "b']) _\nnode { sh 'make' }\n", 1),
    (J, "library 'a@1'\n" * 70_000 + "node { sh 'make' }\n", 70_000),
    (J, "node {\n  echo '" + "library 'x' " * 80_000 + "'\n}\n", None),
    (D, "FROM scratch\n" + f"RUN --network=none curl -sf {U}\n" * 25_000, 0),
    (D, "FROM scratch\nRUN --network=none" + " --mount=type=cache,target=/c" * 33_000 + " true\n", 0),
    (WF, "on: push\njobs:\n" + "".join(" " * k + f"k{k}:\n" for k in range(2, 1000)) + (" " * 1000 + "- uses: a/b@v1\n")
     * 450, 450),
    (WF, "on: push\njobs:\n  b:\n    steps:\n      - with:\n" + "          uses: a/b@v1\n" * 45_000, 0),
    (GL, "include:\n" * 120_000 + job(), 0),
    (GL, "include: " + "[" * 1_000_000 + "\n" + job(), 0),
    (GL, "include:\n  - project: g/p\n" + "".join("    " + "  " * (k % 400) + f"k{k}:\n" for k in range(2_000)) * 2
     + "    file: x.yml\n" + job(), 1),
    (J, "node {\n  " + "@Library(" * 100_000 + "\n}\n", 1),
    (J, "node {\n  " + "library '" * 100_000 + "\n}\n", None),
    (D, "FROM scratch\nRUN --network=none <<EOF\n" + f"curl -sf {U}\n" * 30_000 + "EOF\n", 0),
], ids=["many-steps", "a-long-block", "many-reusable-workflows", "a-long-file-list", "many-projects",
        "a-long-flow-list", "many-local-includes", "a-long-library-list", "many-library-steps",
        "library-words-in-a-string", "many-runs-without-network", "many-flags", "deep-keys-above-steps",
        "many-inputs-named-uses", "many-empty-includes", "an-open-flow-list", "deep-keys-in-an-entry",
        "many-annotations-on-a-line", "many-open-library-steps", "a-long-body-without-network"])
def test_the_new_readings_are_linear(tmp_path, name, text, count):
    assert len(text) > 900_000
    t0 = time.process_time()
    found = [x for x in _found(tmp_path, {name: text}) if x[2] == SRC]
    assert time.process_time() - t0 < 15 * SLOW, "about 1 MB takes under 15 s"
    if count is not None:
        assert len(found) == count

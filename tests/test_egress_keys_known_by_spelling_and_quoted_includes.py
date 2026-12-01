"""A key that hands its value on is known by its spelling wherever it stands: outside the top of a GitLab file, a job,
step, executor, pipeline or service named like one is read as such a key, and the `uses:`, images and services
under it are not reported; docs/WHAT_IS_READ.md states it. A GitLab pipeline's included files are read when a
`.gitlab-ci.yml` includes them under `include:` and `local:` keys written without quotes; WHAT_IS_READ states that
too. Each stated limit is pinned with the neighbour that is reported, and a double-quoted key holding an escaped
backslash on the line after `image:` is no image, beside the image that is one."""
from pathlib import Path

import pytest

from entrovouch.no_egress_auditor import audit

SRC = "declared-remote-source"
WF = ".github/workflows/ci.yml"
CIRCLE = ".circleci/config.yml"
GL = ".gitlab-ci.yml"
DOC = Path(__file__).resolve().parent.parent / "docs" / "WHAT_IS_READ.md"


def _sources(tmp_path, files):
    """(file, line, detail up to the sentence that says when) of each declared-remote-source finding."""
    for name, text in files.items():
        p = tmp_path / name
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(text.encode("utf-8"))
    out = []
    for f in audit(tmp_path).findings:
        get = (lambda k: f[k]) if isinstance(f, dict) else (lambda k: getattr(f, k))
        if get("kind") == SRC:
            out.append((get("file"), get("line"), get("detail").split(": the ", 1)[0]))
    return sorted(out)


def _gha(job, body):
    return {WF: f"on: push\njobs:\n  {job}:\n    runs-on: ubuntu-latest\n" + body}


USES = "    steps:\n      - uses: actions/checkout@v4\n"
CONTAINER = "    container: node:20\n    steps:\n      - run: echo hi\n"
SERVICES = "    services:\n      db:\n        image: postgres:16\n    steps:\n      - run: echo hi\n"
J = "build:\n  services:\n    - postgres:16\n  script: [echo]\n"

# (label, files with the name spelled like a key that hands its value on, the same files with an ordinary name,
# what the ordinary name gives)
SPELLED = [
    ("github job matrix: uses", _gha("matrix", USES), _gha("build", USES),
     [(WF, 6, "uses: actions/checkout@v4")]),
    ("github job env: container", _gha("env", CONTAINER), _gha("build", CONTAINER), [(WF, 5, "image: node:20")]),
    ("github job secrets: services", _gha("secrets", SERVICES), _gha("build", SERVICES),
     [(WF, 7, "image: postgres:16")]),
    ("github service container named secrets",
     _gha("b", "    services:\n      secrets:\n        image: vault:1.13\n    steps:\n      - run: echo\n"),
     _gha("b", "    services:\n      vault:\n        image: vault:1.13\n    steps:\n      - run: echo\n"),
     [(WF, 7, "image: vault:1.13")]),
    ("circleci job matrix: docker image",
     {CIRCLE: "version: 2.1\njobs:\n  matrix:\n    docker:\n      - image: cimg/base:2024.01\n    steps: [checkout]\n"},
     {CIRCLE: "version: 2.1\njobs:\n  build:\n    docker:\n      - image: cimg/base:2024.01\n    steps: [checkout]\n"},
     [(CIRCLE, 5, "image: cimg/base:2024.01")]),
    ("woodpecker step env: image", {".woodpecker.yml": "steps:\n  env:\n    image: alpine:3.19\n    commands: [true]\n"},
     {".woodpecker.yml": "steps:\n  build:\n    image: alpine:3.19\n    commands: [true]\n"},
     [(".woodpecker.yml", 3, "image: alpine:3.19")]),
]


@pytest.mark.parametrize("label,spelled,ordinary,want", SPELLED, ids=[r[0] for r in SPELLED])
def test_a_name_spelled_like_a_key_that_hands_its_value_on_is_read_as_that_key(tmp_path, label, spelled, ordinary,
                                                                              want):
    assert _sources(tmp_path / "ordinary", ordinary) == want
    assert _sources(tmp_path / "spelled", spelled) == []


# (label, the including file, its text, what the included job gives)
INCLUDES = [
    ("include and local written without quotes", GL, "include:\n  - local: ci/jobs.yml\n",
     [("ci/jobs.yml", 3, "image: postgres:16")]),
    ("included by a .gitlab-ci.yaml", ".gitlab-ci.yaml", "include: ci/jobs.yml\n",
     [("ci/jobs.yml", 3, "image: postgres:16")]),
    ("a quoted include key", GL, "'include': ci/jobs.yml\n", []),
    ("a quoted local key", GL, "include:\n  - 'local': ci/jobs.yml\n", []),
    ("included by a file named otherwise", "x.gitlab-ci.yml", "include: ci/jobs.yml\n", []),
]


@pytest.mark.parametrize("label,name,root,want", INCLUDES, ids=[r[0] for r in INCLUDES])
def test_a_file_is_read_as_included_only_as_what_is_read_states(tmp_path, label, name, root, want):
    assert _sources(tmp_path, {name: root, "ci/jobs.yml": J}) == want


def test_what_is_read_states_both_limits():
    text = " ".join(DOC.read_text(encoding="utf-8").split())
    assert ("Such a key is known by its spelling wherever it stands: a job, step, executor, pipeline or service named "
            "like one (`jobs: matrix:` in a GitHub Actions or CircleCI file, a service container named `secrets:`) is "
            "read as such a key, so the `uses:`, `image:`, `container:` and services entries under it are not "
            "reported; only at the top of a GitLab file is such a key, other than `variables:` and `include:`, read "
            "as a job.") in text
    assert ("GitLab (with the files a `.gitlab-ci.yml` or `.gitlab-ci.yaml` includes by path, and the files those "
            "include, the `include:` and `local:` keys written without quotes)") in text


# the line after `image:`: a double-quoted key whose text ends in an escaped backslash, and the image beside it
NEXT_LINE = [
    ("a double-quoted key ending in an escaped backslash", '    "a\\\\": v\n', []),
    ("a double-quoted key that is only an escaped backslash", '    "\\\\": v\n', []),
    ("a double-quoted image", '    "alpine:3.19"\n', [(GL, 3, "image: alpine:3.19")]),
]


@pytest.mark.parametrize("label,line,want", NEXT_LINE, ids=[r[0] for r in NEXT_LINE])
def test_a_quoted_key_with_an_escaped_backslash_after_image_is_no_image(tmp_path, label, line, want):
    assert _sources(tmp_path, {GL: "job:\n  image:\n" + line + "  script: [echo]\n"}) == want

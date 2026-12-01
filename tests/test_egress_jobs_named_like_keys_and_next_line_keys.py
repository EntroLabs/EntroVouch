"""A GitLab job may be named like a key that hands its value on (`env:`, `matrix:`, `secrets:`): its services entries
and the `name:` below its `image:` are its own images, while under `variables:` they stay values. On the line after
`image:` a mapping key is no image however its name is written (`a[0]: v`, `a#b: v`, `? key`), and an image written
there with a comment, a tag or a flow mapping is still read. Every row has the neighbour that must stay as it is, and
the forms stated as not read are pinned as not read."""
from pathlib import Path

import pytest

from entrovouch.no_egress_auditor import audit

SRC = "declared-remote-source"
GL = ".gitlab-ci.yml"
WF = ".github/workflows/x.yml"
S = "  script: [echo]\n"
JOB_NAMES = ["env", "matrix", "secrets", "with", "inputs", "outputs", "args", "parameters", "strategy", "exclude",
             "vars"]


def _images(tmp_path, name, text):
    """(line, what is pulled) for each image the file pulls: the detail up to the sentence that says when."""
    p = tmp_path / name
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_bytes(text.encode("utf-8"))
    out = []
    for f in audit(tmp_path).findings:
        get = (lambda k: f[k]) if isinstance(f, dict) else (lambda k: getattr(f, k))
        if get("kind") == SRC and get("detail").startswith("image: "):
            out.append((get("line"), get("detail").split(": the ", 1)[0]))
    return sorted(out)


JOBS = []
for job in JOB_NAMES:
    JOBS += [
        (f"job {job}: services entry", GL, f"{job}:\n  services:\n    - postgres:16\n" + S, [(3, "image: postgres:16")]),
        (f"job {job}: services name", GL, f"{job}:\n  services:\n    - name: postgres:16\n" + S,
         [(3, "image: postgres:16")]),
    ]
    JOBS.append((f"job {job}: image on the next line", GL, f"{job}:\n  image:\n    alpine:3.19\n" + S,
                 [(3, "image: alpine:3.19")]))
    if job != "with":       # the audit reads a top-level `with: image:` as an action's input (stated)
        JOBS += [
            (f"job {job}: name below image", GL, f"{job}:\n  image:\n    name: alpine:3.19\n" + S,
             [(3, "image: alpine:3.19")]),
            (f"job {job}: its image", GL, f"{job}:\n  image: alpine:3.19\n" + S, [(2, "image: alpine:3.19")]),
            (f"job {job}: its image as a flow mapping", GL, f"{job}:\n  image: {{name: alpine:3.19}}\n" + S,
             [(2, "image: alpine:3.19")]),
        ]
JOBS += [
    # the neighbours: under the GitLab keywords `variables:` and `include:`, and one level down, values handed on
    ("variables: services entry", GL, "variables:\n  services:\n    - postgres:16\nbuild:\n" + S, []),
    ("variables: name below image", GL, "variables:\n  image:\n    name: alpine:3.19\nbuild:\n" + S, []),
    ("include: services entry", GL, "include:\n  services:\n    - postgres:16\nbuild:\n" + S, []),
    ("spec inputs: services entry", GL, "spec:\n  inputs:\n    services:\n      - postgres:16\n---\nbuild:\n" + S, []),
    ("a step's with: name below image", WF, "on: push\njobs:\n  t:\n    runs-on: ubuntu-latest\n    steps:\n"
     "      - uses: docker/x@v1\n        with:\n          image:\n            name: alpine:3.19\n", []),
    # a workflow's own env (a variable named image) stays a value, on its line and on the next
    ("workflow env image", WF, "on: push\nenv:\n  image: alpine:3.19\njobs:\n  t:\n    runs-on: ubuntu-latest\n"
     "    steps:\n      - run: echo\n", []),
    ("workflow env image on the next line", WF, "on: push\nenv:\n  image:\n    alpine:3.19\njobs:\n  t:\n"
     "    runs-on: ubuntu-latest\n    steps:\n      - run: echo\n", []),
]


@pytest.mark.parametrize("label,name,text,want", JOBS, ids=[r[0] for r in JOBS])
def test_a_job_named_like_a_key_that_hands_its_value_on_pulls_its_entries(tmp_path, label, name, text, want):
    assert _images(tmp_path, name, text) == want


NEXT_LINE_KEYS = [
    ("a key with brackets", GL, "build:\n  image:\n    a[0]: v\n" + S, []),
    ("a key with braces", GL, "build:\n  image:\n    x{y}: v\n" + S, []),
    ("a key holding a hash", GL, "build:\n  image:\n    a#b: v\n" + S, []),
    ("an explicit key", GL, "build:\n  image:\n    ? x\n    : y\n" + S, []),
    ("a quoted part then text", GL, "build:\n  image:\n    'a' b: v\n" + S, []),
    # the neighbours: an image on the next line, with a comment holding a colon, a tag, a flow mapping, a variable
    ("an image with a comment holding a colon", GL, "build:\n  image:\n    alpine:3.19  # see: docs\n" + S,
     [(3, "image: alpine:3.19")]),
    ("an image with a hash inside", GL, "build:\n  image:\n    alpine:3.19#x\n" + S, [(3, "image: alpine:3.19#x")]),
    ("a tagged flow mapping", GL, "build:\n  image:\n    !!map {name: alpine:3.19}\n" + S, [(3, "image: alpine:3.19")]),
    ("a variable and a tag", GL, "build:\n  image:\n    ${CI_REGISTRY_IMAGE}:latest\n" + S,
     [(3, "image: ${CI_REGISTRY_IMAGE}:latest")]),
    ("a quoted image with a comment holding a colon", GL, "build:\n  image:\n    'alpine:3.19'  # a: b\n" + S,
     [(3, "image: alpine:3.19")]),
]


@pytest.mark.parametrize("label,name,text,want", NEXT_LINE_KEYS, ids=[r[0] for r in NEXT_LINE_KEYS])
def test_a_mapping_key_on_the_line_after_image_is_no_image_however_it_is_written(tmp_path, label, name, text, want):
    assert _images(tmp_path, name, text) == want


MATRIX = "    strategy:\n      matrix:\n        include:\n          - container: node\n"
GHA = "on: push\njobs:\n  t:\n    runs-on: ubuntu-latest\n"
LIMITS = [
    # stated in WHAT_IS_READ: the image of a GitLab job named `with:`, read as an action's input
    ("a job named with, its image", GL, "with:\n  image: alpine:3.19\n" + S),
    ("a job named with, the name below its image", GL, "with:\n  image:\n    name: alpine:3.19\n" + S),
    ("a job named with, its services as a flow list", GL, "with:\n  services: [postgres:16]\n" + S),
    ("a job named with, a named service", GL, "with:\n  services:\n    db: {image: postgres:16}\n" + S),
    # stated: a job's container naming a word a `- container:` item elsewhere names
    ("a matrix entry naming the job's container", WF, GHA + MATRIX + "    container: node\n    steps:\n"
     "      - run: echo\n"),
    ("a matrix entry naming the job's container on the next line", WF, GHA + MATRIX + "    container:\n      node\n"
     "    steps:\n      - run: echo\n"),
]


@pytest.mark.xfail(strict=True, reason="stated in docs/WHAT_IS_READ.md as not reported")
@pytest.mark.parametrize("label,name,text", LIMITS, ids=[r[0] for r in LIMITS])
def test_the_forms_stated_as_not_read_are_not_reported(tmp_path, label, name, text):
    assert _images(tmp_path, name, text)


KNOWN_FALSE = [
    # docs/ACCURACY.md, known false findings: an `image:` line inside another key's block scalar
    ("an image line in a description block", GL, "build:\n  description: |\n    image: alpine:3.19\n" + S),
    ("an image line in a script block", GL, "build:\n  script: |\n    echo start\n    image: alpine:3.19\n"),
]


@pytest.mark.xfail(strict=True, reason="a known false finding docs/ACCURACY.md names")
@pytest.mark.parametrize("label,name,text", KNOWN_FALSE, ids=[r[0] for r in KNOWN_FALSE])
def test_an_image_line_inside_a_block_scalar_is_no_image(tmp_path, label, name, text):
    assert _images(tmp_path, name, text) == []


WITH_READ = [
    # the neighbours of the stated `with:` limit: a services list item and an image alone on the next line are read
    ("a services list item", "with:\n  services:\n    - postgres:16\n" + S, [(3, "image: postgres:16")]),
    ("a services list item written with name", "with:\n  services:\n    - name: postgres:16\n" + S,
     [(3, "image: postgres:16")]),
    ("a services list item as a flow mapping", "with:\n  services:\n    - {name: postgres:16, alias: db}\n" + S,
     [(3, "image: postgres:16")]),
    ("an image alone on the next line", "with:\n  image:\n    alpine:3.19\n" + S, [(3, "image: alpine:3.19")]),
]


@pytest.mark.parametrize("label,text,want", WITH_READ, ids=[r[0] for r in WITH_READ])
def test_a_job_named_with_has_its_list_items_and_next_line_image_read(tmp_path, label, text, want):
    assert _images(tmp_path, GL, text) == want


def test_what_is_read_states_the_with_job_limit_as_the_tool_reads_it():
    text = " ".join((Path(__file__).resolve().parent.parent / "docs" / "WHAT_IS_READ.md").read_text(
        encoding="utf-8").split())
    assert ("a value written as `key: value` in a GitLab job named `with:` (its `image:` on its line, the `name:` "
            "below it, `services: [postgres:16]`), which is read as an action's input (its services list items and "
            "an image alone on the line after `image:` are read)") in text
    assert "its services entries and an image alone on the line after `image:` are read" not in text


def test_the_matrix_entry_neighbour_is_reported(tmp_path):
    # without the matrix entry the same job's container is an image
    assert _images(tmp_path, WF, GHA + "    container: node\n    steps:\n      - run: echo\n") == [(5, "image: node")]

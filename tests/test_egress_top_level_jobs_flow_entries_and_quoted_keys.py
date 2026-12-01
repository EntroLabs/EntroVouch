"""A top-level key named like one that hands its value on is a job only in a GitLab pipeline: there its services, in
every form, and the `name:` below its `image:` are its own images, while at the top of a workflow, an action, an Azure
template or a Woodpecker pipeline the same key hands its value on. On the line after `image:` a mapping key is no
image whatever it holds (`a [0]: v`, `"it's": v`, `&a k [0]: v`), and the image itself is still read. Every row has
the neighbour that must stay as it is."""
import pytest

from entrovouch.no_egress_auditor import audit

SRC = "declared-remote-source"
GL = ".gitlab-ci.yml"
WF = ".github/workflows/x.yml"
S = "  script: [echo]\n"
GHA_JOBS = "jobs:\n  t:\n    runs-on: ubuntu-latest\n    steps:\n      - run: echo\n"


def _images(tmp_path, files):
    """(file, line, what is pulled) for each image the tree pulls: the detail up to the sentence that says when."""
    for name, text in files.items():
        p = tmp_path / name
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(text.encode("utf-8"))
    out = []
    for f in audit(tmp_path).findings:
        get = (lambda k: f[k]) if isinstance(f, dict) else (lambda k: getattr(f, k))
        if get("kind") == SRC and get("detail").startswith("image: "):
            out.append((get("file"), get("line"), get("detail").split(": the ", 1)[0]))
    return sorted(out)


TOP_LEVEL = [
    # outside GitLab a top-level key that hands its value on holds values
    ("workflow env: name below image", {WF: "on: push\nenv:\n  image:\n    name: alpine:3.19\n" + GHA_JOBS}, []),
    ("workflow env: services entry", {WF: "on: push\nenv:\n  services:\n    - postgres:16\n" + GHA_JOBS}, []),
    ("workflow env: services flow list", {WF: "on: push\nenv:\n  services: [postgres:16]\n" + GHA_JOBS}, []),
    ("action inputs: name below image", {"action.yml": "name: a\ninputs:\n  image:\n    name: alpine:3.19\n"
                                                       "runs:\n  using: composite\n  steps:\n    - run: echo\n"
                                                       "      shell: bash\n"}, []),
    ("azure parameters: services entry", {"azure-pipelines.yml": "parameters:\n  services:\n  - postgres:16\njobs:\n"
                                                                 "- job: a\n  steps:\n  - script: echo\n"}, []),
    ("woodpecker matrix: services entries, the step's image read",
     {".woodpecker.yml": "matrix:\n  services:\n    - postgres:15\n    - postgres:16\nsteps:\n  build:\n"
                         "    image: golang:1.21\n    commands: [go test]\n"},
     [(".woodpecker.yml", 7, "image: golang:1.21")]),
    # the neighbours: in a GitLab pipeline, its included files and `.gitlab/ci/`, such a key is a job
    ("gitlab job env: name below image", {GL: "env:\n  image:\n    name: alpine:3.19\n" + S},
     [(GL, 3, "image: alpine:3.19")]),
    ("gitlab job env: services entry", {GL: "env:\n  services:\n    - postgres:16\n" + S},
     [(GL, 3, "image: postgres:16")]),
    ("gitlab job parameters: services entry", {GL: "parameters:\n  services:\n  - postgres:16\n" + S},
     [(GL, 3, "image: postgres:16")]),
    ("gitlab ci folder job matrix: services entry", {".gitlab/ci/jobs.yml": "matrix:\n  services:\n    - postgres:16\n" + S},
     [(".gitlab/ci/jobs.yml", 3, "image: postgres:16")]),
    ("gitlab included file job env: services entry",
     {GL: "include:\n  - local: ci/jobs.yml\n", "ci/jobs.yml": "env:\n  services:\n    - postgres:16\n" + S},
     [("ci/jobs.yml", 3, "image: postgres:16")]),
    # and its keywords `variables:` and `include:` hold values there too
    ("gitlab variables: services entry", {GL: "variables:\n  services:\n    - postgres:16\nbuild:\n" + S}, []),
    ("gitlab variables: services flow list", {GL: "variables:\n  services: [postgres:16]\nbuild:\n" + S}, []),
]


@pytest.mark.parametrize("label,files,want", TOP_LEVEL, ids=[r[0] for r in TOP_LEVEL])
def test_a_top_level_key_that_hands_its_value_on_is_a_job_only_in_gitlab(tmp_path, label, files, want):
    assert _images(tmp_path, files) == want


FLOW = [
    # a GitLab job named like such a key: its services written in flow forms are its own images
    ("flow list", "env:\n  services: [postgres:16, redis:7]\n" + S, [(GL, 2, "image: postgres:16, redis:7")]),
    ("flow mapping entry", "env:\n  services:\n    - {name: postgres:16, alias: db}\n" + S,
     [(GL, 3, "image: postgres:16")]),
    ("named flow mapping", "secrets:\n  services:\n    db: {image: postgres:16}\n" + S, [(GL, 3, "image: postgres:16")]),
    ("flow list after a tag", "matrix:\n  services: !!seq [postgres:16]\n" + S, [(GL, 2, "image: postgres:16")]),
    # the neighbours: the same forms under the job's own `variables:`, and under a step's `with:`, are values
    ("flow list under the job's variables", "env:\n  variables:\n    services: [postgres:16]\n" + S, []),
    ("flow mapping entry under the job's variables",
     "env:\n  variables:\n    services:\n      - {name: postgres:16}\n" + S, []),
    ("the job's own image on its line is its own", "env:\n  image: {name: alpine:3.19}\n" + S,
     [(GL, 2, "image: alpine:3.19")]),
]


@pytest.mark.parametrize("label,text,want", FLOW, ids=[r[0] for r in FLOW])
def test_a_job_named_like_a_key_that_hands_its_value_on_pulls_its_flow_services(tmp_path, label, text, want):
    assert _images(tmp_path, {GL: text}) == want


def test_a_step_with_input_named_services_stays_a_value(tmp_path):
    text = ("on: push\njobs:\n  t:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: a/b@v1\n        with:\n"
            "          services: [postgres:16]\n")
    assert [r for r in _images(tmp_path, {WF: text}) if r[2] != "image: a/b@v1"] == []


NEXT_LINE = [
    ("a key with a space before brackets", "a [0]: v", []),
    ("a key with a space before braces", "a {b}: v", []),
    ("a key of words then brackets", "my key [x]: v", []),
    ("a double-quoted key holding an apostrophe", "\"it's\": v", []),
    ("a single-quoted key holding double quotes", "'say \"hi\"': v", []),
    ("a double-quoted key with an escaped quote then a hash", "\"a\\\"#b\": v", []),
    ("a single-quoted key with a doubled quote then a hash", "'a''#b': v", []),
    ("an anchored key with brackets", "&a k [0]: v", []),
    ("a tagged and anchored key with braces", "!t &a k {b}: v", []),
    # the neighbours: the image itself on that line, in the forms the pattern must leave to it
    ("an image with a comment holding a colon", "alpine:3.19  # a [b]: c", [(GL, 3, "image: alpine:3.19")]),
    ("a quoted image with a comment holding a colon", "\"alpine:3.19\"  # a: b", [(GL, 3, "image: alpine:3.19")]),
    ("a quoted image holding a colon and a space", "'alpine: 3.19'", [(GL, 3, "image: alpine: 3.19")]),
    ("a flow mapping after a tag and an anchor", "!t &a {name: alpine:3.19}", [(GL, 3, "image: alpine:3.19")]),
    ("a flow mapping after an anchor and a tab", "&a\t{name: alpine:3.19}", [(GL, 3, "image: alpine:3.19")]),
    ("an image after an anchor", "&a alpine:3.19", [(GL, 3, "image: alpine:3.19")]),
]


@pytest.mark.parametrize("label,line,want", NEXT_LINE, ids=[r[0] for r in NEXT_LINE])
def test_a_mapping_key_on_the_line_after_image_is_no_image_whatever_it_holds(tmp_path, label, line, want):
    assert _images(tmp_path, {GL: "build:\n  image:\n    " + line + "\n" + S}) == want

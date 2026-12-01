"""The images a CI pipeline pulls in a few more written forms: a services entry naming a registry with a port or a
variable (`localhost:5000/pg:16`, `$CI_REGISTRY/pg:16`), a flow list of services with brackets in the comment after
it, an image after a block scalar's indicator (`image: >-`), a flow mapping naming a service and its image, and the
line after `image:` or `container:` when it holds a mapping key or an Azure container's name. Under a key that hands
its value on (`variables:`, `with:`, `inputs:`) nothing below is an image. Every row has the neighbour that must stay
as it is, and the forms stated as not read are pinned as not read."""
import pytest

from entrovouch.no_egress_auditor import audit

SRC = "declared-remote-source"
GL = ".gitlab-ci.yml"
WF = ".github/workflows/x.yml"
AZ = "azure-pipelines.yml"
CIRCLE = ".circleci/config.yml"
GHA = "on: push\njobs:\n  t:\n    runs-on: ubuntu-latest\n"
S = "  script: [echo]\n"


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


def _gl(body):
    return "build:\n" + body + S


REGISTRY = [
    ("entry with a registry port", GL, _gl("  services:\n    - registry.example.com:5050/g/pg:16\n"),
     [(3, "image: registry.example.com:5050/g/pg:16")]),
    ("entry with localhost and a port", GL, _gl("  services:\n    - localhost:5000/pg:16\n"),
     [(3, "image: localhost:5000/pg:16")]),
    ("entry with a port, quoted", GL, _gl("  services:\n    - \"localhost:5000/pg\"\n"), [(3, "image: localhost:5000/pg")]),
    ("entry with a port and a comment", GL, _gl("  services:\n    - localhost:5000/pg:16  # db\n"),
     [(3, "image: localhost:5000/pg:16")]),
    ("entry with a port, crlf", GL, "build:\r\n  services:\r\n    - localhost:5000/pg:16\r\n  script: [echo]\r\n",
     [(3, "image: localhost:5000/pg:16")]),
    ("flow list item with a registry port", GL, _gl("  services: ['localhost:5000/pg:16']\n"),
     [(2, "image: localhost:5000/pg:16")]),
    ("flow list items with a port, plain", GL, _gl("  services: [localhost:5000/pg:16, gitlab.example.com:5050/g/r:7]\n"),
     [(2, "image: localhost:5000/pg:16, gitlab.example.com:5050/g/r:7")]),
    ("entry with a variable", GL, _gl("  services:\n    - $CI_REGISTRY/g/pg:16\n    - ${REG}/redis\n"),
     [(3, "image: $CI_REGISTRY/g/pg:16"), (4, "image: ${REG}/redis")]),
    ("entry with a variable inside its path", GL, _gl("  services:\n    - registry.example.com/$GROUP/pg:16\n"),
     [(3, "image: registry.example.com/$GROUP/pg:16")]),
    ("flow list item with a variable", GL, _gl("  services: [$CI_REGISTRY/pg:16]\n"), [(2, "image: $CI_REGISTRY/pg:16")]),
    ("entry with a variable as its tag", GL, _gl("  services:\n    - postgres:$PG_VERSION\n    - redis:${REDIS}\n"),
     [(3, "image: postgres:$PG_VERSION"), (4, "image: redis:${REDIS}")]),
    ("flow list item with a variable as its tag", GL, _gl("  services: [postgres:$PG_VERSION]\n"),
     [(2, "image: postgres:$PG_VERSION")]),
    ("entry with a variable before a port", GL, _gl("  services:\n    - ${REG}:5000/pg:16\n"), [(3, "image: ${REG}:5000/pg:16")]),
    # neighbours: what is not an image stays unreported
    ("entry that is a variable alone", GL, _gl("  services:\n    - $SERVICE\n"), []),
    ("entry that is a braced variable alone", GL, _gl("  services:\n    - ${SERVICE}\n"), []),
    ("entry that is a bare name", GL, _gl("  services:\n    - postgres\n"), []),
    ("a value with two tags", GL, _gl("  services:\n    - pg:16:x\n"), []),
    ("a port with no path after it is a tag", GL, _gl("  services:\n    - localhost:5000\n"), [(3, "image: localhost:5000")]),
    ("a brace that is not a variable's", GL, _gl("  services:\n    - {a/b}\n"), []),
    ("flow list item, a brace that is not a variable's", GL, _gl("  services: [{a/b}]\n"), []),
    ("the same image after image: (control)", GL, _gl("  image: localhost:5000/pg:16\n"), [(2, "image: localhost:5000/pg:16")]),
]


@pytest.mark.parametrize("label,name,text,want", REGISTRY, ids=[c[0] for c in REGISTRY])
def test_a_services_entry_naming_a_registry_port_or_a_variable_is_an_image(tmp_path, label, name, text, want):
    assert _images(tmp_path, name, text) == want


COMMENTS = [
    ("flow list, a bracket in the comment", GL, _gl("  services: [postgres:16]  # see [docs]\n"),
     [(2, "image: postgres:16")]),
    ("flow list, a closing bracket in the comment", GL, _gl("  services: [postgres:16]  # x]\n"),
     [(2, "image: postgres:16")]),
    ("flow list, an opening bracket in the comment", GL, _gl("  services: [postgres:16, redis:7]  # [\n"),
     [(2, "image: postgres:16, redis:7")]),
    ("flow list, a quoted hash inside", GL, _gl("  services: ['a/b:1 #x', redis:7]\n"), [(2, "image: redis:7")]),
    ("flow map, a quoted hash", GL, _gl("  image: {name: alpine:3.19, entrypoint: [\" #\"]}\n"),
     [(2, "image: alpine:3.19")]),
    ("flow list, no comment (control)", GL, _gl("  services: [postgres:16]\n"), [(2, "image: postgres:16")]),
]


@pytest.mark.parametrize("label,name,text,want", COMMENTS, ids=[c[0] for c in COMMENTS])
def test_a_comment_after_a_flow_list_may_hold_brackets(tmp_path, label, name, text, want):
    assert _images(tmp_path, name, text) == want


HANDED_ON = [
    ("services entries under variables", GL, "variables:\n  services:\n    - postgres:16\nbuild:\n" + S, []),
    ("a named services entry under variables", GL, "variables:\n  services:\n    - name: postgres:16\nbuild:\n" + S, []),
    ("services entries under quoted variables", GL, "'variables':\n  services:\n    - postgres:16\nbuild:\n" + S, []),
    ("a name under an image under variables", GL, "variables:\n  image:\n    name: alpine:3.19\nbuild:\n" + S, []),
    ("a name under an image under quoted variables", GL, "'variables':\n  image:\n    name: alpine:3.19\nbuild:\n" + S,
     []),
    ("a name under a quoted image under variables", GL, "variables:\n  'image':\n    name: alpine:3.19\nbuild:\n" + S, []),
    ("a name under a quoted image under quoted variables", GL,
     "'variables':\n  'image':\n    name: alpine:3.19\nbuild:\n" + S, []),
    ("services entries under inputs", GL, "spec:\n  inputs:\n    services:\n      - postgres:16\n---\nbuild:\n" + S, []),
    ("services entries under an input", WF, GHA + "    steps:\n      - uses: a/b@v1\n        with:\n          services:\n"
     "            - postgres:16\n            - name: redis:7\n", []),
    ("a name under an image under an input", WF, GHA + "    steps:\n      - uses: a/b@v1\n        with:\n          image:\n"
     "            name: alpine:3.19\n", []),
    # neighbours: the job's own services and image, read as before
    ("job services", GL, _gl("  services:\n    - postgres:16\n    - name: redis:7\n"),
     [(3, "image: postgres:16"), (4, "image: redis:7")]),
    ("job image name below", GL, _gl("  image:\n    name: alpine:3.19\n"), [(3, "image: alpine:3.19")]),
    ("job services after variables", GL, "variables:\n  A: b\nbuild:\n  services:\n    - postgres:16\n" + S,
     [(5, "image: postgres:16")]),
]


@pytest.mark.parametrize("label,name,text,want", HANDED_ON, ids=[c[0] for c in HANDED_ON])
def test_under_a_key_that_hands_its_value_on_nothing_below_is_an_image(tmp_path, label, name, text, want):
    assert _images(tmp_path, name, text) == want


BLOCK = [
    ("folded, strip", GL, _gl("  image: >-\n    alpine:3.19\n"), [(3, "image: alpine:3.19")]),
    ("literal, strip", GL, _gl("  image: |-\n    alpine:3.19\n"), [(3, "image: alpine:3.19")]),
    ("literal", GL, _gl("  image: |\n    alpine:3.19\n"), [(3, "image: alpine:3.19")]),
    ("folded", GL, _gl("  image: >\n    alpine:3.19\n"), [(3, "image: alpine:3.19")]),
    ("folded, keep", GL, _gl("  image: >+\n    alpine:3.19\n"), [(3, "image: alpine:3.19")]),
    ("folded, indent", GL, _gl("  image: >2\n      alpine:3.19\n"), [(3, "image: alpine:3.19")]),
    ("folded, indent then strip", GL, _gl("  image: >2-\n      alpine:3.19\n"), [(3, "image: alpine:3.19")]),
    ("folded, comment", GL, _gl("  image: >  # c\n    alpine:3.19\n"), [(3, "image: alpine:3.19")]),
    ("folded, strip, comment", GL, _gl("  image: >- # folded\n    alpine:3.19\n"), [(3, "image: alpine:3.19")]),
    ("tag, folded", GL, _gl("  image: !!str >-\n    alpine:3.19\n"), [(3, "image: alpine:3.19")]),
    ("anchor, folded", GL, _gl("  image: &i >-\n    alpine:3.19\n"), [(3, "image: alpine:3.19")]),
    ("quoted key, folded", GL, _gl("  'image': >-\n    alpine:3.19\n"), [(3, "image: alpine:3.19")]),
    ("folded, crlf", GL, "build:\r\n  image: >-\r\n    alpine:3.19\r\n  script: [echo]\r\n", [(3, "image: alpine:3.19")]),
    ("container, folded", WF, GHA + "    container: >-\n      node:20\n    steps:\n      - run: echo\n",
     [(6, "image: node:20")]),
    ("circleci item, folded", CIRCLE, "version: 2.1\njobs:\n  b:\n    docker:\n      - image: >-\n          cimg/base:2023.01\n"
     "    steps: [checkout]\n", [(6, "image: cimg/base:2023.01")]),
    # neighbours
    ("an indicator with text after it", GL, _gl("  image: >-x\n"), [(2, "image: >-x")]),
    ("an indentation digit 0 is no indicator", GL, _gl("  image: >0\n"), [(2, "image: >0")]),
    ("a block scalar under variables", GL, "variables:\n  image: >-\n    alpine:3.19\nbuild:\n" + S, []),
    ("a block scalar then a key, not a value", GL, _gl("  image: >-\n  services:\n    - postgres:16\n"),
     [(4, "image: postgres:16")]),
    ("a block scalar of another key (control)", GL, _gl("  description: >-\n    alpine:3.19\n"), []),
]


@pytest.mark.parametrize("label,name,text,want", BLOCK, ids=[c[0] for c in BLOCK])
def test_after_a_block_scalars_indicator_the_image_is_read_on_the_next_line(tmp_path, label, name, text, want):
    assert _images(tmp_path, name, text) == want


NEXT_LINE = [
    ("a mapping key with a space", GL, _gl("  image:\n    my image: alpine\n"), []),
    ("a mapping key with a slash", GL, _gl("  image:\n    docker/x: alpine\n"), []),
    ("a merge key spaced", GL, _gl("  image:\n    << : *defaults\n"), []),
    ("a quoted key with a space", GL, _gl("  image:\n    'my image': alpine\n"), []),
    ("an image with a tag (control)", GL, _gl("  image:\n    alpine:3.19\n"), [(3, "image: alpine:3.19")]),
    ("an image with a port (control)", GL, _gl("  image:\n    localhost:5000/alpine:3.19\n"),
     [(3, "image: localhost:5000/alpine:3.19")]),
    ("a tagged flow map (control)", GL, _gl("  image:\n    !!map {name: alpine:3.19}\n"), [(3, "image: alpine:3.19")]),
    ("an image and a comment holding a colon (control)", GL, _gl("  image:\n    alpine:3.19  # see: x\n"),
     [(3, "image: alpine:3.19")]),
    ("an azure job's container reference", AZ, "resources:\n  containers:\n  - container: py\n    image: python:3.12\n"
     "jobs:\n- job: a\n  container:\n    py\n  steps:\n  - script: echo\n", [(4, "image: python:3.12")]),
    ("an azure container resource named on the next line", AZ, "resources:\n  containers:\n  - container:\n      py\n"
     "    image: python:3.12\njobs:\n- job: a\n  container: py\n  steps:\n  - script: echo\n", [(5, "image: python:3.12")]),
    ("the resource name after a blank and a comment line", AZ, "resources:\n  containers:\n  - container:\n\n"
     "      # the name\n      py\n    image: python:3.12\njobs:\n- job: a\n  container: py\n  steps:\n  - script: echo\n",
     [(7, "image: python:3.12")]),
    ("the resource name with a comment after it", AZ, "resources:\n  containers:\n  - container:\n      py  # python\n"
     "    image: python:3.12\njobs:\n- job: a\n  container: py\n  steps:\n  - script: echo\n", [(5, "image: python:3.12")]),
    ("a value at the dash's column is no resource name", AZ, "resources:\n  containers:\n  - container:\n  py\njobs:\n"
     "- job: a\n  container:\n    py\n  steps:\n  - script: echo\n", [(8, "image: py")]),
    ("an azure job image on the next line (control)", AZ, "jobs:\n- job: a\n  container:\n    ubuntu:22.04\n  steps:\n"
     "  - script: echo\n", [(4, "image: ubuntu:22.04")]),
    ("a container with no value then a key is no resource name (control)", AZ, "resources:\n  containers:\n"
     "  - container:\n  - container: py\n    image: python:3.12\njobs:\n- job: a\n  container:\n    node:20\n  steps:\n"
     "  - script: echo\n", [(5, "image: python:3.12"), (9, "image: node:20")]),
]


@pytest.mark.parametrize("label,name,text,want", NEXT_LINE, ids=[c[0] for c in NEXT_LINE])
def test_the_line_after_the_key_is_an_image_only_when_it_is_no_key_and_no_container_name(tmp_path, label, name, text,
                                                                                         want):
    assert _images(tmp_path, name, text) == want


FLOW_MAP = [
    ("a service's name and image", ".drone.yml",
     "kind: pipeline\nservices: [{name: database, image: mysql:8}]\nsteps:\n- name: t\n  image: alpine:3.19\n",
     [(2, "image: mysql:8"), (5, "image: alpine:3.19")]),
    ("the image first, then the name", GL, _gl("  services: [{image: mysql:8, name: database}]\n"), [(2, "image: mysql:8")]),
    ("an entry's name and image", GL, _gl("  services:\n    - {name: database, image: mysql:8}\n"), [(3, "image: mysql:8")]),
    ("a quoted image key", GL, _gl("  services: [{name: db, 'image': mysql:8}]\n"), [(2, "image: mysql:8")]),
    ("a name alone (control)", GL, _gl("  image: {name: alpine:3.19, entrypoint: ['']}\n"), [(2, "image: alpine:3.19")]),
    ("a mapping that repeats name: names its first", GL, _gl("  image: {name: alpine:3.19, name: busybox:1}\n"),
     [(2, "image: alpine:3.19")]),
]


@pytest.mark.parametrize("label,name,text,want", FLOW_MAP, ids=[c[0] for c in FLOW_MAP])
def test_a_flow_mapping_naming_a_service_and_its_image_names_the_image(tmp_path, label, name, text, want):
    assert _images(tmp_path, name, text) == want


LIMITS = [
    ("image key inside a flow list", CIRCLE,
     "version: 2.1\njobs:\n  b:\n    docker: [{image: cimg/base:2023.01}]\n    steps: [checkout]\n"),
    ("image key inside a list entry's flow map", CIRCLE,
     "version: 2.1\njobs:\n  b:\n    docker:\n      - {image: cimg/base:2023.01}\n    steps: [checkout]\n"),
    ("gitlab job written as a flow map", GL, "build: {image: alpine:3.19, script: [echo]}\n"),
    ("github job written as a flow map", WF, "on: push\njobs:\n  t: {runs-on: ubuntu-latest, container: node:20, "
     "steps: [{run: echo}]}\n"),
    ("services written as a flow map", WF, GHA + "    services: {db: {image: postgres:16}}\n    steps:\n      - run: echo\n"),
]


@pytest.mark.xfail(strict=True, reason="stated in WHAT_IS_READ as not reported")
@pytest.mark.parametrize("label,name,text", LIMITS, ids=[c[0] for c in LIMITS])
def test_an_image_key_inside_a_flow_mapping_that_is_not_its_own_value_is_not_reported(tmp_path, label, name, text):
    assert _images(tmp_path, name, text)

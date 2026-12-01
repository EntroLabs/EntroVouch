"""What pip makes of a conda file's pip list and of a requirements file beyond one item at a time, and the plain form's
reading of keys outside the two lists. Each test asserts both halves: the shape read wrongly is now named (or the file
not fully read), and its ordinary neighbour is read as before."""
from __future__ import annotations

import time

import pytest

from entrovouch import manifests


def _read(text: str):
    return manifests._read_environment_yml(text, "environment.yml")


def _shown(remotes, needle: str) -> list[int]:
    return [r.line for r in remotes if needle in r.detail]


def test_a_pip_item_that_ends_in_a_backslash_is_joined_to_the_next_by_pip():
    # conda writes the pip list one item to a line, and pip joins `-\` and `r pins.txt` into `-r pins.txt`
    _, _, errors, includes = _read("dependencies:\n  - pip:\n    - -\\\n    - r pins.txt\n")
    assert errors and errors[0].line == 3
    _, _, errors, includes = _read("dependencies:\n  - pip:\n    - -r pins.txt\n")
    assert errors == [] and includes == [(3, "pins.txt")]


def test_an_address_pip_joins_from_two_items_is_named():
    text = "dependencies:\n  - pip:\n    - pkg @ https:\\\n    - //evil.example/p.whl\n"
    _, remotes, errors, _ = _read(text)
    assert errors and _shown(remotes, "https://evil.example/p.whl") == [3]
    _, remotes, errors, _ = _read("dependencies:\n  - pip:\n    - --index-url https://pypi.org\\\n    - .evil.example/s\n")
    assert errors and _shown(remotes, "https://pypi.org.evil.example/s")


def test_a_pip_flow_item_that_ends_in_a_backslash_is_not_fully_read():
    _, _, errors, _ = _read("dependencies:\n  - pip: [-\\, r pins.txt]\n")
    assert errors
    _, _, errors, _ = _read("dependencies:\n  - pip: [requests, httpx]\n")
    assert errors == []


@pytest.mark.parametrize("share", ["\\\\evil.example\\share\\pkg.whl", "//evil.example/share/pkg.whl"])
def test_a_network_share_is_a_source_in_every_package_list(share):
    host = "evil.example"
    for text in (f"dependencies:\n  - pip:\n    - {share}\n", f"dependencies:\n  - pip:\n    - pkg @ {share}\n",
                 f"dependencies:\n  - {share}\n", f"channels:\n  - {share}\n"):
        _, remotes, _, _ = _read(text)
        assert any(host in r.detail for r in remotes), text
    rows = manifests._requirement_remotes(share)
    assert rows and rows[0][0] == "url-requirement" and host in rows[0][1]
    assert manifests._requirement_remotes(f"pkg @ {share}")


@pytest.mark.parametrize("line", ["./pkg.whl", "C:\\\\wheels\\\\pkg.whl", "pkg @ file:///opt/pkg.whl",
                                  "requests>=2.31", "pkg @ https://files.example/p.whl"])
def test_a_local_path_or_an_ordinary_line_is_not_a_share(line):
    assert not any("network share" in d for _, d in manifests._requirement_remotes(line))


def test_a_location_the_environment_names_is_reported():
    for line in ("pkg @ ${PKG_URL}", "git+${REPO}#egg=x", "-e ${REPO}"):
        rows = manifests._requirement_remotes(line)
        assert rows, line
    # the neighbours: a version from the environment names no place, and `file:///${ROOT}` is this machine
    assert manifests._requirement_remotes("numpy==${NUMPY_VERSION}") == []
    assert manifests._requirement_remotes("pkg @ file:///${PROJECT_ROOT}/pkg") == []


def test_many_long_same_host_addresses_on_one_line_are_swept_in_time_in_proportion():
    host = "https://files.example/"

    def text(n):
        return "channels: [!!str x, " + ", ".join(host + f"{i:06d}" + "x" * 150 for i in range(n)) + "]\n"

    t0 = time.perf_counter()
    _, remotes, errors, _ = _read(text(6000))
    first = time.perf_counter() - t0
    t0 = time.perf_counter()
    _read(text(12000))
    second = time.perf_counter() - t0
    assert errors and len(remotes) >= 6000
    assert second < 4 * first + 1.0


@pytest.mark.parametrize("text", [
    'variables:\n  PATH: "C:\\\\tools\\\\bin"\ndependencies:\n  - numpy\n',
    'prefix: "C:\\\\Users\\\\me\\\\envs\\\\x"\ndependencies:\n  - numpy\n',
    "variables: {A: 1, B: two}\ndependencies:\n  - numpy\n",
    "variables:\n  A:\n    B: 1\n    C: [x, y]\ndependencies:\n  - numpy\n",
    "%YAML 1.1\n---\nname: x\ndependencies:\n  - numpy\n",
    "description: >\n  An environment for the\n  notebooks.\ndependencies:\n  - numpy\n",
    "2024env: x\ndependencies:\n  - numpy\n",
    "name: \xa0proj\ndependencies:\n  - numpy\n",
    "'name': x\ndependencies:\n  - numpy\n",
])
def test_ordinary_shapes_under_other_keys_are_fully_read(text):
    deps, remotes, errors, _ = _read(text)
    assert errors == [] and remotes == [] and [d.name for d in deps] == ["numpy"]


@pytest.mark.parametrize("head", ["a: |\n  b: [\n", "variables: {A: [1\n", "name: 'proj\n", "a: >\n  - \"x\n",
                                  "notes:\n  - [a,\n"])
def test_text_under_another_key_that_leaves_a_list_or_a_quote_open_is_not_fully_read(head):
    _, _, errors, _ = _read(head + "dependencies:\n  - pip:\n    - -r r.txt\n")
    assert errors, head


def test_a_long_host_is_shown_whole_in_a_finding():
    url = "https://files.pythonhosted.org." + "a" * 60 + "." + "b" * 30 + ".evil.example/c"
    _, remotes, errors, _ = _read(f"channels:\n  - {url}\n  - {{a: b}}\n")
    assert errors and any("evil.example" in r.detail for r in remotes)
    assert len([r for r in remotes if "pythonhosted" in r.detail]) == 1


def test_a_block_scalar_line_that_starts_with_a_hash_is_swept():
    # in a block scalar a line that starts with `#` is text: `- |` then `# https://...` is a channel to YAML
    _, remotes, errors, _ = _read("channels:\n  - |\n    # https://evil.example/c\n")
    assert errors and _shown(remotes, "https://evil.example/c") == [3]
    # the neighbour: with no quote and no block scalar a comment line stays out of the sweep
    _, remotes, errors, _ = _read("# https://comment.example/x\nchannels: [&a x, https://evil.example/c]\n")
    assert errors and not _shown(remotes, "comment.example")

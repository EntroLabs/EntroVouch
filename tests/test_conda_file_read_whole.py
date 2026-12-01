"""A conda environment file is fully read only when every line of it is in the plain form, and a file that is not
fully read has every address in it shown in some finding's text.

Each test asserts both halves: the shape that was read wrongly is now reported as not fully read (or its address is
named), and the plain neighbour is still read fully, with the same dependencies and includes."""
from __future__ import annotations

import time

from entrovouch import manifests


def _read(text: str):
    return manifests._read_environment_yml(text, "environment.yml")


def _shown(remotes, address: str) -> list[int]:
    return [r.line for r in remotes if address in r.detail]


ORDINARY = (
    "name: proj  # the project\n"
    "channels:\n"
    "  - conda-forge\n"
    "  - defaults\n"
    "dependencies:\n"
    "  - python=3.11\n"
    "  - numpy>=1.26  # pinned\n"
    "  - pip\n"
    "  - pip:\n"
    "    - requests[security]>=2.31 ; python_version >= '3.9'\n"
    "    - -r requirements-dev.txt\n"
    "variables:\n"
    "  PYTHONHASHSEED: 0\n"
    "  LANG: \"C.UTF-8\"\n"
    "prefix: /opt/conda/envs/proj\n"
)


def test_an_ordinary_file_with_other_keys_is_still_fully_read():
    deps, remotes, errors, includes = _read(ORDINARY)
    assert errors == [] and remotes == []
    assert [d.name for d in deps] == ["python", "numpy", "pip", "requests"]
    assert includes == [(11, "requirements-dev.txt")]


def test_a_block_scalar_under_another_key_makes_the_file_not_fully_read():
    # YAML reads `b: [` as the text of `a`; the line reader opened a flow list there and lost the dependencies
    text = "a: |\n  b: [\ndependencies:\n  - pip:\n    - -r r.txt\n"
    _, _, errors, _ = _read(text)
    # (a block scalar under another key is read; its line that leaves a flow list open is not)
    assert errors and errors[0].line == 2 and "NOT fully read" in errors[0].detail
    deps, _, errors, includes = _read("a: b\ndependencies:\n  - pip:\n    - -r r.txt\n")
    assert errors == [] and includes == [(4, "r.txt")]


def test_a_natural_description_that_leaves_a_bracket_open_is_not_fully_read():
    text = ("name: proj\ndescription: |\n  usage: [see README]\n  extras: [see docs\ndependencies:\n  - python=3.11\n"
            "  - numpy\n  - pip\n  - pip:\n    - -r pins.txt\n")
    _, _, errors, _ = _read(text)
    assert errors
    deps, _, errors, includes = _read(text.replace("description: |\n  usage: [see README]\n  extras: [see docs\n", ""))
    assert errors == [] and [d.name for d in deps] == ["python", "numpy", "pip"] and includes == [(7, "pins.txt")]


def test_a_quoted_or_plain_text_left_open_under_another_key_is_not_fully_read():
    for head in ("name: 'proj\n  tags: [a'\n", 'name: "proj\n  tags: [a"\n', "variables:\n  NOTE: |\n    flags: [--x\n"):
        _, _, errors, _ = _read(head + "dependencies:\n  - numpy\n")
        assert errors, head
    _, _, errors, _ = _read("name: 'proj'\nvariables:\n  NOTE: x\ndependencies:\n  - numpy\n")
    assert errors == []


def test_a_plain_item_with_a_colon_then_a_bracket_is_not_fully_read():
    # `a:[b` is one plain text to YAML, and the line reader opened a list at it
    text = "dependencies:\n  - pip:\n    - a:[b\n    - -r pins.txt\n  - numpy\n"
    _, _, errors, _ = _read(text)
    assert errors and errors[0].line == 3
    _, _, errors, includes = _read(text.replace("a:[b", "a"))
    assert errors == [] and includes == [(4, "pins.txt")]


def test_a_hash_inside_a_quoted_flow_item_on_the_pip_key_hides_no_address():
    # the ` #` inside `'x #'` is text, so the Mercurial source after it is in no comment
    text = "dependencies:\n  - pip: ['x #', pkg @ hg+static-http://evil.example/r]\n"
    _, remotes, errors, _ = _read(text)
    # (named on its line: once by the net, as a source the reader did not place; since the Mercurial scheme with a
    # `-` in it is read as pip reads it, by the reader's own finding)
    assert _shown(remotes, "hg+static-http://evil.example/r") == [2]
    _, remotes, errors, _ = _read("dependencies:\n  - pip: ['x', requests]  # https://docs.example/x\n")
    assert errors == [] and remotes == []


def test_a_stray_double_quote_earlier_does_not_hide_an_address_spelled_by_escapes():
    # pairing quotes along the file put `"https:\x2f/...` outside any text; every line's escapes are read now
    tail = 'channels:\n  - !!str "https:\\x2f/evil.example/c"\n'
    for head in ('# 3.5" floppy\n', "name: '12\" disk'\n", ""):
        _, remotes, errors, _ = _read(head + tail)
        assert errors and _shown(remotes, "https://evil.example/c"), head


def test_an_address_split_by_an_escaped_line_break_after_a_stray_quote_is_named():
    text = '# 3.5" floppy\nchannels:\n  - &x "https:\\\n      //evil.example/c"\n'
    _, remotes, errors, _ = _read(text)
    assert errors and _shown(remotes, "https://evil.example/c") == [3]


def test_a_comma_then_a_hash_in_a_plain_value_on_the_key_line_is_text():
    # in a block, `a,#https://...` is one plain text to YAML: no comment, so the address is in the value
    _, remotes, errors, _ = _read("channels: a,#https://evil.example/c\n")
    assert errors and _shown(remotes, "https://evil.example/c") == [1]
    _, remotes, errors, _ = _read("channels: conda-forge  # https://docs.example/x\n")
    assert errors == [] and remotes == []


def test_an_address_after_an_item_joined_wrongly_is_shown_in_some_finding():
    # the reader joined lines 4 to 7 into one item whose finding shows only line 4's address; line 7's channel is
    # named on its own row because no finding's text shows it
    text = ("dependencies:\n  - pip:\n    - a\n      - \"-i https://good.example/" + "s" * 110 + "\n"
            "  - numpy # c\nchannels:\n  - https://evil.example/c\n")
    _, remotes, errors, _ = _read(text)
    assert errors and _shown(remotes, "https://evil.example/c") == [7]
    assert _shown(remotes, "https://good.example/")


def test_a_short_finding_that_ends_with_the_start_of_another_address_does_not_hide_it():
    # a finding naming `https://evil.example/c` was read as showing `https://evil.example/c::numpy`, cut short; it was
    # not cut, so the longer address is named on its own row
    text = "dependencies: [https://evil.example/c,  # c\n  a: 'b' ,\n  https://evil.example/c::numpy]\n"
    _, remotes, errors, _ = _read(text)
    assert errors and _shown(remotes, "https://evil.example/c::numpy")
    long = "https://good.example/" + "s" * 130
    _, remotes, errors, _ = _read("channels:\n  - " + long + "\n  - {a: b}\n")
    assert errors and len([r for r in remotes if "good.example" in r.detail]) == 1


def test_a_key_line_that_starts_with_a_colon_is_not_fully_read():
    # `_top_key` gives no key for `:x:`, and the line is left unread: an over-flag, which checks more
    _, _, errors, _ = _read("channels:\n  - conda-forge\n:x:\n  - https://evil.example/c\n")
    assert errors and errors[0].line == 3


def test_an_address_is_named_once_when_its_escapes_spell_it_two_ways():
    text = 'name: "x\nchannels:\n  - "https://evil.example/\\x63"\n'
    _, remotes, errors, _ = _read(text)
    assert errors
    assert len([r for r in remotes if "evil.example" in r.detail]) == 1


def test_a_long_run_of_escaped_line_breaks_is_swept_in_time_in_proportion_to_its_length():
    lines = ['name: "x\\'] + ["https://e.example/a\\"] * 40_000 + ['"', "channels:", "  - conda-forge"]
    text = "\n".join(lines) + "\n"
    t0 = time.perf_counter()
    _, _, errors, _ = _read(text)
    first = time.perf_counter() - t0
    t0 = time.perf_counter()
    _read("\n".join(lines[:1] + lines[1:-3] * 2 + lines[-3:]) + "\n")
    second = time.perf_counter() - t0
    assert errors
    assert second < 4 * first + 1.0

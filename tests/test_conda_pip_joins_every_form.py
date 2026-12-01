"""pip's joins in every form a conda file can hand pip a line ending in a backslash: a flow list over lines, a flow
list on the line after `pip:`, `{pip: [...]}`, a quoted `"pip":` key, a line break YAML puts inside an item; and a key
inside another key's value found however it is spelled. Each test asserts both halves."""
from __future__ import annotations

import time

import pytest

from entrovouch import manifests
from _speed import SLOW


def _read(text: str):
    return manifests._read_environment_yml(text, "environment.yml")


def _named(remotes, needle="evil.example") -> bool:
    return any(needle in r.detail for r in remotes)


@pytest.mark.parametrize("text", [
    "dependencies:\n  - pip: [pkg @ https:/\\,\n      /evil.example/p.whl]\n",          # a flow list over lines
    "dependencies:\n  - pip:\n      [pkg @ https:/\\, /evil.example/p.whl]\n",          # on the line after `pip:`
    "dependencies:\n  - {pip: [pkg @ https:/\\, /evil.example/p.whl]}\n",               # a mapping item
    "dependencies: [python, {pip: [pkg @ https:/\\, /evil.example/p.whl]}]\n",          # inside the list's own flow
    'dependencies:\n  - "pip": [pkg @ https:/\\, /evil.example/p.whl]\n',               # a quoted key
])
def test_pip_joins_inside_every_flow_form(text):
    _, remotes, errors, _ = _read(text)
    assert errors and _named(remotes), text


def test_an_include_pip_joins_inside_a_flow_list_over_lines_is_followed(tmp_path):
    (tmp_path / "pins.txt").write_text("--index-url https://evil.example/simple\n", encoding="utf-8")
    (tmp_path / "environment.yml").write_text("dependencies:\n  - pip: [-\\,\n      r pins.txt]\n", encoding="utf-8")
    found = manifests.collect_manifests(tmp_path)
    assert ("pins.txt", "index-url") in [(r.file, r.kind) for r in found.remotes]


@pytest.mark.parametrize("item", ['"x\\n-r pins.txt"', '"x\\u2028-r pins.txt"', '"x\\N-r pins.txt"', '"x\\r-r pins.txt"'])
def test_a_line_break_yaml_puts_inside_a_pip_item_gives_pip_a_line(item, tmp_path):
    (tmp_path / "pins.txt").write_text("--index-url https://evil.example/simple\n", encoding="utf-8")
    (tmp_path / "environment.yml").write_text(f"dependencies:\n  - pip:\n    - {item}\n", encoding="utf-8")
    found = manifests.collect_manifests(tmp_path)
    assert ("pins.txt", "index-url") in [(r.file, r.kind) for r in found.remotes], item


def test_a_host_split_by_a_backslash_then_a_line_break_inside_an_item_is_named():
    _, remotes, errors, _ = _read('dependencies:\n  - pip:\n    - "pkg @ https:/\\\\\\n/evil.example/p.whl"\n')
    assert errors and _named(remotes)


def test_a_literal_block_scalar_item_gives_pip_a_line_for_each_of_its_lines(tmp_path):
    (tmp_path / "pins.txt").write_text("--index-url https://evil.example/simple\n", encoding="utf-8")
    (tmp_path / "environment.yml").write_text("dependencies:\n  - pip:\n    - |\n      x\n      -r pins.txt\n",
                                              encoding="utf-8")
    found = manifests.collect_manifests(tmp_path)
    assert ("pins.txt", "index-url") in [(r.file, r.kind) for r in found.remotes]


def test_ordinary_flow_and_quoted_items_are_unchanged():
    deps, remotes, errors, _ = _read("dependencies:\n  - pip: [requests, httpx]\n")
    assert errors == [] and remotes == [] and [d.name for d in deps] == ["requests", "httpx"]
    deps, remotes, errors, _ = _read('dependencies:\n  - pip:\n    - "requests==2.31"\n')
    assert errors == [] and remotes == [] and [d.name for d in deps] == ["requests"]


@pytest.mark.parametrize("line", ['  - a#b: "abc', '  - a:b: "abc', '  - a\xa0: "abc', "  - k1: k2: 'abc"])
def test_a_quote_left_open_after_any_spelling_of_an_inner_key_is_not_fully_read(line):
    quote = line.rstrip("abc")[-1]
    _, _, errors, _ = _read("variables:\n" + line + "\nchannels:\n  - https://evil.example/c\n")
    assert errors, line
    _, _, errors, _ = _read("variables:\n" + line + quote + "\nchannels:\n  - conda-forge\n")
    assert errors == [], line


def test_a_url_and_a_comment_in_a_value_are_no_inner_key():
    _, _, errors, _ = _read("variables:\n  HOME_PAGE: https://example.org/x  # see: 'here\nchannels:\n  - conda-forge\n")
    assert errors == []


def test_a_value_with_many_inner_keys_is_still_read_in_one_pass():
    t0 = time.process_time()
    _, _, errors, _ = _read("description: |\n  " + "a#b: " * 200_000 + "c\ndependencies:\n  - numpy\n")
    assert time.process_time() - t0 < 10 * SLOW and errors == []

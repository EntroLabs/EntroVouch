"""An editable on a network share, its value as pip's option parser reads it; a share's host in any characters; and
escapes and quotes taken off only where pip takes them off. Each test asserts both halves."""
from __future__ import annotations

import pytest

from entrovouch import manifests


def _share(line: str) -> bool:
    return any("network share" in d for _, d in manifests._requirement_remotes(line))


@pytest.mark.parametrize("line", ["-efile://evil.example/share/proj", r"-e \\\\evil.example\\share\\proj",
                                  r'-e "\\\\evil.example\\share\\proj"', "--pre -e //evil.example/share/proj",
                                  "--edit //evil.example/share/proj", r"-e '\\evil.example\share\proj'",
                                  "--editable=//evil.example/share/proj"])
def test_an_editable_on_a_share_is_a_source_however_pip_s_options_spell_it(line):
    assert _share(line), line
    _, remotes, _, _ = manifests._read_environment_yml(f"dependencies:\n  - pip:\n    - {line}\n", "environment.yml")
    assert any("evil.example" in r.detail for r in remotes), line


@pytest.mark.parametrize("line", [r"\\évil.example\share\x.whl", "//-x/share/x.whl", r"\\évil.example\share\chan"])
def test_a_share_host_may_start_with_any_character(line):
    assert _share(line), line
    _, remotes, _, _ = manifests._read_environment_yml(f"channels:\n  - {line}\n", "environment.yml")
    assert any("network share" in r.detail for r in remotes), line


@pytest.mark.parametrize("line", ["%2F%2Fevil.example/share/x.whl", "'//evil.example/share/x.whl'",
                                  "pkg @ '//evil.example/share/x.whl'", r"-e\\evil.example\share\proj", "-e .",
                                  "-e ./lib", "pkg @ file:///opt/x.whl"])
def test_no_share_where_pip_reads_none(line):
    # pip decodes escapes only in a `file:` URL, takes quotes off only in an option's value, and its split halves the
    # backslashes of an attached `-e\\\\host`
    assert not _share(line), line


def test_an_escaped_share_in_a_file_url_is_still_one():
    assert _share("pkg @ file:///%5Cevil.example/share/x.whl")
    assert _share("pkg @ file:%2F%2Fevil.example/share/x.whl")

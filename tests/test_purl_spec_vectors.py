"""`sbom`'s package URLs against the purl-spec project's published test data.

The files are `tests/types/pypi-test.json`, `npm-test.json`, `conda-test.json` and `tests/spec/specification-test.json`
from package-url/purl-spec at commit 26671718c3da7225c582a94da319c0c6c3a60cf7, copied unchanged and pinned in
`tests/vectors/purl_spec/MANIFEST.md`. Each case is a `build` (components to a canonical package URL), a `parse`
(a package URL to components) or a `validate` (is this package URL canonical) test.

Scope. This project writes package URLs and never reads them, so it has no parser and no validator: `parse` and
`validate` cases are not run as such. It writes three types, `pypi`, `npm` and `conda`, from a manifest entry, with
no qualifier except conda's `build` and `channel` and never a subpath. So three kinds of case are run, each through the real path
(a manifest written to a folder, `sbom.build_sbom` over it):
- `build` cases of those types whose input has no qualifiers: the package URL written must be the expected one;
- name normalization taken from `parse` cases of those types with no qualifiers and no subpath: the raw name in the
  input, declared in a manifest, must come out as the expected name, with the expected version;
- conda's `build` cases: the package URL written from `channel::name=version=build` must be the expected one with
  its `subdir` and `type` qualifiers taken out, since this tool never writes them.
Every other case is counted, by file and kind, and pinned, so the scope stated here is checkable.

Running published test data is not ECMA-427 conformance, which is not claimed.
"""
from __future__ import annotations

import hashlib
import json
import re
from dataclasses import asdict
from pathlib import Path
from urllib.parse import unquote

import pytest

from entrovouch import sbom

ROOT = Path(__file__).resolve().parent / "vectors" / "purl_spec"
TYPES = ("pypi", "npm", "conda")


def _manifest() -> dict:
    text = (ROOT / "MANIFEST.md").read_text(encoding="utf-8")
    block = re.search(r"```\n(.*?)```", text, re.S).group(1)
    return {line[66:]: line[:64] for line in block.splitlines() if line}


def test_the_vendored_files_are_the_pinned_ones():
    listed = _manifest()
    present = {p.relative_to(ROOT).as_posix() for p in ROOT.rglob("*") if p.is_file() and p.name != "MANIFEST.md"}
    assert present == set(listed)
    for rel, digest in listed.items():
        assert hashlib.sha256((ROOT / rel).read_bytes()).hexdigest() == digest, rel


def _tests(rel: str) -> list:
    return json.loads((ROOT / rel).read_text(encoding="utf-8"))["tests"]


def _purl_of(tmp_path: Path, ptype: str, name: str, version: str | None) -> str:
    """The package URL `sbom` writes for one dependency declared in the manifest of its ecosystem."""
    folder = tmp_path / f"{ptype}-{hashlib.sha256((name + str(version)).encode()).hexdigest()[:12]}"
    folder.mkdir()
    if ptype == "pypi":
        (folder / "requirements.txt").write_text(f"{name}=={version}\n" if version else f"{name}\n", encoding="utf-8")
    elif ptype == "npm":
        (folder / "package.json").write_text(json.dumps({"dependencies": {name: version or "*"}}), encoding="utf-8")
    else:
        (folder / "environment.yml").write_text(
            f"dependencies:\n  - {name}=={version}\n" if version else f"dependencies:\n  - {name}\n", encoding="utf-8")
    comps = asdict(sbom.build_sbom(folder))["components"]
    assert len(comps) == 1, comps
    return comps[0]["purl"]


def _declared_name(c: dict) -> str:
    return f"{c['namespace']}/{c['name']}" if c.get("namespace") else c["name"]


def _build_cases():
    for ptype in TYPES:
        for t in _tests(f"tests/types/{ptype}-test.json"):
            if t["test_type"] == "build" and not t["input"]["qualifiers"]:
                yield pytest.param(ptype, t, id=f"{ptype}-{t['expected_output']}")


@pytest.mark.parametrize("ptype, case", list(_build_cases()))
def test_a_published_build_case_gives_the_published_package_url(tmp_path, ptype, case):
    c = case["input"]
    assert c["type"] == ptype and not case["expected_failure"]
    assert _purl_of(tmp_path, ptype, _declared_name(c), c["version"]) == case["expected_output"]


def _conda_build_cases():
    for t in _tests("tests/types/conda-test.json"):
        if t["test_type"] == "build" and not t["expected_failure"]:
            yield pytest.param(t, id=t["expected_output"])


@pytest.mark.parametrize("case", list(_conda_build_cases()))
def test_a_published_conda_build_case_gives_its_package_url_without_the_qualifiers_never_written(tmp_path, case):
    """conda's published build cases carry `build`, `channel`, `subdir` and `type`. This tool writes `build` and
    `channel` from an environment file's `channel::name=version=build` and never `subdir` or `type`, so its package
    URL must be the published one with exactly those two qualifiers taken out, in the published key order."""
    c = case["input"]
    q = c["qualifiers"]
    assert set(q) == {"build", "channel", "subdir", "type"}
    folder = tmp_path / "env"
    folder.mkdir()
    (folder / "environment.yml").write_text(
        f"dependencies:\n  - {q['channel']}::{c['name']}={c['version']}={q['build']}\n", encoding="utf-8")
    comps = asdict(sbom.build_sbom(folder))["components"]
    assert len(comps) == 1, comps
    expected = re.sub(r"&(?:subdir|type)=[^&]*", "", case["expected_output"])
    assert expected != case["expected_output"] and "subdir" not in expected and "type=" not in expected
    assert comps[0]["purl"] == expected


def _parse_cases():
    for ptype in TYPES:
        for t in _tests(f"tests/types/{ptype}-test.json"):
            out = t["expected_output"]
            if (t["test_type"] == "parse" and not t["expected_failure"] and "?" not in t["input"]
                    and "#" not in t["input"] and not out["qualifiers"] and not out["subpath"]):
                yield pytest.param(ptype, t, id=f"{ptype}-{t['input']}")


@pytest.mark.parametrize("ptype, case", list(_parse_cases()))
def test_a_published_parse_case_name_is_the_name_written(tmp_path, ptype, case):
    raw = case["input"].split("/", 1)[1]            # after `pkg:<type>/`; a scope's `@` is written `%40`
    raw_name, _, raw_version = raw.rpartition("@")
    raw_name = unquote(raw_name)
    out = case["expected_output"]
    ns = f"%40{out['namespace'][1:]}/" if out["namespace"] else ""
    assert re.fullmatch(r"[a-z0-9._-]+", out["name"]) and re.fullmatch(r"[0-9a-z.]+", out["version"])
    expected = f"pkg:{ptype}/{ns}{out['name']}@{out['version']}"
    assert _purl_of(tmp_path, ptype, raw_name, unquote(raw_version)) == expected


def test_the_cases_not_run_are_the_ones_the_scope_names():
    """Every case of the vendored files is either run above or counted here by kind; a change to either fails."""
    run_build = {p.values[0]: 0 for p in _build_cases()}
    counts = {}
    for rel in [f"tests/types/{t}-test.json" for t in TYPES] + ["tests/spec/specification-test.json"]:
        for t in _tests(rel):
            counts[rel, t["test_type"]] = counts.get((rel, t["test_type"]), 0) + 1
    assert counts == {
        ("tests/types/pypi-test.json", "validate"): 7, ("tests/types/pypi-test.json", "parse"): 9,
        ("tests/types/pypi-test.json", "build"): 6,
        ("tests/types/npm-test.json", "validate"): 7, ("tests/types/npm-test.json", "parse"): 6,
        ("tests/types/npm-test.json", "build"): 4,
        ("tests/types/conda-test.json", "validate"): 3, ("tests/types/conda-test.json", "parse"): 2,
        ("tests/types/conda-test.json", "build"): 2,
        ("tests/spec/specification-test.json", "parse"): 10, ("tests/spec/specification-test.json", "build"): 7,
        ("tests/spec/specification-test.json", "validate"): 1,
    }
    for p in _build_cases():
        run_build[p.values[0]] += 1
    assert run_build == {"pypi": 4, "npm": 3}           # conda's build cases carry qualifiers; they run below
    assert len(list(_conda_build_cases())) == counts["tests/types/conda-test.json", "build"] == 2
    run_parse = {}
    for p in _parse_cases():
        run_parse[p.values[0]] = run_parse.get(p.values[0], 0) + 1
    assert run_parse == {"pypi": 6, "npm": 3}

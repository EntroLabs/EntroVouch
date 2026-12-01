"""One tree lists a finding once.

Two matches that give the same file, line, kind and detail (and, for `key_provenance`, the same fields) are one
finding: a report does not list it twice. Matches that differ in any of those are separate findings and each is
listed. The rule is in docs/TOOLS.md.
"""
from __future__ import annotations

import json
from pathlib import Path

from entrovouch import key_provenance, no_egress_auditor


def _egress(tmp_path: Path) -> list[dict]:
    return no_egress_auditor.audit(tmp_path).findings


def test_two_easy_install_entries_with_one_value_on_one_line_are_one_finding(tmp_path):
    # both entries hold the same value; the tool places both on the first line holding it
    (tmp_path / "setup.cfg").write_text("[easy_install]\nindex_url = ''\nfind_links = ''\n", encoding="utf-8")
    found = [f for f in _egress(tmp_path) if f["file"] == "setup.cfg"]
    keys = [json.dumps(f, sort_keys=True) for f in found]
    assert found and len(keys) == len(set(keys)), keys


def test_two_easy_install_entries_with_different_values_are_two_findings(tmp_path):
    (tmp_path / "setup.cfg").write_text(
        "[easy_install]\nindex_url = https://a.example.invalid/simple\nfind_links = https://b.example.invalid/x\n",
        encoding="utf-8")
    found = [f for f in _egress(tmp_path) if f["file"] == "setup.cfg"]
    assert len(found) == 2 and {f["line"] for f in found} == {2, 3}


def _minified(values: list[str]) -> str:
    # many records on one line, as a minified JSON file writes them
    return json.dumps({"rows": [{"count": k, "key": v} for k, v in enumerate(values)]}, separators=(",", ":"))


def test_many_key_fields_on_one_minified_line_are_one_finding(tmp_path):
    (tmp_path / "data.json").write_text(_minified([f"s3cr3t-Value-{k:04d}-x9Q" for k in range(40)]), encoding="utf-8")
    found = key_provenance.scan_key_provenance(tmp_path).findings
    keys = [json.dumps(f, sort_keys=True) for f in found]
    assert len(found) == 1 and len(keys) == len(set(keys)), keys


def test_key_fields_on_different_lines_are_each_listed(tmp_path):
    text = "{\n" + ",\n".join(f'"s{k}": {{"key": "s3cr3t-Value-{k:04d}-x9Q"}}' for k in range(3)) + "\n}\n"
    (tmp_path / "data.json").write_text(text, encoding="utf-8")
    found = key_provenance.scan_key_provenance(tmp_path).findings
    assert sorted(f["line"] for f in found) == [2, 3, 4]

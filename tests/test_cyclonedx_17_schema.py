"""The CycloneDX 1.6 output, checked against the published CycloneDX 1.7 schema as well.

The output declares `specVersion: "1.6"` and is validated against the 1.6 schema in
`test_cyclonedx_schema.py`. This file asks a narrower question a reader of a 1.7 tool will ask:
do the same documents also validate against the 1.7 schema (ECMA-424, 2nd edition)? It does not
make the output a 1.7 document. 1.7 adds a standard list of algorithm families and elliptic curves
(`cryptography-defs.schema.json`) that this emitter does not write, and the 1.7 schema, like the
1.6 one, leaves `specVersion` an unconstrained string.

The 1.7 files sit in their own folder because the 1.7 release ships a different
`spdx.schema.json` under the same `$id` as the 1.6 one.
"""
import copy
import dataclasses
import hashlib
import json
from pathlib import Path

import pytest

import entrovouch as ev

# the repository itself, wherever the suite is run from
_REPO = str(Path(__file__).resolve().parents[1])
SCHEMA_DIR = Path(__file__).resolve().parent / "schemas" / "cyclonedx-1.7"

#: CycloneDX/specification tag 1.7 (commit 4b3f594), schema/ folder, fetched 2026-10-29.
SCHEMA_SHA256 = {
    "bom-1.7.schema.json": "df472ef4aaf59390",
    "spdx.schema.json": "54a6288292bc6c90",
    "jsf-0.82.schema.json": "8bae002c25e723db",
    "cryptography-defs.schema.json": "018ea7f78b5208ec",
}

jsonschema = pytest.importorskip(
    "jsonschema",
    reason="test-only dependency; pip install jsonschema. The RUNTIME stays "
           "pure stdlib: this is not needed to use ENTROVOUCH.",
)
pytest.importorskip(
    "referencing",
    reason="needs jsonschema 4.18 or newer (the `referencing` package); pip install -U jsonschema",
)


def _validator():
    from jsonschema import Draft7Validator
    from referencing import Registry, Resource
    from referencing.jsonschema import DRAFT7

    docs = {n: json.loads((SCHEMA_DIR / n).read_text(encoding="utf-8")) for n in SCHEMA_SHA256}
    registry = Registry().with_resources(
        [(d["$id"], Resource.from_contents(d, default_specification=DRAFT7)) for d in docs.values()])
    return Draft7Validator(docs["bom-1.7.schema.json"], registry=registry)


def _errors(doc):
    errors = sorted(_validator().iter_errors(doc), key=lambda e: list(e.absolute_path))
    return [f"{'/'.join(str(x) for x in e.absolute_path) or '<root>'}: {e.message[:200]}" for e in errors]


def test_the_1_7_schema_files_are_the_ones_we_pinned():
    for name, prefix in SCHEMA_SHA256.items():
        got = hashlib.sha256((SCHEMA_DIR / name).read_bytes()).hexdigest()[:16]
        assert got == prefix, f"{name} changed: {got} != {prefix}"


def test_the_cbom_also_validates_against_1_7():
    bom = ev.to_cyclonedx(dataclasses.asdict(ev.build_cbom(_REPO)))
    assert bom["components"], "validated an empty BOM, which proves nothing"
    assert _errors(bom) == []


def test_the_sbom_also_validates_against_1_7():
    from entrovouch.sbom import build_sbom, to_cyclonedx as to_cdx_sbom
    examples = Path(__file__).resolve().parents[1] / "examples" / "sample_service"
    bom = to_cdx_sbom(dataclasses.asdict(build_sbom(examples, label="fixture")))
    assert bom["components"], "fixture declares stripe; an empty SBOM proves nothing"
    assert _errors(bom) == []


def test_the_1_7_validator_rejects_bad_documents():
    """Zero errors means something only if the same validator finds errors where they exist."""
    base = ev.to_cyclonedx(dataclasses.asdict(ev.build_cbom(_REPO)))
    cases = {
        "bomFormat wrong": lambda b: b.update(bomFormat="SPDX"),
        "component type invalid": lambda b: b["components"][0].update(type="not-a-type"),
        "assetType invalid": lambda b: b["components"][0].get("cryptoProperties", {}).update(assetType="banana"),
        "serialNumber malformed": lambda b: b.update(serialNumber="not-a-urn"),
        "unknown top-level field": lambda b: b.update(bogusField=1),
    }
    blind = []
    for label, mutate in cases.items():
        bad = copy.deepcopy(base)
        mutate(bad)
        if not _errors(bad):
            blind.append(label)
    assert not blind, f"validator accepted invalid documents: {blind}"


def test_the_1_7_schema_does_not_constrain_spec_version_either():
    schema = json.loads((SCHEMA_DIR / "bom-1.7.schema.json").read_text(encoding="utf-8"))
    sv = schema["properties"]["specVersion"]
    assert sv.get("type") == "string" and "enum" not in sv and "const" not in sv

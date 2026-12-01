# Schemas used by the tests

These files are the published schemas the tests validate this project's output against. They are included
unchanged, so the tests run offline, and each is pinned by a prefix of its SHA-256 in the test that uses it.
The tools themselves never read them.

| File | What it is | Published at | Terms |
|---|---|---|---|
| `bom-1.6.schema.json` | CycloneDX 1.6 BOM schema | http://cyclonedx.org/schema/bom-1.6.schema.json | Apache License 2.0 (stated in the file) |
| `jsf-0.82.schema.json` | JSON Signature Format 0.82, referenced by the CycloneDX schema | http://cyclonedx.org/schema/jsf-0.82.schema.json | Apache License 2.0 (stated in the file) |
| `spdx.schema.json` | SPDX licence identifiers, referenced by the CycloneDX schema | http://cyclonedx.org/schema/spdx.schema.json | Apache License 2.0 (CycloneDX) |
| `cyclonedx-1.7/bom-1.7.schema.json` | CycloneDX 1.7 BOM schema (ECMA-424, 2nd edition) | http://cyclonedx.org/schema/bom-1.7.schema.json, CycloneDX/specification tag 1.7 | Apache License 2.0 (CycloneDX) |
| `cyclonedx-1.7/cryptography-defs.schema.json`, `cyclonedx-1.7/spdx.schema.json`, `cyclonedx-1.7/jsf-0.82.schema.json` | The files the 1.7 schema refers to, from the same tag; kept apart because the 1.7 `spdx.schema.json` differs from the 1.6 one under the same `$id` | CycloneDX/specification tag 1.7 | Apache License 2.0 (CycloneDX) |
| `sarif-2.1.0.schema.json` | SARIF 2.1.0 schema | OASIS Open, https://docs.oasis-open.org/sarif/sarif/v2.1.0/ | Copyright OASIS Open; distributed by OASIS |
| `csaf-2.0.schema.json` | CSAF 2.0 schema | OASIS Open, https://docs.oasis-open.org/csaf/csaf/v2.0/csaf_json_schema.json | Copyright OASIS Open; distributed by OASIS |

## Digests

The whole SHA-256 of each file as it is here, and the date of the commit that added it to this repository (the day
it was fetched was not recorded for every file, so the commit's date is given). A test that validates against a
schema pins a prefix of its digest; `tests/test_conformance_claims.py` holds every file to the digest below.

| File | Added | SHA-256 |
|---|---|---|
| `bom-1.6.schema.json` | 2026-08-30 | `18f57f7482593bad9f21b4feed09084640cbeff419d62ad5090c5ceccca5b37d` |
| `jsf-0.82.schema.json` | 2026-08-30 | `8bae002c25e723db7ee1f26afde680ae1a2b1a8f6b4b4b0fd65dc3becb090aae` |
| `spdx.schema.json` | 2026-08-30 | `ea6e844ee6fba1e93473d94834d0ee0996970533497935f932f73d488ffdf4a3` |
| `cyclonedx-1.7/bom-1.7.schema.json` | 2026-10-29 | `df472ef4aaf593904c479293723a1a5c191d6672715c93b3c0b5c318f3914221` |
| `cyclonedx-1.7/cryptography-defs.schema.json` | 2026-10-29 | `018ea7f78b5208ec647cfd10f669cc9c26aba6aceb79c4da7f9c0ef4c99b60de` |
| `cyclonedx-1.7/spdx.schema.json` | 2026-10-29 | `54a6288292bc6c90b0d3952f5f939f17436fa76704ffe68a46e5b78539c7cc1b` |
| `cyclonedx-1.7/jsf-0.82.schema.json` | 2026-10-29 | `8bae002c25e723db7ee1f26afde680ae1a2b1a8f6b4b4b0fd65dc3becb090aae` |
| `sarif-2.1.0.schema.json` | 2026-08-30 | `c3b4bb2d6093897483348925aaa73af03b3e3f4bd4ca38cef26dcb4212a2682e` |
| `csaf-2.0.schema.json` | 2026-10-08 | `29c114b35b0a30831f1674f2ab8b3ed9b2890cfeaa63b924ac6ed9d70ef44262` |

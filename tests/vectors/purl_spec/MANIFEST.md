# Vendored test data: package-url/purl-spec test suite (subset)

| | |
|---|---|
| Source | https://github.com/package-url/purl-spec/tree/26671718c3da7225c582a94da319c0c6c3a60cf7/tests |
| Commit | `26671718c3da7225c582a94da319c0c6c3a60cf7` |
| Copied | `tests/types/pypi-test.json`, `tests/types/npm-test.json`, `tests/types/conda-test.json` (the three types this project writes), `tests/spec/specification-test.json` and the repository's `LICENSE`, unchanged |
| Format | test schema `purl-test.schema-0.2.json` at the same commit: each case has a `test_type` of `build`, `parse` or `validate` and a `test_group` of `required` or `recommended` |
| Fetched | 2026-11-15 |
| Licence | MIT (`SPDX-License-Identifier: MIT`, "Copyright (c) the purl authors", in the repository's `LICENSE` at the same commit, git blob `bb98b1f8b891371be7c3b3b166a1cebf6c2dae71`). The licence asks that its copyright and permission notice travel with copies: it is `LICENSE` in this folder, byte for byte. The rest of this project is under its own `LICENSE`. |
| Used here by | `tests/test_purl_spec_vectors.py` |

Each line below is the file's SHA-256 and its path under this folder. The test checks every file against this list
and fails on a file that is missing, changed or not listed.

```
24fb7204fd3c9396c9d83533448cb988e8e86d6f598d1ab51c6d2e5d7e42bcb1  LICENSE
90ede360478c686b17382d8edfd0447ee37fe92a2ee158caf5d34876c43dbe0d  tests/spec/specification-test.json
5d7cd36d1312937faab09764f13a6c26b66f7c296bccd96e6b3d4780b5744434  tests/types/conda-test.json
c12d4542b379988456a96fb6082bd53c638d74283299b3d31a65d7509fa0883c  tests/types/npm-test.json
eecaa56d704cfad8c6da46646d674ae471d1e62c1e5afa335b746ce33be2b7af  tests/types/pypi-test.json
```

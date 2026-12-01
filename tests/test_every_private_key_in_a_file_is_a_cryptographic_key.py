"""Every finding on recognised private-key armour carries `cryptographic_key`, wherever the armour is in its file.

The field's definition (CONFORMANCE.md, docs/TOOLS.md, CHANGELOG.md): `true` where the source itself holds a
cryptographic key, a private key recognised in armour among them. A file can hold several keys; each literal that
holds one is a key the source holds, the second and third as much as the first. A literal that holds a certificate
or a public key is not a private key and keeps `false`.

Armour lines are built at run time, so no line of this file carries the armour text.
"""
from __future__ import annotations

import base64
import json
from pathlib import Path

import pytest

from entrovouch import key_provenance, vex

DASHES = "-" * 5


def _armour(label: str, seed: int) -> str:
    body = base64.b64encode(bytes((seed * 37 + i) % 256 for i in range(48))).decode()
    return f"{DASHES}BEGIN {label}{DASHES}\n{body}\n{DASHES}END {label}{DASHES}\n"


def _private(seed: int) -> str:
    return _armour("PRIVATE" + " KEY", seed)


def _certificate(seed: int) -> str:
    return _armour("CERTIFICATE", seed)


def _source(values: list[tuple[str, str]]) -> str:
    """One test method per value, each assigning it to a local named like a key, as a test module does."""
    out = ["class T:"]
    for k, (name, text) in enumerate(values):
        out += [f"    def test_{k}(self):", f"        {name} = (",
                *[f"            {json.dumps(line + chr(10))}" for line in text.splitlines()],
                "        )", f"        return {name}", ""]
    return "\n".join(out) + "\n"


def _findings(tmp_path: Path, src: str, name: str = "test_keys.py"):
    (tmp_path / name).write_text(src, encoding="utf-8")
    return sorted(key_provenance.scan_key_provenance(tmp_path).findings, key=lambda f: f["line"])


def _assigned(findings, word: str):
    return [f for f in findings if f["kind"] == "literal-key" and f["detail"].startswith(word)]


@pytest.mark.parametrize("count", [2, 3])
def test_each_private_key_in_one_file_is_a_cryptographic_key(tmp_path, count):
    found = _findings(tmp_path, _source([("priv_key", _private(k)) for k in range(count)]))
    keys = _assigned(found, "priv_key")
    assert len(keys) == count
    assert all(f["cryptographic_key"] is True for f in keys), [(f["line"], f["cryptographic_key"]) for f in keys]
    # each is a hard-coded cryptographic key for VEX and CSAF
    assert {vex.hardcoded_class(f)[0] for f in keys} == {321}


def test_a_certificate_after_a_private_key_keeps_false(tmp_path):
    found = _findings(tmp_path, _source([("priv_key", _private(1)), ("server_key", _certificate(2))]))
    assert [f["cryptographic_key"] for f in _assigned(found, "priv_key")] == [True]
    cert = _assigned(found, "server_key")
    assert cert and all(f["cryptographic_key"] is False for f in cert)


def test_a_key_shaped_literal_with_no_armour_keeps_false(tmp_path):
    found = _findings(tmp_path, _source([("priv_key", _private(1)),
                                         ("api_key", "sk-" + "Q" * 6 + "7f3a9b2c4d5e6f708192a3b4c5d6e7f8")]))
    assert [f["cryptographic_key"] for f in _assigned(found, "priv_key")] == [True]
    other = _assigned(found, "api_key")
    assert other and all(f["cryptographic_key"] is False for f in other)


def test_a_private_key_in_a_json_field_is_a_cryptographic_key(tmp_path):
    doc = {"type": "service_account", "client_email": "svc@example.invalid", "private_key": _private(4)}
    found = _findings(tmp_path, json.dumps(doc, indent=1), name="service.json")
    assert found and all(f["cryptographic_key"] is True for f in found), [(f["kind"], f["cryptographic_key"]) for f in found]

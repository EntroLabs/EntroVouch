#!/usr/bin/env python3
"""
ENTROVOUCH: CycloneDX 1.6 CBOM export.

WHY THIS EXISTS, AND WHY THE TIMING MATTERS
-------------------------------------------
CycloneDX added native cryptographic-asset support in 1.6 and was published as
**ECMA-424**. It is the schema regulators, procurement teams and PQC-migration
tooling already read.

**Executive Order 14412, "Securing the Nation Against Advanced Cryptographic
Attacks," signed 22 June 2026, directs CISA with NIST to publish the minimum
elements for a CBOM within 270 days: approximately 19 March 2027.**

A bespoke CBOM format therefore becomes non-compliant on a **known date**. This
module is not a nicety; it is the difference between an inventory a buyer can
submit and one they have to translate.

SCOPE, STATED RATHER THAN IMPLIED. This emits CycloneDX 1.6
`cryptographic-asset` components from what the CBOM generator found. It does
NOT claim conformance with the CISA/NIST minimum elements, **because those have
not been published yet.** When they are, this file is where the delta lands.
Anyone told this is "EO 14412 compliant" today is being told something nobody
can currently know.

WHAT IS DELIBERATELY NOT CLAIMED
--------------------------------
CycloneDX models an `assetType` of `algorithm`, `certificate`, `protocol` or
`related-crypto-material`. This tool finds **algorithms referenced in source**,
written as `algorithm` components, and **protocol versions and settings named in
source** (TLS 1.0, SSL 3.0, certificate verification turned off), written as
`protocol` components. It does not enumerate certificates, cipher suites, or key
material, and emits no component of those types. A CBOM that silently emitted
empty certificate sections would read as coverage it does not have.
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from ._version import __version__
from .no_egress_auditor import ReportError, load_report, CBOM_TOOL
from ._cli import missing_folder, run, uuid_urn, write_text
from .vex import coverage_problem

__all__ = ["to_cyclonedx", "SPEC_VERSION", "NIST_QUANTUM_SECURITY_LEVEL", "NIST_CATEGORY_BY_PRIMITIVE", "nist_category"]

SPEC_VERSION = "1.6"
_BOM_FORMAT = "CycloneDX"

# CycloneDX `primitive` enum values, mapped from this tool's category vocabulary.
_PRIMITIVE = {
    "hash": "hash",
    "mac": "mac",
    "signature": "signature",
    "kem": "kem",
    "cipher": "block-cipher",
    "rng": "drbg",
    "kdf": "kdf",
    "library": "other",
}
# Where the category alone gives the wrong CycloneDX primitive, the algorithm's name settles it: stream ciphers,
# authenticated encryption, RSA encryption (public-key encryption, not a block cipher) and key agreement (not a KEM).
_PRIMITIVE_BY_NAME = {
    "RC4": "stream-cipher", "ChaCha20": "stream-cipher", "Salsa20": "stream-cipher",
    "ChaCha20-Poly1305": "ae",
    "libsodium/NaCl secret-key (XSalsa20/ChaCha20-Poly1305, AES-GCM)": "ae",      # every mode it names is an AEAD
    "RSA-OAEP": "pke", "RSA PKCS#1 v1.5": "pke", "RSA-OAEP (JWE)": "pke",
    "X25519/Curve25519": "key-agree", "X448": "key-agree", "ECDH": "key-agree",
    "Diffie-Hellman": "key-agree", "Diffie-Hellman (finite field)": "key-agree",
}
# CycloneDX 1.6 `protocolProperties.type` and version, for the protocol findings by name. The 1.6 enum has no SSL
# type, so SSL 2.0 and 3.0 are `other` and carry their version in the name only; `verify=False` on a call not shown to
# be TLS is `unknown`, as its finding says.
_PROTOCOL_BY_NAME = {
    "TLS 1.0 (TLSVersion)": ("tls", "1.0"), "TLS 1.0 protocol constant": ("tls", "1.0"),
    "TLS 1.1 (TLSVersion)": ("tls", "1.1"), "TLS 1.1 protocol constant": ("tls", "1.1"),
    "TLS certificate verification disabled": ("tls", None),
    "TLS certificate verification disabled (CERT_NONE)": ("tls", None),
    "TLS certificate verification disabled (verify=False)": ("tls", None),
    "SSL 2.0 protocol constant": ("other", None), "SSL 3.0 protocol constant": ("other", None),
    "SSL 3.0 (TLSVersion)": ("other", None),
    "verify=False on a call not shown to be TLS": ("unknown", None),
}

# CycloneDX `cryptoProperties.classicalSecurityLevel` is a bit-strength integer
# and `nistQuantumSecurityLevel` is the NIST security strength category, 0 to 6,
# where 0 means none of the categories is met. We do NOT invent bit strengths we
# did not measure, and a category is written only where it is settled: by the
# status (0 for what meets no category) or by the primitive's name, from the
# tables of NIST IR 8547 (final, October 2026, https://doi.org/10.6028/NIST.IR.8547):
# Table 1 (the five categories), Table 6 (AES), Table 8 (hashes and XOFs, the
# collision category). Where neither settles it (ML-KEM with no parameter set, a
# library, HMAC, a non-NIST primitive) the field is left out rather than guessed.
NIST_QUANTUM_SECURITY_LEVEL = {
    "VULNERABLE": 0,         # Shor-breakable public key: IR 8547 Tables 2 and 4
    "BROKEN": 0,             # SHA-1's collision category is below 1 (Table 8); MD5, DES, RC4 meet none
    "WEAK-RNG": 0,
    "112-BIT": 0,            # SHA-224, SHA3-224: collision category below 1 (Table 8)
    "SAFE": None,            # by the primitive (NIST_CATEGORY_BY_PRIMITIVE), else not written
    "PQ-PENDING": None,      # no final NIST standard to take a category from
    "REVIEW": None,          # the algorithm is not known
}
NIST_CATEGORY_BY_PRIMITIVE = {
    "AES-128": 1, "AES-256": 5,                                       # Table 6
    "SHA-256": 2, "SHA-384": 4, "SHA-512": 5, "SHA-512/256": 2,       # Table 8, collision
    "SHA3-256": 2, "SHA3-384": 4, "SHA3-512": 5, "SHAKE128": 2, "SHAKE256": 5,
}


def nist_category(use: dict) -> int | None:
    """The NIST security strength category this component's status or primitive settles, or None."""
    quantum = use.get("quantum", "REVIEW")
    level = NIST_QUANTUM_SECURITY_LEVEL.get(quantum)
    if level is not None:
        return level
    if quantum == "SAFE":
        return NIST_CATEGORY_BY_PRIMITIVE.get(use.get("primitive", ""))
    return None


_STATE = {
    "SAFE": "active",
    "112-BIT": "active",
    "PQ-PENDING": "active",
    "VULNERABLE": "deactivated",
    "BROKEN": "compromised",
    "WEAK-RNG": "deactivated",
    "REVIEW": "active",
}


def _bom_ref(use: dict) -> str:
    # The report's paths already use `/` on every system; a `\` in one is part of a file name (Linux allows it).
    return f"crypto/{use.get('primitive','unknown')}/{use.get('file', '')}#{use.get('line', 0)}"


def _unique_refs(uses: list) -> list[str]:
    """A bom-ref for each component, unique within the BOM as CycloneDX requires. One primitive can carry two statuses
    on one line (`hashlib.md5(b"a", usedforsecurity=False) + hashlib.md5(b"b")`): where the place alone repeats, each
    of its components takes its status after a `~`, and a further repeat a count. The refs depend only on the
    components, so the same CBOM gives the same refs on every run and machine."""
    base = [_bom_ref(u) for u in uses]
    counts: dict[str, int] = {}
    for b in base:
        counts[b] = counts.get(b, 0) + 1
    refs = [f"{b}~{u.get('quantum', 'REVIEW')}" if counts[b] > 1 else b for b, u in zip(base, uses)]
    seen: dict[str, int] = {}
    out = []
    for r in refs:
        seen[r] = seen.get(r, 0) + 1
        out.append(r if seen[r] == 1 else f"{r}~{seen[r]}")
    return out


def _occurrence(use: dict) -> dict:
    """Where the component was found. In a notebook the report's `line` is the code cell's number, so it is written as
    the cell, not as a line of the `.ipynb` file."""
    location = str(use.get("file", ""))
    if location.lower().endswith(".ipynb"):
        return {"location": location, "additionalContext": f"notebook code cell {use.get('line', 0)}"}
    return {"location": location, "line": use.get("line", 0)}


def _component(use: dict, ref: str | None = None) -> dict:
    quantum = use.get("quantum", "REVIEW")
    name = use.get("primitive", "unknown")
    if use.get("category") == "protocol":
        # a protocol version or setting (TLS 1.0, verification turned off): CycloneDX's `protocol` asset
        kind, version = _PROTOCOL_BY_NAME.get(name, ("unknown", None))
        protocol = {"type": kind}
        if version:
            protocol["version"] = version
        crypto = {"assetType": "protocol", "protocolProperties": protocol}
    else:
        algorithm = {
            "primitive": "other" if quantum == "WEAK-RNG" else _PRIMITIVE_BY_NAME.get(
                name, _PRIMITIVE.get(use.get("category", ""), "other")),
            # a reading of source cannot tell where or on what the algorithm runs: the schema's own `unknown`
            "executionEnvironment": "unknown",
            "implementationPlatform": "unknown",
            "cryptoFunctions": ["unknown"],
        }
        category = nist_category(use)
        if category is not None:
            algorithm["nistQuantumSecurityLevel"] = category
        # no `oid`: this tool does not know an object identifier for what it found, and an empty one says nothing
        crypto = {"assetType": "algorithm", "algorithmProperties": algorithm}
    return {
        "type": "cryptographic-asset",
        "bom-ref": ref if ref is not None else _bom_ref(use),
        "name": name,
        "cryptoProperties": crypto,
        "evidence": {"occurrences": [_occurrence(use)]},
        "properties": [
            # The tool's own verdict vocabulary is carried verbatim rather than
            # being flattened into the numeric field above. A consumer who knows
            # this tool gets the precise finding; one who does not still gets a
            # standard-shaped component.
            {"name": "entrovouch:quantumStatus", "value": quantum},
            {"name": "entrovouch:state", "value": _STATE.get(quantum, "active")},
            {"name": "entrovouch:detail", "value": str(use.get("detail", ""))},
        ],
    }


def to_cyclonedx(cbom_dict: dict, serial_number: str | None = None) -> dict:
    """Convert an ENTROVOUCH CBOM (as a dict) into a CycloneDX 1.6 BOM."""
    uses = list(cbom_dict.get("components") or [])
    components = [_component(u, r) for u, r in zip(uses, _unique_refs(uses))]

    bom: dict = {
        "bomFormat": _BOM_FORMAT,
        "specVersion": SPEC_VERSION,
        "version": 1,
        "metadata": {
            "timestamp": cbom_dict.get("scanned_at_utc", ""),
            "tools": {
                "components": [{
                    "type": "application",
                    "name": "ENTROVOUCH CBOM generator",
                    "version": cbom_dict.get("tool_version", __version__),
                }]
            },
            "component": {
                "type": "application",
                "name": cbom_dict.get("target", "unknown"),
                "bom-ref": "subject",
            },
            "properties": [
                {"name": "entrovouch:verdict",
                 "value": cbom_dict.get("verdict", "")},
                {"name": "entrovouch:filesScanned",
                 "value": str(cbom_dict.get("files_scanned", 0))},
                # The limits travel INSIDE the standard artifact. A CBOM that
                # arrives without its scope reads as a completeness claim.
                {"name": "entrovouch:scopeStatement",
                 "value": cbom_dict.get("scope_statement", "")},
                {"name": "entrovouch:findingsDigest",
                 "value": cbom_dict.get("findings_digest", "")},
                {"name": "entrovouch:subjectDigest",
                 "value": cbom_dict.get("subject_digest", "")},
                # Said plainly, in the artifact, because the deadline invites
                # exactly this overclaim.
                {"name": "entrovouch:minimumElementsConformance",
                 "value": "NOT CLAIMED - CISA/NIST minimum elements under "
                          "EO 14412 are unpublished as of this build"},
            ],
        },
        "components": components,
    }

    if serial_number:
        bom["serialNumber"] = serial_number

    # (the subject digest is this tool's digest over the files it read, not a hash of any artifact, so it is carried
    # as the `entrovouch:subjectDigest` property and not as the component's `hashes`)
    return bom


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="python -m entrovouch.cyclonedx",
        description="Convert an ENTROVOUCH CBOM (JSON) to CycloneDX 1.6.")
    ap.add_argument("--version", action="version", version=f"entrovouch {__version__}")
    ap.add_argument("cbom", type=Path, help="CBOM .json")
    ap.add_argument("--out", type=Path, default=None)
    ap.add_argument("--serial", default=None,
                    help="BOM serial number (urn:uuid:...). Omitted if unset; "
                         "this tool will not invent one.")
    args = ap.parse_args(argv)

    try:
        sys.stdout.reconfigure(encoding="utf-8", errors="backslashreplace")
    except Exception:
        pass

    try:
        cbom = load_report(args.cbom, kind=CBOM_TOOL)
    except ReportError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    read_nothing = coverage_problem(cbom)
    problem = uuid_urn(args.serial) or missing_folder(args.out, inputs=(args.cbom,)) or (f"error: {read_nothing}" if read_nothing else None)
    if problem:
        print(problem, file=sys.stderr)
        return 2
    bom = to_cyclonedx(cbom,
                       serial_number=args.serial)
    text = json.dumps(bom, indent=2)
    if args.out:
        write_text(args.out, text)
        print(f"wrote {args.out} ({len(bom['components'])} cryptographic assets)")
    else:
        print(text)
    return 0


if __name__ == "__main__":
    raise SystemExit(run(main))

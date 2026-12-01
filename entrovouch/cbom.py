#!/usr/bin/env python3
"""
ENTROVOUCH: CBOM (Cryptographic Bill of Materials) Generator

Scans Python source and emits a signed, machine-readable inventory of the cryptographic
primitives it recognises: algorithm, category and post-quantum status. It is the inventory
the migration guidance asks for (EU CRA, EO 14028, NIST PQC migration), built from what the
source references.

Companion to `no_egress_auditor.py`: same AST-first discipline (a comment or docstring that
merely *names* an algorithm never fires: only real usage does), the same signer,
same honest-scope statement that travels into every engagement. Pure stdlib: this tool performs
zero network operations itself.

POST-QUANTUM CLASSIFICATION (the point of the tool). The classes follow NIST IR 8547, "Transition to
Post-Quantum Cryptography Standards" (final, October 2026, https://doi.org/10.6028/NIST.IR.8547):
  SAFE        : nothing NIST asks to migrate. The post-quantum standards by their FIPS names (ML-KEM, FIPS
                 203; ML-DSA, FIPS 204; SLH-DSA, FIPS 205; XMSS, SP 800-208; IR 8547 Tables 3 and 5), HMAC,
                 and symmetric primitives and hashes with at least 128 bits of classical
                 security: AES at every key size, SHA-256, SHA-384, SHA-512, SHA-512/256, SHA3-256,
                 SHA3-384, SHA3-512, SHAKE128, SHAKE256. IR 8547 sec. 4.1.3: such primitives "are believed to meet the requirements of at
                 least Category 1", and NIST "does not expect to need to transition away" from them (sec.
                 2.1.3). BLAKE2, ChaCha20, Salsa20 and Camellia are not NIST algorithms and IR 8547 does not
                 classify them; they are classed by the same rule (128-bit or more classical security).
  112-BIT     : a NIST hash at the 112-bit security level (SHA-224, SHA-512/224, SHA3-224): collision category below 1
                 in IR 8547 Table 8, and "disallowed in 2030" (sec. 4.1.3; SP 800-131A Rev. 3, initial
                 public draft, October 2024, proposes the retirement schedule). Not a quantum finding and
                 not a verdict on its own.
  PQ-PENDING  : a post-quantum algorithm NIST has selected and not published as a final standard: Falcon
                 (FN-DSA, FIPS 206, "NIST is developing a FIPS", IR 8547 sec. 2.1.1) and HQC ("A FIPS that
                 specifies HQC-KEM is under development", sec. 2.1.2). Not a migration target and not yet
                 approved.
  VULNERABLE  : Shor-breakable public-key crypto (RSA, ECDSA, EdDSA/Ed25519, ECDH, X25519, DH, DSA). IR
                 8547 Tables 2 and 4 (RSA, ECDSA, EdDSA, finite-field and elliptic-curve DH and MQV):
                 deprecated after 2030, disallowed after 2035. DSA is not in Table 2, and IR 8547 sec. 2.1.1
                 names the algorithms the current revision of FIPS 186 specifies as ECDSA, RSA and EdDSA.
                 THESE ARE THE MIGRATION TARGETS.
  BROKEN      : broken or withdrawn primitives, flagged regardless of quantum: MD5, MD4, MD2 and SHA-1
                 (SHA-1 is deprecated and disallowed in FIPS-validated modules after 2030, IR 8547 Table 8;
                 the class of the others is this tool's), DES (a 56-bit key) and 3DES, RC4, SSL and TLS
                 before 1.2, a JWS header with `alg` none.
  WEAK-RNG    : non-cryptographic RNG (`random`, Mersenne Twister): must never key material. Reported; it does
                 not change the verdict, since whether a value keys anything is not shown by the source.
  REVIEW      : a general crypto LIBRARY import (cryptography, PyCrypto, nacl, OpenSSL) whose
                 default suite is classical; the specific algorithm needs manual confirmation. Also: password
                 KDFs (their strength is their parameters), ciphers and hashes that are not NIST algorithms and
                 not classed by strength (Blowfish, RC2, CAST5, IDEA, SEED, RIPEMD-160, SM3), hash-based
                 signatures NIST does not approve (Lamport, an unnamed Merkle scheme), the round-3 names
                 Dilithium, Kyber and SPHINCS+ (not the FIPS algorithms), and a vulnerable or broken
                 algorithm's name used only as a variable, attribute, function or class name.
NSA's CNSA 2.0 is a separate profile for national security systems, with its own parameter choices; no class
here is drawn from it, and SAFE does not mean CNSA 2.0 compliant.

SCOPE (in the report, verbatim): static analysis names the primitives a codebase references;
it cannot prove a referenced primitive is reached at runtime, nor infer a key size that is
computed dynamically, nor see crypto behind obfuscation, and it reads Python only. It produces
an inventory of the primitives it knows plus a post-quantum status, not a proof of
cryptographic soundness, and NOTHING-VULNERABLE-FOUND means exactly that.

Usage:
    python -m entrovouch.cbom <target_dir> [--json out.json] [--md out.md]
Exit code 0 = NOTHING-VULNERABLE-FOUND. 1 = MIGRATION-NEEDED / BROKEN-CRYPTO / REVIEW-NEEDED. 2 = nothing was
scanned (NOT-ANALYSED).
"""
from __future__ import annotations

import argparse
import hashlib
import ast
import warnings
import json
import re
import sys
from dataclasses import dataclass, field, asdict, replace
from datetime import datetime, timezone
from pathlib import Path

from ._cli import missing_folder, run, write_text
from ._version import __version__

from .no_egress_auditor import (
    _sign, SKIP_DIRS, canonical_body, verify_report,
    _file_digest, _tree_digest, tree_listing_digest, reproducible_body, _subject_name, _rel, _read_python_source,
    markdown_cell, markdown_code, python_units, NotPythonNotebook, PythonNotDecodable, _python_refusal,
)
from .manifests import tree_files
from .signer import ALGORITHM, UNSIGNED, MerkleSigner, SignerError
from ._pem import armour_with_key
from . import _reads
from ._parse import parse_python

# ---------------------------------------------------------------------------
# Classification tables. (primitive, category, quantum-status)
#
# Sources for every status below (read 2026-11-15 at csrc.nist.gov):
#   NIST IR 8547 (final, October 2026), https://doi.org/10.6028/NIST.IR.8547 (the PDF at
#     https://nvlpubs.nist.gov/nistpubs/ir/2026/NIST.IR.8547.pdf, SHA-256
#     3049cdfdd7c20417cf588a3d55ace6e8813982d1499502b7ef69e9593b2dc280): sec. 4.1.3 and Tables 6
#     and 8 (symmetric and hash: 128-bit classical security or more is at least Category 1; the 112-bit
#     level, SHA-224, SHA-512/224 and SHA3-224, is disallowed in 2030; SHA-1 is deprecated), Tables 2 and 4
#     (quantum-vulnerable signatures and key establishment: deprecated after 2030, disallowed after 2035),
#     Tables 3 and 5 (the approved post-quantum schemes), secs. 2.1.1 and 2.1.2 (FN-DSA and HQC under
#     development, not final).
#   NIST SP 800-131A Rev. 3 (initial public draft, 2024-10-21): proposes retiring SHA-1, the 224-bit hashes
#     and ECB, and the move from 112-bit to 128-bit security strength. A draft, cited for the schedule only.
# BLAKE2, ChaCha20, Salsa20, Camellia and Poly1305 are not NIST algorithms; they are classed by the same
# security-strength rule, and that classing is this tool's, not NIST's.
# ---------------------------------------------------------------------------
# hashlib.<attr> constructors + hashlib.new("<name>")
HASHES = {
    "sha3_512": ("SHA3-512", "hash", "SAFE"),
    "sha3_384": ("SHA3-384", "hash", "SAFE"),
    "sha512": ("SHA-512", "hash", "SAFE"),
    "sha512_256": ("SHA-512/256", "hash", "SAFE"),
    "sha384": ("SHA-384", "hash", "SAFE"),
    "shake_256": ("SHAKE256", "hash", "SAFE"),
    "blake2b": ("BLAKE2b", "hash", "SAFE"),
    "sha3_256": ("SHA3-256", "hash", "SAFE"),
    "sha256": ("SHA-256", "hash", "SAFE"),
    "sha224": ("SHA-224", "hash", "112-BIT"),
    "sha3_224": ("SHA3-224", "hash", "112-BIT"),
    "sha512_224": ("SHA-512/224", "hash", "112-BIT"),
    "shake_128": ("SHAKE128", "hash", "SAFE"),
    "blake2s": ("BLAKE2s", "hash", "SAFE"),
    "md5": ("MD5", "hash", "BROKEN"),
    "sha1": ("SHA-1", "hash", "BROKEN"),
}
# stdlib crypto modules by import name
STDLIB_MODULE = {
    "hmac": ("HMAC", "mac", "SAFE"),
    "secrets": ("secrets-CSPRNG", "rng", "SAFE"),
    "random": ("random-MersenneTwister", "rng", "WEAK-RNG"),
}
# PyNaCl holds public-key, secret-key, hashing and password-hashing modules; what a line imports decides which.
NACL_PUBLIC = ("libsodium/NaCl (Curve25519/Ed25519)", "signature/kem", "VULNERABLE")
NACL_PARTS = {
    **{k: NACL_PUBLIC for k in ("public", "signing", "crypto_box", "crypto_sign", "crypto_kx", "crypto_scalarmult",
                                "crypto_core")},
    **{k: ("libsodium/NaCl secret-key (XSalsa20/ChaCha20-Poly1305, AES-GCM)", "cipher", "SAFE")
       for k in ("secret", "crypto_aead", "crypto_secretbox", "crypto_secretstream")},
    **{k: ("libsodium/NaCl hashing (BLAKE2b, SipHash, SHA-2)", "hash", "SAFE")
       for k in ("hash", "hashlib", "crypto_generichash", "crypto_shorthash", "crypto_hash")},
    **{k: ("libsodium/NaCl password hashing (Argon2, scrypt)", "kdf", "REVIEW") for k in ("pwhash", "crypto_pwhash")},
    "randombytes": ("libsodium randombytes (CSPRNG)", "rng", "SAFE"),
    # helpers with no primitive in them
    **{k: None for k in ("exceptions", "encoding", "utils", "sodium_core")},
}
NACL_WHOLE = ("libsodium/NaCl (algorithm chosen at the call)", "library", "REVIEW")


# the modules whose `encode` and `decode` make and read JWTs (PyJWT, python-jose)
_JWT_MODULES = {"jwt", "jose", "jose.jwt"}


def _jwt_operation(call: ast.Call, aliases: dict, from_jwt: dict) -> str | None:
    """`encode` or `decode` when the call reaches a JWT library's: `jwt.decode`, `j.decode` after `import jwt as j`,
    `jose.jwt.decode`, `jwt.decode` after `from jose import jwt`, `decode` after `from jwt import decode`."""
    f = call.func
    if isinstance(f, ast.Name):
        op = from_jwt.get(f.id)
        return op if op in ("encode", "decode") else None
    if not (isinstance(f, ast.Attribute) and f.attr in ("encode", "decode")):
        return None
    owner = f.value
    if isinstance(owner, ast.Name):
        if owner.id in ("jwt", "jose_jwt", "pyjwt") or from_jwt.get(owner.id) == "module" \
                or aliases.get(owner.id) in _JWT_MODULES - {"jose"}:
            return f.attr
        return None
    if isinstance(owner, ast.Attribute) and owner.attr == "jwt" and isinstance(owner.value, ast.Name) \
            and aliases.get(owner.value.id, owner.value.id) == "jose":
        return f.attr
    return None


class _NameUses:
    """For each plain name in a file, the attributes read on it (`name.attr`) and the values assigned to it
    (`name = ...`), gathered in one walk so that each import asks in constant time."""

    def __init__(self, tree: ast.AST):
        self.attrs: dict[str, set] = {}
        self.assigned: dict[str, list] = {}
        for n in ast.walk(tree):
            if isinstance(n, ast.Attribute) and isinstance(n.value, ast.Name):
                self.attrs.setdefault(n.value.id, set()).add(n.attr)
            elif isinstance(n, ast.Assign):
                for t in n.targets:
                    if isinstance(t, ast.Name):
                        self.assigned.setdefault(t.id, []).append(n.value)


def _only_compare_digest(tree: "ast.AST | _NameUses", name: str) -> bool:
    """Is every use of the module bound to `name` (`hmac`, `secrets`) its `compare_digest`?"""
    uses = tree if isinstance(tree, _NameUses) else _NameUses(tree)
    return uses.attrs.get(name, set()) == {"compare_digest"}


def _only_system_random(tree: "ast.AST | _NameUses", name: str) -> bool:
    """Is every use of the module bound to `name` (`random`) its `SystemRandom` class?"""
    uses = tree if isinstance(tree, _NameUses) else _NameUses(tree)
    attrs = uses.attrs.get(name, set())
    # `random = random.SystemRandom()`: the name is the generator from then on, and its methods are the generator's
    rebound = uses.assigned.get(name, [])
    if rebound and all(isinstance(v, ast.Call) and isinstance(v.func, ast.Attribute) and v.func.attr == "SystemRandom"
                       and isinstance(v.func.value, ast.Name) and v.func.value.id == name for v in rebound):
        return True
    return bool(attrs) and attrs <= {"SystemRandom"}


def nacl_classes(module: str, names: list[str]) -> list[tuple[str, str, str]]:
    """`import nacl.encoding` is a helper, `from nacl.secret import SecretBox` a symmetric cipher, `from nacl import
    signing` Ed25519; `import nacl` or `nacl.bindings` as a whole names no algorithm."""
    parts = module.split(".")
    if len(parts) > 1 and parts[-1] in NACL_PARTS:
        hit = NACL_PARTS[parts[-1]]
        return [hit] if hit else []
    if len(parts) > 2 and parts[1] == "bindings" and parts[-1] == "utils":
        return []
    if module == "nacl" and names:
        found = [NACL_PARTS.get(n, NACL_WHOLE) for n in names]
        return list(dict.fromkeys(h for h in found if h))
    return [NACL_WHOLE]


# third-party / classical public-key libraries (import name -> classification)
LIB_MODULE = {
    "rsa": ("RSA", "signature/kem", "VULNERABLE"),
    "ecdsa": ("ECDSA", "signature", "VULNERABLE"),
    "nacl": ("libsodium/NaCl (Curve25519/Ed25519)", "signature/kem", "VULNERABLE"),
    "cryptography": ("pyca/cryptography (classical default suite)", "library", "REVIEW"),
    "Crypto": ("PyCryptodome (classical default suite)", "library", "REVIEW"),
    "Cryptodome": ("PyCryptodome (classical default suite)", "library", "REVIEW"),
    "OpenSSL": ("pyOpenSSL", "library", "REVIEW"),
    "gnupg": ("GnuPG wrapper", "library", "REVIEW"),
    # JWT. A CBOM exists to find the quantum-vulnerable signatures a migration has to
    # replace, and in a web service those mostly live in a JWT: `algorithm="RS256"` is RSA.
    "jwt": ("PyJWT (algorithm-dependent: see JWS alg tokens)", "library", "REVIEW"),
    "jose": ("python-jose (algorithm-dependent)", "library", "REVIEW"),
    "authlib": ("Authlib (algorithm-dependent)", "library", "REVIEW"),
    "josepy": ("josepy (JOSE)", "library", "REVIEW"),
    # Password hashing / KDFs: standard cryptographic-asset-inventory items.
    "bcrypt": ("bcrypt", "kdf", "REVIEW"),
    "argon2": ("Argon2", "kdf", "REVIEW"),
    "passlib": ("passlib (algorithm-dependent)", "library", "REVIEW"),
    "paramiko": ("paramiko (SSH; key classes name the algorithm)", "library", "REVIEW"),
    "M2Crypto": ("M2Crypto (OpenSSL binding, classical default suite)", "library", "REVIEW"),
    "tink": ("Tink (key templates name the algorithm)", "library", "REVIEW"),
    "pqcrypto": ("pqcrypto (PQC bindings)", "library", "REVIEW"),
    "oqs": ("liboqs wrapper (PQC; algorithm named at the call)", "library", "REVIEW"),
    "kyber_py": ("kyber-py (ML-KEM)", "kem", "SAFE"),
    "dilithium_py": ("dilithium-py (ML-DSA)", "signature", "SAFE"),
}
# paramiko key classes: the class names the algorithm.
PARAMIKO_KEYS = {
    "RSAKey": ("RSA", "signature/kem", "VULNERABLE"), "DSSKey": ("DSA", "signature", "VULNERABLE"),
    "ECDSAKey": ("ECDSA/EC", "signature", "VULNERABLE"), "Ed25519Key": ("Ed25519", "signature", "VULNERABLE"),
}
# pyca/cryptography asymmetric modules: the module names the algorithm family.
PYCA_ASYMMETRIC = {
    "rsa": ("RSA", "signature/kem", "VULNERABLE"), "dsa": ("DSA", "signature", "VULNERABLE"),
    "ec": ("ECDSA/EC", "signature", "VULNERABLE"), "dh": ("Diffie-Hellman (finite field)", "kem", "VULNERABLE"),
    "ed25519": ("Ed25519", "signature", "VULNERABLE"), "ed448": ("Ed448", "signature", "VULNERABLE"),
    "x25519": ("X25519/Curve25519", "kem", "VULNERABLE"), "x448": ("X448", "kem", "VULNERABLE"),
}
# pyOpenSSL key-type constants: `crypto.TYPE_RSA`.
PYOPENSSL_TYPES = {
    "TYPE_RSA": ("RSA", "signature/kem", "VULNERABLE"), "TYPE_DSA": ("DSA", "signature", "VULNERABLE"),
    "TYPE_EC": ("ECDSA/EC", "signature", "VULNERABLE"), "TYPE_DH": ("Diffie-Hellman (finite field)", "kem", "VULNERABLE"),
}
# `ssl.TLSVersion.<member>` values below TLS 1.2.
TLS_VERSION_MEMBERS = {
    "SSLv3": ("SSL 3.0 (TLSVersion)", "protocol", "BROKEN"), "TLSv1": ("TLS 1.0 (TLSVersion)", "protocol", "BROKEN"),
    "TLSv1_1": ("TLS 1.1 (TLSVersion)", "protocol", "BROKEN"),
}
# Block-cipher modes that need a person to look: ECB encrypts equal blocks to equal blocks.
CIPHER_MODES = {"MODE_ECB": ("ECB mode", "cipher-mode", "REVIEW"), "ECB": ("ECB mode", "cipher-mode", "REVIEW")}
# TLS protocol constants and verification switches in the standard library's ssl module.
SSL_ATTRS = {
    "PROTOCOL_SSLv2": ("SSL 2.0 protocol constant", "protocol", "BROKEN"),
    "PROTOCOL_SSLv3": ("SSL 3.0 protocol constant", "protocol", "BROKEN"),
    "PROTOCOL_TLSv1": ("TLS 1.0 protocol constant", "protocol", "BROKEN"),
    "PROTOCOL_TLSv1_1": ("TLS 1.1 protocol constant", "protocol", "BROKEN"),
    "_create_unverified_context": ("TLS certificate verification disabled", "protocol", "REVIEW"),
    "CERT_NONE": ("TLS certificate verification disabled (CERT_NONE)", "protocol", "REVIEW"),
}
# The openssl and ssh-keygen command lines that generate or handle keys.
OPENSSL_SUBCOMMANDS = {
    "genrsa": ("RSA", "signature/kem", "VULNERABLE"), "rsa": ("RSA", "signature/kem", "VULNERABLE"),
    "rsautl": ("RSA", "signature/kem", "VULNERABLE"), "ecparam": ("ECDSA/EC", "signature", "VULNERABLE"),
    "ec": ("ECDSA/EC", "signature", "VULNERABLE"), "dsaparam": ("DSA", "signature", "VULNERABLE"),
    "gendsa": ("DSA", "signature", "VULNERABLE"), "dsa": ("DSA", "signature", "VULNERABLE"),
}
SSH_KEYGEN_TYPES = {
    "rsa": ("RSA", "signature/kem", "VULNERABLE"), "dsa": ("DSA", "signature", "VULNERABLE"),
    "ecdsa": ("ECDSA/EC", "signature", "VULNERABLE"), "ed25519": ("Ed25519", "signature", "VULNERABLE"),
    "ecdsa-sk": ("ECDSA/EC", "signature", "VULNERABLE"), "ed25519-sk": ("Ed25519", "signature", "VULNERABLE"),
}
# pyca/cryptography CLASS constructors: `hashes.MD5()`, `algorithms.AES(key)`. The
# hash table above is keyed on `hashlib.<attr>`; these are the same primitives
# reached through the other library everybody uses.
PYCA_HASHES = {
    "MD5": ("MD5", "hash", "BROKEN"), "SHA1": ("SHA-1", "hash", "BROKEN"),
    "SHA224": ("SHA-224", "hash", "112-BIT"), "SHA256": ("SHA-256", "hash", "SAFE"),
    "SHA384": ("SHA-384", "hash", "SAFE"), "SHA512": ("SHA-512", "hash", "SAFE"),
    "SHA3_256": ("SHA3-256", "hash", "SAFE"), "SHA3_512": ("SHA3-512", "hash", "SAFE"),
    "SHA3_224": ("SHA3-224", "hash", "112-BIT"), "SHA3_384": ("SHA3-384", "hash", "SAFE"),
    "SHA512_224": ("SHA-512/224", "hash", "112-BIT"), "SHA512_256": ("SHA-512/256", "hash", "SAFE"),
    "SHAKE128": ("SHAKE128", "hash", "SAFE"), "SHAKE256": ("SHAKE256", "hash", "SAFE"),
    "BLAKE2b": ("BLAKE2b", "hash", "SAFE"), "BLAKE2s": ("BLAKE2s", "hash", "SAFE"),
    "SM3": ("SM3", "hash", "REVIEW"),
}
# PyCryptodome, resolved to the actual primitive. A CBOM exists to say WHICH
# primitives; "classical default suite" is the question restated. In PyCryptodome the
# primitive is the module (`from Crypto.Cipher import AES`), so this resolves at the
# import. The library-level entry remains as a fallback for submodules not named here.
PYCRYPTODOME_PRIMITIVES = {
    # Crypto.Cipher
    "AES": ("AES", "cipher", "SAFE"),
    "ChaCha20": ("ChaCha20", "cipher", "SAFE"),
    "ChaCha20_Poly1305": ("ChaCha20-Poly1305", "cipher", "SAFE"),
    "Salsa20": ("Salsa20", "cipher", "SAFE"),
    "DES": ("DES", "cipher", "BROKEN"),
    "DES3": ("DES/3DES", "cipher", "BROKEN"),
    "ARC4": ("RC4", "cipher", "BROKEN"),
    # 64-bit-block ciphers that are not NIST algorithms, as CAST5, IDEA and SEED: not classed by strength here
    "ARC2": ("RC2", "cipher", "REVIEW"),
    "Blowfish": ("Blowfish", "cipher", "REVIEW"),
    "CAST": ("CAST5", "cipher", "REVIEW"),
    "PKCS1_v1_5": ("RSA PKCS#1 v1.5", "cipher", "VULNERABLE"),
    "PKCS1_OAEP": ("RSA-OAEP", "cipher", "VULNERABLE"),
    # Crypto.Hash
    "MD5": ("MD5", "hash", "BROKEN"),
    "MD4": ("MD4", "hash", "BROKEN"),
    "MD2": ("MD2", "hash", "BROKEN"),
    "SHA1": ("SHA-1", "hash", "BROKEN"),
    # not a NIST algorithm and not broken; 80 bits of collision strength: a person decides, as for SM3
    "RIPEMD160": ("RIPEMD-160", "hash", "REVIEW"),
    "SHA224": ("SHA-224", "hash", "112-BIT"),
    "SHA256": ("SHA-256", "hash", "SAFE"),
    "SHA384": ("SHA-384", "hash", "SAFE"),
    "SHA512": ("SHA-512", "hash", "SAFE"),
    "SHA3_224": ("SHA3-224", "hash", "112-BIT"),
    "SHA3_256": ("SHA3-256", "hash", "SAFE"),
    "SHA3_384": ("SHA3-384", "hash", "SAFE"),
    "SHA3_512": ("SHA3-512", "hash", "SAFE"),
    "SHAKE128": ("SHAKE128", "hash", "SAFE"),
    "SHAKE256": ("SHAKE256", "hash", "SAFE"),
    "BLAKE2b": ("BLAKE2b", "hash", "SAFE"),
    "BLAKE2s": ("BLAKE2s", "hash", "SAFE"),
    "HMAC": ("HMAC", "mac", "SAFE"),
    "CMAC": ("CMAC", "mac", "SAFE"),
    "Poly1305": ("Poly1305", "mac", "SAFE"),
    # Crypto.PublicKey / Signature
    "RSA": ("RSA", "signature/kem", "VULNERABLE"),
    "DSA": ("DSA", "signature", "VULNERABLE"),
    "ECC": ("ECDSA/EC", "signature", "VULNERABLE"),
    "ElGamal": ("ElGamal", "signature/kem", "VULNERABLE"),
    "pkcs1_15": ("RSASSA-PKCS1-v1_5", "signature", "VULNERABLE"),
    "pss": ("RSASSA-PSS", "signature", "VULNERABLE"),
    "DSS": ("DSA/ECDSA signature", "signature", "VULNERABLE"),
    # Crypto.Protocol / Random
    "KDF": ("PyCryptodome KDF (see call site)", "kdf", "REVIEW"),
    # a password-based KDF's strength is its parameters: REVIEW, as through hashlib and by name
    "scrypt": ("scrypt", "kdf", "REVIEW"),
    "PBKDF2": ("PBKDF2", "kdf", "REVIEW"),
    "HKDF": ("HKDF", "kdf", "SAFE"),
}

PYCA_CIPHERS = {
    "AES": ("AES", "cipher", "SAFE"), "AES128": ("AES-128", "cipher", "SAFE"),
    "AES256": ("AES-256", "cipher", "SAFE"), "Camellia": ("Camellia", "cipher", "SAFE"),
    "ChaCha20": ("ChaCha20", "cipher", "SAFE"),
    "TripleDES": ("DES/3DES", "cipher", "BROKEN"), "ARC4": ("RC4", "cipher", "BROKEN"),
    "Blowfish": ("Blowfish", "cipher", "REVIEW"), "CAST5": ("CAST5", "cipher", "REVIEW"),
    "IDEA": ("IDEA", "cipher", "REVIEW"), "SEED": ("SEED", "cipher", "REVIEW"),
}

# KDF / password-hashing constructors reached through hashlib.
KDF_FUNCS = {
    "pbkdf2_hmac": ("PBKDF2-HMAC", "kdf", "REVIEW"),
    "scrypt": ("scrypt", "kdf", "REVIEW"),
}
# Key material embedded in source, matched on the PEM armour itself.
#
# A private key committed to the tree is a cryptographic asset, whatever the code around
# it references. The armour names its own algorithm, so the classification is read from
# the header rather than guessed.
PEM_PATTERNS = [
    (re.compile(r"-----BEGIN RSA PRIVATE KEY-----"),
     ("RSA private key (PEM in source)", "key-material", "VULNERABLE")),
    (re.compile(r"-----BEGIN EC PRIVATE KEY-----"),
     ("EC private key (PEM in source)", "key-material", "VULNERABLE")),
    (re.compile(r"-----BEGIN DSA PRIVATE KEY-----"),
     ("DSA private key (PEM in source)", "key-material", "VULNERABLE")),
    (re.compile(r"-----BEGIN OPENSSH PRIVATE KEY-----"),
     ("OpenSSH private key (in source)", "key-material", "VULNERABLE")),
    (re.compile(r"-----BEGIN PGP PRIVATE KEY BLOCK-----"),
     ("PGP private key (in source)", "key-material", "VULNERABLE")),
    # Unqualified PKCS#8 armour does not name its algorithm, so it is REVIEW.
    (re.compile(r"-----BEGIN(?: ENCRYPTED)? PRIVATE KEY-----"),
     ("PKCS#8 private key (PEM in source, algorithm not stated in armour)",
      "key-material", "REVIEW")),
]
def _hash_key(name: str) -> str:
    """A hash named by string, in every spelling hashlib and hmac accept (`'SHA-1'`, `'sha-256'`, `'sha3-256'`,
    OpenSSL's `'md5-sha1'`), as its `HASHES` key."""
    key = name.strip().lower().replace("-", "_")
    key = re.sub(r"^sha_(?=\d)", "sha", key)
    return "md5" if key == "md5_sha1" else key


# algorithm tokens found in string literals, identifiers and import names (name -> classification).
# Word-boundary matched, case-insensitive: "lamport-merkle-sha3", "ML-DSA", "ML_KEM_768".
TOKENS = [
    # the FIPS names. A round-3 name (`dilithium3`, `kyber768`, `sphincs+`) is not the FIPS algorithm (the round-3
    # schemes and FIPS 203, 204 and 205 do not interoperate), so it is REVIEW: a person checks which one is used.
    (r"ml[-_ ]?dsa", ("ML-DSA (FIPS 204)", "signature", "SAFE")),
    (r"ml[-_ ]?kem", ("ML-KEM (FIPS 203)", "kem", "SAFE")),
    (r"slh[-_ ]?dsa", ("SLH-DSA (FIPS 205)", "signature", "SAFE")),
    (r"dilithium", ("CRYSTALS-Dilithium (round-3 name, not FIPS 204 ML-DSA)", "signature", "REVIEW")),
    (r"kyber", ("CRYSTALS-Kyber (round-3 name, not FIPS 203 ML-KEM)", "kem", "REVIEW")),
    (r"sphincs", ("SPHINCS+ (round-3 name, not FIPS 205 SLH-DSA)", "signature", "REVIEW")),
    (r"\bhqc\b", ("HQC (NIST 2025 backup KEM)", "kem", "PQ-PENDING")),
    # the signature with its parameter set, or its FIPS 206 name: a bare `falcon` is the web framework
    (r"\bfalcon[-_ ]?(?:512|1024|padded)|\bfn[-_]?dsa\b", ("Falcon", "signature", "PQ-PENDING")),
    # hash-based signatures NIST does not approve (NIST approves LMS, HSS, XMSS and XMSS^MT, SP 800-208, and
    # SLH-DSA): a person decides. A Merkle TREE is a data structure, not a signature, and is not a token.
    (r"lamport", ("Lamport OTS (hash-based, not a NIST scheme)", "signature", "REVIEW")),
    (r"merkle[-_ ]?(sig|authority|consent)", ("Merkle signature (hash-based, scheme not named)", "signature", "REVIEW")),
    (r"\bxmss\b", ("XMSS (hash-based)", "signature", "SAFE")),
    (r"\brsa[-_ ]?\d{3,5}\b|\brsa\b", ("RSA", "signature/kem", "VULNERABLE")),
    (r"ecdsa|secp256|secp384|prime256", ("ECDSA/EC", "signature", "VULNERABLE")),
    # `ECDHE-RSA-AES128-GCM-SHA256` (OpenSSL's suite names) names ephemeral ECDH
    (r"\becdhe?\b", ("ECDH", "kem", "VULNERABLE")),
    (r"\bdhe\b", ("Diffie-Hellman", "kem", "VULNERABLE")),
    (r"ed25519", ("Ed25519", "signature", "VULNERABLE")),
    (r"\bed448\b", ("Ed448", "signature", "VULNERABLE")),
    (r"x25519|curve25519", ("X25519/Curve25519", "kem", "VULNERABLE")),
    (r"\bx448\b", ("X448", "kem", "VULNERABLE")),
    # JWA `RSA1_5`: RSA PKCS#1 v1.5 key encryption
    (r"\brsa1_5\b", ("RSA PKCS#1 v1.5", "cipher", "VULNERABLE")),
    # standalone DSA only: the negative lookbehind prevents matching the "dsa" inside
    # ml-dsa / slh-dsa / ecdsa (a "-" or word char before "dsa" blocks the match).
    (r"(?<![-\w])dsa\b", ("DSA", "signature", "VULNERABLE")),
    (r"diffie[-_ ]?hellman", ("Diffie-Hellman", "kem", "VULNERABLE")),
    (r"aes[-_ ]?256|aes256", ("AES-256", "cipher", "SAFE")),
    (r"aes[-_ ]?128|aes128", ("AES-128", "cipher", "SAFE")),
    (r"chacha20", ("ChaCha20", "cipher", "SAFE")),
    # specific DES forms only: bare "des" is dropped (it collides with words like "digest").
    (r"\b3des\b|triple[-_ ]?des|\bdes[-_](cbc|ede|ecb)(?:3|\b)", ("DES/3DES", "cipher", "BROKEN")),
    (r"\brc4\b", ("RC4", "cipher", "BROKEN")),
    # JWS / JWA algorithm identifiers. These are the strings that decide which
    # signature a service actually issues, and they are the most common place a
    # quantum-vulnerable signature hides in an otherwise modern codebase.
    # Matched exactly (they are fixed-width identifiers), case-sensitive-ish via
    # word boundaries so "rs256" in prose still counts but "ers256" does not.
    (r"\brs(256|384|512)\b", ("RSASSA-PKCS1-v1_5 (JWS RSnnn)", "signature", "VULNERABLE")),
    (r"\bps(256|384|512)\b", ("RSASSA-PSS (JWS PSnnn)", "signature", "VULNERABLE")),
    (r"\bes(256k|256|384|512)\b", ("ECDSA (JWS ESnnn)", "signature", "VULNERABLE")),
    (r"\beddsa\b", ("EdDSA (JWS)", "signature", "VULNERABLE")),
    (r"\bhs(256|384|512)\b", ("HMAC-SHA2 (JWS HSnnn)", "mac", "SAFE")),
    (r"\brsa[-_]?oaep\b", ("RSA-OAEP (JWE)", "kem", "VULNERABLE")),
    # A JWT signed with "none" is not a signature at all.
    (r"\balg[\"']?\s*[:=]\s*[\"']none[\"']", ("JWS alg=none (UNSIGNED)", "signature", "BROKEN")),
    (r"pbkdf2(?!_hmac)", ("PBKDF2", "kdf", "REVIEW")),  # _hmac form is caught at the call site
    (r"\bbcrypt\b", ("bcrypt", "kdf", "REVIEW")),
    (r"\bscrypt\b", ("scrypt", "kdf", "REVIEW")),
    (r"argon2(id|i|d)?", ("Argon2", "kdf", "REVIEW")),
]
TOKEN_RES = [(re.compile(pat, re.IGNORECASE), cls) for pat, cls in TOKENS]
# A round-3 name inside a text that also holds the FIPS name (`kyber_py.ml_kem`) is the package's name, not a
# second algorithm.
_FIPS_NAME_OF = {"CRYSTALS-Dilithium (round-3 name, not FIPS 204 ML-DSA)": "ML-DSA (FIPS 204)",
                 "CRYSTALS-Kyber (round-3 name, not FIPS 203 ML-KEM)": "ML-KEM (FIPS 203)",
                 "SPHINCS+ (round-3 name, not FIPS 205 SLH-DSA)": "SLH-DSA (FIPS 205)"}

# Read in string literals only: a variable or a function named `md5` or `sha1` is everywhere (`md5 = hashlib.md5()`,
# `def sha1(path)`), and the call it names is read by the syntax-tree pass. A string naming the hash
# (`HASH = 'md5'`, `'hmac-sha1'`, `"SHA-1"`) is configuration.
STRING_TOKEN_RES = [
    (re.compile(r"\bmd5\b", re.IGNORECASE), HASHES["md5"]),
    (re.compile(r"\bsha-?1\b", re.IGNORECASE), HASHES["sha1"]),
]
# Case-sensitive: the NIST curve names as JOSE, X.509 and TLS write them (`"crv": "P-256"`); `p-256` in other
# text is not read.
CASED_TOKEN_RES = [
    (re.compile(r"(?<![A-Za-z0-9])P-(?:224|256|384|521)(?![A-Za-z0-9])"), ("ECDSA/EC", "signature", "VULNERABLE")),
]
# Signature algorithm names that join the hash and the public-key scheme in one word, as the X.509 and PKCS#1
# object identifier names do (`sha1WithRSAEncryption`, `ecdsa-with-SHA256`, `id-dsa-with-sha1`): both are used.
_SIG_HASH = r"(md5|sha-?1|sha-?224|sha-?256|sha-?384|sha-?512)"
_SIG_ALG_RE = re.compile(r"(?<![A-Za-z0-9])(?:" + _SIG_HASH + r"[-_]?with[-_]?(rsa(?:encryption|-?pss)?|dsa|ecdsa)"
                         r"|(rsa|dsa|ecdsa)[-_]with[-_]" + _SIG_HASH + r")(?![A-Za-z0-9])", re.IGNORECASE)
_SIG_SCHEME = {"rsa": ("RSA", "signature/kem", "VULNERABLE"), "dsa": ("DSA", "signature", "VULNERABLE"),
               "ecdsa": ("ECDSA/EC", "signature", "VULNERABLE")}
# IANA TLS cipher suite names (`TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256`, `SSL_RSA_WITH_RC4_128_MD5`): a closed grammar,
# upper case, `_` between its parts, read part by part. Before `_WITH_` are the key exchange and the authentication,
# after it the bulk cipher; the last part, the MAC or PRF hash, is not reported (an HMAC or a PRF over SHA-1 is not
# the collision use that makes SHA-1 BROKEN).
_TLS_SUITE_RE = re.compile(r"(?<![A-Za-z0-9])(?:TLS|SSL)_((?:[A-Z0-9]+_)*?)WITH_((?:[A-Z0-9]+_)*[A-Z0-9]+)(?![A-Za-z0-9])")
_SUITE_KEY_EXCHANGE = {
    "RSA": ("RSA", "signature/kem", "VULNERABLE"), "ECDHE": ("ECDH", "kem", "VULNERABLE"),
    "ECDH": ("ECDH", "kem", "VULNERABLE"), "DHE": ("Diffie-Hellman", "kem", "VULNERABLE"),
    "DH": ("Diffie-Hellman", "kem", "VULNERABLE"), "ECDSA": ("ECDSA/EC", "signature", "VULNERABLE"),
    "DSS": ("DSA", "signature", "VULNERABLE"),
}
_SUITE_CIPHER = {
    "RC4": ("RC4", "cipher", "BROKEN"), "3DES": ("DES/3DES", "cipher", "BROKEN"), "DES": ("DES/3DES", "cipher", "BROKEN"),
    "DES40": ("DES/3DES", "cipher", "BROKEN"), "RC2": ("RC2", "cipher", "REVIEW"), "IDEA": ("IDEA", "cipher", "REVIEW"),
    "SEED": ("SEED", "cipher", "REVIEW"), "CAMELLIA": ("Camellia", "cipher", "SAFE"),
    "CHACHA20": ("ChaCha20", "cipher", "SAFE"),
}


_TLS_SUITE_START = re.compile(r"(?<![A-Za-z0-9])(?:TLS|SSL)_")
_TLS_SUITE_CHAIN = re.compile(r"(?:[A-Z0-9]+_)*")


def _tls_suites(text: str):
    """The matches `_TLS_SUITE_RE.finditer(text)` gives, read in time in proportion to the text. A suite name starts
    where its prefix does (`TLS_`, `SSL_` after a character that is not a letter or a digit), and what follows the
    prefix is a chain of parts, each ending in `_`. A start inside the chain of a start that found no `WITH_` (and a
    part after it) can find none either, since it reads the same parts from a later one, so it is passed over rather
    than read again to the end of the chain."""
    pos = 0
    for s in _TLS_SUITE_START.finditer(text):
        if s.start() < pos:
            continue
        m = _TLS_SUITE_RE.match(text, s.start())
        if m:
            pos = m.end()
            yield m
        else:
            pos = _TLS_SUITE_CHAIN.match(text, s.end()).end() + 1


def _suite_parts(text: str) -> list[tuple[str, tuple[str, str, str]]]:
    """(part, classification) for each part of each IANA cipher suite name in `text`."""
    out = []
    for m in _tls_suites(text):
        for part in m.group(1).split("_"):
            if part in _SUITE_KEY_EXCHANGE:
                out.append((part, _SUITE_KEY_EXCHANGE[part]))
        cipher = m.group(2).split("_")
        for i, part in enumerate(cipher):
            if part in _SUITE_CIPHER:
                out.append((part, _SUITE_CIPHER[part]))
            elif part == "AES" and i + 1 < len(cipher) and cipher[i + 1] in ("128", "256"):
                out.append((f"AES_{cipher[i + 1]}", (f"AES-{cipher[i + 1]}", "cipher", "SAFE")))
    return out


def _signature_name_parts(text: str) -> list[tuple[str, tuple[str, str, str]]]:
    """(name, classification) for the scheme and the hash of each joined signature-algorithm name in `text`."""
    out = []
    for m in _SIG_ALG_RE.finditer(text):
        hash_name = m.group(1) or m.group(4)
        scheme = (m.group(2) or m.group(3)).lower()
        scheme = "rsa" if scheme.startswith("rsa") else scheme
        out.append((m.group(0), _SIG_SCHEME[scheme]))
        key = _hash_key(hash_name)
        if key in HASHES:
            out.append((m.group(0), HASHES[key]))
    return out

TEXT_EXTS = {".py", ".pyw"}
_QUANTUM_ORDER = {"BROKEN": 0, "VULNERABLE": 1, "WEAK-RNG": 2, "REVIEW": 3,
                  "112-BIT": 4, "PQ-PENDING": 5, "SAFE": 6}


# One parse for every tool: the audited file's warnings set aside, and one depth limit on every Python version
# and every stack (see _parse.py).
_parse_quietly = parse_python



@dataclass
class CryptoUse:
    file: str
    line: int
    primitive: str
    category: str        # hash | mac | signature | kem | cipher | rng | library
    quantum: str         # SAFE | 112-BIT | PQ-PENDING | VULNERABLE | BROKEN | WEAK-RNG | REVIEW
    detail: str

    def key(self):
        return (self.file, self.line, self.primitive, self.quantum)


@dataclass
class CBOM:
    tool: str = "ENTROVOUCH CBOM generator"
    tool_version: str = __version__
    target: str = ""
    scanned_at_utc: str = ""
    files_scanned: int = 0
    # NOTHING-VULNERABLE-FOUND | REVIEW-NEEDED | MIGRATION-NEEDED | BROKEN-CRYPTO | NOT-ANALYSED
    verdict: str = "NOTHING-VULNERABLE-FOUND"
    summary: dict = field(default_factory=dict)   # counts by quantum status
    components: list = field(default_factory=list)
    # Python files that would not parse: their cryptography was NOT inventoried. Never rounds to a clean verdict.
    files_not_parsed: list = field(default_factory=list)
    # directories skipped by name (with their file counts; left out of findings_digest) and links not followed
    not_scanned: dict = field(default_factory=dict)
    scope_statement: str = (
        "Static analysis of Python source names the cryptographic primitives a codebase REFERENCES; "
        "it cannot prove a referenced primitive is reached at runtime, cannot always infer a "
        "dynamically-computed key SIZE, cannot see crypto behind obfuscation, and reads no language "
        "but Python. It is an inventory of the primitives this tool knows plus a post-quantum status, "
        "NOT a proof of cryptographic soundness. The statuses follow NIST IR 8547 (October 2026): "
        "VULNERABLE is public-key cryptography NIST deprecates after 2030 and disallows after 2035, and DSA, "
        "which IR 8547 does not list among the algorithms the current FIPS 186 specifies; 112-BIT "
        "is a hash at the 112-bit level NIST disallows in 2030; PQ-PENDING is a post-quantum algorithm whose "
        "NIST standard is not final; SAFE is what NIST does not ask to migrate, and is not a CNSA 2.0 "
        "statement. NOTHING-VULNERABLE-FOUND means nothing vulnerable came "
        "to this tool's attention in the files it read; REVIEW-NEEDED means nothing was classified "
        "vulnerable or broken and at least one component (a library whose algorithm is chosen at the "
        "call, ECB mode, a switch) needs a person to classify it, or a Python file would not parse and is listed in "
        "files_not_parsed; NOT-ANALYSED means no file was read."
    )
    # What was inventoried, not merely what it was called: the in-toto subject binding.
    subject: list = field(default_factory=list)
    subject_digest: str = ""
    # every file in the tree, by name and content: matched by VEX and CSAF against a key-provenance report
    tree_listing_digest: str = ""
    # Reproducible across runs: excludes scanned_at_utc and every issuance field.
    findings_digest: str = ""
    content_hash: str = ""
    # Deprecated: an HMAC keyed by public text, emitted for old readers and never consulted.
    integrity_tag: str = ""
    # True when the token sweep and the armour check were suppressed for this tool's own source.
    # Travels INTO the signed report, so the suppression is part of the
    # attested record rather than an undisclosed behaviour.
    self_scan_suppressed: bool = False
    # The Python that parsed the tree, as major.minor (issuance metadata, outside the findings digest).
    parser_python: str = ""
    signature_algorithm: str = UNSIGNED
    signature: dict | None = None
    public_root: str = ""


# ---------------------------------------------------------------------------
# AST pass: real usage of stdlib crypto + library imports
# ---------------------------------------------------------------------------
def _attr_root(node: ast.AST) -> str:
    """Left-most Name of an attribute chain, e.g. hashlib.sha3_256 -> 'hashlib'."""
    while isinstance(node, ast.Attribute):
        node = node.value
    return node.id if isinstance(node, ast.Name) else ""


_TYPING_MODULES = {"typing", "typing_extensions"}


def _dotted_name(node: ast.AST) -> str:
    """`cast`, `typing.cast`, `t.cast`; empty for anything that is not a plain name or a chain of attributes."""
    parts = []
    while isinstance(node, ast.Attribute):
        parts.append(node.attr)
        node = node.value
    return ".".join([node.id] + parts[::-1]) if isinstance(node, ast.Name) else ""


def _unpacked_dict(value: ast.AST, dict_bound: dict, casts: set) -> dict | None:
    """The keyword arguments a `**value` passes, when the line or the file settles all of them: a dictionary written
    out with string keys (`**{"usedforsecurity": False}`) or `dict(usedforsecurity=False)`, either one through
    `typing.cast(T, ...)` (which returns its second argument unchanged) or under a name the file binds once. A
    dictionary with any other key (a name, another dictionary unpacked into it) settles nothing, since that key
    could be the same word."""
    for _ in range(4):
        if isinstance(value, ast.Name) and len(dict_bound.get(value.id, ())) == 1:
            value = dict_bound[value.id][0]
        elif isinstance(value, ast.Call) and len(value.args) == 2 and not value.keywords \
                and _dotted_name(value.func) in casts:
            value = value.args[1]
        else:
            break
    if isinstance(value, ast.Dict):
        if not all(isinstance(k, ast.Constant) and isinstance(k.value, str) for k in value.keys):
            return None
        return {k.value: v for k, v in zip(value.keys, value.values)}      # (a repeated key: the last one counts)
    if isinstance(value, ast.Call) and isinstance(value.func, ast.Name) and value.func.id == "dict" \
            and not value.args and all(kw.arg is not None for kw in value.keywords):
        return {kw.arg: kw.value for kw in value.keywords}
    return None


def _declared_not_for_security(call: ast.Call, dict_bound: dict, casts: set) -> bool:
    """`usedforsecurity=False` passed to a hashlib constructor, as a keyword or inside a `**` dictionary that the
    line or the file settles."""
    for kw in call.keywords:
        if kw.arg == "usedforsecurity":
            value = kw.value
        elif kw.arg is None:
            value = (_unpacked_dict(kw.value, dict_bound, casts) or {}).get("usedforsecurity")
        else:
            continue
        if isinstance(value, ast.Constant) and value.value is False:
            return True
    return False


def _settled_names(tree: ast.AST) -> dict:
    """{name: [value]} for each plain name whose one value the whole file settles, for reading a `**name` flag:
    bound by exactly one `name = ...` and nothing else (no other assignment, loop, `with`, parameter, import,
    `global`, `except ... as`, deletion or item assignment of that name), and used only as `**name` in a call. Any
    other use could change the dictionary (`name.update(...)`, `name[k] = v`, passing it on, aliasing it), so the
    name then settles nothing and the hash keeps its status. Scope is ignored: a parameter or a local of the same name
    anywhere in the file unsettles it."""
    assigned: dict[str, list] = {}
    stores: dict[str, int] = {}
    loads: dict[str, int] = {}
    unpacked: dict[str, int] = {}
    unsettled: set = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Assign):
            for t in node.targets:
                if isinstance(t, ast.Name):
                    assigned.setdefault(t.id, []).append(node.value)
        if isinstance(node, ast.Name):
            if isinstance(node.ctx, (ast.Store, ast.Del)):
                stores[node.id] = stores.get(node.id, 0) + 1
            else:
                loads[node.id] = loads.get(node.id, 0) + 1
        elif isinstance(node, ast.arg):
            unsettled.add(node.arg)
        elif isinstance(node, (ast.Global, ast.Nonlocal)):
            unsettled.update(node.names)
        elif isinstance(node, ast.ExceptHandler) and node.name:
            unsettled.add(node.name)
        elif isinstance(node, ast.alias):
            unsettled.add((node.asname or node.name).split(".")[0])
        elif isinstance(node, ast.Call):
            for kw in node.keywords:
                if kw.arg is None and isinstance(kw.value, ast.Name):
                    unpacked[kw.value.id] = unpacked.get(kw.value.id, 0) + 1
        name = getattr(node, "name", None) if type(node).__name__ in ("MatchAs", "MatchStar") else None
        if name:
            unsettled.add(name)
        rest = getattr(node, "rest", None) if type(node).__name__ == "MatchMapping" else None
        if rest:
            unsettled.add(rest)
    return {n: v for n, v in assigned.items()
            if len(v) == 1 and stores.get(n) == 1 and n not in unsettled and loads.get(n, 0) == unpacked.get(n, 0)}


_PARSE_FAILURES = (SyntaxError, ValueError, RecursionError, MemoryError)


def _string_value(node: ast.AST | None) -> str | None:
    """The text of a string literal, or of an f-string made only of literal text (`f'md5'`)."""
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    if isinstance(node, ast.JoinedStr) and all(isinstance(v, ast.Constant) and isinstance(v.value, str)
                                               for v in node.values):
        return "".join(v.value for v in node.values)
    return None


# The calls that run a command line, for an openssl or ssh-keygen command given as one string
_COMMAND_CALLS = {"run", "call", "check_call", "check_output", "Popen", "system", "popen", "getoutput",
                  "getstatusoutput"}


def _command_words(call: ast.Call) -> list[str]:
    """The literal words of each command line a call is given: a list or tuple as its first argument or as `args=`,
    or one string to a call that runs a command line (`subprocess.run('openssl genrsa ...', shell=True)`,
    `os.system(...)`). Only literal words are read."""
    candidates = list(call.args[:1]) + [kw.value for kw in call.keywords if kw.arg == "args"]
    fn = call.func
    name = fn.attr if isinstance(fn, ast.Attribute) else getattr(fn, "id", "")
    out = []
    for arg in candidates:
        if isinstance(arg, (ast.List, ast.Tuple)):
            out.append([e.value for e in arg.elts if isinstance(e, ast.Constant) and isinstance(e.value, str)])
        elif name in _COMMAND_CALLS and isinstance(arg, ast.Constant) and isinstance(arg.value, str):
            out.append(arg.value.split())
    # (a list as a later positional argument is read too, as it always was)
    out += [[e.value for e in a.elts if isinstance(e, ast.Constant) and isinstance(e.value, str)]
            for a in call.args[1:] if isinstance(a, (ast.List, ast.Tuple))]
    return out


def _program(word: str) -> str:
    return word.replace("\\", "/").rsplit("/", 1)[-1].lower()


# The openssl commands a report may name as written (OpenSSL's own command list); any other word is a literal of the
# source and may be anything, so it is not shown.
_OPENSSL_COMMAND_WORDS = frozenset(OPENSSL_SUBCOMMANDS) | {
    "asn1parse", "ca", "ciphers", "cmp", "cms", "crl", "crl2pkcs7", "dgst", "dhparam", "enc", "engine", "errstr",
    "fipsinstall", "genpkey", "help", "info", "kdf", "list", "mac", "nseq", "ocsp", "passwd", "pkcs12", "pkcs7",
    "pkcs8", "pkey", "pkeyparam", "pkeyutl", "prime", "rand", "rehash", "req", "s_client", "s_server", "s_time",
    "sess_id", "smime", "speed", "spkac", "srp", "storeutl", "ts", "verify", "version", "x509"}


def _mac_hash_status(status: str) -> tuple[str, str]:
    """The status of the hash an HMAC is built on, and what the report says of it: MD5 and SHA-1 are REVIEW there
    (a MAC over them is not the collision use that makes them BROKEN); any other status is the hash's own."""
    if status == "BROKEN":
        return "REVIEW", ": the hash of an HMAC; a MAC over MD5 or SHA-1 is not the collision use"
    return status, ""


def _hmac_hash_reference(named, aliases: dict, rel: str, line: int, call: str, out: list) -> None:
    """`hmac.new(k, m, hashlib.sha1)`: the hash an HMAC is given as hashlib's constructor, with the HMAC's status. The
    reference itself is then not reported again as a hash used alone (it is on this line already)."""
    if isinstance(named, ast.Attribute) and named.attr in HASHES \
            and aliases.get(_attr_root(named), _attr_root(named)) == "hashlib":
        hp, hc, hq = HASHES[named.attr]
        hq, why = _mac_hash_status(hq)
        out.append(CryptoUse(rel, line, hp, hc, hq, f"{call} with hashlib.{named.attr}{why}"))


def _hmac_digest_arg(call: ast.Call) -> ast.AST | None:
    """The hash a standard-library `hmac.new`, `hmac.HMAC` or `hmac.digest` call is given: its third argument, or
    `digestmod=` / `digest=`. A starred argument before the third leaves the position unknown (`hmac.new(*a, k,
    'md5')`), as in `_mac_hash_args`."""
    if len(call.args) > 2 and not any(isinstance(a, ast.Starred) for a in call.args[:3]):
        return call.args[2]
    return next((kw.value for kw in call.keywords if kw.arg in ("digestmod", "digest")), None)


def _shown_word(word: str, known: frozenset | set | dict) -> str:
    """A subcommand or key type as the report shows it: one of the `known` words as written, anything else not shown
    (it is a literal of the source and may be anything)."""
    return word if word.lower() in known else "(a word not shown)"


class _Rows(list):
    """The components `_check_python_ast` finds. A component whose primitive is in `quiet` (MD5 and SHA-1 at a call
    a test expects to fail that is given one of them by name, `_quiet_hashes`) is not kept: a hash a test expects to
    be refused is not a use of it."""
    quiet: frozenset = frozenset()

    def append(self, use: CryptoUse) -> None:
        if use.primitive not in self.quiet:
            super().append(use)


def _check_python_ast(src: str, path: Path, rel: str, tree: ast.AST | None = None,
                      consumed: set | None = None) -> list[CryptoUse]:
    """The cryptography the syntax tree shows. The ids of the string nodes read as a hash's name are added to
    `consumed`, so the token pass does not read them a second time without their flags."""
    out: list[CryptoUse] = _Rows()
    consumed = set() if consumed is None else consumed
    if tree is None:
        try:
            tree = _parse_quietly(src, str(path))
        except _PARSE_FAILURES:
            return out
    uses = _NameUses(tree)
    reported: set = set()           # (line, primitive) of every component in `out[:len_reported]`
    len_reported = 0

    # Does this FILE use pyca/cryptography at all? The class-constructor detection
    # below is gated on it, so `hashes.MD5()` in an unrelated module is not claimed.
    # Plain substring tests, deliberately: a guard that is always false disables what
    # it guards and raises nothing, and a substring test has no escape to get wrong.
    _pyca = ("from cryptography" in src) or ("import cryptography" in src)
    _pyopenssl = ("from OpenSSL" in src) or ("import OpenSSL" in src)
    _cipher_lib = _pyca or any(t in src for t in ("from Crypto", "import Crypto", "from Cryptodome", "import Cryptodome"))

    aliases: dict[str, str] = {}  # local alias -> real module (import hashlib as hl)
    from_hashlib: dict[str, str] = {}  # `from hashlib import md5 as m` -> {"m": "md5"}
    # callables that take a hash by name: `from hashlib import new`, `from hmac import HMAC as H` -> {"H": ("hmac", ...)}
    from_named_hash: dict[str, tuple[str, str]] = {}
    # `from jwt import decode as d`, `from jose import jwt`: names that reach a JWT library's encode or decode
    from_jwt: dict[str, str] = {}
    # pyca's `hashes` and `algorithms` modules under any name (`from cryptography.hazmat.primitives import hashes as
    # H`), and the classes imported from them (`from cryptography.hazmat.primitives.hashes import MD5`)
    pyca_hash_modules = {"hashes", "_hashes"}
    pyca_cipher_modules = {"algorithms", "_algorithms"}
    from_pyca: dict[str, tuple[str, str, str]] = {}
    # `from ssl import PROTOCOL_TLSv1 as P`: names bound to the ssl module's constants
    from_ssl: dict[str, str] = {}
    _hashes_mod, _algorithms_mod = "cryptography.hazmat.primitives.hashes", \
        "cryptography.hazmat.primitives.ciphers.algorithms"
    for node in ast.walk(tree):
        if isinstance(node, ast.ImportFrom) and not node.level and node.module in (
                "cryptography.hazmat.primitives", "cryptography.hazmat.primitives.ciphers"):
            for a in node.names:
                if a.name == "hashes":
                    pyca_hash_modules.add(a.asname or a.name)
                elif a.name == "algorithms":
                    pyca_cipher_modules.add(a.asname or a.name)
        elif isinstance(node, ast.ImportFrom) and not node.level and node.module in (_hashes_mod, _algorithms_mod):
            table = PYCA_HASHES if node.module == _hashes_mod else PYCA_CIPHERS
            for a in node.names:
                if a.name in table:
                    from_pyca[a.asname or a.name] = table[a.name]
        elif isinstance(node, ast.Import):
            for a in node.names:
                if a.asname and a.name == _hashes_mod:
                    pyca_hash_modules.add(a.asname)
                elif a.asname and a.name == _algorithms_mod:
                    pyca_cipher_modules.add(a.asname)
        if isinstance(node, ast.ImportFrom) and not node.level and node.module == "ssl":
            for a in node.names:
                if a.name in SSL_ATTRS:
                    from_ssl[a.asname or a.name] = a.name
        if isinstance(node, ast.ImportFrom) and (node.module or "") == "hashlib":
            for a in node.names:
                if a.name == "*":
                    # `from hashlib import *` binds every constructor under its own name
                    from_hashlib.update({k: k for k in (*HASHES, *KDF_FUNCS)})
                    from_named_hash["new"] = ("hashlib", "new")
                elif a.name in HASHES or a.name in KDF_FUNCS:
                    from_hashlib[a.asname or a.name] = a.name
                elif a.name == "new":
                    from_named_hash[a.asname or a.name] = ("hashlib", "new")
        elif isinstance(node, ast.ImportFrom) and (node.module or "") == "hmac":
            for a in node.names:
                if a.name in ("HMAC", "new", "digest"):
                    from_named_hash[a.asname or a.name] = ("hmac", a.name)
        elif isinstance(node, ast.ImportFrom) and (node.module or "") in _JWT_MODULES:
            for a in node.names:
                if a.name in ("encode", "decode"):
                    from_jwt[a.asname or a.name] = a.name
                elif a.name == "jwt":
                    from_jwt[a.asname or a.name] = "module"
    # every value each plain name is bound to in the file (`opts = {"verify_signature": False}`)
    dict_bound: dict[str, list] = {}
    # the names that reach `typing.cast`, which returns its second argument unchanged (`from typing import cast`;
    # `import typing as t` gives `t.cast`)
    casts: set[str] = set()
    # the names whose one dictionary the whole file settles, for `**name` flags: a name settles the flag only when
    # nothing else in the file can change the dictionary (`_settled_names`)
    settled = _settled_names(tree)
    # the argument that is the hash of an HMAC, a one-time password or an HMAC-based KDF, at the position its library
    # takes it (and a lambda's body given there): a hash found there is the hash of a MAC (`_mac_hash_status`), on
    # every path that reads a hash
    mac_args: set = set()
    mac_names = _mac_names(tree)
    # the strings a test gives straight to a call it expects to fail (`self.assertRaises(ValueError, hashlib.new,
    # "md5")`, `with pytest.raises(ValueError): hashlib.new("md5")`): the hash they name is not a use of it
    expected = _expected_to_fail(tree)
    # the ids of the reads of each plain name
    name_loads: dict[str, list] = {}
    for node in ast.walk(tree):
        if isinstance(node, ast.Assign):
            for t in node.targets:
                if isinstance(t, ast.Name):
                    dict_bound.setdefault(t.id, []).append(node.value)
        elif isinstance(node, ast.ImportFrom) and (node.module or "") in _TYPING_MODULES:
            casts.update(a.asname or a.name for a in node.names if a.name == "cast")
        elif isinstance(node, ast.Import):
            casts.update((a.asname or a.name) + ".cast" for a in node.names if a.name in _TYPING_MODULES)
        elif isinstance(node, ast.Name) and isinstance(node.ctx, ast.Load):
            name_loads.setdefault(node.id, []).append(id(node))
        if isinstance(node, ast.Call):
            for a in _mac_hash_args(node, mac_names):
                mac_args.add(id(a))
                if isinstance(a, ast.Lambda):
                    mac_args.add(id(a.body))

    def mac(q: str, node: ast.AST) -> tuple[str, str]:
        """The status of a hash found at `node`, and what the report adds: an HMAC's is `_mac_hash_status`."""
        return _mac_hash_status(q) if id(node) in mac_args else (q, "")

    only_mac: dict[str, bool] = {}

    def read_only_as_mac_hash(name: str) -> bool:
        """Every read of `name` in the file is the hash of an HMAC or a KDF; decided once per name."""
        if name not in only_mac:
            reads = name_loads.get(name, [])
            only_mac[name] = bool(reads) and all(r in mac_args for r in reads)
        return only_mac[name]

    for node in ast.walk(tree):
        out.quiet = _quiet_hashes(node, expected)
        # imports: stdlib crypto modules + classical libraries
        if isinstance(node, ast.Import):
            for a in node.names:
                top = a.name.split(".")[0]
                aliases[a.asname or a.name] = a.name
                # `import Crypto.Cipher.AES`: the primitive is the tail, same
                # as the `from` forms below.
                tail = a.name.split(".")[-1]
                if top in ("Crypto", "Cryptodome") and tail in PYCRYPTODOME_PRIMITIVES:
                    p_, c_, q_ = PYCRYPTODOME_PRIMITIVES[tail]
                    out.append(CryptoUse(rel, node.lineno, p_, c_, q_,
                                         f"import {a.name}  [PyCryptodome]"))
                elif a.name == "random" and _only_system_random(uses, a.asname or "random"):
                    # every use is `random.SystemRandom`: the operating system's CSPRNG, not the Mersenne Twister
                    out.append(CryptoUse(rel, node.lineno, "random.SystemRandom-CSPRNG", "rng", "SAFE",
                                         "random.SystemRandom: the operating system's CSPRNG"))
                elif top in ("hmac", "secrets") and _only_compare_digest(uses, a.asname or a.name):
                    pass        # used only for `compare_digest`: a comparison, no MAC and no random number
                elif top in STDLIB_MODULE:
                    p, c, q = STDLIB_MODULE[top]
                    out.append(CryptoUse(rel, node.lineno, p, c, q, f"import {a.name}"))
                elif top == "nacl":
                    for p, c, q in nacl_classes(a.name, []):
                        out.append(CryptoUse(rel, node.lineno, p, c, q, f"import {a.name}"))
                elif top in LIB_MODULE:
                    p, c, q = LIB_MODULE[top]
                    out.append(CryptoUse(rel, node.lineno, p, c, q, f"import {a.name}"))
        elif isinstance(node, ast.ImportFrom):
            mod = node.module or ""
            top = mod.split(".")[0]
            # PyCryptodome names the primitive in the module path, so resolve it
            # here rather than emitting the library placeholder. Two forms:
            #   from Crypto.Cipher import AES      -> the NAME is the primitive
            #   from Crypto.Cipher.AES import new  -> the TAIL is the primitive
            if top in ("Crypto", "Cryptodome"):
                parts = mod.split(".")
                named = [a.name for a in node.names]
                hits = [n for n in named if n in PYCRYPTODOME_PRIMITIVES]
                tail = parts[-1] if len(parts) >= 3 else None
                if hits:
                    for n in hits:
                        p_, c_, q_ = PYCRYPTODOME_PRIMITIVES[n]
                        bound = next((a.asname or a.name for a in node.names if a.name == n), n)
                        why = ""
                        if read_only_as_mac_hash(bound):
                            # every use of the module is as the hash of an HMAC or a KDF (`HMAC.new(k, digestmod=SHA1)`)
                            q_, why = _mac_hash_status(q_)
                        out.append(CryptoUse(rel, node.lineno, p_, c_, q_,
                                             f"from {mod} import {n}  [PyCryptodome]{why}"))
                elif tail in PYCRYPTODOME_PRIMITIVES:
                    p_, c_, q_ = PYCRYPTODOME_PRIMITIVES[tail]
                    out.append(CryptoUse(rel, node.lineno, p_, c_, q_,
                                         f"from {mod} import ...  [PyCryptodome]"))
                else:
                    # A submodule this table does not name: the library entry is reported,
                    # so an unlisted name is never silent.
                    p, c, q = LIB_MODULE[top]
                    out.append(CryptoUse(rel, node.lineno, p, c, q, f"from {mod} import ..."))
            elif mod == "random" and node.names and all(a.name == "SystemRandom" for a in node.names):
                out.append(CryptoUse(rel, node.lineno, "random.SystemRandom-CSPRNG", "rng", "SAFE",
                                     "from random import SystemRandom: the operating system's CSPRNG"))
            elif top in ("hmac", "secrets") and all(a.name == "compare_digest" for a in node.names):
                pass            # `from secrets import compare_digest`: a comparison, no MAC and no random number
            elif top in STDLIB_MODULE:
                p, c, q = STDLIB_MODULE[top]
                out.append(CryptoUse(rel, node.lineno, p, c, q, f"from {mod} import ..."))
            elif top == "nacl" and not node.level:
                for p, c, q in nacl_classes(mod, [a.name for a in node.names]):
                    out.append(CryptoUse(rel, node.lineno, p, c, q, f"from {mod} import ..."))
            elif top in LIB_MODULE:
                p, c, q = LIB_MODULE[top]
                out.append(CryptoUse(rel, node.lineno, p, c, q, f"from {mod} import ..."))
                # the module or class imported names the algorithm family
                if top == "cryptography" and ".asymmetric" in mod:
                    named = [a.name for a in node.names] + [mod.rsplit(".", 1)[-1]]
                    for n in named:
                        if n in PYCA_ASYMMETRIC:
                            p_, c_, q_ = PYCA_ASYMMETRIC[n]
                            out.append(CryptoUse(rel, node.lineno, p_, c_, q_,
                                                 f"from {mod} import ...  [pyca/cryptography {n}]"))
                elif top == "paramiko":
                    for a in node.names:
                        if a.name in PARAMIKO_KEYS:
                            p_, c_, q_ = PARAMIKO_KEYS[a.name]
                            out.append(CryptoUse(rel, node.lineno, p_, c_, q_, f"from paramiko import {a.name}"))

        # `from hashlib import md5` then `md5(...)`: the primitive called by its bare name
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id in from_hashlib:
            algo = from_hashlib[node.func.id]
            p, c, q = HASHES.get(algo) or KDF_FUNCS[algo]
            q, why = mac(q, node)
            out.append(CryptoUse(rel, node.lineno, p, c, q, f"{node.func.id}(...) [from hashlib import {algo}]{why}"))
        if isinstance(node, ast.Name) and isinstance(node.ctx, ast.Load) and node.id in from_hashlib \
                and from_hashlib[node.id] in HASHES and id(node) in mac_args:
            # `from hashlib import sha1` then `hmac.new(k, m, sha1)`: the constructor passed by its name
            p, c, q = HASHES[from_hashlib[node.id]]
            q, why = _mac_hash_status(q)
            out.append(CryptoUse(rel, node.lineno, p, c, q, f"{node.id} [from hashlib import {from_hashlib[node.id]}]{why}"))
        # `from hashlib import new` then `new('sha-1')`, `from hmac import HMAC` then `HMAC(k, m, 'md5')`: the hash
        # named by string, as for the same calls on the module
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id in from_named_hash:
            module, real_name = from_named_hash[node.func.id]
            if module == "hmac":
                p, c, q = STDLIB_MODULE["hmac"]
                out.append(CryptoUse(rel, node.lineno, p, c, q, f"{node.func.id}(...) [from hmac import {real_name}]"))
                named = _hmac_digest_arg(node)
            else:
                named = node.args[0] if node.args else next(
                    (kw.value for kw in node.keywords if kw.arg == "name"), None)
            if isinstance(named, ast.Constant) and isinstance(named.value, str) and _hash_key(named.value) in HASHES:
                consumed.add(id(named))
                hp, hc, hq = HASHES[_hash_key(named.value)]
                hq, why = _mac_hash_status(hq) if module == "hmac" else (hq, "")
                out.append(CryptoUse(rel, node.lineno, hp, hc, hq,
                                     f'{node.func.id}(..., "{named.value}") [from {module} import {real_name}]{why}'))
            elif module == "hmac":
                _hmac_hash_reference(named, aliases, rel, node.lineno, f"{node.func.id}(...)", out)
        # `getattr(hashlib, 'md5')`: the constructor fetched by its name
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id == "getattr" \
                and len(node.args) >= 2 and isinstance(node.args[0], ast.Name) \
                and aliases.get(node.args[0].id, node.args[0].id) == "hashlib":
            attr_name = _string_value(node.args[1])
            if attr_name in HASHES or attr_name in KDF_FUNCS:
                consumed.add(id(node.args[1]))
                p, c, q = HASHES.get(attr_name) or KDF_FUNCS[attr_name]
                q, why = mac(q, node)
                out.append(CryptoUse(rel, node.lineno, p, c, q, f'getattr(hashlib, "{attr_name}"){why}'))
        # `from ssl import PROTOCOL_TLSv1`, then the name used
        if isinstance(node, ast.Name) and isinstance(node.ctx, ast.Load) and node.id in from_ssl:
            p, c, q = SSL_ATTRS[from_ssl[node.id]]
            out.append(CryptoUse(rel, node.lineno, p, c, q, f"{from_ssl[node.id]} [from ssl import]"))
        # pyca's hash and cipher classes imported by name: `from cryptography.hazmat.primitives.hashes import MD5`
        if _pyca and isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id in from_pyca:
            p_, c_, q_ = from_pyca[node.func.id]
            q_, why = mac(q_, node)
            out.append(CryptoUse(rel, node.lineno, p_, c_, q_, f"{node.func.id}()  [pyca/cryptography]{why}"))
        # openssl / ssh-keygen command lines that generate or handle keys
        if isinstance(node, ast.Call):
            for elts in _command_words(node):
                if len(elts) >= 2 and _program(elts[0]) in ("openssl", "openssl.exe"):
                    p, c, q = OPENSSL_SUBCOMMANDS.get(elts[1], ("openssl CLI (subcommand not classified)", "library", "REVIEW"))
                    shown = _shown_word(elts[1], _OPENSSL_COMMAND_WORDS)
                    out.append(CryptoUse(rel, node.lineno, p, c, q, f"openssl {shown} via subprocess"))
                elif elts and _program(elts[0]) in ("ssh-keygen", "ssh-keygen.exe"):
                    kind = elts[elts.index("-t") + 1] if "-t" in elts and elts.index("-t") + 1 < len(elts) else "rsa"
                    p, c, q = SSH_KEYGEN_TYPES.get(kind.lower(), ("ssh-keygen (type not classified)", "library", "REVIEW"))
                    shown = _shown_word(kind, SSH_KEYGEN_TYPES)
                    out.append(CryptoUse(rel, node.lineno, p, c, q, f"ssh-keygen -t {shown} via subprocess"))
        # paramiko key classes anywhere in an attribute chain: `paramiko.RSAKey.generate(...)`
        if isinstance(node, ast.Attribute) and node.attr in PARAMIKO_KEYS \
                and aliases.get(_attr_root(node), _attr_root(node)) == "paramiko":
            p, c, q = PARAMIKO_KEYS[node.attr]
            out.append(CryptoUse(rel, node.lineno, p, c, q, f"paramiko.{node.attr}"))
        # pyOpenSSL key types
        if _pyopenssl and isinstance(node, ast.Attribute) and node.attr in PYOPENSSL_TYPES:
            p, c, q = PYOPENSSL_TYPES[node.attr]
            out.append(CryptoUse(rel, node.lineno, p, c, q, f"OpenSSL.crypto.{node.attr}"))
        # ssl.TLSVersion members below TLS 1.2
        if isinstance(node, ast.Attribute) and node.attr in TLS_VERSION_MEMBERS \
                and isinstance(node.value, ast.Attribute) and node.value.attr == "TLSVersion":
            p, c, q = TLS_VERSION_MEMBERS[node.attr]
            out.append(CryptoUse(rel, node.lineno, p, c, q, f"ssl.TLSVersion.{node.attr}"))
        # ECB mode, in files that use a cipher library
        if _cipher_lib and isinstance(node, ast.Attribute) and node.attr in CIPHER_MODES:
            p, c, q = CIPHER_MODES[node.attr]
            out.append(CryptoUse(rel, node.lineno, p, c, q, f"{node.attr}: equal plaintext blocks encrypt to "
                                 "equal ciphertext blocks"))
        # a JWT signed with `none`, or decoded with its signature check switched off through options
        jwt_op = _jwt_operation(node, aliases, from_jwt) if isinstance(node, ast.Call) else None
        if jwt_op:
            for kw in node.keywords:
                values = kw.value.elts if isinstance(kw.value, (ast.List, ast.Tuple, ast.Set)) else [kw.value]
                if kw.arg in ("algorithm", "algorithms") and any(
                        isinstance(v, ast.Constant) and isinstance(v.value, str) and v.value.lower() == "none"
                        for v in values):
                    out.append(CryptoUse(rel, node.lineno, "JWT 'none' algorithm (unsigned token)", "signature",
                                         "REVIEW", f"jwt.{jwt_op}(..., {kw.arg}=... 'none'): a token with no "
                                         "signature"))
                options = kw.value
                if isinstance(options, ast.Name) and len(dict_bound.get(options.id, ())) == 1:
                    options = dict_bound[options.id][0]       # `options=opts`, with `opts = {...}` bound once
                if kw.arg == "options" and isinstance(options, ast.Dict) and any(
                        isinstance(k, ast.Constant) and k.value == "verify_signature"
                        and isinstance(v, ast.Constant) and v.value is False
                        for k, v in zip(options.keys, options.values)):
                    out.append(CryptoUse(rel, node.lineno, "JWT signature verification disabled (options)",
                                         "signature", "REVIEW", "jwt.decode(..., options={'verify_signature': False}): "
                                         "the signature is not checked"))
        # certificate verification switched off at a call: `verify=False`
        if isinstance(node, ast.Call) and any(
                kw.arg == "verify" and isinstance(kw.value, ast.Constant) and kw.value.value is False
                for kw in node.keywords):
            fn_name = node.func.attr if isinstance(node.func, ast.Attribute) else getattr(node.func, "id", "")
            owner = node.func.value if isinstance(node.func, ast.Attribute) else None
            if jwt_op == "decode":
                # `jwt.decode(token, verify=False)`: the token's signature is not checked
                out.append(CryptoUse(rel, node.lineno, "JWT signature verification disabled (verify=False)",
                                     "signature", "REVIEW", "jwt.decode(..., verify=False): the signature is not "
                                     "checked"))
            elif _tls_call(node):
                out.append(CryptoUse(rel, node.lineno, "TLS certificate verification disabled (verify=False)",
                                     "protocol", "REVIEW", "a call passes verify=False"))
            else:
                # `get_encoding_from_response(r, verify=False)`: a parameter of the same name on a call this line
                # does not tie to TLS. Reported, and the sentence stops at what the line shows.
                out.append(CryptoUse(rel, node.lineno, "verify=False on a call not shown to be TLS", "protocol",
                                     "REVIEW", "a call passes verify=False; whether it switches off certificate "
                                     "checks is NOT shown by this line"))
        # ssl protocol constants and verification switches
        if isinstance(node, ast.Attribute) and node.attr in SSL_ATTRS and aliases.get(_attr_root(node), _attr_root(node)) == "ssl":
            p, c, q = SSL_ATTRS[node.attr]
            out.append(CryptoUse(rel, node.lineno, p, c, q, f"ssl.{node.attr}"))
        # hashlib.<algo>(...)  /  hashlib.new("algo")  /  hmac.new / secrets.* / random.*
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
            root = _attr_root(node.func)
            real = aliases.get(root, root)
            attr = node.func.attr
            if real == "hashlib":
                if attr in HASHES:
                    p, c, q = HASHES[attr]
                    # `usedforsecurity=False` is the codebase answering the question:
                    # Python 3.9+ accepts it to mark a hash as non-security (a checksum,
                    # a cache key, an etag). Downgraded to REVIEW rather than dropped:
                    # the flag is an assertion by the author, and the reader should
                    # still see the primitive with that assertion attached.
                    nonsec = _declared_not_for_security(node, settled, casts)
                    if nonsec and q in {"BROKEN", "112-BIT"}:
                        out.append(CryptoUse(
                            rel, node.lineno, p, c, "REVIEW",
                            f"hashlib.{attr}(..., usedforsecurity=False): declared "
                            "non-security by the author; verify the declaration, do not assume it"))
                    else:
                        q, why = mac(q, node)
                        out.append(CryptoUse(rel, node.lineno, p, c, q, f"hashlib.{attr}(...){why}"))
                elif attr in KDF_FUNCS:
                    p, c, q = KDF_FUNCS[attr]
                    out.append(CryptoUse(rel, node.lineno, p, c, q, f"hashlib.{attr}(...)"))
                    # the hash it is built on, named first (`pbkdf2_hmac("sha1", ...)`), is used too
                    named = node.args[0] if node.args else next(
                        (kw.value for kw in node.keywords if kw.arg == "hash_name"), None)
                    if isinstance(named, ast.Constant) and isinstance(named.value, str) \
                            and _hash_key(named.value) in HASHES:
                        consumed.add(id(named))
                        hp, hc, hq = HASHES[_hash_key(named.value)]
                        hq, why = _mac_hash_status(hq)        # PBKDF2's pseudo-random function is an HMAC
                        out.append(CryptoUse(rel, node.lineno, hp, hc, hq,
                                             f'hashlib.{attr}("{named.value}", ...){why}'))
                elif attr in ("new", "file_digest"):
                    # the algorithm: `new`'s first argument (or `name=`), `file_digest`'s second (or `digest=`); a
                    # name the file binds once to a string is that string
                    if attr == "new":
                        first = node.args[0] if node.args else next(
                            (kw.value for kw in node.keywords if kw.arg == "name"), None)
                    else:
                        first = node.args[1] if len(node.args) > 1 else next(
                            (kw.value for kw in node.keywords if kw.arg == "digest"), None)
                    if isinstance(first, ast.Name) and len(dict_bound.get(first.id, ())) == 1:
                        first = dict_bound[first.id][0]
                    first_text = _string_value(first)       # a literal, or an f-string of literal text only
                    if first_text is not None:
                        nm = _hash_key(first_text)
                        if nm in HASHES:
                            consumed.add(id(first))
                            p, c, q = HASHES[nm]
                            nonsec = _declared_not_for_security(node, settled, casts)
                            if nonsec and q in {"BROKEN", "112-BIT"}:
                                out.append(CryptoUse(rel, node.lineno, p, c, "REVIEW",
                                                     f'hashlib.{attr}("{first_text}", usedforsecurity=False): declared '
                                                     "non-security by the author; verify the declaration, do not "
                                                     "assume it"))
                            else:
                                q, why = mac(q, node)
                                out.append(CryptoUse(rel, node.lineno, p, c, q,
                                                     f'hashlib.{attr}("{first_text}"){why}'))
            elif real == "hmac" and attr != "compare_digest":
                # (`hmac.compare_digest` compares two values in constant time: no MAC is computed)
                p, c, q = STDLIB_MODULE["hmac"]
                out.append(CryptoUse(rel, node.lineno, p, c, q, f"hmac.{attr}(...)"))
                # the hash named by string (`hmac.new(k, m, 'md5')`, `digestmod="sha1"`) is used too
                named = _hmac_digest_arg(node)
                if isinstance(named, ast.Constant) and isinstance(named.value, str):
                    nm = _hash_key(named.value)
                    if nm in HASHES:
                        consumed.add(id(named))
                        hp, hc, hq = HASHES[nm]
                        hq, why = _mac_hash_status(hq)
                        out.append(CryptoUse(rel, node.lineno, hp, hc, hq, f'hmac.{attr}(..., "{named.value}"){why}'))
                else:
                    _hmac_hash_reference(named, aliases, rel, node.lineno, f"hmac.{attr}(...)", out)
            elif real == "secrets" and attr != "compare_digest":
                # (`secrets.compare_digest` is `hmac.compare_digest`: a comparison, no random number)
                p, c, q = STDLIB_MODULE["secrets"]
                out.append(CryptoUse(rel, node.lineno, p, c, q, f"secrets.{attr}(...): CSPRNG"))
            # pyca class constructors. Gated on the FILE importing `cryptography`,
            # because `hashes`, `algorithms`, `AES` and `MD5` are ordinary names and
            # firing on them everywhere would be the false-positive trade this
            # package keeps refusing.
            elif _pyca and attr in PYCA_HASHES and _attr_root(node.func) in pyca_hash_modules:
                p_, c_, q_ = PYCA_HASHES[attr]
                q_, why = mac(q_, node)
                out.append(CryptoUse(rel, node.lineno, p_, c_, q_, f"hashes.{attr}()  [pyca/cryptography]{why}"))
            elif _pyca and attr in PYCA_CIPHERS and _attr_root(node.func) in pyca_cipher_modules:
                p_, c_, q_ = PYCA_CIPHERS[attr]
                out.append(CryptoUse(rel, node.lineno, p_, c_, q_, f"algorithms.{attr}()  [pyca/cryptography]"))
            elif real == "paramiko" and attr in PARAMIKO_KEYS:
                p_, c_, q_ = PARAMIKO_KEYS[attr]
                out.append(CryptoUse(rel, node.lineno, p_, c_, q_, f"paramiko.{attr}(...)"))
            elif real == "os" and attr == "urandom":
                # os.urandom carries the same guarantee as secrets; recognising
                # one and not the other was a recall asymmetry inside a category.
                out.append(CryptoUse(rel, node.lineno, "os.urandom-CSPRNG", "rng", "SAFE",
                                     "os.urandom(...): CSPRNG"))

        # hashlib.<algo> as a bare ATTRIBUTE reference (e.g. hmac.new(k, m, hashlib.sha256) passes
        # the constructor by reference: no Call node). Dedup collapses this with the called form.
        elif isinstance(node, ast.Attribute) and node.attr in HASHES:
            if aliases.get(_attr_root(node), _attr_root(node)) == "hashlib":
                p, c, q = HASHES[node.attr]
                # Skip when the CALL path already reported this exact site. Dedup keys on
                # (file, line, primitive, status) and the call path can report a different
                # status for the same site (`usedforsecurity=False`), so the two would not
                # collapse: a value that is part of a dedup key must not differ between the
                # two paths that report one site.
                # (the sites already reported are kept in a set, brought up to date from `out` as it grows)
                reported.update((u.line, u.primitive) for u in out[len_reported:])
                len_reported = len(out)
                if (node.lineno, p) not in reported:
                    q, why = mac(q, node)
                    out.append(CryptoUse(rel, node.lineno, p, c, q, f"hashlib.{node.attr}{why}"))
    return list(out)


# ---------------------------------------------------------------------------
# Token pass: algorithm names in string literals / identifiers (PQ schemes,
# named suites). AST-scoped to string Constants + identifiers so prose in a
# docstring that just discusses an algorithm does not fire.
# ---------------------------------------------------------------------------
def _check_pem(src: str, rel: str) -> list[CryptoUse]:
    """PEM private-key armour embedded in source.

    Deliberately a RAW TEXT scan, not an AST pass: the armour is what identifies
    the material, and it carries the same weight whether it sits in a string
    literal, a docstring, or a here-doc in a comment. A private key committed to
    a tree is a cryptographic asset by any reading.

    Only the FIRST match per pattern per file is reported: a key is one asset,
    however many lines its base64 body runs to.
    """
    out: list[CryptoUse] = []
    for rx, (prim, cat, status) in PEM_PATTERNS:
        # the armour followed by a key body: a search string, an assertion or a docstring naming it holds no key
        m = armour_with_key(src, rx)
        if m:
            line = src.count("\n", 0, m.start()) + 1
            out.append(CryptoUse(rel, line, prim, cat, status,
                                 f"{m.group(0)}: key material present in the source tree"))
    return out


# The call names that take `verify=` for TLS: an HTTP verb, a client or session, a connection or pool.
_TLS_CALL_NAME = re.compile(r"^(?:get|post|put|patch|delete|head|options|request|send|urlopen|stream|connect)$"
                            r"|client|session|connection|pool|adapter|transport|resource|api$|ssl|tls|https?|url"
                            r"|opener|socket", re.IGNORECASE)
_TLS_HINT_KWARGS = {"secure", "ssl", "ssl_context", "cert", "cert_reqs", "ca_certs", "cafile", "capath", "tls",
                    "client_cert", "verify_ssl", "https", "insecure"}


def _tls_call(call: ast.Call) -> bool:
    """`verify=False` on this call is a certificate check switched off: the call is a request or a client, carries
    another TLS argument, or is given an https address."""
    fn = call.func
    name = fn.attr if isinstance(fn, ast.Attribute) else getattr(fn, "id", "")
    if _TLS_CALL_NAME.search(name or ""):
        return True
    if any(kw.arg in _TLS_HINT_KWARGS for kw in call.keywords):
        return True
    return any(isinstance(a, ast.Constant) and isinstance(a.value, str) and a.value.lower().startswith("https://")
               for a in list(call.args) + [kw.value for kw in call.keywords])


# English function words: a string that holds one is a phrase about an algorithm (`"Use Argon2 or Bcrypt"`,
# `"not-a-scrypt-hash"`), not the name of one.
_PROSE_WORDS = {"a", "an", "the", "not", "no", "is", "are", "use", "for", "or", "and", "with", "of", "to", "be",
                "new", "please", "must", "should", "only"}


def _is_phrase(text: str) -> bool:
    # Words are what whitespace separates: `TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256` and
    # `audience=https://a,signing_algorithm=HS256` are one word each, and both name a real algorithm.
    words = [w.strip(".,:;!?()'\"").lower() for w in text.split()]
    if len(words) >= 2 and any(w in _PROSE_WORDS for w in words):
        return True
    # `"Load RSA private key."`, `"Unrecognized RSA PKCS1 signature alg"`: a sentence or a message, by its words
    plain = [w for w in text.split() if re.fullmatch(r"[a-z]{3,}[.,:;]?", w)]
    if len(words) >= 3 and (len(plain) >= 2 or text.strip().endswith(".")):
        return True
    # `not-a-scrypt-hash`: a negated name, written as one hyphenated word
    return re.match(r"(?:not|no)[-_]", text.strip().lower()) is not None


# The words of a name that says its collection holds what is refused (`WEAK_CIPHERS`, `isInsecure`, `deny_list`); a
# word inside another (`BLOCKCHAIN`, `BLOCK_CIPHERS`) or one that names what is still supported (`LEGACY`) does not
_REFUSAL_WORDS = {"weak", "insecure", "banned", "blocked", "blocklist", "blacklist", "denied", "deny", "denylist",
                  "disallowed", "disallow", "forbidden", "forbid", "rejected", "reject", "unsafe", "deprecated",
                  "excluded", "exclude", "broken", "refused", "refuse", "unsupported", "prohibited", "bad"}


def _refusal_name(name: str) -> bool:
    """A name that says its collection holds what is refused, and not that it is allowed (`ALLOW_WEAK_HASHES`,
    `INSECURE_ALGORITHMS_ENABLED` list what is used)."""
    seq = [w.lower() for w in re.findall(r"[A-Z]+(?![a-z])|[A-Z]?[a-z]+|\d+", name)]
    # an allow word negated by the word before it (`NOT_ALLOWED`, `NO_SUPPORT`, `NON_DEFAULT`) is a refusal word
    negated = {w for prev, w in zip(seq, seq[1:]) if prev in ("not", "no", "non") and w in _ALLOW_WORDS}
    words = set(seq)
    return bool(words & _REFUSAL_WORDS or negated) and not (words & _ALLOW_WORDS) - negated


_ALLOW_WORDS = {"allow", "allowed", "allows", "enable", "enabled", "permit", "permitted", "accept", "accepted",
                "supported", "support", "use", "used", "uses", "default", "defaults"}
_ENUM_BASES = {"Enum", "IntEnum", "StrEnum", "Flag", "IntFlag"}
# An item of an OpenSSL cipher list that excludes (`:!MD5`, `:-RC4`, `!aNULL` first)
_CIPHER_EXCLUSION = re.compile(r"(?:^|[:,])[!-][A-Za-z0-9]")
# An item of an OpenSSL cipher list: a cipher name or keyword (`ECDHE-RSA-AES128-GCM-SHA256`, `aNULL`, `kRSA+AESGCM`,
# `TLSv1.2`, `@SECLEVEL=2`), at most 64 characters, holding an upper-case letter as OpenSSL's names do
_CIPHER_LIST_ITEM = re.compile(r"[A-Za-z0-9+!@=._-]{1,64}")
_UPPER = re.compile(r"[A-Z]")


def _long_cipher_list(node: ast.AST, text: str, fstring_parts: frozenset | set = frozenset()) -> list[str]:
    """The items of `text` when the string `node` holds is an OpenSSL cipher list written with `:` and no white space
    (`'ECDHE-RSA-AES128-GCM-SHA256:...:DES-CBC3-SHA:RC4-SHA'`), else nothing. A digest written `sha256:<hex>`, an
    address or a path is not one. An empty item (a `:` at either end, or `::`) is skipped, as OpenSSL skips it,
    except in the text of an f-string (`fstring_parts`), where a `:` at an end stands beside an interpolation that
    is not read."""
    if not (isinstance(node, ast.Constant) and isinstance(node.value, str)) or re.search(r"\s", node.value):
        return []
    items = text.split(":")
    if id(node) not in fstring_parts:
        items = [t for t in items if t]
    if all(_CIPHER_LIST_ITEM.fullmatch(t) and _UPPER.search(t) for t in items):
        return items
    return []


def _check_tokens(src: str, path: Path, rel: str, tree: ast.AST | None = None, consumed: frozenset | set = frozenset(),
                  established: frozenset | set = frozenset()) -> list[CryptoUse]:
    """Algorithm names in string literals, names and imports. `consumed` holds the ids of the string nodes the
    syntax-tree pass read as a hash's name; `established` the primitives it found in the same source."""
    out: list[CryptoUse] = []
    if tree is None:
        try:
            tree = _parse_quietly(src, str(path))
        except _PARSE_FAILURES:
            return out
    # Names that exclude: the items of a literal collection bound to a name that says it holds what is refused
    # (`WEAK_CIPHERS = [...]`) or checked with `in` inside a function so named (`def is_weak(alg): return alg in
    # (...)`), and an Enum member whose value is a phrase that names no algorithm (`RC4 = "release candidate 4"`).
    # Naming an algorithm to refuse it is not using it. (A collection a library dispatches on, or an Enum of the
    # algorithms it supports, names what it uses.)
    refused = set()
    declared: set = set()       # string arguments of a call that passes `usedforsecurity=False`
    fstring_parts: set = set()  # the text parts of an f-string
    where = _ValueMap(_mac_names(tree))     # where each name and string stands (`_ValueMap`)
    for node in ast.walk(tree):
        where.visit(node)
        if isinstance(node, ast.JoinedStr):
            fstring_parts |= {id(v) for v in node.values if isinstance(v, ast.Constant)}
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) \
                and node.func.attr in ("add_argument", "add_option", "option", "argument"):
            # a command-line option's own name (`parser.add_argument('--rsa-key')`) names an input, not an algorithm
            refused |= {id(a) for a in node.args if isinstance(a, ast.Constant) and isinstance(a.value, str)
                        and a.value.startswith("-")}
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and _refusal_name(node.name):
            for inner in ast.walk(node):
                if isinstance(inner, ast.Compare) and any(isinstance(op, (ast.In, ast.NotIn)) for op in inner.ops):
                    for comp in inner.comparators:
                        if isinstance(comp, (ast.Tuple, ast.List, ast.Set)):
                            refused |= {id(e) for e in comp.elts}
        elif isinstance(node, (ast.Assign, ast.AnnAssign)) and _literal_collection(getattr(node, "value", None)):
            targets = node.targets if isinstance(node, ast.Assign) else [node.target]
            if any(isinstance(t, ast.Name) and _refusal_name(t.id) for t in targets):
                refused |= {id(e) for e in _literal_collection(node.value).elts}
        if isinstance(node, ast.Assign) and isinstance(node.value, ast.Constant) \
                and isinstance(node.value.value, str) and " " in node.value.value.strip() \
                and not _token_hits(node.value.value, in_string=True):
            # a name given a phrase that names no algorithm (`RC4 = "release candidate 4"` in an Enum or anywhere,
            # `PS256 = 'bus line'`): the name is not the algorithm's
            refused |= {id(t) for t in node.targets if isinstance(t, ast.Name)}
        if isinstance(node, ast.Call) and any(kw.arg == "usedforsecurity" and isinstance(kw.value, ast.Constant)
                                              and kw.value.value is False for kw in node.keywords):
            # `obj.new("md5", usedforsecurity=False)`: the author's declaration travels with the name, as at a
            # hashlib call
            declared |= {id(a) for a in node.args if isinstance(a, ast.Constant)}
        if isinstance(node, ast.Call) and _is_message_call(node):
            # the text of a message (`log('RSA failed')`, `raise ValueError(f"no {alg} key")`) names, never configures
            for a in node.args:
                refused |= _message_strings(a)
        elif isinstance(node, ast.Assert) and node.msg is not None:
            refused |= _message_strings(node.msg)
    where.finish()
    where.valued -= _expected_to_fail(tree)     # a hash a test expects to be refused is not a use of it
    name_hits: list[CryptoUse] = []
    for node in ast.walk(tree):
        text = None
        if id(node) in refused:
            continue
        if isinstance(node, (ast.Import, ast.ImportFrom)):
            # module and imported names carry algorithm names too (`from kyber_py.ml_kem import ML_KEM_768`)
            names = [a.name for a in node.names] + ([node.module] if isinstance(node, ast.ImportFrom) and node.module else [])
            for nm in names:
                for tok, (p, c, q) in _token_hits(nm, in_string=False):
                    out.append(CryptoUse(rel, node.lineno, p, c, q, f'token "{tok}" in an imported name'))
            continue
        if isinstance(node, ast.Constant) and isinstance(node.value, str):
            text = node.value
        elif isinstance(node, ast.Name):
            text = node.id
        elif isinstance(node, ast.Attribute):
            text = node.attr
        elif isinstance(node, (ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef)):
            # a test named after an algorithm (`test_pbkdf2_verify_rejects_...`) is a test, not a use of it
            if node.name.lower().startswith("test"):
                continue
            text = node.name
        if not text:
            continue
        if isinstance(node, ast.Constant) and _is_phrase(text):
            continue
        if isinstance(node, ast.Constant) and ":" in text and _CIPHER_EXCLUSION.search(text):
            # an OpenSSL cipher list (`HIGH:!aNULL:!MD5:!RC4`): an item after `!` or `-` is excluded, not used
            text = ":".join(t for t in re.split(r"[:,\s]+", text) if t and t[0] not in "!-")
            if not text:
                continue
        # skip long prose strings (docstrings / paragraphs): a scheme token inside a
        # sentence is documentation, not a declared primitive; we want identifiers and
        # short suite strings like "lamport-merkle-sha3" / "ML-DSA-65".
        pieces = [text]
        if len(text) > 64 or " " in text.strip() and len(text) > 40:
            # an OpenSSL cipher list longer than that is read item by item, as a short one is read
            pieces = _long_cipher_list(node, text, fstring_parts)
            if not pieces:
                continue
        line = getattr(node, "lineno", 0)
        if isinstance(node, ast.Constant):
            hits = [hit for piece in pieces for hit in _token_hits(piece, in_string=True)]
            if len(pieces) > 1:
                # one hit per classification, and a round-3 name dropped where another item gives its FIPS name,
                # as one search of the whole string gives; what follows reads the whole string, so a list's `MD5`
                # or `SHA1` item (the suites with that MAC) is not a hash's name
                firsts: dict = {}
                for tok, cls in hits:
                    firsts.setdefault(cls, (tok, cls))
                hits = _without_round3_names(list(firsts.values()))
            for tok, (p, c, q) in hits:
                if (p, c, q) in (HASHES["md5"], HASHES["sha1"]):
                    if id(node) in consumed:
                        continue    # the hash name a hashlib or hmac call takes: read, with its flags, at the call
                    if _STRING_HASH_TOKEN.fullmatch(tok):
                        # the bare name `md5` / `sha1` is read where the string is a value that names the hash
                        if id(node) not in where.valued or not _names_a_hash(text):
                            continue    # a key, a lookup, a suffix, a header, a label or a refused name: not a use
                        if id(node) in where.mac_valued or _MAC_NAME.match(_fragment(text)):
                            out.append(CryptoUse(rel, line, p, c, "REVIEW", f'token "{tok}" in a string literal '
                                                 "naming an HMAC's hash: a MAC over MD5 or SHA-1 is not the "
                                                 "collision use"))
                            continue
                    if id(node) in declared:
                        out.append(CryptoUse(rel, line, p, c, "REVIEW", f'token "{tok}" in a string literal passed '
                                             "with usedforsecurity=False: declared non-security by the author; verify "
                                             "the declaration, do not assume it"))
                        continue
                # only the token is shown: the rest of the literal may be a password or a key
                out.append(CryptoUse(rel, line, p, c, q, f'token "{tok}" in a string literal'))
        else:
            for tok, (p, c, q) in _token_hits(text, in_string=False):
                if q in ("VULNERABLE", "BROKEN") and id(node) in where.bare:
                    name_hits.append(CryptoUse(rel, line, p, c, q, tok))
                else:
                    out.append(CryptoUse(rel, line, p, c, q, f'token "{tok}" in a name'))
    # A name that only holds a constant or a loop's item (`es256 = 1`, `RSA = 1` in an Enum, `for rsa in a`) says what
    # the code is about, not that it uses the algorithm, and is REVIEW unless the file shows the algorithm otherwise (a
    # call, an import, a string, or the name used). A name through which the code acts (a callee, a receiver of a call,
    # an argument, `ALGORITHMS.RS256`), a name bound to what a call returns, and a function or class named for the
    # algorithm it implements keep their status. A string or an import on the same line that names the same algorithm
    # already reports it.
    elsewhere = {u.primitive for u in out} | set(established)
    on_line = {(u.line, u.primitive) for u in out}
    for u in name_hits:
        if (u.line, u.primitive) in on_line:
            continue
        if u.primitive in elsewhere:
            out.append(replace(u, detail=f'token "{u.detail}" in a name'))
        else:
            out.append(replace(u, quantum="REVIEW", detail=f'token "{u.detail}" in a name, and nothing else in the file '
                               "shows the algorithm used"))
    return out


def _token_hits(text: str, in_string: bool) -> list[tuple[str, tuple[str, str, str]]]:
    """(matched token, classification) for each algorithm `text` names. Only the matched token is returned, never
    the text around it."""
    hits = [(m.group(0), cls) for rex, cls in TOKEN_RES for m in [rex.search(text)] if m]
    if in_string:
        hits += [(m.group(0), cls) for rex, cls in STRING_TOKEN_RES for m in [rex.search(text)] if m]
    hits += [(m.group(0), cls) for rex, cls in CASED_TOKEN_RES for m in [rex.search(text)] if m]
    hits += _suite_parts(text) + _signature_name_parts(text)
    return _without_round3_names(hits)


def _without_round3_names(hits: list) -> list:
    """`hits` without a round-3 name (CRYSTALS-Kyber, CRYSTALS-Dilithium, SPHINCS+) whose FIPS name is among them:
    `X25519MLKEM768` beside `X25519Kyber768Draft00` names ML-KEM once."""
    present = {cls[0] for _, cls in hits}
    return [(tok, cls) for tok, cls in hits if _FIPS_NAME_OF.get(cls[0]) not in present]


_STRING_HASH_TOKEN = re.compile(r"md5|sha-?1", re.IGNORECASE)
# Calls whose leading arguments are a name looked up, a suffix or a prefix, not a value given to the code, with how
# many arguments that is (`obj.get("sha1")`, `getattr(mod, "md5")`, `name.endswith(".md5")`); an argument after them
# is a value (`chal.get("algorithm", "MD5")`, the default). `None`: no argument is a value.
_LOOKUP_CALLS = {"get": 1, "pop": 1, "setdefault": 1, "getheader": 1, "get_all": 1, "getlist": 1, "has_key": 1,
                 "__getitem__": 1, "__contains__": 1, "getattr": 2, "hasattr": 2, "setattr": 2, "delattr": 2,
                 "endswith": None, "startswith": None, "removeprefix": None, "removesuffix": None}
# Calls whose arguments name a field, a column, a widget or a header, or what a test expects to be absent or refused,
# with how many leading positional arguments are such names (`None`: every one): `Column("md5", ...)`,
# `namedtuple("H", ["md5"])`, `add_header("X-Sha1", v)`, `assertNotIn(alg, ["md5"])`, `df.rename({"md5": "sum"})`.
# A positional argument after them is a value (`Field("sha1")`, pydantic's default). Their keywords name too
# (`alias="MD5"`, `name="md5"`, `labels=[...]`, `field_names=[...]`, `match="md5"`), except the keywords that give a
# value (`_VALUE_KEYWORDS`). A string a test gives straight to a call it expects to fail is not read as `md5` or
# `sha1` (`_expected_to_fail`).
_NAME_TAKING_CALLS = {"Column": 1, "namedtuple": 2, "attrgetter": None, "itemgetter": None, "col": None,
                      "select": None, "drop": None, "add_header": 1, "putheader": 1, "set_header": 1,
                      "add_unredirected_header": 1, "assertNotIn": None, "assertNotEqual": None, "rename": None,
                      "Field": 0, "Label": 0, "raises": 0}
# The keywords of a name-taking call that give a value: a default, a value, or the algorithm the call uses
# (`Column(String, default="md5")`, `Column(String, onupdate="md5")`, `Label(frame, value="md5")`,
# `hashers.select(algorithm="md5")`)
_VALUE_KEYWORDS = {"default", "server_default", "onupdate", "value", "algorithm", "digest"}
# Keywords whose value is a name or text for people, not a value the code is given (`text="MD5"`, `columns={...}`)
_NAME_KEYWORDS = {"text", "label", "title", "caption", "header", "help", "columns", "field", "fields", "column"}
# The cipher words of an OpenSSL suite name (`RC4-MD5`, `DES-CBC3-SHA`): the hash at its end is the MAC's
_OPENSSL_SUITE_WORDS = {"RC4", "RC2", "DES", "CBC", "CBC3", "IDEA", "SEED", "AES128", "AES256", "CAMELLIA128",
                        "CAMELLIA256", "NULL", "EXP"}
# Hash family names a list of hashes holds beside the hashes themselves (`{'md5', 'sha1', 'sha2', 'blake2'}`)
_HASH_FAMILY = re.compile(r"sha[23]?|blake2[bs]?|md[245]|ripemd-?160|sm3|shake|crc32", re.IGNORECASE)
# Words a list of algorithms holds beside them (`["md5", "sha256", "none"]`), and the SASL mechanism names a list of
# authentication mechanisms holds beside CRAM-MD5 and SCRAM-SHA-1
_LIST_WORDS = {"none", "auto", "default", "null", "off", "disabled", "plain", "login", "xoauth2", "oauthbearer",
               "gssapi", "external", "anonymous", "ntlm", "digest-md5", "cram-md5", "scram-sha-1", "scram-sha-256",
               "scram-sha-1-plus", "scram-sha-256-plus"}
# The words of a list that choose no algorithm, or let one be chosen, beside the algorithms it offers
_CHOICE_WORDS = {"none", "auto", "off", "disabled", "null"}
# Names whose hash is an HMAC's: `hmac-sha1`, an SSH MAC `hmac-sha2-256`, and the SASL mechanisms built on HMAC
# (CRAM-MD5, RFC 2195; SCRAM-SHA-1, RFC 5802)
_MAC_NAME = re.compile(r"(?:hmac|cram|scram)[-_]", re.IGNORECASE)


def _callee_name(call: ast.Call) -> str:
    fn = call.func
    return (fn.attr if isinstance(fn, ast.Attribute) else getattr(fn, "id", "")) or ""


# What a name bound by an import is, for finding the hash an HMAC, a one-time password or an HMAC-based KDF is given:
# (module, name) imported -> what the bound name is
_MAC_IMPORTS = {
    ("hmac", "new"): "hmac.new", ("hmac", "HMAC"): "hmac.HMAC", ("hmac", "digest"): "hmac.digest",
    ("cryptography.hazmat.primitives", "hmac"): "pyca.hmac",
    ("cryptography.hazmat.primitives.hmac", "HMAC"): "pyca.HMAC",
    ("hashlib", "pbkdf2_hmac"): "pbkdf2_hmac",
    ("cryptography.hazmat.primitives.kdf.pbkdf2", "PBKDF2HMAC"): "PBKDF2HMAC",
    ("cryptography.hazmat.primitives.kdf.hkdf", "HKDF"): "HKDF",
    ("cryptography.hazmat.primitives.kdf.hkdf", "HKDFExpand"): "HKDFExpand",
    ("Crypto.Hash", "HMAC"): "hmac", ("Cryptodome.Hash", "HMAC"): "hmac",
    ("Crypto.Protocol.KDF", "HKDF"): "Crypto.HKDF", ("Cryptodome.Protocol.KDF", "HKDF"): "Crypto.HKDF",
    ("Crypto.Protocol.KDF", "PBKDF2"): "PBKDF2", ("Cryptodome.Protocol.KDF", "PBKDF2"): "PBKDF2",
    ("pyotp", "TOTP"): "TOTP", ("pyotp", "HOTP"): "HOTP",
    ("cryptography.hazmat.primitives.twofactor.totp", "TOTP"): "pyca.TOTP",
    ("cryptography.hazmat.primitives.twofactor.hotp", "HOTP"): "pyca.HOTP",
    ("cryptography.hazmat.primitives.kdf.concatkdf", "ConcatKDFHMAC"): "ConcatKDFHMAC",
    ("cryptography.hazmat.primitives.kdf.kbkdf", "KBKDFHMAC"): "KBKDFHMAC",
    ("django.utils.crypto", "salted_hmac"): "salted_hmac",
    ("functools", "partial"): "functools.partial",
}
# The modules whose callables these are, imported as a module (`from cryptography.hazmat.primitives.twofactor import
# totp`, then `totp.TOTP(...)`)
_MAC_MODULES = {"cryptography.hazmat.primitives.twofactor.totp": "pyca.twofactor",
                "cryptography.hazmat.primitives.twofactor.hotp": "pyca.twofactor"}
# Where each of these calls takes its hash: (positions, keywords), by each library's documented signature:
#   hmac.new(key, msg=None, digestmod=''), hmac.HMAC(key, msg=None, digestmod=''), hmac.digest(key, msg, digest)
#   PyCryptodome HMAC.new(key, msg=b"", digestmod=None)
#   pyca hmac.HMAC(key, algorithm, backend=None)
#   hashlib.pbkdf2_hmac(hash_name, password, salt, iterations, dklen=None)
#   pyca PBKDF2HMAC(algorithm, length, salt, iterations, backend=None), HKDF(algorithm, length, salt, info,
#     backend=None), HKDFExpand(algorithm, length, info, backend=None), ConcatKDFHMAC(algorithm, length, salt,
#     otherinfo, backend=None), KBKDFHMAC(algorithm, mode, length, rlen, llen, location, label, context, fixed, ...)
#   PyCryptodome HKDF(master, key_len, salt, hashmod, num_keys=1, context=None)
#   PyCryptodome PBKDF2(password, salt, dkLen=16, count=1000, prf=None, hmac_hash_module=None)
#   pyotp TOTP(s, digits=6, digest=None, name=None, issuer=None, interval=30), HOTP(s, digits=6, digest=None, ...)
#   pyca twofactor TOTP(key, length, algorithm, time_step, backend=None, enforce_key_length=True),
#     HOTP(key, length, algorithm, backend=None, enforce_key_length=True)
#   Django salted_hmac(key_salt, value, secret=None, *, algorithm="sha1")
# Every other argument of these calls (a key, a message, a salt) is not the MAC's hash.
_MAC_HASH_AT = {
    "hmac.new": ((2,), ("digestmod",)), "hmac.HMAC": ((2,), ("digestmod",)), "hmac.digest": ((2,), ("digest",)),
    "pyca.HMAC": ((1,), ("algorithm",)), "pbkdf2_hmac": ((0,), ("hash_name",)),
    "PBKDF2HMAC": ((0,), ("algorithm",)), "HKDF": ((0,), ("algorithm",)), "HKDFExpand": ((0,), ("algorithm",)),
    "ConcatKDFHMAC": ((0,), ("algorithm",)), "KBKDFHMAC": ((0,), ("algorithm",)),
    "Crypto.HKDF": ((3,), ("hashmod",)), "PBKDF2": ((5,), ("hmac_hash_module",)),
    "TOTP": ((2,), ("digest",)), "HOTP": ((2,), ("digest",)),
    "pyca.TOTP": ((2,), ("algorithm",)), "pyca.HOTP": ((2,), ("algorithm",)),
    "salted_hmac": ((), ("algorithm",)),
}
# The callables known by their own name wherever they come from (`HMAC` called by its name is the standard
# library's unless an import says pyca's; `TOTP` and `HOTP` are pyotp's unless an import says pyca's)
_MAC_OWN_NAMES = {"pbkdf2_hmac", "PBKDF2HMAC", "HKDF", "HKDFExpand", "ConcatKDFHMAC", "KBKDFHMAC", "PBKDF2", "TOTP",
                  "HOTP", "salted_hmac"}


def _mac_names(tree: ast.AST) -> dict:
    """The names the file's imports bind to an HMAC, a one-time password or an HMAC-based KDF, or to a module that
    makes one (`import hmac as h`, `from cryptography.hazmat.primitives import hmac`, `from hmac import new as n`),
    with what each is (`_MAC_IMPORTS`)."""
    names: dict = {}
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for a in node.names:
                if a.name == "hmac":
                    names[a.asname or "hmac"] = "hmac"
                elif a.asname and a.name == "cryptography.hazmat.primitives.hmac":
                    names[a.asname] = "pyca.hmac"
                elif a.asname and a.name in ("Crypto.Hash.HMAC", "Cryptodome.Hash.HMAC"):
                    names[a.asname] = "hmac"
                elif a.asname and a.name in ("Crypto.Protocol.KDF", "Cryptodome.Protocol.KDF"):
                    names[a.asname] = "Crypto.KDF"
                elif a.asname and a.name in _MAC_MODULES:
                    names[a.asname] = _MAC_MODULES[a.name]
        elif isinstance(node, ast.ImportFrom) and not node.level:
            module = node.module or ""
            for a in node.names:
                kind = _MAC_IMPORTS.get((module, a.name))
                if kind:
                    names[a.asname or a.name] = kind
                elif a.name == "*":
                    # `from cryptography.hazmat.primitives.hmac import *` binds pyca's `HMAC` under its own name
                    names.update({name: k for (m, name), k in _MAC_IMPORTS.items() if m == module})
                elif module in ("Crypto.Protocol", "Cryptodome.Protocol") and a.name == "KDF":
                    names[a.asname or a.name] = "Crypto.KDF"
                elif module + "." + a.name in _MAC_MODULES:
                    names[a.asname or a.name] = _MAC_MODULES[module + "." + a.name]
    return names


def _mac_kind(func: ast.AST, names: dict) -> str:
    """What the callable `func` is among `_MAC_HASH_AT`'s, or "": a name an import binds, a name of its own
    (`HKDF`, `TOTP`), or a method of a module that makes an HMAC (`hmac.new`, `HMAC.new`, pyca's `hmac.HMAC`)."""
    if isinstance(func, ast.Name):
        kind = names.get(func.id, "")
        if kind in _MAC_HASH_AT:
            return kind
        if kind:
            return ""               # a module's name (`hmac`) is not a callable that makes an HMAC
        return "hmac.HMAC" if func.id == "HMAC" else func.id if func.id in _MAC_OWN_NAMES else ""
    if not isinstance(func, ast.Attribute):
        return ""
    recv = func.value
    module = names.get(recv.id, "") if isinstance(recv, ast.Name) else ""
    dotted = _dotted(recv)
    if not module:
        if dotted.endswith("primitives.hmac"):
            module = "pyca.hmac"
        elif dotted.endswith(("twofactor.totp", "twofactor.hotp")):
            module = "pyca.twofactor"
        elif dotted.rsplit(".", 1)[-1].lower() == "hmac":
            module = "hmac"         # `hmac.new`, PyCryptodome's `HMAC.new`, `Crypto.Hash.HMAC.new`
        elif dotted.split(".", 1)[0] in ("Crypto", "Cryptodome"):
            module = "Crypto.KDF"
    if module == "hmac" and func.attr in ("new", "HMAC", "digest"):
        return "hmac." + func.attr
    if module == "pyca.hmac" and func.attr == "HMAC":
        return "pyca.HMAC"
    if module == "Crypto.KDF" and func.attr == "HKDF":
        return "Crypto.HKDF"
    if module == "pyca.twofactor" and func.attr in ("TOTP", "HOTP"):
        return "pyca." + func.attr
    return func.attr if func.attr in _MAC_OWN_NAMES else ""


def _is_partial(call: ast.AST, names: dict) -> bool:
    """`functools.partial(...)`, `partial(...)`, or a name an import binds to it (`from functools import partial as
    P`)."""
    return isinstance(call, ast.Call) and bool(call.args) and (
        _callee_name(call) == "partial"
        or isinstance(call.func, ast.Name) and names.get(call.func.id) == "functools.partial")


def _mac_hash_args(call: ast.Call, names: dict) -> list:
    """The argument nodes of `call` that are the hash of the HMAC, one-time password or HMAC-based KDF it makes, at
    the position that library takes it (`_MAC_HASH_AT`). `functools.partial` of such a callable shifts its positions
    by one, less the positional arguments a `partial` inside it already gives (`partial(partial(hmac.new, k), m,
    'md5')`); a keyword given to the inner `partial` is read at that call. Any other call, and any other argument,
    gives nothing."""
    func, shift, first = call.func, 0, 0
    if _is_partial(call, names):
        func, shift, first = call.args[0], 1, 1     # (`call.args[0]` is the callable, never its hash)
        while _is_partial(func, names) and not any(isinstance(a, ast.Starred) for a in func.args):
            shift -= len(func.args) - 1
            func = func.args[0]
    kind = _mac_kind(func, names)
    if not kind:
        return []
    positions, keywords = _MAC_HASH_AT[kind]
    found = [call.args[p + shift] for p in positions if first <= p + shift < len(call.args)
             and not any(isinstance(a, ast.Starred) for a in call.args[:p + shift + 1])]
    return found + [kw.value for kw in call.keywords if kw.arg in keywords]


# unittest's methods that check a call fails: `assertRaises(exc, callable, *args, **kwds)`, `assertRaisesRegex(exc,
# regex, callable, *args, **kwds)`, or with only the exception (and the pattern) a context manager
_EXPECT_FAIL_METHODS = {"assertRaises", "assertRaisesRegex", "assertRaisesRegexp"}


def _expected_to_fail(tree: ast.AST) -> set:
    """The ids of the strings a test gives straight to a call it expects to fail, where the names `md5` and `sha1`
    are not read (a hash a test expects to be refused is not a use of it). Such a call is unittest's `assertRaises`,
    `assertRaisesRegex` or `assertRaisesRegexp`, or pytest's `raises` (as `pytest.raises`, or under the name an import
    gives pytest or its `raises`), with the strings that are its arguments (the exception is never a string), the
    strings given straight to a lambda's call there (`assertRaises(E, lambda: hashlib.new('md5'))`), and, in the body
    of a `with` or `async with` over one of them, the strings given straight to the call of a statement that is only
    a call (`hashlib.new('md5')`). A hash the test computes is read: a call made in an argument
    (`assertRaises(E, f, hashlib.md5(b).hexdigest())`), any statement of the body that is not only a call (`tok =
    hashlib.sha1(s).hexdigest()`), a string given to a call inside another one, and every other algorithm."""
    modules, raises = {"pytest"}, set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            modules.update(a.asname for a in node.names if a.name == "pytest" and a.asname)
        elif isinstance(node, ast.ImportFrom) and not node.level and node.module == "pytest":
            raises.update(a.asname or a.name for a in node.names if a.name == "raises")

    def expects(call: ast.AST) -> bool:
        if not isinstance(call, ast.Call):
            return False
        f = call.func
        if isinstance(f, ast.Attribute):
            return f.attr in _EXPECT_FAIL_METHODS or f.attr == "raises" and _dotted(f.value) in modules
        return isinstance(f, ast.Name) and f.id in raises

    def strings(values) -> set:
        return {id(v) for v in values if isinstance(v, ast.Constant) and isinstance(v.value, str)}

    def given(call: ast.Call) -> list:
        return list(call.args) + [kw.value for kw in call.keywords]

    out: set = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Call) and expects(node):
            out |= strings(given(node))
            for a in given(node):
                if isinstance(a, ast.Lambda) and isinstance(a.body, ast.Call):
                    out |= strings(given(a.body))
        elif isinstance(node, (ast.With, ast.AsyncWith)) and any(expects(i.context_expr) for i in node.items):
            for s in node.body:
                if isinstance(s, ast.Expr) and isinstance(s.value, ast.Call):
                    out |= strings(given(s.value))
    return out


def _quiet_hashes(call: ast.AST, expected: set) -> frozenset:
    """MD5 and SHA-1, which the syntax-tree pass does not keep at `call`, when a string in `expected` given straight
    to it names one of them (`with pytest.raises(E): hashlib.new('md5')`); nothing at any other node. (A hash given to
    the same call in another form is read at its own node: `hmac.new(k, 'md5', hashlib.sha1)` keeps SHA-1.)"""
    if expected and isinstance(call, ast.Call) and any(
            id(a) in expected and any(cls[0] in _MD5_SHA1 for _, cls in _token_hits(a.value, in_string=True))
            for a in list(call.args) + [kw.value for kw in call.keywords]):
        return _MD5_SHA1
    return frozenset()


_MD5_SHA1 = frozenset(("MD5", "SHA-1"))


def _dotted(node: ast.AST) -> str:
    """`a.b.c` for a name or an attribute chain; "" for anything else."""
    parts = []
    while isinstance(node, ast.Attribute) and len(parts) < 8:
        parts.append(node.attr)
        node = node.value
    if isinstance(node, ast.Name):
        parts.append(node.id)
        return ".".join(reversed(parts))
    return ""


# The W3C namespaces whose fragments name algorithms: a dated path (`/2000/09/xmldsig`, `/2001/04/xmldsig-more`,
# `/2001/04/xmlenc`, `/2009/xmldsig11`) on the host `w3.org` or one under it
_W3C_ALGORITHM_NAMESPACE = re.compile(r"://(?:[a-z0-9-]+\.)*w3\.org/[0-9]{4}/(?:[0-9]{2}/)?xml(?:dsig|enc)[a-z0-9-]*$",
                                      re.IGNORECASE)


def _fragment(text: str) -> str:
    """The fragment of an address (`...xmldsig#hmac-sha1` gives `hmac-sha1`); any other text as it is."""
    return text.rsplit("#", 1)[1] if "://" in text and "#" in text else text


def _names_a_hash(text: str) -> bool:
    """The string is a hash's name as configuration writes it (`md5`, `SHA-1`, `CRAM-MD5`, `hmac-sha1`), or an
    address whose fragment is one (XML-DSig's `http://www.w3.org/2000/09/xmldsig#rsa-sha1`, the hash in the
    fragment itself): one word of letters, digits, `-` and `_`, not an HTTP header (`Content-MD5`, `X-Checksum-Sha1`)
    and not an OpenSSL suite whose last part is its MAC (`RC4-MD5`). Any other path, address, file suffix, format or
    label is text about the hash."""
    if "://" in text:
        if "#" not in text or not _W3C_ALGORITHM_NAMESPACE.search(text.rsplit("#", 1)[0]):
            # only the W3C XML signature and encryption namespaces name algorithms there (`.../2000/09/xmldsig#`);
            # a specification's own page (`.../TR/xmldsig-core1/#sec-SHA-1`) names a section
            return False
        text = text.rsplit("#", 1)[1]
        if not any(rex.search(text) for rex, _ in STRING_TOKEN_RES):
            return False                # `.../wiki/MD5#Security`: the hash is in the path, the fragment is a heading
    if not re.fullmatch(r"[A-Za-z0-9_-]+", text) or text.lower().startswith(("content-", "x-")):
        return False
    parts = text.upper().split("-")
    return not (len(parts) >= 2 and parts[-1] in ("MD5", "SHA", "SHA1")
                and any(p in _OPENSSL_SUITE_WORDS for p in parts[:-1]))


def _is_algorithm_name(node: ast.AST) -> bool:
    """A string that names an algorithm or a hash family, or a word a list of them holds beside them."""
    if not (isinstance(node, ast.Constant) and isinstance(node.value, str) and len(node.value) <= 64):
        return False
    s = node.value
    return _hash_key(s) in HASHES or _HASH_FAMILY.fullmatch(s) is not None or s.lower() in _LIST_WORDS \
        or _MAC_NAME.match(s) is not None or bool(_token_hits(s, in_string=True))


def _label_text(node: ast.AST) -> bool:
    """A string that is words for people or a placeholder: it is empty, holds white space, or holds a letter and is
    neither hex (digits with at least one of 0 to 9) nor an algorithm's name (`"MD5 (legacy)"`, `"checksum"`, `"bad"`,
    `"F"`, `""`; not `"3020300c0608"`, `"1.2.840.113549.2.5"`, `"sha256"`)."""
    if not (isinstance(node, ast.Constant) and isinstance(node.value, str)):
        return False
    s = node.value
    if not s or any(ch.isspace() for ch in s):
        return True
    hex_text = re.fullmatch(r"(?:0[xX])?[0-9A-Fa-f]+", s) is not None and re.search(r"[0-9]", s) is not None
    return re.search(r"[A-Za-z]", s) is not None and not hex_text and not _is_algorithm_name(node)


def _hash_string(node: ast.AST) -> bool:
    return isinstance(node, ast.Constant) and isinstance(node.value, str) \
        and any(rex.search(node.value) for rex, _ in STRING_TOKEN_RES)


def _constant_value(node: ast.AST | None) -> bool:
    """A value that is a constant and not text: a number, `True`, `None`, a signed number, `auto()`, or a tuple of
    them. A name bound to a string (`PBESv1SHA1And3KeyTripleDESCBC = "PBESv1 using SHA1 and 3-Key TripleDES"`)
    names the option it describes and keeps its status."""
    if node is None:
        return True
    if isinstance(node, ast.Constant):
        return not isinstance(node.value, (str, bytes))
    if isinstance(node, ast.UnaryOp) and isinstance(node.op, (ast.USub, ast.UAdd)):
        return isinstance(node.operand, ast.Constant)
    if isinstance(node, ast.Call):
        return _callee_name(node) == "auto" and not node.args and not node.keywords
    if isinstance(node, (ast.Tuple, ast.List)):
        return all(_constant_value(e) for e in node.elts)
    return False


def _literal_collection(value: ast.AST | None) -> ast.AST | None:
    """The literal list, tuple or set a name is bound to, written as it is or made by `frozenset`, `set`, `tuple` or
    `list` from one (`WEAK = frozenset({"md5", "sha1"})`); None for anything else."""
    if isinstance(value, ast.Call) and isinstance(value.func, ast.Name) \
            and value.func.id in ("frozenset", "set", "tuple", "list") and len(value.args) == 1 and not value.keywords:
        value = value.args[0]
    return value if isinstance(value, (ast.Tuple, ast.List, ast.Set)) else None


def _target_names(target: ast.AST) -> list:
    """The name and attribute nodes a target binds (`a`, `self.a`, `a, b`, `*a`)."""
    out, stack = [], [target]
    while stack:
        t = stack.pop()
        if isinstance(t, (ast.Name, ast.Attribute)):
            out.append(id(t))
        elif isinstance(t, (ast.Tuple, ast.List)):
            stack.extend(t.elts)
        elif isinstance(t, ast.Starred):
            stack.append(t.value)
    return out


def _refused_compares(test: ast.AST) -> list:
    """The comparisons a test refuses when it is true: `alg == "md5"`, `alg in (...)`, `alg is X`, alone or joined
    by `or`. A comparison that is negated (`!=`, `not in`), or joined by `and` to another condition (`alg in (...)
    and not LEGACY`), allows what it names when its branch is not taken, so it refuses nothing."""
    if isinstance(test, ast.Compare):
        return [test] if all(isinstance(op, (ast.Eq, ast.In, ast.Is)) for op in test.ops) else []
    if isinstance(test, ast.BoolOp) and isinstance(test.op, ast.Or):
        return [c for v in test.values for c in _refused_compares(v)]
    return []


def _required_compares(test: ast.AST) -> list:
    """The comparisons an `assert` requires to hold and that name what is refused: `alg not in (...)`, `alg != "md5"`
    (an `assert` refuses what its negated comparison names)."""
    if isinstance(test, ast.Compare):
        return [test] if all(isinstance(op, (ast.NotEq, ast.NotIn, ast.IsNot)) for op in test.ops) else []
    if isinstance(test, ast.BoolOp) and isinstance(test.op, ast.And):
        return [c for v in test.values for c in _required_compares(v)]
    return []


def _refuses(body: list) -> bool:
    """A branch that refuses: it ends in `raise`, `return False` or `assert False`, or in a `with` or a `try` whose own
    body ends so. A branch that ends in a bare `return` or `return None` may be the accepting one (`if alg in (...):
    return` before a `raise`), so it is not read as refusing."""
    last = body[-1] if body else None
    if isinstance(last, (ast.With, ast.AsyncWith, ast.Try)) and last.body:
        last = last.body[-1]
    if isinstance(last, ast.Raise):
        return True
    if isinstance(last, ast.Return):
        return isinstance(last.value, ast.Constant) and last.value.value is False
    return isinstance(last, ast.Assert) and isinstance(last.test, ast.Constant) and last.test.value is False


def _calls_in(body: list) -> bool:
    """A branch whose top-level statements call something (`return backend.sign(m)`, `key = make(...)`)."""
    for s in body:
        v = getattr(s, "value", None)
        if isinstance(s, (ast.Expr, ast.Return, ast.Assign, ast.AnnAssign, ast.AugAssign)) and isinstance(v, ast.Call):
            return True
    return False


class _ValueMap:
    """What `_check_tokens` needs to know of where a name or a string stands, gathered one node at a time:

    - `bare`: names that only hold a constant or a loop's item (`es256 = 1`, `RSA = 1` in an Enum, `for rsa in a`),
      and the later uses of such a name that do not act through it (`d[rsa]`, `x == CT.RSA`); a use that calls it,
      calls through it, passes it on (`rsa.sign(data)`, `f(CT.RSA)`, `f(headers={"alg": CT.RSA})`), gives it as a
      default, keys a table of callables (`{Kind.RSA: sign}`) or is compared before a call is made is not bare;
    - `valued`: the strings that stand where a value does: an assignment's value, a default, a call's argument, a
      dictionary's value, a return, a `yield`, a `lambda`'s body, a class keyword, the items looped over, a
      comparison that does not refuse. A dictionary key, a subscript, the name a lookup call takes, a `.endswith`
      suffix, a field, column or header name, label text, the left side of `in` and f-string text are not;
    - `mac_valued`: the strings given as the hash of an HMAC, a one-time password or an HMAC-based KDF, at the
      position its library takes it (`_mac_hash_args`)."""

    def __init__(self, mac_names: dict | None = None):
        self._mac_names = mac_names or {}
        self.bare: set = set()
        self.valued: set = set()
        self.mac_valued: set = set()
        self.refusing: set = set()      # comparisons that refuse what they name
        self.not_value: set = set()     # strings in a position that is never a value (the left side of `in`)
        self.acting: set = set()        # name and attribute nodes called, called through, or passed to a call
        self._loads: list = []          # (node id, name) of each name or attribute read
        self._bare_bound: set = set()   # names bound only as `bare`
        self._other_bound: set = set()  # names bound any other way
        self._collections: dict = {}    # name -> ids of the strings of the literal collections bound to it
        self._refused_reads: dict = {}  # name -> how many times a refusing comparison looks in it
        self._name_reads: dict = {}     # name -> how many times the file reads it
        self._name_binds: dict = {}     # name -> how many times the file binds it (assignments and parameters)

    def mark(self, node: ast.AST | None) -> None:
        """The strings a value position holds: the literal itself, either branch of `a if c else b`, each operand of
        `a or b`, a starred list's items, and the strings of a list, tuple or set whose every string names an
        algorithm or is a word such lists hold beside them (`("md5", "sha256", "none")`, `((32, "md5"), (40,
        "sha1"))`; a table of words that holds `md5` among others, `("lower", "md5", "now")`, is not a list of
        hashes)."""
        stack = [node]
        while stack:
            n = stack.pop()
            if isinstance(n, ast.Constant) and isinstance(n.value, str):
                self.valued.add(id(n))
            elif isinstance(n, ast.IfExp):
                stack.extend((n.body, n.orelse))
            elif isinstance(n, ast.BoolOp):
                stack.extend(n.values)
            elif isinstance(n, ast.Starred):
                stack.append(n.value)
            elif isinstance(n, (ast.Tuple, ast.List, ast.Set)):
                strings, inner = [], [n]
                while inner:
                    c = inner.pop()
                    for e in c.elts:
                        if isinstance(e, (ast.Tuple, ast.List, ast.Set)):
                            inner.append(e)
                        elif isinstance(e, ast.Constant) and isinstance(e.value, str):
                            strings.append(e)
                hashes = [e for e in strings if _hash_string(e)]
                if hashes and all(_is_algorithm_name(e) for e in strings):
                    # beside `default`, `plain`, `login` and the like, two strings must name algorithms (`("default",
                    # "md5")`, `["login", "md5", "plain"]` are lists of field names); `none`, `auto`, `off`,
                    # `disabled` and `null` are choices of algorithm; a list whose hashes are all mechanism names
                    # (`["NTLM", "CRAM-MD5"]`, `["PLAIN", "DIGEST-MD5"]`) is a list of them
                    named = sum(1 for e in strings if e.value.lower() not in _LIST_WORDS
                                or e.value.lower() in _CHOICE_WORDS or _MAC_NAME.match(e.value))
                    if named == len(strings) or named >= 2 or all(
                            _MAC_NAME.match(e.value) or e.value.lower() in _LIST_WORDS for e in hashes):
                        self.valued.update(id(e) for e in hashes)

    def _act(self, node: ast.AST) -> None:
        """`node` is called, called through or passed on: it and the chain it is read through act, and so do the
        items of a list, tuple, set or dictionary passed on (`headers={"alg": Alg.RS256}`)."""
        stack = [node]
        while stack:
            n = stack.pop()
            if isinstance(n, (ast.Name, ast.Attribute)):
                self.acting.add(id(n))
                if isinstance(n, ast.Attribute):
                    stack.append(n.value)
            elif isinstance(n, ast.Starred):
                stack.append(n.value)
            elif isinstance(n, (ast.List, ast.Tuple, ast.Set)):
                stack.extend(n.elts)
            elif isinstance(n, ast.Dict):
                stack.extend(k for k in n.keys if k is not None)
                stack.extend(n.values)

    def visit(self, node: ast.AST) -> None:
        if isinstance(node, ast.Assign):
            self.mark(node.value)
            if _constant_value(node.value):
                for t in node.targets:
                    self.bare.update(_target_names(t))
            collection = _literal_collection(node.value)
            if collection is not None:
                for t in node.targets:
                    if isinstance(t, ast.Name):
                        self._collections.setdefault(t.id, []).extend(
                            id(e) for e in collection.elts if isinstance(e, ast.Constant))
        elif isinstance(node, (ast.AnnAssign, ast.AugAssign)):
            self.mark(node.value)
            if _constant_value(node.value):
                self.bare.update(_target_names(node.target))
        elif isinstance(node, (ast.For, ast.AsyncFor, ast.comprehension)):
            self.bare.update(_target_names(node.target))
            self.mark(node.iter)
        elif isinstance(node, (ast.NamedExpr, ast.Return, ast.MatchValue, ast.Yield, ast.YieldFrom)):
            self.mark(node.value)
        elif isinstance(node, ast.Lambda):
            self.mark(node.body)
        elif isinstance(node, ast.Call):
            name = _callee_name(node)
            self._act(node.func)
            for a in list(node.args) + [kw.value for kw in node.keywords]:
                self._act(a)
            if name in _NAME_TAKING_CALLS:
                skip = _NAME_TAKING_CALLS[name]
                args = [] if skip is None else list(node.args[skip:])
                args += [kw.value for kw in node.keywords if kw.arg in _VALUE_KEYWORDS]
            else:
                skip = _LOOKUP_CALLS[name] if name in _LOOKUP_CALLS else 0
                args = [] if skip is None else list(node.args[skip:])
                args += [kw.value for kw in node.keywords if kw.arg not in _NAME_KEYWORDS]
            for kw in node.keywords:
                if kw.arg in _NAME_KEYWORDS:
                    # `text="MD5"`, `columns={"hash": "md5"}`: names and labels, at the top of the value or one level in
                    v = kw.value
                    items = [v] + (list(v.keys) + list(v.values) if isinstance(v, ast.Dict) else
                                   list(v.elts) if isinstance(v, (ast.List, ast.Tuple, ast.Set)) else [])
                    self.not_value.update(id(i) for i in items if isinstance(i, ast.Constant))
            for a in args:
                self.mark(a)
            self.mac_valued.update(id(a) for a in _mac_hash_args(node, self._mac_names) if isinstance(a, ast.Constant))
        elif isinstance(node, ast.arguments):
            for d in list(node.defaults) + [d for d in node.kw_defaults if d is not None]:
                self.mark(d)
                self._act(d)            # a default is passed to the function
            for a in node.posonlyargs + node.args + node.kwonlyargs + [node.vararg, node.kwarg]:
                if a is not None:
                    self._other_bound.add(a.arg)
        elif isinstance(node, ast.ClassDef):
            self._other_bound.add(node.name)
            for kw in node.keywords:
                self.mark(kw.value)
        elif isinstance(node, ast.Dict):
            values = [v for v in node.values]
            for v in values:
                self.mark(v)
            # a table of callables keyed by algorithm (`{Kind.ED25519: nacl_sign}`): its keys select what is called
            for k, v in zip(node.keys, values):
                if k is not None and isinstance(v, (ast.Name, ast.Attribute, ast.Lambda)):
                    self._act(k)
            # a table keyed by hash names (`{"MD5": b"...", "SHA-1": b"..."}`, `{"md5": 16}`, `{"md5": "3020300c..."}`):
            # its keys are the hashes it serves; a single key whose value is an expression (`{"sha1":
            # repo.head.commit.hexsha}`) is not
            keys = [k for k in node.keys if k is not None]
            # (a table whose values are words for people, `{"md5": "MD5 (legacy)"}`, `{"md5": "checksum", "sha1":
            # "sum"}`, is a table of labels; a value in hex, a number written as text or an algorithm's name is not
            # such a word: `{"md5": "3020300c...", ...}` is a table of DigestInfo prefixes; a single key needs a value
            # that is a number, `True` or bytes: `False`, `None` or zero switches something off, `{"md5": False}`)
            if keys and all(_is_algorithm_name(k) for k in keys) and not any(_label_text(v) for v in values) and (
                    len(keys) >= 2 or all(isinstance(v, ast.Constant) and not isinstance(v.value, str)
                                          and v.value is not False and v.value is not None
                                          and not (isinstance(v.value, (int, float)) and v.value == 0)
                                          for v in values)):
                self.valued.update(id(k) for k in keys if _hash_string(k))
        elif isinstance(node, ast.If):
            if _refuses(node.body):
                # `if alg.lower() in {"md5", "sha1"}: raise ...` refuses the hashes it names
                self.refusing.update(id(c) for c in _refused_compares(node.test))
            if _calls_in(node.body):
                # `if kind == Kind.RSA: return backend.sign(m)`: the comparison selects what is called
                for n in ast.walk(node.test):
                    if isinstance(n, ast.Compare):
                        for operand in [n.left] + list(n.comparators):
                            self._act(operand)
        elif isinstance(node, ast.IfExp):
            if isinstance(node.body, ast.Constant) and node.body.value is False:
                # `False if alg in (...) else True`
                self.refusing.update(id(c) for c in _refused_compares(node.test))
        elif isinstance(node, ast.Assert):
            # `assert alg not in ("md5", "sha1")` refuses them
            self.refusing.update(id(c) for c in _required_compares(node.test))
        elif isinstance(node, ast.Compare) and id(node) in self.refusing:
            for c in node.comparators:
                if isinstance(c, ast.Name):
                    self._refused_reads[c.id] = self._refused_reads.get(c.id, 0) + 1
        elif isinstance(node, ast.Compare):
            operands = [node.left] + list(node.comparators)
            for i, operand in enumerate(operands):
                if i < len(node.ops) and isinstance(node.ops[i], (ast.In, ast.NotIn)) \
                        and isinstance(operand, ast.Constant):
                    # `"md5" in name`: the left side of `in` is a substring or a member looked for, not a value
                    self.not_value.add(id(operand))
                    continue
                self.mark(operand)
        elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            self._other_bound.add(node.name)
        elif isinstance(node, ast.alias):
            self._other_bound.add((node.asname or node.name).split(".")[0])
        if isinstance(node, ast.Name):
            counter = self._name_reads if isinstance(node.ctx, ast.Load) else self._name_binds
            counter[node.id] = counter.get(node.id, 0) + 1
        elif isinstance(node, ast.arg):
            self._name_binds[node.arg] = self._name_binds.get(node.arg, 0) + 1
        if isinstance(node, (ast.Name, ast.Attribute)):
            name = node.id if isinstance(node, ast.Name) else node.attr
            if isinstance(node.ctx, ast.Load):
                self._loads.append((id(node), name))
            else:
                (self._bare_bound if id(node) in self.bare else self._other_bound).add(name)

    def finish(self) -> None:
        """A read of a name bound only as `bare`, that does not act through it, is bare too. A string a refusal names,
        or one that stands where no value does, is not a value."""
        only_bare = self._bare_bound - self._other_bound
        self.bare.update(i for i, name in self._loads if name in only_bare and i not in self.acting)
        # `LEGACY_HASHES = ("md5", "sha1")` read only by `if a in LEGACY_HASHES: raise`: a refused collection. A name
        # bound more than once, or read anywhere else (`choices=LEGACY_HASHES`), is not decided by the refusal
        for name, n in self._refused_reads.items():
            if self._name_binds.get(name) == 1 and self._name_reads.get(name) == n:
                self.not_value.update(self._collections.get(name, ()))
        self.valued -= self.not_value


# A call whose positional arguments are a message: printing, logging, warning, failing, or an exception being made
_MESSAGE_CALLS = {"print", "log", "debug", "info", "warning", "warn", "error", "exception", "critical", "fatal",
                  "echo", "secho", "fail", "skip", "xfail"}


def _is_message_call(call: ast.Call) -> bool:
    fn = call.func
    name = fn.attr if isinstance(fn, ast.Attribute) else getattr(fn, "id", "") or ""
    return name in _MESSAGE_CALLS or name.endswith(("Error", "Exception", "Warning"))


def _message_strings(node: ast.AST) -> set:
    """The ids of the string pieces of a message: a literal, an f-string's literal parts, and the literal operands of
    `+` and `%` that build it. A string inside a call in the message (`print(load('rsa'))`) is that call's argument,
    not message text."""
    found = set()
    stack = [node]
    while stack:
        n = stack.pop()
        if isinstance(n, ast.Constant) and isinstance(n.value, str):
            found.add(id(n))
        elif isinstance(n, ast.JoinedStr):
            stack.extend(n.values)
        elif isinstance(n, ast.BinOp) and isinstance(n.op, (ast.Add, ast.Mod)):
            stack.extend((n.left, n.right))
    return found


# ---------------------------------------------------------------------------
# Driver
# ---------------------------------------------------------------------------
def build_cbom(target: Path | str,
               signer: "MerkleSigner | None" = None,
               label: str | None = None) -> CBOM:
    """Inventory the cryptography in `target`; see `_build_cbom`. Each file is read as one version for the whole run,
    so the components and the subject digest describe the same bytes."""
    with _reads.one_read_per_file():
        return _build_cbom(target, signer, label)


_OWN_SOURCE = Path(__file__).read_bytes().replace(b"\r\n", b"\n")


def _is_own_source(path: Path) -> bool:
    """The file's bytes are this module's own source (line endings aside)."""
    try:
        return _reads.read_bytes(path).replace(b"\r\n", b"\n") == _OWN_SOURCE
    except OSError:
        return False


def _build_cbom(target: Path | str,
                signer: "MerkleSigner | None" = None,
                label: str | None = None) -> CBOM:
    """Inventory the cryptography in `target`. `label` names the subject.

    `target` never reaches the report as an absolute path: a report is handed to a
    counterparty, and the auditor's drive, user name and directory layout are not
    theirs to receive. Only the final path component, or the label, is recorded.
    """
    target = Path(target)   # a public entry point takes what its users type
    rep = CBOM(target=label or _subject_name(target),
               scanned_at_utc=datetime.now(timezone.utc).isoformat())
    tree: list[tuple[str, str]] = []
    uses: list[CryptoUse] = []
    not_parsed: list[dict] = []
    scanned = 0
    unreadable = 0
    walk = tree_files(target)
    for rel, p in walk.files:
        try:
            units = python_units(p)
        except ValueError as exc:
            # a notebook that is not JSON, or one for another language's kernel: its cryptography was not inventoried
            scanned += 1
            tree.append((rel, _file_digest(p)))
            if isinstance(exc, PythonNotDecodable):
                # the reason is fixed text: the exception class differs between Python versions and stacks
                not_parsed.append({"file": rel, "line": 0,
                                   "detail": "could not decode this file as Python decodes it, so its cryptography "
                                             "was NOT inventoried"})
                continue
            why = exc.args[0] if isinstance(exc, NotPythonNotebook) else \
                "not JSON, or not a notebook layout this tool reads"
            not_parsed.append({"file": rel, "line": 0,
                               "detail": f"could not read this notebook ({why}), so its cryptography was NOT inventoried"})
            continue
        except OSError as exc:
            # a file the run could not open (permissions, a lock held by another program): listed, never clean
            unreadable += 1
            not_parsed.append({"file": rel, "line": 0,
                               "detail": f"could not be opened ({type(exc).__name__}), so its cryptography was NOT "
                                         "inventoried"})
            continue
        if units is None:
            continue
        scanned += 1
        tree.append((rel, _file_digest(p)))
        # SELF-SCAN: a detector's own pattern table contains every token it hunts for, so
        # token-matching THIS module would report `DES/3DES`, `RC4`, `rsa` and `ecdsa` on a
        # package that uses none of them. The AST pass still runs here: a real crypto CALL
        # in this file is reported. Only the literal token sweep and the armour check (whose
        # patterns this file also holds) are suppressed, only for a file whose bytes ARE this
        # detector's source (never for another file of the same name), and the report carries
        # `self_scan_suppressed` so the reader is told.
        own = _is_own_source(p)
        for src, cell in units:
            try:
                parsed = _parse_quietly(src, str(p))
            except _PARSE_FAILURES as exc:
                # A file that will not parse is a file whose cryptography was not inventoried, not a file with none.
                where = (f"cell {cell} of this notebook" if _reads.suffix_of(p).lower() == ".ipynb"
                         else f"the magic text at line {cell} of this file") if cell else "this file"
                # the auditor's words for why, decided from the source alone (the exception class differs between
                # Python versions and stacks: a deep nesting is a RecursionError on one, a SyntaxError on another)
                why = _python_refusal(p, src, whole_file=not cell)
                not_parsed.append({"file": rel, "line": cell or 0,
                                   "detail": f"could not parse {where} as Python "
                                             f"({why}), so its cryptography was NOT inventoried"})
                if not own:
                    found = _check_pem(src, rel)     # armour is found in the text, parsed or not
                    uses += [replace(u, line=cell) for u in found] if cell else found
                continue
            consumed: set = set()
            found = _check_python_ast(src, p, rel, parsed, consumed)
            if own:
                rep.self_scan_suppressed = True
            else:
                found += _check_tokens(src, p, rel, parsed, consumed, {u.primitive for u in found})
                found += _check_pem(src, rel)
            uses += [replace(u, line=cell) for u in found] if cell else found

    for rel, why in walk.unlisted.items():
        # a folder the run could not list (permissions): its cryptography was not inventoried, so never a clean result
        not_parsed.append({"file": rel, "line": 0,
                           "detail": f"folder could not be listed ({why}), so the cryptography under it was NOT "
                                     "inventoried"})

    # dedup (same file/line/primitive/status), then order most-severe first
    seen, deduped = set(), []
    for u in uses:
        if u.key() not in seen:
            seen.add(u.key())
            deduped.append(u)
    # most severe first; then by path bytes, so the order is the same on every operating system
    deduped.sort(key=lambda u: (_QUANTUM_ORDER.get(u.quantum, 9), u.file.encode("utf-8", "backslashreplace"),
                                u.line, u.primitive, u.detail))

    rep.files_scanned = scanned
    rep.parser_python = f"{sys.version_info.major}.{sys.version_info.minor}"
    rep.components = [asdict(u) for u in deduped]
    rep.files_not_parsed = sorted(not_parsed, key=lambda d: (d["file"].encode("utf-8", "backslashreplace"), d["line"]))
    counts: dict[str, int] = {}
    for u in deduped:
        counts[u.quantum] = counts.get(u.quantum, 0) + 1
    rep.summary = counts
    if counts.get("BROKEN"):
        rep.verdict = "BROKEN-CRYPTO"
    elif counts.get("VULNERABLE"):
        rep.verdict = "MIGRATION-NEEDED"
    elif scanned == 0:
        rep.verdict = "NOT-ANALYSED"      # no Python file was read, so nothing can be said
    elif counts.get("REVIEW") or rep.files_not_parsed:
        rep.verdict = "REVIEW-NEEDED"     # nothing classified vulnerable; something a person must classify or read
    else:
        rep.verdict = "NOTHING-VULNERABLE-FOUND"

    rep.subject_digest = _tree_digest(tree)
    rep.tree_listing_digest = tree_listing_digest(walk.files)
    rep.not_scanned = {"skipped_directories": dict(sorted(walk.skipped.items())), "symbolic_links": walk.symlinks,
                       # every other file: this inventory reads Python only (JavaScript, Go, C are not read)
                       "files_not_python": len(walk.files) - scanned - unreadable}
    rep.subject = [{"name": rep.target,
                    "digest": {"sha3-256": rep.subject_digest}}]
    rep.findings_digest = hashlib.sha3_256(
        reproducible_body(asdict(rep))).hexdigest()

    # ORDER IS LOAD-BEARING: identity fields go in BEFORE the body is hashed and signed, and
    # the algorithm name is read from the signer, never hard-coded, so a report cannot
    # name a scheme other than the one that signed it.
    if signer is not None:
        rep.signature_algorithm = signer.algorithm
        rep.public_root = signer.public_root
    ch, tag = _sign(asdict(rep))
    rep.content_hash = ch
    rep.integrity_tag = tag
    if signer is not None:
        rep.signature = signer.sign(canonical_body(asdict(rep)))
        if rep.signature.get("algorithm", rep.signature_algorithm) != rep.signature_algorithm:
            raise SignerError(
                "signer.algorithm disagrees with the algorithm in its own "
                "signature; refusing to issue a CBOM that misnames its scheme")
    return rep


def verify_cbom(report_dict: dict, expected_root: str | None = None) -> tuple[bool, str]:
    """Verify a CBOM. Returns `(ok, status)` with the same four statuses as
    `verify_report`: ATTESTED / UNVERIFIED / UNSIGNED / TAMPERED. A CBOM is the
    document a buyer uses to substantiate a PQC-migration claim to an auditor,
    so an unattested one has to say so in its own output rather than read as
    signed."""
    return verify_report(report_dict, expected_root=expected_root, expected_tool="ENTROVOUCH CBOM generator")


_cell = markdown_cell


def render_markdown(rep: CBOM) -> str:
    badge = {"NOTHING-VULNERABLE-FOUND": "NOTHING-VULNERABLE-FOUND", "NOT-ANALYSED": "NOT-ANALYSED (no Python file read)",
             "MIGRATION-NEEDED": "⚠️ MIGRATION-NEEDED",
             "BROKEN-CRYPTO": "❌ BROKEN-CRYPTO"}.get(rep.verdict, rep.verdict)
    lines = [
        f"# ENTROVOUCH Cryptographic Bill of Materials: {badge}",
        "",
        f"- **Target:** {markdown_code(rep.target, in_table=False)}",
        f"- **Scanned:** {rep.scanned_at_utc}  ·  **Files:** {rep.files_scanned}",
        f"- **Components:** {len(rep.components)}  ·  **By PQ status:** "
        + ", ".join(f"{k} {v}" for k, v in sorted(rep.summary.items())),
        (f"- **Signed by:** `{rep.public_root}` ({rep.signature_algorithm})"
         if rep.signature else
         f"- **Signature:** {UNSIGNED}: this CBOM does NOT attest its own origin"),
        # The reproducing digests are printed on the page, each labelled, as in
        # `no_egress_auditor.render_markdown`.
        f"- **Findings digest (reproduces):** `{rep.findings_digest}`",
        f"- **Subject digest (binds the files this inventory read):** `{rep.subject_digest}`",
        *([f"- **Not Python, not read:** {rep.not_scanned['files_not_python']} file(s)"]
          if rep.not_scanned.get("files_not_python") else []),
        *([f"- **Not read:** {len(rep.not_scanned.get('skipped_directories') or {})} skipped director"
           f"{'y' if len(rep.not_scanned.get('skipped_directories') or {}) == 1 else 'ies'} "
           f"({', '.join(markdown_code(k, in_table=False) for k in list(rep.not_scanned.get('skipped_directories') or {})[:8])}), "
           f"{rep.not_scanned.get('symbolic_links', 0)} link(s) not followed"]
          if (rep.not_scanned.get("skipped_directories") or rep.not_scanned.get("symbolic_links")) else []),
        *( [f"- **Self-scan:** token sweep and armour (PEM) check suppressed for this tool's own "
             f"source (a detector's pattern table contains every token it "
             f"hunts for); AST detection still applied."]
           if rep.self_scan_suppressed else [] ),
        f"- **Content hash (this issuance only, does NOT reproduce):** "
        f"`{rep.content_hash[:32]}…`",
        "",
        f"> **Scope:** {rep.scope_statement}",
        "",
    ]
    if rep.components:
        lines += ["## Cryptographic components", "",
                  "| PQ status | Primitive | Category | File | Line | Detail |",
                  "|---|---|---|---|---|---|"]
        for c in rep.components:
            lines.append(f"| {c['quantum']} | {_cell(c['primitive'])} | {c['category']} | "
                         f"{markdown_code(c['file'])} | {c['line']} | {_cell(c['detail'])} |")
    else:
        lines.append("**No cryptographic primitives detected in scope.**")
    if rep.files_not_parsed:
        lines += ["", "## Files not parsed (their cryptography was NOT inventoried)", "",
                  "| File | Line | Why |", "|---|---|---|"]
        for d in rep.files_not_parsed:
            lines.append(f"| {markdown_code(d['file'])} | {d['line']} | {_cell(d['detail'])} |")
    lines += ["", "*ENTROVOUCH CBOM. Prevention over detection. For the People.*"]
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="python -m entrovouch.cbom", description="ENTROVOUCH CBOM (Cryptographic Bill of Materials) generator")
    ap.add_argument("--version", action="version", version=f"entrovouch {__version__}")
    ap.add_argument("target", type=Path, help="directory to inventory")
    ap.add_argument("--json", type=Path, default=None, help="write signed JSON CBOM")
    ap.add_argument("--md", type=Path, default=None, help="write markdown CBOM")
    ap.add_argument("--label", default=None,
                    help="name of the subject inside the signed body (org/repo@commit); default: the folder's name")
    ap.add_argument("--key", type=Path, default=None,
                    help="signing identity (create one with no_egress_auditor --init-key). "
                         "WITHOUT THIS THE CBOM IS UNSIGNED.")
    args = ap.parse_args(argv)
    try:  # emoji badge in the markdown must not crash a cp1252 console
        sys.stdout.reconfigure(encoding="utf-8", errors="backslashreplace")
    except Exception:
        pass
    if not args.target.is_dir():
        print(f"error: {args.target} is not a directory", file=sys.stderr)
        return 2
    if args.key and not args.key.is_file():
        what = "is a folder, not a key file" if args.key.is_dir() else "does not exist"
        print(f"error: signing key {args.key} {what}", file=sys.stderr)
        return 2
    problem = missing_folder(args.json, args.md, key=args.key, tree=args.target)
    if problem:
        print(problem, file=sys.stderr)
        return 2
    try:
        signer = MerkleSigner.load(args.key) if args.key else None
        if signer is None:
            print("warning: no --key given; CBOM will be UNSIGNED", file=sys.stderr)
        rep = build_cbom(args.target, signer=signer, label=args.label)
    except (SignerError, OSError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    if args.json:
        write_text(args.json, json.dumps(asdict(rep), indent=2))
    if args.md:
        write_text(args.md, render_markdown(rep))
    print(render_markdown(rep))
    if rep.verdict == "NOT-ANALYSED":
        return 2
    return 0 if rep.verdict == "NOTHING-VULNERABLE-FOUND" else 1


if __name__ == "__main__":
    raise SystemExit(run(main))

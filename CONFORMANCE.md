# CONFORMANCE: what this project claims about the standards it names

**Last verified 2026-11-24** for the CycloneDX 1.6, FIPS 203 / 204 / 205 and NIST IR 8547 sections and the
entries under "Cited, not followed" for RFC 1421, RFC 8785, PEP 518 and the IANA and JWA names; 2026-11-27 for the
entries for RFC 7468, RFC 7292, `PROTOCOL.key`, SP 800-131A Rev. 2, FIPS 186-5, RFC 6151 and RFC 8725; 2026-11-16 for
the rest. Regenerate when the answers change.

> **Naming a standard is a CHECKABLE claim.** A hostile reader can test it in an afternoon
> using free published vectors. So every standard this project's output or signer follows is listed below
> with what actually backs it: a test, or an explicit statement that conformance is not claimed.
> Standards and regulations the documentation only cites are listed at the end, under "Cited, not
> followed".
>
> **Self-consistency is not conformance.** An implementation can be internally coherent,
> pass every test its own authors thought to write, and still interoperate with nothing:
> matching parameters do not make a matching construction. Only an external reference tells
> the two apart, so every claim below names the reference that backs it.

## Standards named in this project

### CycloneDX 1.6

**VALIDATED when the suite runs with `jsonschema` installed** (`pip install -e .[test]`;
a clean clone skips the schema tests rather than failing). `entrovouch/cyclonedx.py` output
validates against the official `bom-1.6.schema.json` with **zero errors**. The schema file is pinned by a 64-bit prefix of
its SHA-256, and the test also runs the validator against six deliberately malformed documents, which
it must reject. Test: `tests/test_cyclonedx_schema.py`.

**Conformance to CycloneDX 1.7 is NOT claimed.** The same CBOM and SBOM output also validates against the
published 1.7 schema with zero errors, and that validator rejects five malformed documents
(`tests/test_cyclonedx_17_schema.py`, schemas from CycloneDX/specification tag 1.7). That makes the documents valid
under 1.7's schema, not 1.7 documents: they still declare `specVersion` 1.6. 1.7 (ECMA-424, 2nd edition) adds a standard list of algorithm families and
elliptic curves for cryptographic assets. This emitter writes `assetType: algorithm` for the algorithms the
tool finds and `assetType: protocol` for the protocol versions and settings it finds (TLS 1.0 and 1.1, SSL 2.0
and 3.0, certificate verification turned off; SSL is protocol type `other`, which 1.6 offers for a protocol it does
not name); it finds no certificates or key material and writes neither.

The CycloneDX 1.6 schema itself declares `specVersion` as
a plain string with `"1.6"` only as an *example* (no `enum`, no `const`), so a document claiming
`specVersion: "9.9"` validates cleanly against the 1.6 schema. **Schema validation does not
establish which specification a document follows**, so the 1.6 claim above is asserted separately
rather than resting on the validator.

`executionEnvironment` and `implementationPlatform` are `unknown` (a value the 1.6 and 1.7 schemas' enums both hold):
a reading of
source does not show where an algorithm runs. A finding in a notebook names its code cell in `additionalContext`
and carries no `line`. Every `bom-ref` in a CBOM is unique
(`tests/test_cbom_statuses_and_names.py::test_every_bom_ref_is_unique_and_stable`).

<sub>Named in: `README.md`, `docs/ADAPTERS.md`, `docs/TOOLS.md`, `entrovouch/cyclonedx.py`, `entrovouch/sbom.py`, `entrovouch/vex.py`</sub>


### SARIF 2.1.0

**VALIDATED when the suite runs with `jsonschema` installed.** Output validates against the
official OASIS `sarif-2.1.0.schema.json` (vendored, pinned by SHA-256). The validator was negative-tested against six malformed
documents, including a wrong `version` value: SARIF, unlike CycloneDX 1.6, *does* constrain
its own version field, so passing the schema establishes 2.1.0. Test:
`tests/test_sarif_schema.py`. `jsonschema` is test-only; the runtime stays standard library.

<sub>Named in: `README.md`, `docs/ADAPTERS.md`, `entrovouch/sarif.py`</sub>


### in-toto Statement

**STATEMENT SHAPE ADOPTED, DSSE ENVELOPE DECLINED: deliberately. CONFORMANCE NOT CLAIMED.** The payload uses the
in-toto Statement shape (`subject` + typed `predicateType`); signatures are not DSSE, so a DSSE
verifier **cannot** check them and must treat them as *unverified rather than absent*. A signed
statement says so in its signature's `note` field rather than letting a tool assume it verified
something; an unsigned one carries `signature: null` and no note. `tests/test_interop.py` checks the shape and
fields this tool writes; no in-toto schema, test data or verifier was run against it.

<sub>Named in: `README.md`, `docs/ADAPTERS.md`, `entrovouch/attestation.py`, `pyproject.toml`</sub>


### RFC 3161 (trusted timestamps)

**REQUEST, IMPRINT CHECK, AND (1.1.7) TSA SIGNATURE AGAINST A PINNED CERTIFICATE; NO CHAIN.**
`entrovouch/timestamp.py` builds a timestamp query and checks that a returned token carries
this report's digest, and with `--tsa-cert` the TSA's signature (below). It does **not** validate an X.509 chain
(CHAIN NOT VALIDATED), because that would import a trust root this package exists to avoid. The middle hop (sending the query) is the
operator's, because a tool that opened a socket to prove it has no socket would refute itself.
Tests: `tests/test_timestamp_and_vex.py`, whose tokens are built by the test itself, and
`tests/test_timestamp_openssl_vectors.py`, which holds the module to files OpenSSL 3.5.9 wrote
(`tests/vectors/openssl_rfc3161/`, each pinned by SHA-256 in its `MANIFEST.md`): the query this package builds is
byte for byte the query `openssl ts -query` built for the same digest, nonce and certificate request; a granted
response, a bare token and a response without a nonce are read as binding the data and no other file; a granted
token over SHA-512 and a rejection bind nothing. That is one other implementation, one key and one data file, not a
conformance suite. Use `openssl ts -verify` for the other half.

From 1.1.7, `timestamp check --tsa-cert` verifies the TSA's signature (`entrovouch/tsa_verify.py`, RFC 3161 section
2.4, RFC 5652 sections 5.3 to 5.6, RFC 2634 and RFC 5035 for the signing-certificate attributes) against a
certificate the operator pins. Tests: `tests/test_tsa_verify.py`, against tokens OpenSSL 3.5.9's `ts -reply` signed
with four throwaway certificates (`tests/vectors/openssl_rfc3161_tsa/`, pinned by SHA-256 in its `MANIFEST.md`, with
the script that made them): ECDSA P-256 / SHA-256, ECDSA P-384 / SHA-384, RSA PKCS #1 v1.5 / SHA-256, the v1
signing-certificate attribute and the v2 one with an explicit SHA-384 hash, each of which `openssl ts -verify`
printed `Verification: OK` for; plus the four RSA tokens above. A signer named by subject key identifier is tested
by rewriting the (unsigned) identifier of an OpenSSL token, since OpenSSL names signers by issuer and serial. Every single-byte change to each token is refused, except the response's unsigned status (0 to 1, both
granted) and the certificates the token carries but the verifier does not read. A token under another certificate, a
certificate whose time-stamping usage is not critical, a genTime outside the validity and a different report digest
are refused. The RSA and ECDSA arithmetic is checked against OpenSSL's signatures only, not against Wycheproof's or
NIST's signature vectors. RSASSA-PSS is refused: OpenSSL's `ts -reply` cannot sign one, so no outside-made vector
exists here. No chain is built, and no CRL or OCSP is read. Unlike `openssl ts -verify`, the certificate's validity
is checked at the token's genTime, not at the current time, and its own signature and keyUsage are not read.

<sub>Named in: `README.md`, `docs/ADAPTERS.md`, `entrovouch/timestamp.py`, `entrovouch/tsa_verify.py`</sub>


### VEX (CycloneDX-native)

**SHAPE TARGETED, STATES ONLY `in_triage`, IDENTIFIERS ONLY `CWE-`.** Output is CycloneDX
`vulnerabilities` against the same pinned 1.6 schema. Every statement is `in_triage` because
exploitability is reachability and this analyser does not establish reachability.
`exploitable` would claim an analysis that never ran; `not_affected` would clear a finding on
the strength of not having looked. Identifiers are weakness classes (`CWE-321`, `CWE-327`, `CWE-338`,
`CWE-798`), never `CVE-`: this tool has no vulnerability database. A `key_provenance` finding marked
`cryptographic_key` is `CWE-321` (Use of Hard-coded Cryptographic Key, a child of `CWE-798` in CWE 5.0): a private
key recognised in a file, in armour or in a JSON Web Key, a literal a key class is built with, or a key the source
holds reaching the key of a MAC, signer or cipher. Every other finding is `CWE-798` (Use of Hard-coded
Credentials): a key-shaped literal, which may be a password or a token; a file named like key material in which no
private key was recognised, such as a certificate or a public key; the password of a key-derivation call; and a key
derived from a function parameter (`derived-from-parameter`), which the source does not hold. The class is read
from the finding's `kind` and `cryptographic_key` fields, never from its wording; a finding without the field is
`CWE-798`. Test: `tests/test_timestamp_and_vex.py`.

<sub>Named in: `README.md`, `docs/ADAPTERS.md`, `entrovouch/vex.py`</sub>


### CSAF 2.0 (VEX profile)

**SCHEMA VALIDATED WHEN `jsonschema` IS INSTALLED (A CLEAN CLONE SKIPS IT). MANDATORY TESTS ASSERTED ONE BY ONE, NO CONFORMANCE CHECKER RUN.**
`entrovouch/csaf.py` writes a `csaf_vex` document carrying the same statements as the
CycloneDX VEX output. It is validated by a test against the CSAF 2.0 JSON schema published by
OASIS, `tests/schemas/csaf-2.0.schema.json`, pinned in `tests/test_csaf.py` by a 64-bit prefix of its SHA-256. The standard's section 6.1
lists mandatory tests a schema cannot express; the ones this output could break are asserted
by name in `tests/test_csaf.py` (6.1.1 product ids defined; 6.1.11 CWE names, compared with the names the test
itself lists for the classes this output writes, not with the CWE catalogue; 6.1.16 and 6.1.18 version and revision
history; of 6.1.27, the VEX profile's rules for the product tree, vulnerability notes, product status, identifiers
and vulnerabilities, 6.1.27.4, 6.1.27.5, 6.1.27.7, 6.1.27.8 and 6.1.27.11).
No CSAF validator service was run against it, and the CVSS and PURL tests do not apply
because neither is written. Every status is `under_investigation` and every identifier is a
`CWE-` class, for the reasons given under VEX above; no statement names a `CVE-`. The
publisher name and namespace are required arguments and are never filled in. The file name
CSAF derives from the tracking id is printed, not enforced.

<sub>Named in: `README.md`, `docs/ADAPTERS.md`, `entrovouch/csaf.py`</sub>


### Lamport-Merkle SHA3-256 (this package's signer)

**NOT A PUBLISHED STANDARD: deliberately.** The construction is hash-based one-time
signatures committed into a Merkle tree, with RFC 6962 domain tags and reserve-then-sign
state. It claims conformance to no FIPS, no RFC 8554/LMS, no RFC 8391/XMSS, and no FIPS 205
SLH-DSA. There is therefore no official vector set it can fail, and no standards name in this
repository doing work the tests cannot support.

**NIST SP 800-208 is NOT met, and cannot be by a file.** SP 800-208 requires a stateful
hash-based key to be generated and held in a hardware cryptographic module, the leaf index to
be stored before a signature leaves the module, and the private key never to be exported. This
signer does the second (the index is written and synced to disk before the signature is
returned) and not the first or third: the key is a file an operator can copy. A copied or
restored key file can reuse a one-time leaf, and nothing in a signature reveals it. The
`--advance-key` option exists for that case and does not remove it. Tests: `tests/test_signer.py`,
`tests/test_signature_fail_closed.py`, `tests/test_signed_reports.py`.

<sub>Named in: `README.md`, `docs/SIGNING.md`, `entrovouch/signer.py`</sub>


### RFC 8554 and RFC 9858 (LMS and HSS hash-based signatures)

**VERIFIED, FOR THE PARAMETER SETS THOSE VECTORS COVER, AGAINST THE PUBLISHED TEST VECTORS OF RFC 8554 AND RFC 9858
AND THE 16 LMS SIGVER VECTORS NIST PUBLISHES IN ACVP-SERVER, 8 IN EACH OF TWO REVISIONS (SHA-256/192 ONLY).**
**NOT CAVP-VALIDATED; NO CAVP OR CMVP VALIDATION AGAINST NIST SP 800-208 HAS BEEN RUN. IT DOES NOT SIGN REPORTS.**
`entrovouch/lms.py` verifies LMS and HSS signatures for the SHA-256 parameter sets RFC 8554 defines (LM-OTS W1, W2,
W4 and W8; LMS heights 5, 10, 15, 20 and 25) and for the parameter sets RFC 9858 adds (SHA-256/192, SHAKE256/256 and
SHAKE256/192, the same W values and heights), and signs with an LMS key derived from a seed as RFC 8554 Appendix A
describes (the RFC 8554 SHA-256 sets, heights 5 and 10; the RFC 9858 sets are verified only). The verifier refuses a
public key whose tree and one-time key types use different hashes. Both test cases of RFC 8554 Appendix F verify;
test case 2 is reproduced byte for byte from the private keys the appendix gives, with its published randomizers; and
a test flips the low bit of each byte of each published public key and message, one byte at a time, and of a sample
of signature bytes (each of the first 16 and the last 16, and every 13th), and asserts that every such change fails
verification. The vectors are in `tests/vectors/rfc8554_appendix_f.json` (from the RFC text,
https://www.rfc-editor.org/rfc/rfc8554.txt; in this repository since the commit of 2026-10-15; SHA-256
`89330c4e2d9863d6f1171715c672245add872ff183b34fe153d08bae04cab77e`),
transcribed from Appendix F. Test: `tests/test_lms_rfc8554.py`. Appendix F covers heights 5 and 10 with W4 and W8 only:
no published vector has been run for the RFC 8554 sets at heights 15, 20 or 25, or at W1 or W2.

All 4 test cases of RFC 9858 Appendix A verify: A.1, `LMS_SHA256_M24_H5` with `LMOTS_SHA256_N24_W8`; A.2,
`LMS_SHAKE_M24_H5` with `LMOTS_SHAKE_N24_W8`; A.3, `LMS_SHAKE_M32_H5` with `LMOTS_SHAKE_N32_W8`; A.4,
`LMS_SHA256_M24_H20` with `LMOTS_SHA256_N24_W4`. That is at least one case for each hash RFC 9858 adds
(SHA-256/192, SHAKE256/192 and SHAKE256/256). A test flips the low bit of each byte of each published public key and
message, one byte at a time, and of a sample of signature bytes (each of the first 16 and the last 16, and every
11th), and asserts that every such change fails verification. The appendix gives each case's private key, but this module does not sign with the RFC 9858 sets,
so the published signatures are verified, not reproduced. The vectors are in `tests/vectors/rfc9858_test_cases.json`,
transcribed from the RFC text (https://www.rfc-editor.org/rfc/rfc9858.txt; in this repository since the commit of
2026-10-17; SHA-256 `d5219ffdb7648dba2e0c5ce05a3ced076f9f4f04cdaf7a2b3dc4fc7f6d8ea731`). Both files are transcriptions, so a
slip in one would fail its signature check; the two digests are held by
`tests/test_conformance_claims.py`. Test: `tests/test_lms_rfc9858.py`. No
published vector has been run for an RFC 9858 parameter set other than these four and the two ACVP sets below.

It gives the published answer on all 8 LMS sigVer vectors of each of the two sigVer revisions NIST publishes in its
ACVP-Server repository, 16 cases in all:

- revision `1.0`: `gen-val/json-files/LMS-sigVer-1.0/internalProjection.json`, vendored unchanged as
  `tests/vectors/acvp_lms_sigver_1_0_internalProjection.json` (SHA-256
  `298bf08f3dab576483b731dc58a4feab18b93e1e741bc6192133285962cf77dd`);
- revision `SP800-208`: `gen-val/json-files/LMS-sigVer-SP800-208/internalProjection.json`, vendored unchanged as
  `tests/vectors/acvp_lms_sigver_sp800_208_internalProjection.json` (SHA-256
  `015bb30cb60d4fb24bc69d0cb074965c5fd10d1c70b01d09a5914d4947e2dedf`). It gives each message's length in bits
  (`messageLength`); every message in it is whole bytes, and the test checks that each length matches its message.

Both files are as of commit `2972def23bf9f3680c2c531561ed9bdd0f1086ad` (RELEASE/v1.1.0.43, committed 2026-07-20; the
GitHub release v1.1.0.43 is dated 2026-08-12), the last commit to change either file, and both are pinned by
SHA-256 in the test. Each covers the same two SHA-256/192 sets, `LMS_SHA256_M24_H5` with `LMOTS_SHA256_N24_W1` and
`LMS_SHA256_M24_H10` with `LMOTS_SHA256_N24_W2`, and in each only 2 of the 8 are valid signatures, so the test also
asserts that both of those verify: a verifier that refused everything would agree with 6 of 8. Running NIST's
published vectors is not CAVP validation, and no CAVP validation has been run. Test: `tests/test_lms_acvp.py`.

SP 800-208 permits LMS signing only inside a hardware cryptographic module that keeps the state and never exports
the key. This module keeps its state in a file: it writes the next unused leaf before a signature is computed and
refuses a used leaf, and a state file that moved backwards while the key is loaded, but a copied or restored file can
still bring a used leaf back. No CAVP or other validation has been run. Reports are signed with the Lamport-Merkle
construction above, which claims conformance to no standard, and nothing in the report format uses this module.

The outside reference for these state rules is RFC 10033, "Hash-Based Signatures: State and Backup Management"
(Informational, September 2026; https://www.rfc-editor.org/rfc/rfc10033, read 2026-12-02). Its Section 4 says a
system must not release a signature without irrevocably and correctly updating the state, and Section 2.3 asks
backup management not to roll back to a state in which used one-time keys are available again. What this package
does against those two rules, in both `entrovouch/lms.py` (`LmsKey.sign`) and `entrovouch/signer.py`
(`MerkleSigner.sign`):

- the next unused leaf is written to the state file (a temporary file, flushed and fsynced, then renamed over it)
  before any secret-derived value is computed or returned, and a failed write returns no signature;
- signing holds a file lock on the state file, reloads it, and refuses with `IndexReuse` when the file on disk
  holds a lower next-unused leaf than the key in memory, so a state file that moved backwards while the key is
  loaded is refused;
- a used leaf passed explicitly is refused, and `advance` marks leaves spent without signing, for use after a
  restore.

What RFC 10033 describes and this package does not do: it does not detect a state file restored or copied before
the key was loaded (only the operator's `advance` covers that); it keeps no hardware or rollback-resistant counter
(Section 4 recommends dedicated hardware); it reserves no interval of leaves (Section 5.9); it has no warning
threshold before exhaustion (Section 3.4; it stops with `KeyExhausted`); and it implements none of the state and
backup schemes of Sections 5 and 6 (multiple public keys, distributed multi-trees, sectorization, pre-assigned or
time-based states, or backup through extra seeds signed into a top-level tree). RFC 10033 is Informational guidance,
and this package claims no conformance to it.


Vector revisions (read 2026-12-02 at ACVP-Server `master`, commit `c719d09`, RELEASE/v1.1.0.44): ACVP-Server holds
two LMS sigVer directories, `LMS-sigVer-1.0` and `LMS-sigVer-SP800-208`, and both vendored files are byte-identical
to the files there (git blobs `f3e956b9` and `aabbd1c5`).

<sub>Named in: `README.md`, `entrovouch/lms.py`, `docs/SIGNING.md`</sub>


### C2SP tlog-tiles, tlog-checkpoint and signed-note; RFC 9162 Merkle trees

**TREE HASHES CHECKED AGAINST PUBLISHED TEST ROOTS; PROOF VERIFIERS RUN AGAINST PUBLISHED PROOF VECTORS. NO
CONFORMANCE SUITE RUN. A SIGNED-NOTE CLIENT THAT DOES NOT IMPLEMENT THIS SIGNATURE TYPE REJECTS THE CHECKPOINTS (FROM THE SPECIFICATION, NOT
TESTED).** `entrovouch/tlog.py` keeps the issuance log. Its tree is hashed as RFC 9162 Section 2.1.1 defines. Its
inclusion proofs are generated and verified as Section 2.1.3 describes, and its consistency proofs as Section 2.1.4
describes for 0 < old size < new size; at the boundaries (equal sizes, an old size of 0), where Section 2.1.4 defines
no proof, the rules are the ones the `verify_consistency` docstring states. The roots it computes for trees of 1 to 8
entries equal the RFC 6962 test roots the transparency-dev Merkle library publishes in `testonly/constants.go`, as of
commit `77f1b57d7aa25fcd2e51273166b6b2b0e74923b1` (2022-04-25, the file's last change; read 2026-10-17), and the empty
tree's root is SHA-256 of the empty string as Section 2.1.1 defines it. Every proof for every index at every size
from 1 to 300 and for every pair of sizes up to 40 is compared with a reference written in the test from the RFC's
definitions, and proofs for trees of up to 8 entries are also verified against the published roots.

The verifiers are also run against the inclusion and consistency proof vectors transparency-dev publishes
(`testdata/inclusion/` and `testdata/consistency/` of transparency-dev/merkle at commit
`c39fbf350a405f68571bf4c42a6a518eb0a46a4b`, vendored unchanged and pinned by SHA-256 in
`tests/vectors/transparency_dev_merkle/MANIFEST.md`), case by case as that library's `proof/verify_test.go` runs
them. Inclusion: 98 of 98 cases get the published answer; the 6 valid proofs verify and the 92 mutated ones are
refused. Consistency: 97 of 98; the 5 valid proofs verify and 92 mutated ones are refused. The one difference is a
case with equal sizes and equal 12-byte roots, which the library accepts and this verifier refuses, because it takes
only 32-byte hashes. A second difference is outside the vectors: from a tree of size 0 the library refuses every
proof, and this verifier accepts an empty one, as its docstring states; the three published cases that probe it are
refused here because their roots are not 32 bytes, not because of the size. Both differences lie where Section 2.1.4
defines no proof. Every bit of every proof hash in the valid cases is also flipped, one at a time, and each flip is
refused (2,560 inclusion and 2,816 consistency mutations). The subtree proof vectors in the same repository are not
run: this log makes no subtree proofs. Test: `tests/test_tlog_published_vectors.py`.

The directory follows C2SP tlog-tiles (tiles of height 8, the
`x`-prefixed path groups, partial tiles at `.p/<W>`, entry bundles with big-endian uint16 length prefixes) and the
checkpoint follows C2SP tlog-checkpoint and signed-note. No conformance suite for any C2SP specification has been
run. Tests: `tests/test_tlog.py`, `tests/test_tlog_published_vectors.py`.

The specification read is C2SP `tlog-tiles.md` as of commit `b2dd989` (2026-10-07), re-read 2026-10-29. Changes made
2026-10-01 removed the requirement that the log signature be Ed25519 (#293), allowed several URL
prefixes (#359), and spelled out pruning and partial tiles (#371). This log does not prune, keeps older partial tiles
where they are (`_write_new`), so a partial tile stays available for every tree size a checkpoint was signed at, as
the 2026-10-01 text requires, and writes no empty tile.

C2SP's tags for these specifications point at that same commit `b2dd989`: `tlog-tiles/v1.0.0`,
`tlog-checkpoint/v1.1.0` and `signed-note/v1.1.0` (read at https://github.com/C2SP/C2SP on 2026-12-02; the pages
are c2sp.org/tlog-tiles@v1.0.0, c2sp.org/tlog-checkpoint@v1.1.0 and c2sp.org/signed-note@v1.1.0). So the
versions this log follows are tlog-tiles v1.0.0, tlog-checkpoint v1.1.0 and signed-note v1.1.0. `tlog-tiles.md`,
`tlog-checkpoint.md` and `signed-note.md` had the same content at C2SP's `main` on that date (git blobs `938710f8`,
`9177fc7a` and `46ded983`).

The checkpoint is signed with this package's signer, which claims conformance to no standard. signed-note reserves the
signature type byte 0xff for types it assigns no identifier and recommends following it with a longer identifier
unlikely to collide; this key is 0xff followed by a 32-byte algorithm identifier. signed-note defines key encodings
only for its own types, requires verifiers to ignore signatures from unknown keys, and requires a client to reject a
note on which no signature from a known key verifies. So a signed-note client that does not implement this signature
type cannot be given this key, ignores the signature, and rejects the checkpoint. This follows from the signed-note
rules (c2sp.org/signed-note, read 2026-10-17); no such client was run. Checking these checkpoints needs this tool.

<sub>Named in: `README.md`, `entrovouch/tlog.py`, `docs/SIGNING.md`</sub>


### FIPS 203 / 204 / 205 (ML-KEM, ML-DSA, SLH-DSA)

**DETECTOR TOKENS ONLY.** `cbom.py` recognises these names in *other people's* source so a
PQC inventory can see them. This package's own signer is not any of them, and no FIPS KAT is
run here. Naming them as *our* signature algorithm is not claimed. The round-3 names Kyber, Dilithium and SPHINCS+
are reported as `REVIEW`, named as the round-3 schemes, not as the FIPS algorithms (IR 8547 section 2.1.1 says
ML-DSA and SLH-DSA are derived from CRYSTALS-Dilithium and SPHINCS+, and section 2.1.2 that ML-KEM is derived from
CRYSTALS-KYBER).

<sub>Named in: `entrovouch/cbom.py`</sub>


### NIST IR 8547 (the post-quantum statuses `cbom` assigns)

**STATUSES TAKEN FROM ITS TABLES; NO NIST CONFORMANCE CLAIMED.** NIST IR 8547, *Transition to Post-Quantum
Cryptography Standards* (final, October 2026, https://doi.org/10.6028/NIST.IR.8547). The edition read is the PDF at
https://nvlpubs.nist.gov/nistpubs/ir/2026/NIST.IR.8547.pdf, SHA-256
`3049cdfdd7c20417cf588a3d55ace6e8813982d1499502b7ef69e9593b2dc280`, fetched and checked against the statuses below
on 2026-11-24. `cbom` marks as `VULNERABLE` the public-key schemes of its Table 2 (ECDSA, EdDSA, RSA) and Table 4
(finite-field and elliptic-curve DH and MQV, RSA key establishment), which sections 4.1.1 and 4.1.2 deprecate after
2030 and disallow after 2035, and DSA, which Table 2 does not list (section 2.1.1 names ECDSA, RSA and EdDSA as what
the current FIPS 186 specifies); as `112-BIT` the hashes at the 112-bit level, SHA-224, SHA-512/224 and SHA3-224
(Table 8: collision category below 1), which section 4.1.3 says will be disallowed in 2030; as `PQ-PENDING` Falcon
(FN-DSA) and HQC, whose standards sections 2.1.1 and 2.1.2 say are under development; and as `SAFE` AES at every
key size (Table 6) and the SHA-2, SHA-3 and SHAKE functions of Table 8 at 128 bits of classical security or more,
which section 4.1.3 places in Category 1 or above, with the standards of Table 3 (ML-DSA, SLH-DSA, LMS, XMSS) and
Table 5 (ML-KEM). Of what `cbom` calls `BROKEN`, IR 8547 names only SHA-1 (Table 8: deprecated, and disallowed in
FIPS-validated modules after 2030); the rest of that class is this tool's. BLAKE2,
ChaCha20, Salsa20, Camellia and Poly1305 are not NIST algorithms and are classed by the same strength rule, which
is this tool's reading and not NIST's. The CycloneDX `nistQuantumSecurityLevel` is written only where Table 6 or
Table 8 gives the category for the named primitive (the collision category for a hash), or where the status meets
no category (0); it is left out otherwise. SP 800-131A Rev. 3 is an initial public draft (2024-10-21) and is cited
for its proposed retirement schedule only; SP 800-131A Rev. 2 (March 2019) is the revision in force, and where it is
less strict than a `cbom` status (SHA-1 outside signatures, three-key TDEA decryption) or reads what `cbom` does not
(an HMAC key's length), docs/TOOLS.md says so below the status table. Tests: `tests/test_cbom.py::test_the_status_is_the_one_nist_ir_8547_gives`,
`tests/test_cbom_statuses_and_names.py::test_each_status_is_exactly_the_one_its_ir_8547_row_gives` (each row of the
tables, labelled with its table, held to exactly one status),
`tests/test_cbom_statuses_and_names.py::test_each_status_outside_the_tables_is_the_stated_one`,
`tests/test_cyclonedx.py::test_the_category_is_the_one_nist_ir_8547_gives`.

<sub>Named in: `entrovouch/cbom.py`, `entrovouch/cyclonedx.py`, `docs/TOOLS.md`</sub>


### CISA 2026 Minimum Elements for an SBOM

**EMITTED AS A SOURCE-MANIFEST SBOM; CONFORMANCE NOT CLAIMED.**
`python -m entrovouch.sbom` writes CycloneDX 1.6 (`library` components) from declared
top-level dependencies. Generation context is `pre-build`. Tool name and version,
timestamp, data format and format version are filled. The SBOM author is not: the tool cannot
know who runs it, so naming the author is left to whoever issues the document. Component
hash of an executable artifact, licenses, producers and transitives are labelled
**unknown-to-author**, not withheld. CISA 2026 *Coverage* says an SBOM should include all components,
including transitives, with no minimum depth: a manifest parser cannot satisfy that, so
conformance is not claimed. Test: `tests/test_sbom.py`; schema:
`tests/test_cyclonedx_schema.py::test_sbom_output_validates`.

<sub>Named in: `docs/TOOLS.md`, `entrovouch/sbom.py`</sub>


### CISA / NIST CBOM minimum elements (EO 14412 §5(d))

**NOT CLAIMED.** Executive Order 14412 (22 June 2026; 91 FR 38483, Federal Register document 2026-12909),
section 5(d), directs CISA with NIST to publish the minimum elements for a cryptographic bill of materials within
270 days, that is by 19 March 2027. They are currently unpublished.
The artifact says so in its own metadata rather than implying a compliance nobody can verify.

<sub>Named in: `entrovouch/cyclonedx.py`</sub>


### Package URL (purl)

**THE PURL PROJECT'S TEST DATA RUN FOR THE CASES THIS TOOL CAN PRODUCE; CONFORMANCE NOT CLAIMED.** `sbom` writes
each component's identifier as a package URL (`pkg:pypi/...`, `pkg:npm/...`, `pkg:conda/...`), each name written as
the purl rule for its type says: PyPI names lowercased with each run of `-`, `_` and `.` as one `-`, npm names lowercased with a scope as `%40scope`, conda names
lowercased and otherwise as declared, with a channel written `channel::name` kept as the `channel` qualifier
(`pkg:conda/numpy@1.26.4?channel=conda-forge`). The tests check identifiers of all three types.

The purl project's test data for these three types and its general specification tests (package-url/purl-spec at
commit `26671718c3da7225c582a94da319c0c6c3a60cf7`, vendored unchanged and pinned in
`tests/vectors/purl_spec/MANIFEST.md`) are run where they apply. This tool writes package URLs and never reads them,
and writes no qualifier except conda's `build` and `channel` and never a subpath, so three kinds of case apply, each run
through a manifest and `sbom.build_sbom`: the `build` cases with no qualifiers (4 pypi, 3 npm), whose package URL must be the
published one, and the `parse` cases with no qualifiers and no subpath (6 pypi, 3 npm), whose raw name must come out
as the published name, and conda's 2 `build` cases, whose qualifiers are `build`, `channel`, `subdir` and
`type`: the package URL written from `channel::name=version=build` must be the published one with `subdir` and
`type` taken out, since this tool never writes them. All 18 pass. `parse` and `validate` cases otherwise, cases with other qualifiers, and the general specification tests (none of which is a pypi, npm
or conda package URL this tool could write) are counted and pinned, not run. No other package URL type is written,
so no other type's tests are run. Test: `tests/test_purl_spec_vectors.py`.

<sub>Named in: `entrovouch/sbom.py`, `docs/WHAT_IS_READ.md`</sub>

---

## What this file does and does not do

- It states, per standard, what backs the name where this project uses it.
- **It does not make any of them conformant.** Where it says NOT CLAIMED, that is the current
  state and the work is unbuilt.
- **Every path above is inside this repository**, so every measurement cited here can be re-run
  from this checkout; nothing that cannot be is cited.

Checked by `tests/test_conformance_claims.py` for the thirteen sections it names: for each, that every file its "Named
in" line points to names the standard; for twelve of them (all but in-toto Statement), that they carry their status
words (VALIDATED, NOT CLAIMED, DETECTOR TOKENS ONLY and the rest); for the Package URL section and the BSI TR-03183-2
entry below, their status words too; and for CSAF and RFC 9858 that the named test file exists. Nothing in it checks that a section's test passes, and a section added later, or a standard newly named in
the code, is not checked by it; keeping this file right is part of review. The RFC 8554 and RFC 9858 section is also
checked by `tests/test_lms_rfc8554.py`.

## Cited, not followed

These are named in the documentation or the code to explain a scope or a detection. None is a
conformance claim.

- **FIPS 206 (FN-DSA).** A detector token in `cbom`, reported as `PQ-PENDING`. NIST IR 8547 (October 2026) says
  NIST is developing it, and no final FIPS 206 was listed on csrc.nist.gov on 2026-11-15.
- **CNSA 2.0 (NSA).** A separate profile for national security systems. No `cbom` status is drawn from it, and
  `SAFE` is not a CNSA 2.0 statement.
- **BSI TR-03183-2, Software Bill of Materials, version 2.1.0 (2025-08-20).** The SBOM part of the German federal
  office's Cyber Resilience technical guideline, read on 2026-11-15 from bsi.bund.de. NOT MET by `sbom`. Met: the
  format (section 4: JSON, CycloneDX 1.6 or higher), the SBOM's timestamp (5.2.1), each component's name (5.2.2) and
  a package URL as another unique identifier (5.2.4). Not met: recursive dependency resolution down to the first
  component outside the scope of delivery (5.1; `sbom` lists declared top-level dependencies only); information
  equal to what the build process has (5.1; `sbom` runs before any build); the SBOM creator's email address or URL
  (5.2.1); and, for each component, its creator, its version (a declared range is not a version), its filename,
  its direct dependencies with their completeness stated, its distribution licences, the SHA-512 hash of the
  deployable component and the executable, archive and structured properties (5.2.2). The fields `sbom` cannot know
  are labelled unknown in the document rather than filled.
- **Regulation (EU) 2024/2847, the Cyber Resilience Act.** Cited for the scope of the SBOM it asks
  for (Annex I Part II(1)): at least the top-level dependencies, from 11 December 2027. `sbom` is built
  to that scope, for declared dependencies only, before any build. No presumption of conformity is claimed; the
  harmonised standards were still in draft as of 2026-10-09.
- **ISAE 3000 and the AICPA attestation standards.** Cited to say what kind of assurance a result is. The AICPA's
  are SSAE No. 18 (*Attestation Standards: Clarification and Recodification*) as amended: SSAE No. 21 (September
  2020) superseded AT-C section 205 and added AT-C section 206, *Direct Examination Engagements*, and SSAE No. 22
  superseded AT-C section 210, *Review Engagements* (the AICPA's own pages for SSAE Nos. 20, 21 and 22, read on
  2026-11-15). Their effective dates were not confirmed from a primary source. EntroVerse is not an audit firm, and
  running these tools is not an engagement under either standard.
- **PEP 621, PEP 518 and PEP 440.** PEP 621 says where `pyproject.toml` declares dependencies, one of the places
  where `sbom` and the auditor read them, and PEP 518 names `build-system.requires`; PEP 440 gives the normal form of
  a version written into a package URL and into a PyPI component's `version`.
- **IANA TLS cipher suite names and JWA (JSON Web Algorithms) names.** `cbom` reads a suite name such as
  `TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256`, and the JWA names (`RSA1_5`, `ES256`), as the algorithms they name.
  Neither registry is read, and the MAC or PRF hash at the end of a suite name is not reported.
- **RFC 1421.** Cited for the header lines (`Proc-Type`, `DEK-Info`) an encrypted PEM key carries between its armour
  and its body, which `key_provenance` passes over when it looks for the body; nothing of RFC 1421 is implemented.
- **RFC 7468 (textual encodings of PKIX, PKCS and CMS structures), RFC 7292 (PKCS #12 v1.1) and OpenSSH's
  `PROTOCOL.key`.** Cited in [docs/TOOLS.md](docs/TOOLS.md) for what `key_provenance` looks for: PEM lines of 64
  characters and an encoding with no headers (RFC 7468, section 2), the version number 3 and the ContentInfo a PKCS#12
  file opens with (RFC 7292, section 4), and the `openssh-key-v1` magic an OpenSSH private key opens with. No parser
  of any of them is implemented, and their labels and structures are read only as far as docs/TOOLS.md says.
- **SP 800-131A Rev. 2, FIPS 186-5, RFC 6151 and RFC 8725 (JSON Web Token Best Current Practices).** Cited in
  docs/TOOLS.md beside the `cbom` statuses they bear on: SHA-1, HMAC and TDEA (SP 800-131A Rev. 2, sections 2, 9 and
  10), DSA (FIPS 186-5, sections 1 and 4), MD5 and HMAC-MD5 (RFC 6151, sections 2 and 2.3) and `"alg": "none"`
  (RFC 8725, section 3.2), with what each says that `cbom` does not follow. No status is drawn from them, and
  `cbom` is not checked against them.
- **RFC 8785 (JSON Canonicalization Scheme).** Named in [docs/SIGNING.md](docs/SIGNING.md) to say that the
  canonical form a signature covers is not it; that form is defined there, and no conformance to RFC 8785 is
  claimed.
- **PEP 503, PEP 508, PEP 427 and PEP 735.** Cited in the code for how a package file is read: PEP 503 for the
  normal form of a project name (the package URL of a PyPI component follows purl's own rule, which is tested in the
  purl section above), PEP 508 for the shape of one requirement and its marker, PEP 427 for the project name at the
  start of a wheel's file name, and PEP 735 for where `pyproject.toml` keeps dependency groups. The readers follow
  pip's own reading of these files, not the PEPs' grammars, and no conformance to any of the four is claimed.
- **RFC 3986 (URI syntax).** Cited for two things the output does: a path in a SARIF result is written as a relative
  URI reference with every byte outside the unreserved set percent-encoded, and `csaf --publisher-namespace` accepts
  only an `http` or `https` URI with a host. Both are checked by this project's own tests, not by a published vector
  set; no RFC 3986 conformance is claimed.
- **RFC 4122 (UUIDs).** Cited for the form `--serial` accepts: `urn:uuid:` followed by a UUID in the 8-4-4-4-12
  hexadecimal layout. The version and variant bits are not checked.
- **ISO 8601.** Cited for the form of the times a report carries: a date and time with its offset from UTC. Only
  that one form is written and accepted; nothing else of ISO 8601 is read.
- **RFC 5652, RFC 5754 and RFC 8017.** Cited in the timestamp reader for where a token's fields stand (RFC 5652's
  SignedData), how its algorithm identifier may be encoded (RFC 5754) and the object identifier of SHA-256. The
  token's signature is not verified by this package (see the RFC 3161 section), and none of the three is implemented.
- **Executive Order 14028.** Named in `cbom`'s description as one of the sources of migration guidance that ask for
  an inventory. No conformance to it is claimed.
- **PEP 578 (audit hooks).** Used by `tests/test_runtime_oracle.py` as an independent oracle.
- **PEP 263 (source encoding).** Cited for how pip decodes a requirements file whose first two lines name an
  encoding; the reader does the same.
- **PEP 799 and PEP 829.** Cited in the changelog for two things Python 3.15 added that the auditor reads: the
  standard-library module `profiling`, and `.start` files.
- **YAML 1.1 and 1.2.** Cited for where a line of a conda environment file ends and how a quoted text is read. The
  reader is a line reader for the block form these files are written in, not a YAML parser; what it does not
  follow is reported as not read ([docs/WHAT_IS_READ.md](docs/WHAT_IS_READ.md)).
- **nbformat 3 and 4.** The two notebook layouts whose code cells are read; no notebook validation is done.
- **RFC 6979.** Named in PRECISION_CORPUS.md to describe a class of `key_provenance` finding in a measured
  repository (the HMAC key of deterministic ECDSA); nothing here implements it.
- **pip, npm, git, setuptools and configparser.** Not standards: the programs whose reading of a package file this
  project follows. `tests/vectors/package_file_readers/` holds what three of them answered for generated files
  (npm's `ini` package, `git config`, pip's requirements parser), and the test asks configparser directly.
- **RFC 6962 domain tags.** Borrowed by the signer's Merkle tree (see its section); RFC 6962 itself
  is not implemented.

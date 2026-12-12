"""
ENTROVOUCH pq_triage: grade a `cbom` or `pq_discover` report against the post-quantum asks of late 2026, and check
the result against a written algorithm policy.

`cbom` gives each component a NIST IR 8547 status (VULNERABLE, SAFE, ...). The asks published in the week of
2026-11-30 separate things those statuses do not:
  * NSA, "Immediate Actions to Push Toward Post-Quantum" (2026-12-02): inventory elliptic curves other than P-384 or
    P-521, EdDSA, DSA, deprecated Diffie-Hellman groups; classical roots at RSA-3072 or P-384 meanwhile; hybrids per
    RFC 10024.
  * The statement of the Cryptography Incident Review Group (CIRG, cirg.org, 2026-11-30): use the highest security
    level the application supports; combine schemes with different mathematical foundations.
For each component this adds one TRIAGE class. The class comes from the row's own primitive and the report's detail
first; the cited source line only refines it for that primitive (see below), and the two lines either side are read
for one thing only, an RSA modulus size. A row parsed from a key (`pq_discover` writes the parsed description in its
`key` field) is classed from its primitive and that description alone, a dependency row (`dependency`: a
library named in Cargo.toml or package.json) from its primitive alone, and a row that stands for a thing held in a
file (`evidence` is `file`: a PEM block, a keystore entry) from its primitive and detail alone: the line such a row
cites is never read. A policy file then gives each row a verdict,
FAIL / REVIEW / PASS: the crypto-agility gate a buyer can run in CI and re-run when the policy changes. The policy
check fails closed: a row is PASS only when the policy allows its class, or when it is neither key establishment nor
a signature and its status says what it is (SAFE, or `cbom`'s 112-BIT and WEAK-RNG, which are not quantum findings);
an allowance until a date passes key establishment and signature rows only (a private key in source takes a class
from a name beside it and is not read);
a row whose kind or contents were not read (a private key, an encrypted keystore part, a library of more than one
algorithm, a block not parsed), a key establishment or signature row that names a library and, in brackets, the
algorithms it holds with `/` between them (`NaCl (Curve25519/Ed25519)`: which is used was not read), a row that lacks its primitive, category or status, a row whose line is not a line number, a row whose
class is not one of those below, a row whose status is not one a report gives, and a row whose cited line was not
read are REVIEW. A denial comes first, and an allowance that has run out is one: a row whose class or status the
policy denies, or whose class was allowed until a date now past, is FAIL whatever it lacks. A
row whose status in the report is REVIEW, or is not one a report gives, is never PASS, whatever its class (FAIL
where the policy denies its class or an allowance has run out, REVIEW otherwise): a name its label or detail quotes
does not establish what it is.
Each file the report lists as not read or not parsed is a REVIEW row of its own, and so
is a report whose verdict is NOT-ANALYSED: the check never comes out all PASS over a report that lists a file as
not read or not parsed (`--skip-tests` leaves out the rows of test folders and test files, and never such a row).
What a report leaves out by its rule is not a row: the folders it skips and the links it does not follow are named
in the result (`out_of_scope`), and nothing in them is graded. A class allowed for one purpose is REVIEW for the
other; a row that may be either passes on a class allowed for both, and the class of a hybrid group is key
establishment's.

TRIAGE CLASSES, most urgent first
---------------------------------
  CURVE-256-CA         a CA certificate (basicConstraints cA TRUE) with a P-256 key. The Chrome Root Program's notice
                       of 2026-12-03 says Chrome stops trusting certificate chains that contain such a key from
                       2027-03-15; the keys of end-entity certificates are outside that notice, and so are CA keys on
                       other 256-bit curves (secp256k1, brainpoolP256r1), which are CURVE-256
  CURVE-256            a 256-bit-class curve named: P-256/secp256r1/prime256v1/nistp256, secp256k1, X25519, Ed25519,
                       brainpoolP256 (also written brainpool_p256r1 or brainpool256r1); the JWS names ES256 and ES256K
                       on an elliptic-curve row
  EDDSA                EdDSA named with no curve size (Ed448 included)
  CURVE-OTHER          another curve outside P-384 and P-521: Brainpool at 384 or 512 bits, X448/Curve448, and
                       every curve below 256 bits or binary (P-192, P-224, secp160r1, prime239v1, sect571r1)
  RSA-LT-3072          RSA with a stated modulus below 3072
  RSA-SIZE-UNKNOWN     RSA with no modulus stated by the row or at its cited line, and none below 3072 on the two
                       lines either side; a parsed key whose modulus was not read
  RSA-SIZE-STATED      RSA whose row or cited line states a modulus of 3072 or more in text, with none below 3072
                       beside it: a number a line states, not the length of a key that was parsed
  DH-OR-DSA            finite-field Diffie-Hellman or DSA
  CLASSICAL-ROOT-SIZE  P-384, P-521 (ES384 and ES512 on an elliptic-curve row) or a parsed RSA key of 3072 bits or
                       more: what NSA accepts for
                       classical roots meanwhile; still breakable by a quantum computer, still to migrate by the IR 8547
                       dates
  PQ-PRE-STANDARD      a round-3 name, which is not the FIPS 203, 204 or 205 algorithm: Kyber512/768/1024, Dilithium,
                       SPHINCS+, the draft hybrids X25519Kyber768Draft00 and SecP256r1Kyber768Draft00, and
                       OpenSSH's sntrup761x25519
  HYBRID-RFC10024      X25519MLKEM768 or SecP256r1MLKEM768
  HYBRID-TOP           SecP384r1MLKEM1024
  PQ-BELOW-TOP         ML-KEM-512/768, ML-DSA-44/65, SLH-DSA at 128 or 192 bits (a parameter set such as
                       SLH-DSA-SHA2-128s: the level is the number followed by `s` or `f`)
  PQ-TOP               ML-KEM-1024, ML-DSA-87, SLH-DSA at 256 bits
  PQ-LEVEL-UNSTATED    a post-quantum scheme named with no parameter set on the row or its cited line, SLH-DSA
                       included
  HASH-BASED-SIG       a stateful hash-based signature (LMS, HSS, XMSS): a second mathematical foundation
  OTHER                anything else, carried with the report's own status

WHAT IT CLAIMS, AND WHAT IT DOES NOT
------------------------------------
- A report is taken as given. The classes are only as good as the report: a hand-edited report (a `key` or a detail
  naming another algorithm than the row's primitive) is outside what this tool checks.
- A class is read from text, not from data flow: a token in a string, a comment or a name is graded like a call, as
  the input report already reports it. Comment lines carry the hint `comment line`; the class stays. A file name on
  the line counts too: `see mlkem1024.go` gives a generic ML-KEM row the level 1024.
- The row's own primitive and detail decide its family. Another algorithm named on the same line never moves it: an
  X25519 row on a line that also names ML-KEM-1024 is CURVE-256, and the ML-KEM-1024 row is PQ-TOP. A row the report
  calls VULNERABLE or BROKEN is of the family its primitive names: a curve's name inside the detail of a row whose
  primitive is of no elliptic-curve family (the token `RSA_P256_SIGN` of an RSA row) states no curve, a
  Diffie-Hellman or DSA word inside the detail of an RSA or elliptic-curve row states no family, and a
  post-quantum, hybrid or hash-based name inside
  its detail (the token `RSA_MLKEM1024_select`, the argument in `EVP_PKEY_CTX_new_from_name(app->lms, "EC"`) never
  makes a classical row post-quantum or hash-based.
- The line refines the row's own primitive only: the parameter sets of the same post-quantum family, the curves named
  for an elliptic-curve or EdDSA primitive that names none, an RSA modulus, and a hybrid group the primitive is one
  half of (an X25519 row whose line names X25519MLKEM768 and no X25519 on its own takes the hybrid's class). A half
  stands on its own when the line names it outside the hybrid's name, in a spelling read here or as the token the
  row quotes in its detail (a `CURVEP256` row beside `SecP256r1MLKEM768` is CURVE-256). A row that names a library
  and, in brackets, the algorithms it holds (`libsodium/NaCl (Curve25519/Ed25519)`) is no half of a group. A token a row quotes that
  stands on its line only inside a hybrid group's name (`MLKEM1024`, a part of `SecP384r1MLKEM1024`) is the group's
  and states no level for a name that stands on its own: an ML-KEM row on `ML-KEM, or SecP384r1MLKEM1024` is
  PQ-LEVEL-UNSTATED, and on a line that names the group alone it takes the group's class.
- Where the line names several levels for the row's family (a list of accepted hybrids, a list of parameter sets),
  the row gets the class of the WEAKEST: a line that accepts X25519MLKEM768 as well as SecP384r1MLKEM1024 accepts the
  lower level, and each hybrid row on it has that class. A lower level written with a space (`ML-KEM 768`) or after
  the top one and a `/` (`ML-KEM-1024/768`) lowers such a row, and states no level alone.
- A key row (`key`) the report calls VULNERABLE or BROKEN is of the family its primitive names: a post-quantum name
  in its `key` field never makes it post-quantum.
- A row parsed from a key has the length of its modulus, whatever that length is: RSA-LT-3072 below 3072 bits (a
  384-bit key too), CLASSICAL-ROOT-SIZE from 3072 (a 20000-bit key too). Every other RSA row has only what text
  states, and TEXT NEVER MAKES A ROW CLASSICAL-ROOT-SIZE: a stated size
  below 3072 is RSA-LT-3072, a stated size of 3072 or more is RSA-SIZE-STATED, no stated size is RSA-SIZE-UNKNOWN,
  and the built-in policies give the last two REVIEW. RSA-LT-3072 is the class of every RSA key below 3072 bits,
  which `top-level-2026-12` fails and `transitional-ir8547` allows until 2030-12-31: under the transitional policy
  a line that states a small size moves its row from REVIEW to that allowance. A number on a line is an operand of whatever the code goes
  on to do with it (`4096 / 2` on the next line, a later assignment), and a smaller number needs no name to be
  reported by, so a stated size is shown to the reviewer and is not a measurement.
- An RSA modulus is STATED by the report's `key_size=`, by a size keyword that is a whole name in the row's detail
  or on the cited line (`key_size=`, `bits`, `rsa_bits`, `modulus_length`, `RSA-2048`, `RSA4096`; not `hashbits`,
  `aes_key_size`, `aes.key_size` or the token `RSA_HASHBITS4096`; after `rsa` the number ends the name, so
  `rsa_4096_vectors` states none), or by a literal argument of the
  generating call on that line (`Rsa::generate(2048)`, `rsa.GenerateKey(rand.Reader, 2048)`, Java's
  `initialize(2048)` on the line or the next when the line names RSA, `generateKeyPairSync('rsa', ...)`,
  `RSA_generate_key_ex`, `EVP_RSA_gen`, `EVP_PKEY_CTX_set_rsa_keygen_bits`). Of several, the SMALLEST is its size.
  Any other number after a size keyword, inside a longer name or on the two lines either side, can only LOWER it: one
  below 3072 is taken, one of 3072 or more states nothing, so a key sized by a variable is RSA-SIZE-UNKNOWN whatever
  large number stands near it. A row parsed from a key has its parsed size alone (`RSA-3072`), of any length. In
  text a whole decimal number from 512 to 16384 is taken; a variable, a longer number, a number written with a digit separator, a
  fraction or an exponent (`4096_000`, `4096.5`, `4096e3`), a number that starts with `0` (`04000`, `0x1000`), a
  number that an arithmetic operator and its operand follow (`4096 / 2`, `4096 * n`, `4096 >> 1`; after a number
  below 3072 the operators looked for are the ones `NUMBER_END` names), or a value outside that
  range gives RSA-SIZE-UNKNOWN. A number of 3072 or more is stated only where it is SEEN TO END (`ends_a_size`):
  the end of the line, a closing bracket, a comma, a semicolon, a quote, a comment or a template's end, and for a
  number written as a command line or a sentence writes it an option, a word or a full stop. Anything else after
  it (`4096         * n`, `4096u32 * n`, `4096.e3`, `4096 if strong else n`, an operator at the start of the next
  line) gives RSA-SIZE-UNKNOWN; in a `.py`, `.lua` or `.jl` file `//` is an operator and ends no number. A type
  suffix leaves a whole number what it is (`EVP_RSA_gen(4096UL)`, `rsa_bits = 4096u32;`).
- A curve name is read with its boundaries: `P-256` is not read inside `app-256` or `gp256`, and `p2560` is not P-256.
- The classes follow the post-quantum asks and do not grade classical strength: RSA-1024 shares a class with
  RSA-2048, and P-192 with P-224, so a policy that allows the class until a date allows both.
- `--root` is read as `pq_discover` read it: each part of a cited path is matched against the folder's own listing
  by its Unicode NFC form (a name stored decomposed is found; where a folder holds two names of one form the
  report's path names both, so neither is opened), a name ending in a dot or a space is reached on
  Windows by its extended-length path, a link, junction, `..` or absolute path is never followed, and anything that
  is not a regular file is never opened. Lines are decoded and numbered as `pq_discover` does it: by a byte-order
  mark, and ended by a line feed, a carriage return or the two together. A row whose cited line cannot be read
  carries the hint `cited line not read`, is classed from its primitive and detail alone, and is never PASS. One
  line is read for at most 100 of the rows that cite it (`pq_discover` gives a line one row a primitive, far
  fewer); the rows past that carry the same hint. Rows that say the same of a line are graded once, and what a
  cited line and the two lines either side of it hold is read once for that line, not once for each row. A file is read once and its lines are counted by
  the file, under whatever spellings of its name a report cites it. So a cited line is read at most 100 times, and
  the time a report takes is bounded by its size plus 100 readings of the lines it cites.
- An RSA token on the line does not make a row RSA when the report's own primitive names another family (an
  `import ec, padding, rsa` line reported as ECDSA stays an elliptic-curve row).
- CURVE-256-CA needs the `ca` field `pq_discover` writes on a certificate key row; a `cbom` report has none. It is
  read from the certificate file alone: whether that certificate sits in a chain a browser's root store trusts, or
  in a private one the notice does not reach, is not read. A `ca` of null means the basicConstraints extension could
  not be read: such a key is graded as an end-entity key (CURVE-256), so a CA key whose flag was not read is not
  CURVE-256-CA; `pq_discover` gives that certificate an `unparsed extensions of a certificate` row, which is REVIEW.
- Without `--root` the cited lines cannot be read: classes come from the primitive and detail only, a warning says
  so, and no row that cites a line is PASS. A row parsed from a key, a dependency row, a row whose `evidence` is
  `file` and a row that cites no line (line 0, or none) are graded from the row alone, with or without `--root`.
- The two policies built in are drafts written from the advisories, not any authority's policy: `top-level-2026-12`
  (deny P-256 CA keys, the 256-bit curves, EdDSA, RSA below 3072 and DH/DSA; ask for the top level for key
  establishment and signatures; allow classical root sizes until 2031-12-31, and the RFC 10024 hybrids and the lower
  PQ levels until 2030-12-31) and `transitional-ir8547` (P-256 CA keys until 2027-03-14, the day before Chrome's
  date; the other classical classes until 2030-12-31, root sizes until 2035-12-31, any RFC 10024 hybrid and any FIPS
  PQ level). Neither allows PQ-PRE-STANDARD or PQ-LEVEL-UNSTATED, so a key-establishment or signature row in either
  class is REVIEW. `--policy FILE` takes your own, in the same JSON shape: `deny`, `kem` and `signature` lists of
  classes, `deny_quantum` a list of statuses, `allow_until` an object of class to a date written YYYY-MM-DD; an
  unknown field, class or status, a value of another type and a date in another form are refused (exit 2), and so is a
  report or policy file nested deeper than 900 levels. The fields this tool writes (`report`, `triage`, `hint`,
  `incomplete`, `policy_verdict`, `policy_reason`) are its own: one that a report's row carries is dropped.
- Precision: measured once, on a pre-release build (PRECISION_CORPUS.md, set 54). The rules changed after that
  read, and this build has no measurement on code it was not tuned on. A person reads every row before a report
  states a finding.

Standard library only, no network.

    python -m entrovouch.pq_triage REPORT.json [REPORT.json ...] [--root TREE] [--policy NAME|FILE] [--date YYYY-MM-DD]
                                    [--skip-tests] [--json out.json] [--md out.md]

Exit code: 0 no FAIL (or no policy given), 1 at least one FAIL, 2 the run did not complete.
"""
from __future__ import annotations

import argparse
import bisect
import datetime as dt
import json
import os
import re
import sys
import unicodedata
from collections import Counter
from pathlib import Path

from . import _reads
from ._cli import emit, missing_folder, run, write_text
from ._parse import MAX_JSON_DEPTH
from .manifests import _is_link, _long_path
from .no_egress_auditor import markdown_cell, markdown_code, strict_json_loads
from ._version import __version__

ORDER = ["CURVE-256-CA", "CURVE-256", "EDDSA", "CURVE-OTHER", "RSA-LT-3072", "RSA-SIZE-UNKNOWN", "RSA-SIZE-STATED",
         "DH-OR-DSA", "CLASSICAL-ROOT-SIZE", "PQ-PRE-STANDARD", "HYBRID-RFC10024", "HYBRID-TOP", "PQ-BELOW-TOP",
         "PQ-TOP", "PQ-LEVEL-UNSTATED", "HASH-BASED-SIG", "OTHER"]
# Which of several classes a row could take is the WEAKEST: first the classes the built-in policies deny, then the
# ones neither passes (a size, a level or a kind that was not established), then the ones allowed to a date, then
# the rest. This is not the order a report is listed in (`ORDER`).
WEAKEST_FIRST = ["CURVE-256-CA", "CURVE-256", "EDDSA", "CURVE-OTHER", "RSA-LT-3072", "DH-OR-DSA",
                 "RSA-SIZE-UNKNOWN", "RSA-SIZE-STATED", "PQ-PRE-STANDARD", "PQ-LEVEL-UNSTATED", "OTHER",
                 "CLASSICAL-ROOT-SIZE", "HYBRID-RFC10024", "PQ-BELOW-TOP",
                 "HYBRID-TOP", "HASH-BASED-SIG", "PQ-TOP"]
assert sorted(WEAKEST_FIRST) == sorted(ORDER)

# Hybrid group names: (pattern, class, the halves a row's own primitive can be). The pre-standard Kyber drafts are
# hybrids too, but not RFC 10024 groups. These are the spellings `pq_discover` reads as one group, and no other: a
# name it reads as two halves (`P-256-MLKEM768`, `X25519-ML-KEM-768`) is graded as two halves here.
_HYBRIDS = [
    (re.compile(r"(?:x25519|secp256r1|p256)[-_]?kyber[-_]?768(?:draft00)?", re.I), "PQ-PRE-STANDARD",
     ("x25519", "p256", "kyber")),
    (re.compile(r"x25519[-_]?mlkem[-_]?768", re.I), "HYBRID-RFC10024", ("x25519", "mlkem")),
    (re.compile(r"(?:secp256r1|p256)[-_]?mlkem[-_]?768", re.I), "HYBRID-RFC10024", ("p256", "mlkem")),
    (re.compile(r"(?:secp384r1|p384)[-_]?mlkem[-_]?1024", re.I), "HYBRID-TOP", ("p384", "mlkem")),
    # OpenSSH's key exchanges: X25519 with ML-KEM-768 (graded at ML-KEM-768's level), and with sntrup761, a round-3
    # candidate NIST did not standardise
    (re.compile(r"mlkem768x25519", re.I), "PQ-BELOW-TOP", ("x25519", "mlkem")),
    (re.compile(r"sntrup761x25519", re.I), "PQ-PRE-STANDARD", ("x25519",)),
]
_HYBRID_ANY = re.compile("|".join(rx.pattern for rx, _c, _h in _HYBRIDS), re.I)
# Round-3 names (not the FIPS 203, 204 and 205 algorithms, which do not interoperate with them). `kyber-py` is a
# package that implements ML-KEM under the old name.
_PRE_STANDARD = re.compile(r"kyber(?![-_]?py)|dilithium(?![-_]?py)|sphincs", re.I)
# The family a row's own primitive names, and the levels of that family that can be read from its line.
_PQ_FAMILIES = [
    ("mlkem", re.compile(r"ml[-_ ]?kem", re.I),
     re.compile(r"ml[-_]?kem[-_]?(512|768|1024)", re.I), {"512": "low", "768": "low", "1024": "top"}),
    ("mldsa", re.compile(r"ml[-_ ]?dsa", re.I),
     re.compile(r"ml[-_]?dsa[-_]?(44|65|87)", re.I), {"44": "low", "65": "low", "87": "top"}),
    # an SLH-DSA parameter set is its security level followed by `s` or `f` (`SLH-DSA-SHA2-128s`): the 256 of a hash
    # name (`slh_dsa_sha256_128f`) is not a level
    ("slhdsa", re.compile(r"slh[-_ ]?dsa", re.I),
     re.compile(r"slh[-_]?dsa[-_:a-z0-9]{0,40}?(128|192|256)[sf](?![a-z0-9])", re.I),
     {"128": "low", "192": "low", "256": "top"}),
]
# A lower level in a spelling that states none alone: after a space (`ML-KEM 768`: the number may be another thing's,
# `ML-KEM 512 bytes`), or after `/` and the top level (`ML-KEM-1024/768`, `SLH-DSA-SHAKE-256f/128f`). Beside the top
# level it lowers a row; it raises none.
_LOWER_LEVEL = {
    "mlkem": re.compile(r"ml[-_ ]?kem[-_ ](?:512|768)(?![0-9])|kem[-_ ]?1024 ?/ ?(?:512|768)(?![0-9])", re.I),
    "mldsa": re.compile(r"ml[-_ ]?dsa[-_ ](?:44|65)(?![0-9])|dsa[-_ ]?87 ?/ ?(?:44|65)(?![0-9])", re.I),
    "slhdsa": re.compile(r"slh[-_ ]?dsa[- _:a-z0-9]{0,40}?256[sf] ?/ ?(?:128|192)(?![0-9])"
                         r"|slh[-_ ]?dsa(?:[-_ :]?(?:sha2|shake)(?:[-_ ]?256)?)?[-_ ](?:128|192)[sf](?![a-z0-9])", re.I),
}
# The stateful hash-based signatures (SP 800-208)
_HASH_SIG = re.compile(r"\b(lms|hss|xmss(mt)?)\b", re.I)


def _nist(bits: str) -> str:
    """The NIST prime curve of `bits` bits as names are written: `P-256`, `p256`, `elliptic.P256`, `CurveP256`,
    `EcdsaP256Sha256`, `ECDSA_P256`, `secp256r1`, `nistp256`. A lower-case `p` has no letter or digit before it; a
    capital `P` may follow a lower-case letter (camelCase) but not a capital or a digit; no digit follows. So `sha256`,
    `app-256`, `gp256`, `p2560`, `secp256k1`, `brainpoolP256r1` and `brainpool_p256r1` are not P-256."""
    return (r"(?:(?<!brainpool)(?<!brainpool_)(?-i:(?<![A-Za-z0-9])p|(?<![A-Z0-9])P)-?" + bits + r"|secp" + bits
            + r"r1|nistp" + bits + r")(?![0-9])")


# `secp384` / `secp256` with no suffix: a name cut short (cbom reports the token `SECP256` of `SECP256k1`); every
# secp curve of those sizes is of that class.
_CURVE_TOP = re.compile(_nist("384") + "|" + _nist("521") + "|secp(?:384|521)(?![0-9])", re.I)
_P256 = re.compile(_nist("256") + r"|prime256v1", re.I)
# Brainpool curves are written `brainpoolP256r1`, `brainpool_p256r1` or `brainpool256r1` (Botan)
_BRAINPOOL = r"brainpool_?p?(?:160|192|224|256|320|384|512)[rt]1"
_CURVE_256 = re.compile(_P256.pattern + r"|secp256(?![0-9])|x25519|curve25519|ed25519|brainpool_?p?256", re.I)
_EDDSA = re.compile(r"eddsa|ed448", re.I)
# curves below 256 bits and binary curves, as SEC 2 and X9.62 name them (`secp224r1`, `P-224`, `prime192v1`,
# `sect571r1`, `c2pnb163v1`)
_SMALL_CURVES = (r"secp(?:112|128|160|192|224)[rk][0-9]|prime(?:192|239)v[0-9]|sect[0-9]{3}[rk][0-9]|c2[pt]nb[0-9]{3}|"
                 + _nist("192") + "|" + _nist("224"))
_CURVE_OTHER = re.compile(_BRAINPOOL + r"|x448|curve448|" + _SMALL_CURVES, re.I)
# JWS algorithm names (RFC 7518, RFC 8812) and the curve each fixes
_JWS_CURVES = {"ES256": "P-256", "ES256K": "secp256k1", "ES384": "P-384", "ES512": "P-521"}
_JWS = re.compile(r"\b(ES256K|ES256|ES384|ES512)\b")
# A primitive that names the elliptic-curve family without a curve: its curve is read from its line.
_GENERIC_EC = re.compile(r"ecdsa|ecdh|\bec\b|\becc\b", re.I)
_GENERIC_EDDSA = re.compile(r"^\W*eddsa", re.I)
# The curves an elliptic-curve row can be refined with: Weierstrass curves for ECDSA and ECDH, and for ECDH also the
# Montgomery curves; EdDSA's own curves for an EdDSA row.
_WEIERSTRASS = re.compile(_nist("256") + "|" + _nist("384") + "|" + _nist("521")
                          + r"|secp[0-9]{3}[rk]1|prime[0-9]{3}v1|" + _BRAINPOOL + "|" + _SMALL_CURVES, re.I)
_MONTGOMERY = re.compile(r"x25519|curve25519|x448|curve448", re.I)
_EDWARDS = re.compile(r"ed25519|ed448", re.I)
_NON_RSA_PRIMITIVE = re.compile(r"\bec\b|ecdsa|ecdh|\bdsa\b|diffie|\bdhe?\b|ffdhe?|modp|ed25519|ed448"
                                r"|x25519|x448|curve", re.I)
_RSA = re.compile(r"\brsa", re.I)
# a primitive of the elliptic-curve families: the only rows whose detail can name their curve
_CURVE_PRIMITIVE = re.compile(r"\bec\b|\becc\b|ecdsa|ecdh|eddsa|ed25519|ed448|x25519|x448|curve|elliptic", re.I)
# Every repeat in the patterns below is bounded (`_W` is a short run of white space, `_N` a number of up to six
# digits, an argument list up to 300 characters) but one, the white space after a number in `NUMBER_END`, which is
# walked once from where that number ends; so the time a line takes grows with its length and no faster. A
# size is a whole number: the first digits of a longer one are not a size.
# A decimal number starts with a digit from 1 to 9: `04000` is an octal number in C, Go and Java, and `0x1000` a
# hexadecimal one, and neither is read.
_W, _N = r"\s{0,8}", r"([1-9][0-9]{0,5})"
# where a whole number ends: no digit follows, no digit separator and a digit (`4096_000`, C++'s `4096'000`), no
# fraction (`4096.5`) and no exponent (`4096e3`, `4096.e3`); a full stop or a letter alone ends it (`2048.`,
# `2048u32`). A number an arithmetic operator and its operand follow
# is part of an expression and not a size: `*`, `**` or `+` and a number, a name or a bracket (`4096 * n`); `-`, `/`
# or `%` and a number or a bracket, or, after white space, a name (`4096 / 2`, `4096 - n`); `//`, `<<` or `>>` and a
# number or a bracket (`4096 >> 1`); a bracket is `(`, `[` or `{`; the operand may carry signs (`4096 * -n`,
# `4096/-2`) or start with a point (`+ .5`), and any white space may stand before the operator. Three or more
# dashes in a row are a rule or a dash in prose (`RSA-2048 --- 112 bits of security`), and no operator. This
# is all that is asked of a number that LOWERS a size (one below 3072): reading one too many gives the row the class
# of the smallest RSA keys, the first a policy stops allowing. A pipe, a redirection, a here-document, `&`, `|`, `^`,
# `?` and a comparison are not looked for: on a command line they follow a size (`genrsa 2048 > key.pem`).
# The white space before an operator and its operand is of any length. No two runs of white space stand side by
# side in the pattern (a sign is what parts the run before it from the run after it), so each run on a line is
# passed over once for the number before it, and the time a line takes grows with its length and no faster.
_SIGN = r"(?:[+-]\s*)*"
_OPERAND = _SIGN + r"(?:[\w(\[{]|\.[0-9])"
_NUMBER_OR_BRACKET = r"(?:[0-9(\[{]|\.[0-9])"
NUMBER_END = (r"(?![0-9]|[_.'][0-9]|\.?[eE][+-]?[0-9]"
              r"|\s*(?:\*{1,2}|\+)\s*" + _OPERAND +
              r"|\s*(?:-(?!--)|%|/(?![/*]))(?:\s+" + _OPERAND + r"|" + _SIGN + _NUMBER_OR_BRACKET + r")"
              r"|\s*(?://|<<|>>)\s*" + _SIGN + _NUMBER_OR_BRACKET + r")")
# the type suffix a language lets an integer literal carry (Rust's `4096usize` and `4096_u32`, C's `4096UL`,
# Java's `4096L`, JavaScript's `4096n`)
_SUFFIX = r"(?:_?[uUiI](?:8|16|32|64|128|size)|[uU][lL]{0,2}|[lL]{1,2}[uU]?|n)?"
# A size of 3072 or more is what a policy can pass, so more is asked of it: the number is taken only where it is
# SEEN TO END. The rule names what ends a number and never what continues one, so a form it does not name (an
# operator after any run of white space, an operator after a type suffix, `4096.e3`, `4096.`, a path) states no
# size. What ends a number anywhere: the end of the line, a closing bracket, a comma, a semicolon, a quote, a `#`
# or `//` comment, a template's end (`%}`); a `/* */` comment closed on the line is passed over first, so
# `4096 /* RSA */;` ends and `4096 /* RSA */ * n` does not.
_ENDS_A_SIZE = re.compile(_SUFFIX + r"(?:[^\S\n]*/\*(?:(?!\*/)[^\n]){0,300}\*/){0,3}[^\S\n]*"
                          r"(?:(?P<eol>(?:\\[^\S\n]*)?(?:\n|\Z))|(?P<slashes>//)|(?P<hash>#(?!#))|[),;}\]\"'`]|-?%\})")
# What ends one written the way a command line or a sentence writes it (`-b 4096`, `rsa:4096`, `--bits 4096`,
# `--bits=4096`, `rsa_keygen_bits:4096`, `RSA 4096`, `RSA-4096`) as well: an option (`4096 -t rsa`), a word
# (`4096 bits`, `4096-bit`), a full stop that ends a sentence, and a redirection, a pipe, `&&` or `||` before
# something that is not a number. After `(`, after `=` that follows a name and not an option, and after `:` and
# white space, the number is assigned in code, where the same text is an expression (`4096 -n`,
# `4096 if x else n`, `4096 >> n`).
_ENDS_A_PLAIN_SIZE = re.compile(r"-bits?\b|[^\S\n]+-{1,2}[A-Za-z][\w-]*(?=[\s=\"'`]|\Z)"
                                r"|[^\S\n]+[A-Za-z]\w*\b(?![(\[.])|\.(?=\s|\Z)"
                                r"|[^\S\n]*(?:>>?|\|\|?|&&)(?=[^\S\n]*[^\s0-9(>|&])")
_ASSIGNED = re.compile(r"(?:\(|:\s+|(?<![\w-])(?!-)[\w.>:\[\]\"']*[^\S\n]*:?=)\s*\Z")
_LINE_FEED = re.compile("\n")
_COMMENT_AT = re.compile(r"[^\S\n]*(?:#|//|/\*|\*|--|;)")
# the next line goes on with the expression where it starts with an operator; `-` and a word is a list item or an
# option, and a line that is a comment or a list item itself is followed by another
_CONTINUES = re.compile(r"\s*(?:[*/%+<>&|^?.]|-(?!--)\s*" + _SIGN + _NUMBER_OR_BRACKET + ")")
# in these languages `//` is an operator (floor division, a rational number) and not a comment
FLOOR_DIVISION = (".py", ".pyw", ".pyi", ".lua", ".jl")


def ends_a_size(text: str, start: int, end: int, after: str = "", floor_division: bool = False,
                memo: dict | None = None) -> bool:
    """Whether the number at `text[start:end]` is seen to end there, so that it can state a size of 3072 or more.
    `after` is the next line: a number at the end of its line is part of an expression where the next line starts
    with an operator. `memo` is the text's own: where its lines end, and what a line starts and is followed by,
    are found once for the text and not once for each number in it."""
    memo = {} if memo is None else memo
    m = _ENDS_A_SIZE.match(text, end)
    if m and m.group("slashes") and floor_division:
        return False
    if m and (m.group("eol") is not None or m.group("slashes") or m.group("hash")):
        if "feeds" not in memo:
            memo["feeds"] = [f.start() for f in _LINE_FEED.finditer(text)]
        feeds = memo["feeds"]
        k = bisect.bisect_left(feeds, start)
        line_start = feeds[k - 1] + 1 if k else 0
        if ("comment", line_start) not in memo:
            memo["comment", line_start] = bool(_COMMENT_AT.match(text, line_start))
        if memo["comment", line_start]:
            return True
        # the line the number is on ends here or in a comment: what the next line starts with
        if m.group("eol") is not None:
            at = m.end()
        else:
            k = bisect.bisect_left(feeds, m.end())
            at = feeds[k] + 1 if k < len(feeds) else len(text)
        if ("continues", at) not in memo:
            memo["continues", at] = bool(_CONTINUES.match(text, at) if at < len(text) else _CONTINUES.match(after))
        return not memo["continues", at]
    if m:
        return True
    return not _ASSIGNED.search(text[max(0, start - 64):start]) and bool(_ENDS_A_PLAIN_SIZE.match(text, end))


def sizes(rx: re.Pattern, text: str, after: str = "", floor_division: bool = False) -> list[int]:
    """The sizes from 512 to 16384 that `rx` reads in `text` (its first group is the number). One below 3072 is
    taken as it stands; one of 3072 or more only where the number is seen to end (`ends_a_size`)."""
    out, memo = [], {}
    for m in rx.finditer(text):
        n = int(m.group(1))
        if 512 <= n <= 16384 and (n < 3072 or ends_a_size(text, m.start(1), m.end(1), after, floor_division, memo)):
            out.append(n)
    return out


# the literal argument of a call: a whole number with its type suffix; the call's own pattern says what follows it
_ARG = _N + _SUFFIX + r"(?![A-Za-z0-9_.'])"
# `rsa` before a number (`RSA-4096`, `rsa 2048`) states a size when the number ends the name: `rsa_4096_vectors`
# is a name that holds a number.
_RSA_KEYWORDS = (r"(?:key[-_]?size|bits|modulus(?:_?length)?"
                 r"|rsa(?=[-_ ]?\s{0,8}(?::=|[:=])?\s{0,8}[0-9]{3,5}(?![A-Za-z0-9_]))[-_ ]?"
                 r"|public_exponent=[0-9]{1,12}," + _W + r"key_size=)"
                 + _W + r"(?::=|[:=])?" + _W + r"(?<![0-9])([1-9][0-9]{2,4})" + NUMBER_END)
# a size keyword anywhere, inside a longer name too (`hashbits = 1024`): enough to lower a size, never to state one
_RSA_BITS = re.compile(_RSA_KEYWORDS, re.I)
# a size keyword that is a whole name, alone or after name parts that say whose size it is (`bits`, `key_size`,
# `rsa_key_bits`, `--rsa-key-size`, `RSA-4096`); a keyword that ends another name (`hashbits`, `aes_key_size`,
# `tag-bits`) or follows a qualifier (`aes.key_size`, `ctx->bits`, `Cipher::BITS`) is not one
NAME_START = (r"(?<![A-Za-z0-9_.>:])(?<![A-Za-z0-9_]-)"
              r"(?:(?:rsa|key|keygen|modulus|private|public|default)[-_]?){0,3}")
_RSA_BITS_WORD = re.compile(NAME_START + _RSA_KEYWORDS, re.I)
# An RSA modulus given as a literal argument of the call that generates the key, on the row's own line.
_RSA_CALLS = [
    re.compile(r"\bRsa::generate\(" + _W + _ARG + _W + r"\)"),                                  # Rust, openssl crate
    re.compile(r"\bRsaPrivateKey::new\([^()]{0,300}?," + _W + _ARG + _W + r"\)"),                # Rust, RustCrypto rsa
    re.compile(r"\brsa\.GenerateKey\([^()]{0,300}?," + _W + _ARG + _W + r"\)"),                  # Go
    re.compile(r"generateKeyPair(?:Sync)?\(" + _W + r"['\"]rsa['\"]" + _W + "," + _W
               + r"\{[^}]{0,300}?\bmodulusLength" + _W + ":" + _W + _ARG + _W + r"[,}]", re.I),  # JS
    re.compile(r"\bRSA_generate_key_ex\(" + _W + r"[^,()]{1,300}," + _W + _ARG + _W + r"[,)]"),  # C, OpenSSL
    re.compile(r"\bRSA_generate_key\(" + _W + _ARG + _W + r"[,)]"),                              # C, OpenSSL, old API
    re.compile(r"\bEVP_RSA_gen\(" + _W + _ARG + _W + r"\)"),                                     # C, OpenSSL 3
    re.compile(r"\bEVP_PKEY_CTX_set_rsa_keygen_bits\(" + _W + r"[^,()]{1,300}," + _W + _ARG + _W + r"\)"),  # C
]
_JAVA_INIT = re.compile(r"\.initialize\(" + _W + _ARG + _W + r"[,)]")                           # Java KeyPairGenerator
_KEY_RSA_BITS = re.compile(r"\bRSA-([0-9]{1,9})(?![0-9A-Za-z_])")
_DH_DSA = re.compile(r"(?<![-_a-z])dsa\b|diffie|\bdhe?\b|ffdhe?|modp", re.I)
_PQ_ANY = re.compile(r"ml[-_]?(kem|dsa)|fips ?20[345]|fn[-_]?dsa|falcon|hqc", re.I)
_COMMENT = re.compile(r"^\s*(#|//|/\*|\*|--|;)")
_TESTISH = re.compile(r"(^|/)(tests?|testing|fixtures?)/|(^|/)test_[^/]*$|_test\.(py|go|rs)$|(^|/)conftest\.py$", re.I)

POLICIES = {
    "top-level-2026-12": {
        "name": "top-level-2026-12 (draft, from NSA 2026-12-02 and CIRG 2026-11-30)",
        "deny": ["CURVE-256-CA", "CURVE-256", "EDDSA", "CURVE-OTHER", "RSA-LT-3072", "DH-OR-DSA"],
        "deny_quantum": ["BROKEN"],
        "allow_until": {"CLASSICAL-ROOT-SIZE": "2031-12-31", "HYBRID-RFC10024": "2030-12-31",
                        "PQ-BELOW-TOP": "2030-12-31"},
        "kem": ["HYBRID-TOP", "PQ-TOP"],
        "signature": ["PQ-TOP", "HASH-BASED-SIG"],
    },
    "transitional-ir8547": {
        "name": "transitional-ir8547 (draft, from NIST IR 8547's dates and Chrome's date for P-256 CA keys)",
        "deny": [],
        "deny_quantum": ["BROKEN"],
        # P-256 CA keys: the day before Chrome's 2027-03-15 (Chrome Root Program notice, 2026-12-03)
        "allow_until": {"CURVE-256-CA": "2027-03-14",
                        "CURVE-256": "2030-12-31", "EDDSA": "2030-12-31", "CURVE-OTHER": "2030-12-31",
                        "RSA-LT-3072": "2030-12-31",
                        "DH-OR-DSA": "2030-12-31", "CLASSICAL-ROOT-SIZE": "2035-12-31"},
        "kem": ["HYBRID-RFC10024", "HYBRID-TOP", "PQ-BELOW-TOP", "PQ-TOP"],
        "signature": ["PQ-BELOW-TOP", "PQ-TOP", "HASH-BASED-SIG"],
    },
}


def _listing(folder: str, cache: dict) -> tuple[set[str], dict[str, str | None]]:
    """(the names in one folder, {NFC name: name as stored}), read once per run. Two names stored with one NFC form
    (a folder that holds both `A` + ring and the precomposed letter) map to None: the report's path names both, so
    neither is opened."""
    key = ("dir", folder)
    if key not in cache:
        try:
            names = sorted(os.listdir(folder))
        except OSError:
            names = []
        nfc: dict[str, str] = {}
        for n in names:
            form = unicodedata.normalize("NFC", n)
            nfc[form] = None if form in nfc else n
        cache[key] = (set(names), nfc)
    return cache[key]


def _stored_path(root: Path, rel: str, cache: dict) -> str | None:
    """The file `rel` names under `root`, as `pq_discover` reached it, or None. `rel` is the report's path: forward
    slashes, Unicode NFC. Each part is matched against the folder's own listing by its NFC form (a name stored
    decomposed is found; two stored names of one form are not told apart, so neither is opened); a part that is
    `..`, a link, a
    junction or a mount point is refused, so nothing outside `root` is read. On Windows the path is built as an
    extended-length path, which keeps a name ending in a dot or a space."""
    parts = rel.split("/")
    if not rel or any(p in ("", ".", "..") for p in parts) or (os.name == "nt" and (":" in rel or "\\" in rel)):
        return None
    here = _long_path(str(root)) if os.name == "nt" else str(root)
    for part in parts:
        names, nfc = _listing(here, cache)
        stored = nfc.get(unicodedata.normalize("NFC", part))       # None: no such name, or two names of one form
        if stored is None:
            return None
        here = os.path.join(here, stored)
        if _is_link(here):
            return None
    return here


def source_lines(data: bytes) -> list[str]:
    """The lines of a source or configuration file, as `pq_discover` and this tool number them: decoded by a
    byte-order mark (UTF-8 otherwise, undecodable bytes replaced), and ended by a line feed, a carriage return or
    the two together, as an editor and Python's own line numbers end them. A form feed or U+2028 ends no line."""
    lines = _reads.decode_text(data).split("\n")
    if lines and lines[-1] == "":
        lines.pop()
    return lines


def _stored(root: Path, rel: str, cache: dict) -> str | None:
    """`_stored_path`, found once for each way a report writes a path."""
    key = ("rel", rel)
    if key not in cache:
        cache[key] = _stored_path(root, rel, cache)
    return cache[key]


def _lines(root: Path | None, rel: str, cache: dict) -> list[str] | None:
    """The lines of the cited file (`source_lines`), or None when it cannot be read (not found, not a regular file,
    outside --root). A file is read once, under whatever spellings of its name a report cites it."""
    if root is None:
        return []
    path = _stored(root, rel, cache)
    if path is None:
        return None
    key = ("file", path)
    if key not in cache:
        try:
            with _reads._open(path) as fh:       # refuses a named pipe, a socket or a device before opening it
                cache[key] = source_lines(fh.read())
        except (OSError, ValueError):
            cache[key] = None
    return cache[key]


def _weakest(classes: list[str]) -> str | None:
    return min(classes, key=WEAKEST_FIRST.index) if classes else None


# The hybrid halves a row's own primitive can be, and how each is written on its own.
_HALVES = {"x25519": re.compile(r"x25519|curve25519", re.I), "p256": _P256,
           "p384": re.compile(_nist("384"), re.I), "mlkem": re.compile(r"ml[-_ ]?kem", re.I)}
# the token a row quotes from its line, as `pq_discover` and `cbom` write it in the detail
_QUOTED_TOKEN = re.compile(r'(?:token|name part) "([^"]{1,60})"')
# a primitive that names a library and, in brackets, the algorithms it holds (`libsodium/NaCl (Curve25519/Ed25519)`,
# `noble curves (ECC/EdDSA)`): which of them a line uses is not read
def _several(primitive: str) -> bool:
    """Whether `primitive` names a library and, in brackets, the algorithms it holds with `/` between them
    (`NaCl (Curve25519/Ed25519)`), whatever the length of the list and the brackets inside it. One pass."""
    depth = 0
    for ch in primitive:
        if ch in "([{":
            depth += 1
        elif ch in ")]}":
            depth = max(0, depth - 1)
        elif ch == "/" and depth:
            return True
    return False


def _curve_classes(text: str) -> list[str]:
    out = []
    if _CURVE_256.search(text):
        out.append("CURVE-256")
    if _EDDSA.search(text):
        out.append("EDDSA")
    if _CURVE_OTHER.search(text):
        out.append("CURVE-OTHER")
    if _CURVE_TOP.search(text):
        out.append("CLASSICAL-ROOT-SIZE")
    return out


def rsa_call_size(line: str, next_line: str = "") -> list[int]:
    """RSA moduli given as a literal argument of a key-generating call on `line`: `Rsa::generate(2048)`,
    `rsa.GenerateKey(rand.Reader, 2048)`, `generateKeyPairSync('rsa', { modulusLength: 2048 })`,
    `RSA_generate_key_ex(r, 2048, e, cb)`, `EVP_RSA_gen(2048)`, and Java's `initialize(2048)` on this line or the next
    when this line names RSA. A literal from 512 to 16384 is taken; a variable gives nothing."""
    found = [int(m) for rx in _RSA_CALLS for m in rx.findall(line)]
    if _RSA.search(line):
        found += [int(m) for m in _JAVA_INIT.findall(line) + _JAVA_INIT.findall(next_line)]
    return [n for n in found if 512 <= n <= 16384]


def low_sizes(line: str, context: str = "") -> list[int]:
    """The numbers below 3072 after a size keyword on `line` or in `context`: what can lower a row's RSA size. The two
    are read apart: the context starts above the line, so its first number follows nothing on the line."""
    return [n for text in (line, context) for n in sizes(_RSA_BITS, text) if n < 3072]


def _fact(facts: dict | None, key, make):
    """What a cited line holds, read once for the line and not once for each row that cites it. `facts` is the
    line's own memo; without one the reading is made as asked."""
    if facts is None:
        return make()
    if key not in facts:
        facts[key] = make()
    return facts[key]


def rsa_size(own: str, line: str = "", next_line: str = "", context: str = "",
             floor_division: bool = False, low: list[int] | None = None, facts: dict | None = None) -> int | None:
    """The RSA modulus of a row, or None. A size is STATED by the row itself (`own`: a report's `key_size=`, a parsed
    key's `RSA-3072`; a size keyword there counts as a whole name only, so the quoted token `RSA_HASHBITS4096`
    states nothing), by a literal of the generating call on the cited line, or by a size keyword that is a whole
    name on that line. Any other number after a size keyword, at the end of another name (`hashbits = 1024`) or on the two
    lines either side, can only LOWER the size: one below 3072 is taken, one of 3072 or more states nothing. So a
    key sized by a variable is never read as large from a number that belongs to something else."""
    stated = sizes(_RSA_BITS_WORD, own, "", floor_division) + _fact(facts, "sizes", lambda: sizes(
        _RSA_BITS_WORD, line, next_line, floor_division) + rsa_call_size(line, next_line))
    low = low_sizes(line, context) if low is None else low
    return min(stated + low) if stated + low else None


def classify(component: dict, context: str = "", line_text: str | None = None, next_line: str = "",
             low: list[int] | None = None, facts: dict | None = None) -> str:
    """One TRIAGE class for one component. The class comes from the row's own primitive and detail first; the cited
    line only refines it for that primitive (a parameter set of the same family, the curve of an elliptic-curve row
    that names none, the RSA modulus, or a hybrid group the primitive is one half of), so another algorithm named on
    the same line never moves the row. `context` (the two lines either side) is read only for an RSA modulus size.

    A row parsed from a key (`pq_discover` writes the parsed description in `key`: a certificate, a public key, a
    keystore entry, an OpenSSH key) is classed from its primitive and that description alone: the file around it (a
    neighbouring line, a variable name, a certificate's subject, a keystore alias) is never read."""
    primitive = str(component.get("primitive", ""))
    classical = component.get("quantum") in ("VULNERABLE", "BROKEN")
    if component.get("key"):
        # a key the report calls VULNERABLE or BROKEN is of the family its primitive names, whatever its parsed
        # description holds: an EC key whose curve field carries a post-quantum identifier is an EC key
        own = " ".join([primitive, str(component["key"])])
        family = primitive if classical else own
        line = context = next_line = ""
        low = facts = None
    elif component.get("dependency"):
        # a dependency names a library, not a key: its class is its primitive's, and neither the name it was given
        # in the manifest nor a number on the line that declares it states a key size
        own = family = primitive
        line = context = next_line = ""
        low = facts = None
    else:
        own = " ".join([primitive, str(component.get("detail", ""))])
        # a row that stands for a thing held in a file (a block, a keystore entry) and not for a name on a line is
        # classed from the row: the line it cites holds encoded bytes, not a statement about it
        line = "" if component.get("evidence") == "file" else context if line_text is None else line_text
        if component.get("evidence") == "file" or line_text is None:
            facts = None                                # the memo is of the cited line, and this row does not read it
        if component.get("evidence") == "file":
            context = next_line = ""
            low = None
        # A row the report calls VULNERABLE or BROKEN is of the family its primitive names: a post-quantum or hybrid
        # name inside its detail (the token `RSA_MLKEM1024_select`) never makes a classical row post-quantum.
        family = primitive if classical else own
    # the line without its hybrid group names, and the hybrid groups it names: read once a line
    plain = _fact(facts, "plain", lambda: _HYBRID_ANY.sub(" ", line))
    on_line = _fact(facts, "hybrids", lambda: [bool(rx.search(line)) for rx, _cls, _h in _HYBRIDS])
    # a hybrid group named by the row itself; of several, and of those its line names beside it, the weakest
    named = [cls for rx, cls, _h in _HYBRIDS if rx.search(family)]
    if named:
        return _weakest(named + [cls for (_rx, cls, _h), there in zip(_HYBRIDS, on_line) if there])
    # a round-3 (pre-standard) name
    if _PRE_STANDARD.search(family):
        return "PQ-PRE-STANDARD"
    # the row's primitive is one half of a hybrid group named on the line: the group's class, unless the line also
    # names that half on its own, when the weaker of the two applies
    # A library of more than one algorithm is no half of a group: an import of NaCl beside a hybrid's name is
    # still an import of NaCl.
    halves = set() if _several(primitive) else {h for h, rx in _HALVES.items() if rx.search(family)}
    groups = [cls for (_rx, cls, hs), there in zip(_HYBRIDS, on_line) if there and halves & set(hs)]
    # on its own: written outside the hybrid names in a spelling read here, or the token the row quotes stands
    # there (a report's own spelling, such as `CURVEP256`, which is then not a part of the hybrid's name)
    quoted = _QUOTED_TOKEN.search(str(component.get("detail", "")))
    alone = any(_fact(facts, ("half", h), lambda h=h: bool(_HALVES[h].search(plain))) for h in sorted(halves)) or bool(
        quoted and quoted.group(1).lower() in _fact(facts, "lower", plain.lower))
    if groups and not alone:
        return _weakest(groups)
    # A token the row quotes that stands on its line only inside a hybrid group's name (`MLKEM1024`, a part of
    # `SecP384r1MLKEM1024`) is that group's and states no level for a name that stands on its own: the row's
    # level is then its primitive's and the line's.
    in_group = bool(quoted and any(on_line) and not component.get("key") and not component.get("dependency")
                    and quoted.group(1).lower() not in _fact(facts, "lower", plain.lower))
    own_class = _own_class(component, primitive, primitive if in_group else own, family, plain, line, context,
                           next_line, low, facts)
    return _weakest(groups + [own_class]) if groups else own_class


def _own_class(component: dict, primitive: str, own: str, family: str, plain: str, line: str, context: str,
               next_line: str, low: list[int] | None = None, facts: dict | None = None) -> str:
    # a post-quantum family: its level from the row, or from the same family's names on the line (the weakest)
    for fam, fam_rx, level_rx, levels in _PQ_FAMILIES:
        if fam_rx.search(family):
            # the row and the line are read apart, and the line once
            found = [levels[m] for m in level_rx.findall(own) + _fact(
                facts, ("levels", fam), lambda: level_rx.findall(plain))]
            if found:
                lower = _LOWER_LEVEL[fam]
                return "PQ-BELOW-TOP" if "low" in found or lower.search(own) or _fact(
                    facts, ("lower", fam), lambda: bool(lower.search(plain))) else "PQ-TOP"
            return "PQ-LEVEL-UNSTATED"
    if component.get("quantum") != "VULNERABLE" and _PQ_ANY.search(family):
        return "PQ-LEVEL-UNSTATED"
    cands: list[str] = []
    if component.get("quantum") == "VULNERABLE" or component.get("category") in ("signature", "kem", "signature/kem"):
        # A curve is read from the row's detail for a primitive of the curve families alone: a curve's name in
        # the token of an RSA row (`RSA_P256_SIGN`) is no statement about an RSA key.
        cands += _curve_classes(own if _CURVE_PRIMITIVE.search(primitive) or _curve_classes(primitive)
                                else primitive)
        # The curves on the line are read for a primitive that names no curve, even when its token does
        # (`ecdsa-sha2-nistp384` in `HostKeyAlgorithms ecdsa-sha2-nistp384,ecdsa-sha2-nistp256`): a line that lists
        # several curves of the row's own family accepts the weakest of them.
        if _GENERIC_EC.search(primitive) and not _curve_classes(primitive):
            # an elliptic-curve primitive that names no curve: the curves on its line are its own; the weakest wins
            brainpool = bool(re.search(r"brainpool", primitive, re.I))    # a Brainpool row: the Brainpool curves only
            ecdh = bool(re.search(r"ecdh", primitive, re.I))

            def of_the_line() -> list[str]:
                # a JWS algorithm name fixes its curve (`ES256` is ECDSA on P-256)
                curves = _WEIERSTRASS.findall(plain) + [_JWS_CURVES[m] for m in _JWS.findall(plain)]
                if brainpool:
                    curves = [c for c in curves if c.lower().startswith("brainpool")]
                if ecdh:
                    curves += _MONTGOMERY.findall(plain)
                return _curve_classes(" ".join(curves))

            # the line's curves are read once a line for each kind of row, not once a row
            cands += _fact(facts, ("curves", brainpool, ecdh), of_the_line)
            if not brainpool:                           # a JWS name in the row itself (never a Brainpool curve)
                cands += _curve_classes(" ".join(_JWS_CURVES[m] for m in _JWS.findall(own)))
        if _GENERIC_EDDSA.search(primitive):
            cands += _fact(facts, "edwards", lambda: _curve_classes(" ".join(_EDWARDS.findall(plain))))
        if _RSA.search(own) and (_RSA.search(primitive) or not _NON_RSA_PRIMITIVE.search(primitive)):
            # the smallest size readable for the row (`rsa_size`). A row parsed from a key has the length of its
            # modulus as the report gives it (`RSA-384`, `RSA-20000`): a measured length of any size, not a size
            # from the range a line of text is read for.
            if component.get("key"):
                measured = _KEY_RSA_BITS.search(str(component["key"]))
                size = int(measured.group(1)) if measured else None
            else:
                size = rsa_size(own, line, next_line, context,
                                str(component.get("file", "")).lower().endswith(FLOOR_DIVISION), low, facts)
            # A size below 3072 fails a row wherever it is stated. A size of 3072 or more is CLASSICAL-ROOT-SIZE,
            # which a policy can pass, only on a row parsed from a key: there the size is the length of the modulus.
            # A number in a line of text is an operand of whatever the text goes on to do with it (`4096 / 2`, a
            # line break and `>> 1`, a later assignment), and a smaller number needs no name to be reported by, so
            # a size that text states is not a measured one: the row is RSA-SIZE-STATED, which no built-in
            # policy passes.
            cands.append("RSA-SIZE-UNKNOWN" if size is None else "RSA-LT-3072" if size < 3072 else
                         "CLASSICAL-ROOT-SIZE" if component.get("key") else "RSA-SIZE-STATED")
        # as for a curve: a Diffie-Hellman word in the detail of a row whose primitive names another family (the
        # token `RSA_FFDHE_GROUP` of an RSA row) states no family
        other = _RSA.search(primitive) or _CURVE_PRIMITIVE.search(primitive) or _curve_classes(primitive)
        if _DH_DSA.search(primitive if other else own):
            cands.append("DH-OR-DSA")
    if cands:
        cls = _weakest(cands)
        if cls == "CURVE-256" and component.get("ca") is True and _P256.search(own):
            return "CURVE-256-CA"
        return cls
    if _HASH_SIG.search(family):
        # by the family, as above: `lms` inside the detail of a row the report calls VULNERABLE (an argument the
        # quoted token holds, `new_from_name(app->lms, "EC"`) does not make an elliptic-curve row hash-based
        return "HASH-BASED-SIG"
    return "OTHER"


_ROW_FIELDS = ("primitive", "category", "quantum")
NOT_READ = "cited line not read"


def _incomplete(c: dict) -> str | None:
    """Why a report row cannot be graded as given, or None: a field it lacks, or a line that is not a number."""
    # (a field with no letter and no digit, white space or characters that do not show among them, says nothing)
    missing = [k for k in _ROW_FIELDS if not isinstance(c.get(k), str) or not any(map(str.isalnum, c[k]))]
    if missing:
        return f"the row has no {', '.join(missing)}"
    line = c.get("line", 0)
    if not isinstance(line, int) or isinstance(line, bool) or line < 0:
        return "the row's line is not a line number"
    return None


def _not_inventoried(report, rows: list[dict]) -> list[dict]:
    """One REVIEW row for each thing the report says it did not inventory: a file in `files_not_read`, a file or
    folder in `files_not_parsed` that has no `unparsed` row of its own, and a NOT-ANALYSED verdict. So a policy
    check never comes out all PASS over a report that lists a file as not read or not parsed."""
    def row(file, primitive, detail):
        return {"file": file, "line": 0, "primitive": primitive, "category": "file", "quantum": "REVIEW",
                "detail": detail, "triage": "OTHER"}
    if not isinstance(report, dict) or not isinstance(report.get("components"), list):
        return [row("", "not a report", "the input is not a cbom or pq_discover report (a JSON object with a list "
                                        "of components): nothing in it was graded")]
    def listed(value) -> list:
        # a report writes a list; one name or one object in its place is a list of one, so nothing a report says
        # it did not read is passed over for the shape it is written in
        return value if isinstance(value, list) else [] if value is None else [value]

    def name(d) -> str:
        return str(d.get("file", "") if isinstance(d, dict) else d).replace("\\", "/")

    out = []
    for d in listed(report.get("files_not_read")):
        out.append(row(name(d), "file not read",
                       "listed in the report's files_not_read: its cryptography was not inventoried"))
    # an `unparsed` row stands for its file only where the row is one no policy passes: its status is REVIEW
    named = {str(r.get("file", "")) for r in rows
             if str(r.get("primitive", "")).startswith("unparsed ") and r.get("quantum") == "REVIEW"}
    for d in listed(report.get("files_not_parsed")):
        f = name(d)
        if f not in named:
            detail = str(d.get("detail", "")) if isinstance(d, dict) else ""
            out.append(row(f, "file not parsed", detail or "listed in the report's files_not_parsed"))
    if report.get("verdict") == "NOT-ANALYSED":
        out.append(row("", "nothing analysed", "the report's verdict is NOT-ANALYSED: no file in scope was read"))
    return out


# The rows one cited line is read for. `pq_discover` gives a line one row a primitive, far fewer than this; a report
# that cites one line more often has the rest of those rows graded without the line. Rows that say the same of a
# line are graded once, and what a cited line and the two lines either side of it hold is read once for that line
# (`_fact`), not once for each row. So a line is read at most this many times whatever the report holds, and the
# time a report takes is bounded by its size plus this number of readings of the lines it cites.
ROWS_A_LINE = 100


_OWN_FIELDS = ("report", "triage", "hint", "incomplete", "policy_verdict", "policy_reason")


def triage(report: dict, root: Path | None, skip_tests: bool = False) -> list[dict]:
    out, cache = [], {}
    cited: dict[tuple[str, int], int] = {}
    around: dict[tuple[str, int], tuple[list[int], dict]] = {}
    graded: dict[tuple, str] = {}
    comps = report.get("components", []) if isinstance(report, dict) else []
    for c in comps if isinstance(comps, list) else []:
        if not isinstance(c, dict):
            c = {"detail": f"not a component: {str(c)[:80]}"}
        # the fields this tool writes are this tool's: a report's row that carries one does not state it
        c = {k: v for k, v in c.items() if k not in _OWN_FIELDS}
        f = str(c.get("file", "")).replace("\\", "/")
        if skip_tests and _TESTISH.search(f):
            continue
        ln = c.get("line", 0)
        ln = ln if isinstance(ln, int) and not isinstance(ln, bool) else 0
        # graded from the row alone, its line never read: a parsed key, a dependency, a thing held in a file
        parsed = bool(c.get("key") or c.get("dependency") or c.get("evidence") == "file")
        over = False
        if not parsed and ln > 0:
            # a line is counted by the file it is in, so two spellings of one file's name share the count
            where = (_stored(root, f, cache) if f and root is not None else None) or f, ln
            cited[where] = cited.get(where, 0) + 1
            over = cited[where] > ROWS_A_LINE
        lines = _lines(root, f, cache) if f and root is not None and not parsed and not over else None
        # a row that cites a line, and is not graded from the row alone, is graded with that line; without it (no
        # --root, a file not found under it, a line past the file's end, a line cited by more rows than
        # ROWS_A_LINE) the row says so and is never PASS
        not_read = not parsed and ln > 0 and (lines is None or ln > len(lines))
        lines = lines or []
        line = lines[ln - 1] if 0 < ln <= len(lines) else ""
        nxt = lines[ln] if 0 < ln < len(lines) else ""
        # the two lines either side are read once for each cited line, however many rows cite it
        if 0 < ln <= len(lines):
            if where not in around:
                around[where] = low_sizes(line, "\n".join(lines[max(0, ln - 3):ln + 2])), {}
            # rows that say the same of one line are graded once
            same = where + tuple(repr(c.get(k)) for k in ("primitive", "detail", "quantum", "category", "ca")) + (
                str(c.get("file", "")).lower().endswith(FLOOR_DIVISION),)
            if same not in graded:
                graded[same] = classify(c, "", line, nxt, *around[where])
            row = {**c, "triage": graded[same]}
        else:
            row = {**c, "triage": classify(c, "", line, nxt)}
        why = _incomplete(c)
        if why:
            row["incomplete"] = why
        if not_read:
            row["hint"] = NOT_READ
        elif line and not parsed and _COMMENT.match(line):
            row["hint"] = "comment line"
        out.append(row)
    # with `skip_tests` too: a file the report did not read or parse is a row wherever it is
    out += _not_inventoried(report, out)
    out.sort(key=lambda r: (ORDER.index(r["triage"]), str(r.get("file", "")),
                            r["line"] if isinstance(r.get("line"), int) and not isinstance(r["line"], bool) else 0))
    return out


def _purpose(category) -> str | None:
    c = (category if isinstance(category, str) else "").lower()
    if "signature" in c and "kem" in c:
        return "either"
    if "kem" in c:
        return "kem"
    if "signature" in c:
        return "signature"
    return None


# The statuses a report row can carry: `cbom`'s and `pq_discover`'s. A row that is neither key establishment nor a
# signature passes only with one of the first three: SAFE, and `cbom`'s two statuses that are not quantum findings
# (a 112-bit hash; a non-cryptographic random number generator, which `cbom` reports without changing its verdict).
_PASS_WITHOUT_PURPOSE = ("SAFE", "112-BIT", "WEAK-RNG")
STATUSES = _PASS_WITHOUT_PURPOSE + ("PQ-PENDING", "REVIEW", "VULNERABLE", "BROKEN")


def check_row(row: dict, policy: dict, today: dt.date) -> tuple[str, str]:
    """FAIL, REVIEW or PASS for one graded row. Fail closed: PASS only for a class the policy allows (for the row's
    purpose, or until a date not yet past), or for a row that is neither key establishment nor a signature and
    whose status says what it is. A row that lacks a field, whose kind or contents were not read, or whose status
    in the report is REVIEW, is REVIEW unless the policy denies it or the allowance of its class has run out."""
    cls = row.get("triage", "OTHER")
    quantum = row.get("quantum")
    if isinstance(quantum, str) and quantum in policy.get("deny_quantum", []):
        return "FAIL", f"status {quantum} is denied"     # a denial comes first, whatever else the row lacks
    if not isinstance(cls, str) or cls not in ORDER:
        return "REVIEW", "the row's triage class is not one this version has, so it is not graded as given"
    if cls in policy.get("deny", []):
        return "FAIL", f"{cls} is denied"
    until = policy.get("allow_until", {}).get(cls)
    if until and today > dt.date.fromisoformat(until):
        return "FAIL", f"{cls} was allowed until {until}"    # an allowance that has run out is a denial
    why = row.get("incomplete") or _incomplete(row)
    if why:
        return "REVIEW", f"{why}, so it is not graded as given"
    if row.get("hint") == NOT_READ:
        return "REVIEW", "the line the row cites was not read, so its class is from the row alone"
    if not isinstance(quantum, str) or quantum not in STATUSES:
        return "REVIEW", "the row's status is not one this version has, so it is not graded as given"
    if quantum == "REVIEW":
        # the report did not establish what the row is (a block or a list member it did not read, a pre-standard
        # name, a library): a name its label or detail quotes gives it a class, and no class passes it
        return "REVIEW", "the report's status for the row is REVIEW: what it is was not established"
    purpose = _purpose(row.get("category", ""))
    if purpose is None:
        # before any allowance: a private key in source takes a class from a name beside it, and is not read
        if quantum in _PASS_WITHOUT_PURPOSE:
            return "PASS", "not key establishment or a signature"
        return "REVIEW", (f"not named as key establishment or a signature, and its status is {quantum}: its kind or "
                          "contents were not read, so it is not known to be acceptable")
    if _several(str(row.get("primitive", ""))):
        return "REVIEW", ("the row names a library of more than one algorithm: which of them is used was not read, "
                          "so it is not known to be acceptable")
    if until:
        return "PASS", f"{cls} allowed until {until}"
    if purpose == "either":
        # a row that may be key establishment or a signature passes on a class allowed for both; a `HYBRID-`
        # class is key establishment's, since the row is then the half of a group named on its line
        purposes = ("kem",) if cls.startswith("HYBRID-") else ("kem", "signature")
    else:
        purposes = (purpose,)
    named = " and ".join(purposes)
    if all(cls in policy.get(p, []) for p in purposes):
        return "PASS", f"{cls} allowed for {named}"
    return "REVIEW", f"{cls} neither allowed nor denied for {named}"


def _load_json(path):
    """The JSON a file holds. One that gives a name twice in one object (a second `deny` would undo the first), or is
    nested past the limit every command reads JSON to (`MAX_JSON_DEPTH`), is refused as any other unreadable file is,
    on every Python version."""
    with open(path, "rb") as fh:
        text = fh.read().decode("utf-8")
    try:
        return strict_json_loads(text)
    except RecursionError:
        raise ValueError(f"{path} is nested too deeply to be read (deeper than {MAX_JSON_DEPTH} levels)") from None


def load_policy(spec: str) -> dict:
    if spec in POLICIES:
        return POLICIES[spec]
    policy = _load_json(spec)
    if not isinstance(policy, dict):
        raise ValueError("a policy file holds a JSON object")
    extra = sorted(set(policy) - {"name", "deny", "deny_quantum", "kem", "signature", "allow_until"})
    if extra:
        # a misspelled `deny`, or a file that is not a policy, would deny nothing
        raise ValueError(f"a policy has no field {', '.join(map(repr, extra[:5]))}")
    if not isinstance(policy.get("name", ""), str):
        raise ValueError("policy field name must be a string")
    for key in ("deny", "deny_quantum", "kem", "signature"):
        value = policy.get(key, [])
        if not isinstance(value, list) or not all(isinstance(v, str) for v in value):
            raise ValueError(f"policy field {key} must be a list of strings")
    allow = policy.get("allow_until", {})
    if not isinstance(allow, dict):
        raise ValueError("policy field allow_until must be an object of class: YYYY-MM-DD")
    for cls, until in allow.items():
        if not isinstance(until, str) or not re.fullmatch(r"[0-9]{4}-[0-9]{2}-[0-9]{2}", until):
            raise ValueError(f"policy field allow_until.{cls} must be a date written YYYY-MM-DD, not {until!r}")
        try:
            dt.date.fromisoformat(until)
        except ValueError:
            raise ValueError(f"policy field allow_until.{cls} is not a date: {until!r}") from None
    unknown = (set(policy.get("deny", [])) | set(allow) | set(policy.get("kem", []))
               | set(policy.get("signature", []))) - set(ORDER)
    if unknown:
        raise ValueError(f"policy names classes this version does not have: {sorted(unknown)}")
    bad = set(policy.get("deny_quantum", [])) - set(STATUSES)
    if bad:
        raise ValueError(f"policy field deny_quantum names statuses no report carries: {sorted(bad)} "
                         f"(the statuses are {', '.join(STATUSES)})")
    return policy


_MOST_LINKS = 10 ** 12


def _out_of_scope(report) -> tuple[list[str], int]:
    """(the folders a report says it skipped by its rule, the links it says it did not follow), in `pq_discover`'s
    shape or `cbom`'s. Neither is a row: a report does not read them by design, and the result says so. A link
    count is a whole number from 1 to `_MOST_LINKS`; anything else in its place is not a count and adds nothing."""
    if not isinstance(report, dict):
        return [], 0
    skipped, links = report.get("not_scanned"), report.get("symbolic_links")
    if isinstance(skipped, dict):                                            # `cbom` keeps both in one object
        links = skipped.get("symbolic_links") if links is None else links
        skipped = skipped.get("skipped_directories")
    folders = [str(f).replace("\\", "/") for f in skipped] if isinstance(skipped, (list, dict)) else []
    count = isinstance(links, int) and not isinstance(links, bool) and 0 < links <= _MOST_LINKS
    return folders, links if count else 0


def build(reports: list[tuple[str, dict]], root: Path | None, policy: dict | None, today: dt.date,
          skip_tests: bool = False) -> dict:
    rows = []
    for name, rep in reports:
        for r in triage(rep, root, skip_tests):
            row = {"report": name, **r}
            if policy is not None:
                row["policy_verdict"], row["policy_reason"] = check_row(r, policy, today)
            rows.append(row)
    counts = dict(Counter(r["triage"] for r in rows))
    verdicts = dict(Counter(r["policy_verdict"] for r in rows)) if policy is not None else {}
    scope = [_out_of_scope(rep) for _n, rep in reports]
    return {"tool": "ENTROVOUCH pq_triage", "tool_version": __version__,
            "inputs": [{"report": n, **{k: rep.get(k) if isinstance(rep, dict) else None
                                        for k in ("tool", "tool_version", "target")}} for n, rep in reports],
            "source_lines_read": root is not None, "skip_tests": skip_tests,
            "policy": None if policy is None else policy.get("name") or "unnamed policy",
            "date": today.isoformat(), "triage_counts": {k: counts[k] for k in ORDER if k in counts},
            "policy_counts": verdicts,
            "out_of_scope": {"folders_not_scanned": sorted({f for folders, _l in scope for f in folders}),
                             "links_not_followed": sum(links for _f, links in scope)},
            "rows": rows}


def render_markdown(result: dict) -> str:
    md = [f"# ENTROVOUCH pq_triage", "",
          f"Version {result['tool_version']}. An inventory triage against NSA's 2026-12-02 list and CIRG's "
          "2026-11-30 asks: a person reads each row before any claim.", ""]
    if not result["source_lines_read"]:
        md += ["**Source lines were not read (no --root):** classes come from the primitive and detail only.", ""]
    md += ["| Triage | Count |", "|---|---|"] + [f"| {k} | {v} |" for k, v in result["triage_counts"].items()]
    if result["policy"]:
        c = result["policy_counts"]
        md += ["", f"Policy **{markdown_cell(result['policy'][:200], in_table=False)}** on {result['date']}: FAIL {c.get('FAIL', 0)} · "
                   f"REVIEW {c.get('REVIEW', 0)} · PASS {c.get('PASS', 0)}"]
    scope = result.get("out_of_scope") or {}
    folders, links = scope.get("folders_not_scanned") or [], scope.get("links_not_followed") or 0
    if folders or links:
        shown = ", ".join(markdown_code(f[:80], in_table=False) for f in folders[:10])
        shown += " and more" if len(folders) > 10 else ""
        md += ["", f"**Not in the reports, so not graded here:** {len(folders)} folder(s) skipped by the reports' "
                   f"rule{' (' + shown + ')' if folders else ''}; {links} link(s) not followed."]
    md += ["", "| Triage | Policy | Status | Primitive | File:line | Detail |", "|---|---|---|---|---|---|"]
    for r in result["rows"]:
        if r["triage"] == "OTHER" and r.get("policy_verdict", "PASS") == "PASS":
            continue
        # (what a row says comes from the audited tree: nothing in it acts as markdown, as in every other report)
        det = markdown_cell(str(r.get("detail", ""))[:90]) + (f" ({r['hint']})" if r.get("hint") else "")
        at = markdown_code(f"{r.get('file', '')}:{r.get('line', '')}")
        md.append(f"| {r['triage']} | {r.get('policy_verdict', '')} | {markdown_cell(str(r.get('quantum', ''))[:40])} | "
                  f"{markdown_cell(str(r.get('primitive', ''))[:120])} | {at} | {det} |")
    return "\n".join(md) + "\n"


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="python -m entrovouch.pq_triage",
                                 description="ENTROVOUCH pq_triage: grade a cbom or pq_discover report")
    ap.add_argument("--version", action="version", version=f"entrovouch {__version__}")
    ap.add_argument("reports", nargs="+", type=Path, help="cbom or pq_discover JSON report(s)")
    ap.add_argument("--root", type=Path, default=None, help="the tree the reports were made from")
    ap.add_argument("--policy", default=None,
                    help=f"a built-in policy ({', '.join(POLICIES)}) or a policy JSON file")
    ap.add_argument("--date", default=None, help="the date allowances are checked on (default: today, UTC)")
    ap.add_argument("--skip-tests", action="store_true",
                    help="leave out the rows of files in test folders and of test files")
    ap.add_argument("--json", type=Path, default=None, help="write the JSON result")
    ap.add_argument("--md", type=Path, default=None, help="write the markdown result")
    args = ap.parse_args(argv)
    # nothing this run reads is written over: a report, the policy file, a file of the tree the reports are of
    read = list(args.reports) + ([args.policy] if args.policy and args.policy not in POLICIES else [])
    problem = missing_folder(args.json, args.md, inputs=read, tree=args.root)
    if problem:
        emit(problem, sys.stderr)
        return 2
    try:
        if args.date is not None and not re.fullmatch(r"[0-9]{4}-[0-9]{2}-[0-9]{2}", args.date):
            raise ValueError(f"--date must be written YYYY-MM-DD, not {args.date!r}")
        today = (dt.date.fromisoformat(args.date) if args.date
                 else dt.datetime.now(dt.timezone.utc).date())
        if args.policy is not None and not args.policy.strip():
            raise ValueError("--policy needs the name of a built-in policy or a policy file, and was given nothing")
        policy = load_policy(args.policy) if args.policy is not None else None
        reports = []
        for p in args.reports:
            doc = _load_json(p)
            if not isinstance(doc, dict) or not isinstance(doc.get("components"), list):
                raise ValueError(f"{p} is not a cbom or pq_discover report")
            reports.append((p.name, doc))
    except (OSError, ValueError) as exc:
        emit(f"error: {exc}", sys.stderr)
        return 2
    if args.root is None:
        emit("warning: no --root given; cited source lines are not read", sys.stderr)
    elif not args.root.is_dir():
        emit(f"error: {args.root} is not a directory", sys.stderr)
        return 2
    result = build(reports, args.root, policy, today, args.skip_tests)
    md = render_markdown(result)
    try:
        if args.json:
            write_text(args.json, json.dumps(result, indent=2))
        if args.md:
            write_text(args.md, md)
    except (OSError, ValueError) as exc:       # a file that cannot be written (read-only, a name no file has)
        emit(f"error: an output could not be written ({type(exc).__name__}: {exc})", sys.stderr)
        return 2
    emit(md)
    return 1 if result["policy_counts"].get("FAIL") else 0


if __name__ == "__main__":
    raise SystemExit(run(main))

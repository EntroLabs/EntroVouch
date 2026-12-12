"""
ENTROVOUCH pq_discover: cryptography discovery in the languages and files `cbom` does not read.

`cbom` reads Python. This reads Rust, Go, Java/Kotlin/Scala, JavaScript/TypeScript, C/C++, TLS and SSH configuration
files, Cargo.toml and package.json dependencies, and PEM/DER certificates and public keys, and writes the same
component shape `cbom` writes (file, line, primitive, category, quantum, detail), so `entrovouch.pq_triage` grades
both reports the same way.

WHAT IT CLAIMS, AND WHAT IT DOES NOT
------------------------------------
- In scope, by name. Source: `.rs`; `.go`; `.java`, `.kt`, `.kts`, `.scala`, `.sc`; `.js`, `.mjs`, `.cjs`, `.jsx`,
  `.ts`, `.mts`, `.cts`, `.tsx`; `.c`, `.h`, `.cc`, `.cpp`, `.cxx`, `.c++`, `.hpp`, `.hh`, `.hxx`, `.h++`, `.ipp`,
  `.inl`. Configuration: every `*.conf` and `*.cnf`, `*.nginx`, `haproxy.cfg`, `sshd_config` and `ssh_config`. Keys:
  `.pem`, `.crt`, `.cer`, `.der`, `.key`, `.pub`, and the OpenSSH files named below. Keystores: `.p12`, `.pfx`,
  `.jks`, `.jceks`, `.keystore`, `.truststore`. Manifests: `Cargo.toml` and `package.json`, by those exact names. A
  file of any other name (YAML, `.env`, a Dockerfile, `pom.xml`, `go.mod`, `java.security`, a lock file, a `.bks`
  keystore, C#, Swift) is outside the scope: it is not read, not listed, and a clean result says nothing about it.
- Source and configuration files: a line-level match of algorithm, curve, group and API names (rules below). Every
  line is read, whatever its length (a minified script is one line). A file in UTF-16 or UTF-32 is decoded by its
  byte-order mark; a file with a NUL byte and no byte-order mark is binary and is listed in `files_not_read`. Lines
  are numbered as an editor numbers them: a line ends at a line feed, a carriage return or the two together. The
  rules name the common APIs of each language
  and are not complete: a clean result is not proof of absence. A token in a comment, a string or a name counts, like
  a call; no data flow, no call resolution, no build is run. RSA, ECDSA, ECDH, Ed25519, Ed448, EdDSA, X25519 and
  X448 are matched as a word and as a whole part of an identifier (`Ed25519KeyPair`, `mbedtls_rsa_gen_key`,
  `KEY_ALGORITHM_RSA`); DSA, Diffie-Hellman and a bare EC are matched by the names the rules list, not inside any
  identifier. A curve below 256 bits or a binary curve (`secp224r1`, `P-192`, `sect571r1`) is a row. In a
  configuration file a TLS group list (after `ssl_ecdh_curve`, `ssl_conf_command Groups` or `Curves` and its
  `proxy_`, `grpc_` and `uwsgi_` forms, `SSLOpenSSLConfCmd Groups` or `Curves`, `ssl-default-bind-curves`,
  `ssl-default-server-curves`, `Groups =`, `Curves =`; white space of any length between the words, the option name
  and the directive's own name quoted or not; at the start of a line or after white space, `;`, `{` or `}`) is
  accounted for member by member: a member no rule names is a REVIEW row `group not named by this
  tool`, one a line, on the directive's line. A member is named when a rule matches the whole of it
  (`X25519MLKEM768junk` is not named); `DEFAULT` and `auto` stand for the library's own list and are not named. A
  list is read with the file's `#` comments taken out (a directive in a comment is no list), and the two words of a
  directive may stand a line end apart, after a backslash too. A
  list goes on to the next line after a backslash, and, for a directive that takes its list as an argument, when its
  own line holds no member; eight lines are followed past the line the directive's words end on (a blank or comment
  line is passed over, after a backslash too), and a list that goes on past them is a row that says so. A list ends
  at a `;` and where the next directive starts. Any
  other list is read by the names in it and nothing more. An RSA row's `key_size=` is the
  smallest size its line
  states: a size keyword that is a whole name (`bits`, `key_size`, `rsa_bits`), OpenSSL's `rsa:`, the `-b` option
  of an `ssh-keygen` command on the line, or a literal of the generating call.
  A number after a keyword that ends another name (`hashbits = 1024`) or follows a qualifier (`aes.key_size = 1024`)
  only lowers it. A size is a whole decimal number: one written with a digit separator, a fraction or an exponent
  (`4096_000`, `4096.5`, `4096e3`), one that starts with `0` (`04000`, `0x1000`) and one that an arithmetic
  operator and its operand follow (`4096 / 2`, `4096 * n`, `4096 >> 1`) state none; after a number below 3072 no
  other operator is looked for (`2048 << n`, `2048 | 4096` and `2048 > key.pem` lower a size). A size of 3072 or more is taken only where the
  number is seen to end: the end of the line (where the next line does not go on with an operator), a closing
  bracket, a comma, a semicolon, a quote, a `#` or `//` comment or a template's end, after a type suffix and a
  closed `/* */` comment; and, for a number written as a command line or a sentence writes it (no `=` after a
  name, no `(`, no `:` and white space before it), an option, a word, a full stop, a redirection or a pipe.
  Anything else after it (`4096         * n`, `4096u32 * n`, `4096.e3`, `4096 if strong else n`) states none, and
  the `-b` of `ssh-keygen` is not read inside a command substitution. A hybrid
  group name (X25519MLKEM768, P256-MLKEM-768, mlkem768x25519-sha256) is one row of its own and its classical half is not read out of
  it; a classical group named beside it on the same line (`X25519MLKEM768:X25519`) is a row of its own. nginx's
  `ssl_ecdh_curve` directive is not itself a use of ECDH; the groups it names are. Round-3 names (Kyber, Dilithium,
  SPHINCS+) are rows of their own, never read as the FIPS 203, 204 or 205 algorithm.
- Certificates, certificate requests and PUBLIC keys are parsed (a minimal DER reader, standard library) for key type,
  RSA modulus size (the bit length of the modulus, for an RSA key under any RSA identifier, RSASSA-PSS included), EC
  curve, signature algorithm and basicConstraints' cA flag (the `ca` field of a certificate key row; a certificate
  that holds the extension more than once is a CA when any of them says so). The extensions are read in the shape
  RFC 5280 gives them (one list; an identifier, at most one critical flag of one byte and one value; basicConstraints one
  structure of at most the flag and a path length). A `ca` of null means they are in another shape or could not be
  read: the flag was not read, the certificate gains an `unparsed extensions of a certificate` row, and `pq_triage`
  grades such a key as an end-entity key. An EC key's parameter is its curve: an identifier there that names
  no curve is given as that identifier, and a key on a curve named here is a point of that curve's size. An RSA
  modulus is a positive number written in the fewest bytes. A certificate names its signature algorithm twice
  and both are the same; its version is 1, 2 or 3 and its validity two times; a request's version is one byte; a
  signature algorithm's parameters are NULL or absent, and an RSASSA-PSS or RSAES-OAEP identifier's are NULL or
  what RFC 4055 gives them (identifiers, counts and a label). A key of a fixed size (ML-KEM, ML-DSA, SLH-DSA, Ed25519, Ed448, X25519, X448) is that
  size and its identifier carries no parameters. One that is not is an `unparsed` row. A length and an object identifier are read as DER writes them and in no
  other encoding, so every identifier read here is one the sweep below finds. A signature algorithm whose name holds SHA-1, MD5, MD4 or MD2 is BROKEN; one this tool does not name is a
  REVIEW row that gives its object identifier. PEM blocks: `CERTIFICATE`, `TRUSTED CERTIFICATE`, `X509 CERTIFICATE`,
  `PUBLIC KEY`, `RSA PUBLIC KEY` (PKCS #1), `CERTIFICATE REQUEST` and `NEW CERTIFICATE REQUEST` are parsed, in any
  case (`Public Key`); a label
  with `PRIVATE` is reported by type and line and its contents are never decoded; any other label (`PKCS7`, `CMS`,
  `X509 CRL`, `DH PARAMETERS`, ...) is a REVIEW row `PEM block <LABEL>`, and a block that does not parse, or that
  holds no element (an empty body, white space, padding alone), is an `unparsed <LABEL>` row listed in
  `files_not_parsed`. In a key file a BEGIN line whose label is not read (longer
  than 80 characters in all, empty, not printable, two spaces or hyphens together) is an `unparsed PEM block` row, one a
  file with the number of such lines: no block is dropped. A key file (`.pem`, `.crt`, `.cer`,
  `.der`, `.key`, `.pub`) in UTF-16 or UTF-32 is decoded by its byte-order mark; one with no PEM block is read as DER
  (certificates, certificate requests or public keys, or a private key named by its PKCS #8 algorithm and not
  read further), and one that
  is neither, and not empty, is listed in `files_not_parsed`. A DER file or a PEM block that holds several
  certificates one after another gives the rows of each, and bytes after one that do not parse are an `unparsed`
  row. A PEM body is base64 in groups of four, padded at its end and nowhere else, and white space: a body that
  holds any other byte is an `unparsed` row, so nothing in a body is passed over. A certificate, a certificate request and a public key hold the elements their formats give them; one with an
  element beside those is an `unparsed` row (an algorithm identifier of more than an identifier and one parameter,
  an optional certificate field twice or out of order, an RSA key that is not exactly two integers, an RSA key
  whose `rsaEncryption` identifier carries parameters other than NULL or none). What is not
  read is swept for the object identifiers of the key algorithms this tool names (RSA, elliptic-curve, EdDSA,
  X25519, X448, DSA, Diffie-Hellman, ML-KEM, ML-DSA, SLH-DSA), as they stand in DER: a certificate, a request or a
  public key that names one more often than its key and signature algorithms account for keeps its rows and gains
  an `unparsed part of a certificate` row (`of a certificate request`, `of a public key`). A key under another
  identifier, or encoded again inside a part not read, is not found, and a key written with no identifier is not
  looked for in the parts that are not read (a name, a serial number, a signature's value, a unique identifier, a
  request's attribute, the value of an extension). After the certificate of a `TRUSTED
  CERTIFICATE` block, OpenSSL's trust data is expected and not read; anything else there, a certificate or public
  key inside it, and a key algorithm's identifier anywhere in it, is an `unparsed TRUSTED CERTIFICATE` row. In a key
  file that holds PEM blocks the text outside them is not read, except a line
  that holds an OpenSSH key (a type this tool reads, followed by a blob of that type), which is a row, and a word
  that starts as a key blob does and gives no key, which is an `unparsed OpenSSH key lines` row; bytes there
  that are not text are an `unparsed bytes outside the PEM blocks` row, and a key file in UTF-16 or UTF-32 is swept
  before it is decoded: a key algorithm's identifier among its bytes, or a character beyond U+00FF in its text
  (what bytes written beside the text decode to), is that row. In a source or configuration
  file a BEGIN line with no
  END line is text, not a block. Every row parsed from a key, a certificate or a keystore entry carries a `key` field
  with the parsed description and nothing else, so its grade never depends on the text around it. Every row that
  stands for a thing held in a file and not for a name on a line of text (a key, a certificate, a PEM block, a
  keystore entry, an OpenSSH key line, an `unparsed` row of one) carries `evidence: "file"`: `pq_triage` grades it
  from the row alone and never reads the line it cites.
- OpenSSH public keys in `*.pub`, `authorized_keys`, `administrators_authorized_keys`, `known_hosts` and
  `ssh_known_hosts` (and `authorized_keys2`, `known_hosts2`, `ssh_known_hosts2`) are read line by
  line, whatever its length, and RFC 4716 (SSH2) public key blocks are read too; UTF-16 and UTF-8 files with a
  byte-order mark are decoded. A line is a key when a type this tool reads is followed by a blob that is exactly a
  key of that type: the blob names the type and holds the fields that type gives a key (an RSA key's exponent and
  modulus and a DSA key's four numbers, positive and in the fewest bytes; an Ed25519 key of 32 bytes, an Ed448 key
  of 57; an ECDSA key's curve name and an uncompressed point of that curve's size; a security key's application, a
  label) and no field or byte after them. For `ssh-rsa` the size is the bit length of that modulus. A type with no
  blob after it, a damaged blob, a blob of another type or curve and a blob that holds more than its key are not a
  key. The words of a line are what stands between white space and any character that is part of neither a key
  type nor base64 (a quote, a backslash, a bracket, a comma, `_`, an `=` before the end of its word), so a key inside
  quotes or brackets or after `name=` is read; the
  double-quoted value of an authorized_keys option (`command="..."`, a quote that follows `=` in the line's first
  word) is taken out of a line of an OpenSSH key file first and never read as a key (outside the blocks of a
  `.pem`, `.crt`, `.cer` or `.key` file nothing is taken out). Every key on a line is a row, one written after another key
  (where OpenSSH reads a comment) included; a word beside a read key that looks like a key blob and is not one read
  (it starts as one does, or holds 40 base64 characters in a row) is an `unparsed OpenSSH key lines` row. An OpenSSH certificate is its certified key and the
  certificate's own fields, walked and not read: the key that signed it and its signature are a REVIEW row of
  their own, `OpenSSH certificate signature (not read)`. The header lines of an RFC 4716 block are read as lines
  are, so a key written in one is a row, and one that names a key type or holds such a word and gives no key counts as a
  line with text and no key. An `x509v3-*` key (RFC 6187) is a REVIEW row of category
  `key`, its certificate not read. In a `.pub` file
  that holds PEM blocks, the lines outside them are read as OpenSSH keys too. A key file with text and no readable
  key is listed in `files_not_parsed`, and so is one where some lines give keys and others with text do not (an
  unknown type, a type with no key of that type after it, a damaged blob, an RFC 4716 block with no END line): the
  first five such line numbers and their
  count are named. A line that holds a control character no text holds (DER written into a line) is such a line
  wherever it stands, in a comment too. An empty or comments-only file with no such line is not listed.
  `sshd_config` and `ssh_config` are read as
  configuration.
- Cargo.toml dependencies are read from the parsed file: `[dependencies]`, `[dev-dependencies]`,
  `[build-dependencies]`, `[workspace.dependencies]` and `[target.*.dependencies]`, in every form (a table
  `[dependencies.rsa]`, a dotted key `p256.workspace = true`, a renamed dependency by its `package`). A dependency
  row, from Cargo.toml or package.json, carries `dependency` (the package) and names a library, not a key:
  `pq_triage` grades it from its primitive alone, and its line is a pointer for the reader, not evidence (in
  package.json the first line that starts with the name as a key, else the first line that holds the quoted name,
  else line 1).
- Skipped, and listed in `not_scanned`: vendored and build folders (node_modules, vendor, target, .git, dist, build,
  third_party, virtual environments, caches; names matched case-sensitively) and folders named `archive`, `archives` or
  `archived`, in any case and with or without `_` in front, alone or followed by a separator (`-`, `_`, `.`, a
  space) or a digit (`archiver` is read).
  Symbolic links, Windows junctions and mount points are not followed and are counted in `symbolic_links`, as `cbom`
  counts them; a file in scope that `cbom` would take for a link checked out as one line of text is read when that
  line names an algorithm this tool reports or, in a configuration file, a group list member it does not name. On
  Windows, folders and files whose names end in a dot or a space are read. Files over 2,000,000
  bytes, binary files and anything that is not a regular file (a named pipe, a device: never opened) are listed in
  `files_not_read`. The algorithm of an unencrypted PKCS #12 key bag is named in a `private key block` row (REVIEW);
  the key is never read. A PKCS #12 file holds one structure at each level (the file, its authenticated safe, a
  data container, a bag value) and the elements RFC 7292 gives each structure (a container of any type its type
  and content, an encrypted one a version and its content's type (data), algorithm and bytes, the
  algorithm under PBES2 always a key derivation function and an encryption scheme), and a JKS or JCEKS file
  ends with its 20-byte digest after the entries its header counts, each private key entry one protected key
  and its certificates: an element or bytes beside those are not read, and the file is an `unparsed keystore` row beside the rows
  that were read. A JKS file holds private key entries and trusted certificates and no other kind of entry, and a
  header that counts more entries than the file holds is read into the digest: both are that row. A JCEKS secret
  key entry is a serialized Java object with no length before it: a REVIEW row, and neither it nor the entries
  after it are read. A bag's attributes, the MAC's values and a JKS or JCEKS alias are not read, and are held to
  what such a place holds: a label (text of at most 256 characters with no control character), an identifier, a
  salt or a digest of at most 64 bytes, a count, an object identifier of at most 64 bytes, a BOOLEAN of one byte
  or an empty NULL. A value of another kind
  or a longer one, a certificate or public key standing among them, and a key algorithm's object identifier
  anywhere in them, is such an element. Nothing is searched for inside a label or an identifier: text is not
  decoded and data spread over several values is not put together. RC2,
  RC4 and triple DES protecting a part are BROKEN, in PKCS #12's own schemes and under PBES2. A PKCS #12 CRL bag is a REVIEW row, `certificate revocation list`. A file that was read and could not be parsed (a damaged or over-nested keystore, a package.json or
  Cargo.toml that does not parse, a key file with no key this tool reads) and a folder that could not be listed are
  listed in `files_not_parsed`, and the scan goes on. Git history is not read.
- NOTHING-VULNERABLE-FOUND needs every file in scope read and every part of it accounted for: a file in
  `files_not_read` or `files_not_parsed`, a folder not listed, or a REVIEW row gives REVIEW-NEEDED.
- NOT-ANALYSED when no file in scope was read: nothing can be said, and the result is never the clean verdict.
- Precision: measured once, on a pre-release build, on public code it was not tuned on (PRECISION_CORPUS.md, set 54);
  this build has no precision measurement of its own. A clean result is not proof of absence.

Standard library only, no network, every file opened "rb".

    python -m entrovouch.pq_discover TREE [--label NAME] [--json report.json] [--md report.md]

Exit code: 0 nothing quantum-vulnerable or broken found, 1 something was, 2 the run did not complete or no file in
scope was read (NOT-ANALYSED, as `cbom` gives it).
"""
from __future__ import annotations

import argparse
import base64
import binascii
import codecs
import json
import os
import re
import sys
import unicodedata
from collections import Counter
from pathlib import Path

from . import _reads
from ._cli import emit, missing_folder, run, write_text
from ._parse import load_json, load_toml
from ._version import __version__
from .manifests import _extended_path, _is_link, _is_link_placeholder, _long_path
from .no_egress_auditor import markdown_cell, markdown_code
from .pq_triage import NAME_START, NUMBER_END, rsa_call_size, sizes, source_lines

SKIP_DIRS = {"node_modules", "vendor", "target", ".git", "dist", "build", "third_party", "__pycache__", ".venv",
             "venv", ".tox", ".mypy_cache", ".gradle", ".idea"}
# `archive`, `archives` and `archived`, in any case and with or without `_` in front, alone or followed by a
# separator or a digit (`archive_2024`, `_Archive-old`, `archives2`); `archiver` and `archivebox` are read
_ARCHIVE_DIR = re.compile(r"_?archive[sd]?(?:[-_. 0-9].*)?\Z", re.I | re.S)
MAX_BYTES = 2_000_000

LANG = {".rs": "rust", ".go": "go", ".java": "java", ".kt": "java", ".kts": "java", ".scala": "java", ".sc": "java",
        ".js": "js", ".mjs": "js", ".cjs": "js", ".ts": "js", ".mts": "js", ".cts": "js", ".tsx": "js", ".jsx": "js",
        ".c": "c", ".h": "c", ".cc": "c", ".cpp": "c", ".cxx": "c", ".c++": "c", ".hpp": "c", ".hh": "c", ".hxx": "c",
        ".h++": "c", ".ipp": "c", ".inl": "c"}
# Configuration files: every `*.conf` and `*.cnf`, and these names
CONFIG_NAMES = re.compile(r"(^|[/\\])([^/\\]*\.nginx|haproxy\.cfg|sshd?_config)$|\.conf$|\.cnf$", re.I)
KEY_EXT = {".pem", ".crt", ".cer", ".der", ".pub", ".key"}
KEYSTORE_EXT = {".p12", ".pfx", ".jks", ".jceks", ".keystore", ".truststore"}

# (regex, primitive, category, quantum). Order matters: hybrids and PQ before their classical halves.
RULES: list[tuple[re.Pattern, str, str, str]] = []


def _r(pat, prim, cat, q):
    RULES.append((re.compile(pat, re.I), prim, cat, q))


# Hybrid group names, each one row of its own. The classical rules are matched against the line with these names
# blanked out (`_HYBRID_NAMES`, built from this list), so a classical half written only inside a hybrid name gives
# no row of its own, and one written beside it does.
_HYBRID_RULES = [
    (r"x25519[-_]?mlkem[-_]?768", "X25519MLKEM768 (RFC 10024)", "SAFE"),
    (r"(?:secp256r1|p256)[-_]?mlkem[-_]?768", "SecP256r1MLKEM768 (RFC 10024)", "SAFE"),
    (r"(?:secp384r1|p384)[-_]?mlkem[-_]?1024", "SecP384r1MLKEM1024 (RFC 10024)", "SAFE"),
    (r"mlkem768x25519(?:-sha256)?", "mlkem768x25519 (OpenSSH hybrid)", "SAFE"),
    (r"sntrup761x25519(?:-sha512)?", "sntrup761x25519 (OpenSSH hybrid, pre-standard)", "REVIEW"),
    (r"x25519[-_]?kyber[-_]?768(?:draft00)?", "X25519Kyber768Draft00 (pre-standard)", "REVIEW"),
    (r"(?:secp256r1|p256)[-_]?kyber[-_]?768(?:draft00)?", "SecP256r1Kyber768Draft00 (pre-standard)", "REVIEW"),
]
for _pat, _prim, _q in _HYBRID_RULES:
    _r(_pat, _prim, "kem", _q)
_HYBRID_NAMES = re.compile("|".join(pat for pat, _prim, _q in _HYBRID_RULES), re.I)
_r(r"ml[-_]?kem[-_]?(512|768|1024)|mlkem(512|768|1024)(?!x25519)", "ML-KEM", "kem", "SAFE")
_r(r"\bml[-_]?kem\b|\bmlkem\b|libcrux[-_]ml[-_]kem|crypto/mlkem", "ML-KEM", "kem", "SAFE")
_r(r"ml[-_]?dsa[-_]?(44|65|87)|mldsa(44|65|87)", "ML-DSA", "signature", "SAFE")
_r(r"\bml[-_]?dsa\b|\bmldsa\b|libcrux[-_]ml[-_]dsa", "ML-DSA", "signature", "SAFE")
_r(r"slh[-_]?dsa", "SLH-DSA", "signature", "SAFE")
_r(r"\b(lms|hss)[-_ ]?(sha256|shake)|\bxmss(mt)?\b|SP ?800-208", "LMS/XMSS (stateful hash-based)", "signature", "SAFE")
# Round-3 names, which are not the FIPS 203, 204 and 205 algorithms; `kyber-py` and `dilithium-py` are packages that
# implement ML-KEM and ML-DSA under the old names.
_r(r"(?<![A-Za-z0-9])kyber(?![-_]?py)(?:[-_]?(?:512|768|1024)(?![0-9]))?",
   "CRYSTALS-Kyber (round-3 name, not FIPS 203 ML-KEM)", "kem", "REVIEW")
_r(r"(?<![A-Za-z0-9])dilithium(?![-_]?py)", "CRYSTALS-Dilithium (round-3 name, not FIPS 204 ML-DSA)", "signature",
   "REVIEW")
_r(r"sphincs", "SPHINCS+ (round-3 name, not FIPS 205 SLH-DSA)", "signature", "REVIEW")
_r(r"\bfalcon(512|1024)?\b|\bfn[-_]dsa\b|\bhqc\b|OQS_(KEM|SIG)_", "PQ (pre-standard or draft name)", "kem/signature",
   "REVIEW")
_r(r"\bed25519\b|ed25519[-_]dalek|EVP_PKEY_ED25519|NID_ED25519|crypto/ed25519|ssh_host_ed25519_key|PureEd25519",
   "Ed25519", "signature", "VULNERABLE")
_r(r"\bed448\b|EVP_PKEY_ED448", "Ed448", "signature", "VULNERABLE")
# EdDSA named with no curve (Java's `getInstance("EdDSA")`, `EdECPublicKey`)
_r(r"\bEdDSA\b|(?-i:EdDSA)|\bEdEC(?:Public|Private)Key(?:Spec)?\b", "EdDSA", "signature", "VULNERABLE")
_r(r"\bx25519\b|curve25519|x25519[-_]dalek|NID_X25519|EVP_PKEY_X25519|tls\.X25519\b", "X25519", "kem", "VULNERABLE")
_r(r"\bx448\b|NID_X448|EVP_PKEY_X448", "X448", "kem", "VULNERABLE")
# X25519 or X448 named with no curve (Java's `getInstance("XDH")`, `XECPublicKey`)
_r(r"\bXDH\b|\bXEC(?:Public|Private)Key(?:Spec)?\b", "XDH", "kem", "VULNERABLE")
_r(r"secp256k1|\bk256\b", "secp256k1", "signature", "VULNERABLE")
_r(r"prime256v1|secp256r1|\bP-?256\b|NID_X9_62_prime256v1|elliptic\.P256|CurveP256|\bp256\b", "ECC P-256", "signature/kem", "VULNERABLE")
_r(r"secp384r1|\bP-?384\b|NID_secp384r1|elliptic\.P384|CurveP384|\bp384\b", "ECC P-384", "signature/kem", "VULNERABLE")
_r(r"secp521r1|\bP-?521\b|NID_secp521r1|elliptic\.P521|CurveP521|\bp521\b", "ECC P-521", "signature/kem", "VULNERABLE")
_r(r"brainpool_?P?[0-9]{3}[rt]1(?:tls13)?|\bbrainpoolP[0-9]+", "ECC Brainpool", "signature/kem", "VULNERABLE")
# curves below 256 bits and binary curves (SEC 2 and X9.62 names)
_r(r"secp224r1|\bP-?224\b|nistp224|elliptic\.P224|CurveP224", "ECC P-224", "signature/kem", "VULNERABLE")
_r(r"secp192r1|prime192v1|\bP-?192\b|nistp192", "ECC P-192", "signature/kem", "VULNERABLE")
_r(r"secp(?:112|128|160)[rk][0-9]|secp(?:192|224)k1|prime(?:192v[23]|239v[0-9])|\bsect[0-9]{3}[rk][0-9]|\bc2[pt]nb[0-9]{3}(?:[vwr][0-9])?",
   "ECC (small or binary curve)", "signature/kem", "VULNERABLE")
_r(r"\bES(256K?|384|512)\b|\bECDSA\b|\bECDSA_\w|ECDSAWith|withECDSA|crypto/ecdsa|EC_KEY_|EC_GROUP_|EC_POINT_|"
   r"\bEVP_PKEY_EC\b|set_ec_paramgen_curve_nid|ecdsa-sha2-nistp[0-9]+|\"ecdsa\"|'ecdsa'|"
   r"(?:getInstance|generateKeypair|generateKeyPair(?:Sync)?)\(\s*[\"']EC[\"']|\bnamedCurve\b|"
   r"\bEVP_EC_gen\b|EVP_PKEY_CTX_new_from_name\([^,()]{0,80},\s{0,8}\"EC\"|KEY_ALGORITHM_EC\b|\bwc_ecc_\w|"
   r"\becc_key\b|\bmbedtls_ecp_\w|(?-i:\bEC(?:Key|Point|Curve|Named|Domain)[A-Z]\w*|\bEC(?:Point|Curve)\b)|"
   r"\bEC(?:Public|Private)Key(?:Spec)?\b|\bEC(?:Gen)?ParameterSpec\b|\bEcKey\b|\bEcGroup\b|ssh_host_ecdsa_key",
   "ECDSA/EC", "signature", "VULNERABLE")
# nginx's `ssl_ecdh_curve` is a directive name, not a use: the groups it lists are matched by their own rules.
# `EECDH` and `kEECDH` are OpenSSL's cipher-string names for ephemeral ECDH, `AECDH` for anonymous ECDH.
_r(r"\bECDHE?\b|crypto/ecdh|(?<!ssl_)ECDH_|ecdh-sha2-nistp[0-9]+|\"ECDH\"|createECDH|ECDiffieHellman|"
   r"(?-i:\bk?EECDH\b|\bAECDH\b)", "ECDH", "kem", "VULNERABLE")
# `default_bits` is the key size of OpenSSL's `req` section, whose default key type is RSA
_r(r"\bRS(256|384|512)\b|\bPS(256|384|512)\b|RSA[-_]?OAEP|RSASSA|withRSA|RSA_generate_key|EVP_PKEY_RSA|EVP_RSA_gen|"
   r"crypto/rsa|(?-i:\bRSA_[A-Z]\w*)|set_rsa_keygen_bits|PSSWithSHA|PKCS1WithSHA|NodeRSA|"
   r"\bRSA(?:Public|Private)(?:Crt)?Key(?:Spec)?\b|RSAKeyGenParameterSpec|\bdefault_bits\b|"
   r"\brsa\b|ssh-rsa|rsa-sha2-(256|512)|\"RSA\"|'rsa'|ssh_host_rsa_key", "RSA", "signature/kem", "VULNERABLE")
_r(r"(?<![-_A-Za-z])DSA\b(?![-_])|(?<![-_A-Za-z0-9])DSA_[A-Za-z]\w*|\bEVP_PKEY_DSA\b|"
   r"\bDSA(?:Public|Private)Key(?:Spec)?\b|(?-i:\bD(?:SA|sa)(?:Key|Param|Signer)\w*)|withDSA|ssh-dss|"
   r"ssh_host_dsa_key|(?-i:\baDSS\b)", "DSA", "signature", "VULNERABLE")
# `EDH`, `kEDH` and `DHE` are OpenSSL's cipher-string names for ephemeral Diffie-Hellman, `ADH` for anonymous
# Diffie-Hellman, `aDH`, `kDHr` and `kDHd` for fixed Diffie-Hellman; a `dhparam` file holds
# its parameters; `gss-group14-sha256-` is a GSS-API Diffie-Hellman key exchange (RFC 8732)
_r(r"(?<!ec)diffie[-_ ]?hellman|\bDH_generate|(?-i:\bDH_[A-Za-z]\w*)|\bEVP_PKEY_DHX?\b|"
   r"\bDH(?:Public|Private)Key(?:Spec)?\b|\bDHParameterSpec\b|getInstance\(\s*\"DH\"|"
   r"generateKeyPair(?:Sync)?\(\s*['\"]dh['\"]|openssl::dh\b|\bDh::|"
   r"EVP_PKEY_CTX_new_from_name\([^,()]{0,80},\s{0,8}\"DHX?\"|KEY_ALGORITHM_DH\b|CryptoPP::DH\b|"
   r"\bwc_(?:Init|Free)?Dh\w|\bDhKey\b|\bmbedtls_dhm_\w|ssl_dhparam|\bdh[-_]?params?\b|\bDHParameters\b|"
   r"(?-i:\bDH(?:Key|Basic|Agreement|Standard)[A-Za-z]\w*)|"
   r"(?-i:\bk?EDH\b|\bk?DHE\b|\bADH\b|\b[ak]DH[rd]?\b)|gss-(?:group[0-9]+|gex)-sha|"
   r"\bffdhe[0-9]+|\bmodp[0-9]+|diffie-hellman-group[0-9]+", "Diffie-Hellman", "kem", "VULNERABLE")
_r(r"\bmd5\b|\bmd4\b", "MD5/MD4", "hash", "BROKEN")
_r(r"\bsha-?1\b(?![-_]?[0-9])|SHA1withRSA|hmac-sha1", "SHA-1", "hash", "BROKEN")
_r(r"\b3?des\b|des-ede|\brc4\b|arcfour|\bblowfish\b", "DES/3DES/RC4/Blowfish", "cipher", "BROKEN")

# Rust crates and npm packages whose presence names an algorithm family.
DEP_RULES = {
    "rsa": ("RSA", "signature/kem", "VULNERABLE"), "ed25519-dalek": ("Ed25519", "signature", "VULNERABLE"),
    "x25519-dalek": ("X25519", "kem", "VULNERABLE"), "p256": ("ECC P-256", "signature/kem", "VULNERABLE"),
    "p384": ("ECC P-384", "signature/kem", "VULNERABLE"), "k256": ("secp256k1", "signature", "VULNERABLE"),
    "ring": ("ring (RSA/ECDSA/Ed25519/X25519)", "library", "REVIEW"), "openssl": ("OpenSSL bindings", "library", "REVIEW"),
    "rustls": ("rustls (TLS)", "library", "REVIEW"), "aws-lc-rs": ("AWS-LC (incl. ML-KEM)", "library", "REVIEW"),
    "ml-kem": ("ML-KEM", "kem", "SAFE"), "ml-dsa": ("ML-DSA", "signature", "SAFE"),
    "libcrux-ml-kem": ("ML-KEM", "kem", "SAFE"), "libcrux-ml-dsa": ("ML-DSA", "signature", "SAFE"),
    "pqcrypto": ("PQ (pqcrypto, PQClean-based)", "kem/signature", "REVIEW"), "oqs": ("liboqs bindings", "library", "REVIEW"),
    "jsonwebtoken": ("JWT library (check algs)", "signature", "REVIEW"), "node-forge": ("node-forge (RSA etc.)", "library", "REVIEW"),
    "elliptic": ("elliptic (ECDSA/EdDSA)", "signature", "VULNERABLE"), "tweetnacl": ("NaCl (Curve25519/Ed25519)", "signature/kem", "VULNERABLE"),
    "@noble/curves": ("noble curves (ECC/EdDSA)", "signature/kem", "VULNERABLE"),
    "@noble/post-quantum": ("noble post-quantum (ML-KEM/ML-DSA/SLH-DSA)", "kem/signature", "SAFE"),
    "jose": ("JOSE library (check algs)", "signature", "REVIEW"),
}

# `RSA_generate_key_ex(rsa, bits, e, cb)` takes the size second; `RSA_generate_key(bits, e, cb, arg)` takes it first.
# Every repeat is bounded, so the time a line takes grows with its length and no faster; a size is a whole number
# (the first digits of a longer one are not a size).
# A `-b` option is a size where `ssh-keygen` takes it, on the same command; another command's `-b` is not one.
_SIZE = (r"(?:modulusLength|key[-_]?size|bits|initialize|RSA_generate_key_ex\s{0,8}\([^,]{0,200},|"
         r"RSA_generate_key\s{0,8}\(|ssh-keygen(?![\w-])[^\n;|&$`()]{0,200}?\s-b|rsa:|newkey rsa:)"
         r"\s{0,8}(?::=|[:=(])?\s{0,8}(?<![0-9])([1-9][0-9]{2,4})" + NUMBER_END)
SIZE_RE = re.compile(_SIZE, re.I)                                 # a size keyword anywhere, inside a longer name too
# a size keyword that is a whole name, alone or after name parts that say whose size it is (`bits`, `key_size`,
# `rsa_key_bits`, `--rsa-key-size`); a keyword that ends another name (`hashbits`, `aes_key_size`, `tag-bits`) or
# follows a qualifier (`aes.key_size`, `ctx->bits`) is not one
SIZE_WORD_RE = re.compile(NAME_START + _SIZE, re.I)


def _rsa_size(line: str, after: str = "") -> int | None:
    """The RSA modulus `line` states, from 512 to 16384: a size keyword that is a whole name (`bits`, `key_size`,
    `rsa_bits`; not `hashbits`,
    `aes_key_size` or `aes.key_size`) or a literal argument of a generating call; of several, the smallest. A number after
    a keyword inside a longer name can only lower it: one below 3072 is taken, a larger one states nothing."""
    found = (sizes(SIZE_WORD_RE, line, after) + rsa_call_size(line)
             + [n for n in sizes(SIZE_RE, line) if n < 3072])
    return min(found) if found else None


# The parts of a name: `Ed25519KeyPair` is `Ed25519 Key Pair`, `mbedtls_rsa_gen_key` is `mbedtls rsa gen key`,
# `KeyAlgoRSA` is `Key Algo RSA`. The classical algorithm names below are matched as a whole part of a name too, so
# an API that carries one inside an identifier (ring's `EcdsaKeyPair`, Bouncy Castle's `RSAKeyPairGenerator`,
# Android's `KEY_ALGORITHM_RSA`, wolfSSL's `wc_MakeRsaKey`, a suite name `TLS_DHE_RSA_WITH_...`) is a row.
_NAME_PARTS = re.compile(r"_|(?<=[a-z0-9])(?=[A-Z])|(?<=[A-Z])(?=[A-Z][a-z])")
_DIRECTIVE_NAMES = re.compile(r"ssl_ecdh_curve", re.I)             # a directive's own name is not a use of ECDH
PART_RULES = [(re.compile(pat, flags), prim, cat, q) for pat, flags, prim, cat, q in [
    (r"\bed25519\b", re.I, "Ed25519", "signature", "VULNERABLE"),
    (r"\bed448\b", re.I, "Ed448", "signature", "VULNERABLE"),
    (r"\beddsa\b", re.I, "EdDSA", "signature", "VULNERABLE"),
    (r"\bx25519\b", re.I, "X25519", "kem", "VULNERABLE"),
    (r"\bx448\b", re.I, "X448", "kem", "VULNERABLE"),
    (r"\becdsa\b", re.I, "ECDSA/EC", "signature", "VULNERABLE"),
    (r"\be?ecdhe?\b", re.I, "ECDH", "kem", "VULNERABLE"),
    (r"\brsa\b", re.I, "RSA", "signature/kem", "VULNERABLE"),
    (r"\bDHE\b|\bEDH\b", 0, "Diffie-Hellman", "kem", "VULNERABLE"),
]]

# A TLS group list: the directives that take one, and the list up to the end of the directive. Every member is
# accounted for: one no rule names is a row of its own, so a list is never graded by its known members alone.
# The white space between the words of a directive is of any length (an aligned `Groups         = ...`), and the
# option name may be quoted (`SSLOpenSSLConfCmd "Groups" "..."`), and so may the directive's own name (nginx reads
# `"ssl_ecdh_curve"` as the same word). A directive starts a line or follows white space, `;`, `{` or `}`. A
# configuration file is read for its lists with its `#` comments taken out, and the words of a two-word directive
# may stand a line end apart, after a backslash too (nginx reads a directive up to its `;`, Apache joins a line
# that ends in a backslash to the next). Each run of white space follows a fixed word, so the file is still read
# once.
_GROUP_GAP = r"(?:\s|\\\n)+"
_GROUP_LIST = re.compile(r"(?:^|(?<=[\s;{}]))[\"']?(?:ssl_ecdh_curve|ssl-default-(?:bind|server)-curves|"
                         r"(?:(?:proxy_|grpc_|uwsgi_)?ssl_conf_command|SSLOpenSSLConfCmd)[\"']?" + _GROUP_GAP
                         + r"[\"']?(?:Groups|Curves)|(?P<assigned>(?:Groups|Curves)[\"']?[^\S\n]*=))[\"']?", re.I)
_GROUP_COMMENT = re.compile(r"#.*")
_GROUP_REST = re.compile(r"[^;\n]*")
_GROUP_SEPARATORS = re.compile(r"[:,/\s]+")
_GROUP_LINES = 8            # the lines after its own that one list is followed onto


def _group_lists(lines: list[str]) -> dict[int, list[tuple[str, bool]]]:
    """The TLS group lists of a configuration file, by the index of the line their directive starts on: each list's
    text, and whether it goes on past the lines followed. A list ends at a `;` and where the next directive
    starts, so each character of the file belongs to one list at most. It goes on to the next line when its own
    line ends with a backslash, and, for a directive that takes its list as an argument (not after `=`), when its
    own line holds no member; a comment is not a member, and a blank or comment line between is passed over,
    after a backslash too. At most `_GROUP_LINES` lines are followed after the line the directive's words end
    on."""
    bare = [_GROUP_COMMENT.sub("", line).rstrip() for line in lines]
    starts, at = [], 0
    for line in bare:
        starts.append(at)
        at += len(line) + 1
    found: dict[int, list[tuple[str, bool]]] = {}
    i = j = 0
    whole = "\n".join(bare)
    directives = list(_GROUP_LIST.finditer(whole))
    for nth, m in enumerate(directives):
        stop = directives[nth + 1].start() if nth + 1 < len(directives) else len(whole)
        while i + 1 < len(starts) and starts[i + 1] <= m.start():
            i += 1                                   # the line the directive starts on
        j = max(j, i)
        while j + 1 < len(starts) and starts[j + 1] <= m.end():
            j += 1                                   # the line its words end on
        first, k = j, j

        def on_line(k: int, start: int) -> tuple[str, bool]:
            """The list's text on line `k` from column `start`, and whether the line ends with the list open."""
            rest = _GROUP_REST.match(bare[k], start, max(start, min(len(bare[k]), stop - starts[k])))
            return rest.group(0), rest.end() == len(bare[k])

        text, open_ = on_line(k, m.end() - starts[k])

        def goes_on():
            return open_ and k + 1 < len(bare) and (
                text.rstrip().endswith("\\") or (not text.strip() and not m.group("assigned")))

        while goes_on() and k - first < _GROUP_LINES:
            k += 1
            if not bare[k].strip():
                continue                             # a blank or comment line: passed over, the list still open
            more, open_ = on_line(k, 0)
            text = text.rstrip().rstrip("\\") + " " + more
        found.setdefault(i, []).append((text.rstrip().rstrip("\\"), goes_on()))
    return found


def _unknown_groups(lists: list[tuple[str, bool]]) -> tuple[list[str], bool]:
    """The members of the TLS group lists that start on one line and that no rule names, and whether one of those
    lists goes on past the lines this tool follows. A member is named when a rule matches the whole of it:
    `X25519MLKEM768junk` and `curveSM2MLKEM768` hold a known name and are not one. `DEFAULT` and `auto` stand for
    the library's own list, which this tool does not know, so they are members it does not name. `?` and `*` before
    a name are OpenSSL's list syntax; a name after `-` is removed from the list, not added."""
    out: dict[str, None] = {}
    cut = False
    for text, more in lists:
        cut = cut or more
        for item in _GROUP_SEPARATORS.split(text):
            name = item.strip("\"'?*")
            if not name or name.startswith("-") or name in out:
                continue
            if not any(rx.fullmatch(name) for rx, _p, _c, _q in RULES):
                out[name] = None
    return list(out), cut


def _line_hits(text: str, rel: str, lang: str) -> list[dict]:
    out = []
    lines = text.split("\n")
    group_lists = _group_lists(lines) if lang == "config" else {}
    for n, line in enumerate(lines, 1):
        # every line is read, whatever its length (a minified script is one line); the detail quotes the token only
        seen = set()
        plain = _HYBRID_NAMES.sub(" ", line)

        def row(prim, cat, q, det):
            seen.add(prim)
            sz = _rsa_size(line, lines[n] if n < len(lines) else "") if prim == "RSA" else None
            if sz:
                det += f" key_size={sz}"
            out.append({"file": rel, "line": n, "primitive": prim, "category": cat, "quantum": q, "detail": det})

        for rx, prim, cat, q in RULES:
            m = rx.search(plain if q in ("VULNERABLE", "BROKEN") else line)
            if m and prim not in seen:
                row(prim, cat, q, f'{lang}: token "{m.group(0)[:60]}"')
        parts = _NAME_PARTS.sub(" ", _DIRECTIVE_NAMES.sub(" ", plain))
        for rx, prim, cat, q in PART_RULES:
            m = rx.search(parts) if prim not in seen else None
            if m:
                row(prim, cat, q, f'{lang}: name part "{m.group(0)}"')
        unknown, cut = _unknown_groups(group_lists.get(n - 1, []))
        if unknown or cut:                           # one row a line, whatever the number of such members
            shown = ", ".join(f'"{name[:40]}"' for name in unknown[:5]) + (", ..." if len(unknown) > 5 else "")
            det = f"{lang}: {len(unknown)} group list member(s) this tool does not name ({shown})" if unknown else \
                f"{lang}: a group list"
            if cut:
                det += f"; the list goes on over more lines than this tool follows ({_GROUP_LINES}), the rest not read"
            out.append({"file": rel, "line": n, "primitive": "group not named by this tool", "category": "kem",
                        "quantum": "REVIEW", "detail": det})
    return out


# `dev_dependencies` and `build_dependencies` are the spellings Cargo took before the 2024 edition
_CARGO_SECTIONS = ("dependencies", "dev-dependencies", "build-dependencies", "dev_dependencies",
                   "build_dependencies")
# a word of a Cargo.toml line: what stands between white space, quotes, `=`, `.` and brackets
_CARGO_WORD = re.compile(r"[^\s\"'=.\[\]]+")


def _cargo_tables(doc: dict) -> list[dict]:
    """Every dependency table of a parsed Cargo.toml: the three sections at the top level, under `[workspace]` and
    under each `[target.<cfg>]`."""
    owners = [doc]
    for key in ("workspace", "target"):
        v = doc.get(key)
        if isinstance(v, dict):
            owners += [v] if key == "workspace" else [t for t in v.values() if isinstance(t, dict)]
    return [o[s] for o in owners for s in _CARGO_SECTIONS if isinstance(o.get(s), dict)]


def _cargo(text: str, rel: str) -> list[dict]:
    """Dependencies read from the parsed file, in every form Cargo accepts: `rsa = "0.9"`, a `[dependencies.rsa]`
    table, a dotted key (`p256.workspace = true`), and a renamed dependency (`x = { package = "rsa" }`), which is
    read by its package name. A Cargo.toml that does not parse raises, so the scan lists it as not parsed.

    A row carries `dependency`, the package it names, and is graded from its primitive alone: a dependency is a
    library, not a key, so no number on its line and no name it was given states a key size. Its line is a pointer
    for the reader: the first line not yet cited where the name stands as a key (`rsa = ...`, `[dependencies.rsa]`,
    `dependencies.rsa = ...`), which in a file that uses the name as a key elsewhere may be that other line, and
    line 1 when no such line is found. The lines are indexed once by the words on them, so the time grows with the
    size of the file; the search has a budget of characters checked in proportion to the file (a check costs the
    length of its line), and in a manifest built to exhaust it the remaining rows cite line 1. No row is dropped
    either way."""
    doc = load_toml(text)
    lines = text.split("\n")
    by_word: dict[str, list[int]] = {}
    for i, l in enumerate(lines, 1):
        for word in set(_CARGO_WORD.findall(l)):
            by_word.setdefault(word, []).append(i)
    budget = [20 * len(text) + 10_000]
    found: dict[str, object] = {}

    def declared_at(name: str):
        """The lines where `name` stands as a key, in order, each given once."""
        words = _CARGO_WORD.findall(name)
        # TOML allows white space around the dots and inside the brackets (`[ dependencies . rsa ]`)
        key = re.compile(r"\s*(?:\[[^\]]*\.|(?:dev-|build-)?dependencies\s{0,8}\.)?\s{0,8}[\"']?" + re.escape(name)
                         + r"[\"']?\s*[=.\]]")
        for i in (by_word.get(words[0], []) if words else range(1, len(lines) + 1)):
            if budget[0] <= 0:
                return
            budget[0] -= len(lines[i - 1]) + 1
            if key.match(lines[i - 1]):
                yield i

    out = []
    for table in _cargo_tables(doc):
        for name, spec in table.items():
            pkg = spec.get("package") if isinstance(spec, dict) and isinstance(spec.get("package"), str) else name
            for dep, (prim, cat, q) in DEP_RULES.items():
                if pkg != dep and not (dep == "pqcrypto" and pkg.startswith("pqcrypto")):
                    continue
                if name not in found:
                    found[name] = declared_at(name)
                ln = next(found[name], 1)
                out.append({"file": rel, "line": ln, "primitive": prim, "category": cat, "quantum": q,
                            "detail": f"Cargo dependency {name}" + (f" (package {pkg})" if pkg != name else ""),
                            "dependency": pkg})
    return out


def _package_json(text: str, rel: str) -> list[dict]:
    d = load_json(text)          # a package.json that does not parse raises, so the scan lists it as not parsed
    if not isinstance(d, dict):
        raise ValueError("package.json does not hold a JSON object")
    out, lines = [], text.split("\n")
    for sect in ("dependencies", "devDependencies", "peerDependencies", "optionalDependencies"):
        deps = d.get(sect) or {}
        if not isinstance(deps, dict):
            raise ValueError(f"package.json field {sect} is not an object")
        for name in deps:
            if name in DEP_RULES:
                prim, cat, q = DEP_RULES[name]
                key = re.compile(r"\s*" + re.escape(json.dumps(name)) + r"\s*:")
                ln = next((i for i, l in enumerate(lines, 1) if key.match(l)), None) or next(
                    (i for i, l in enumerate(lines, 1) if f'"{name}"' in l), 1)
                out.append({"file": rel, "line": ln, "primitive": prim, "category": cat, "quantum": q,
                            "detail": f"npm {sect} {name}", "dependency": name})
    return out


# ---------- minimal DER reader for certificates and public keys (no private keys) ----------
OIDS = {"1.2.840.113549.1.1.1": "RSA", "1.2.840.10045.2.1": "EC", "1.3.101.112": "Ed25519", "1.3.101.113": "Ed448",
        "1.3.101.110": "X25519", "1.3.101.111": "X448", "1.2.840.10040.4.1": "DSA",
        "1.2.840.10045.3.1.7": "P-256", "1.3.132.0.34": "P-384", "1.3.132.0.35": "P-521", "1.3.132.0.10": "secp256k1",
        "1.3.132.0.33": "P-224", "1.2.840.10045.3.1.1": "P-192",
        "1.3.36.3.3.2.8.1.1.7": "brainpoolP256r1", "1.3.36.3.3.2.8.1.1.11": "brainpoolP384r1",
        "1.3.36.3.3.2.8.1.1.13": "brainpoolP512r1",
        "2.16.840.1.101.3.4.3.17": "ML-DSA-44", "2.16.840.1.101.3.4.3.18": "ML-DSA-65", "2.16.840.1.101.3.4.3.19": "ML-DSA-87",
        "2.16.840.1.101.3.4.4.1": "ML-KEM-512", "2.16.840.1.101.3.4.4.2": "ML-KEM-768", "2.16.840.1.101.3.4.4.3": "ML-KEM-1024",
        "1.2.840.113549.1.1.11": "sha256WithRSA", "1.2.840.113549.1.1.12": "sha384WithRSA",
        "1.2.840.113549.1.1.13": "sha512WithRSA", "1.2.840.113549.1.1.5": "sha1WithRSA", "1.2.840.113549.1.1.4": "md5WithRSA",
        "1.2.840.113549.1.1.10": "RSASSA-PSS", "1.2.840.113549.1.1.7": "RSAES-OAEP",
        "1.2.840.10045.4.3.2": "ecdsa-with-SHA256",
        "1.2.840.10045.4.3.3": "ecdsa-with-SHA384", "1.2.840.10045.4.3.4": "ecdsa-with-SHA512",
        "1.2.840.10045.4.1": "ecdsa-with-SHA1", "1.2.840.10045.4.3.1": "ecdsa-with-SHA224",
        "1.2.840.113549.1.1.2": "md2WithRSA", "1.2.840.113549.1.1.3": "md4WithRSA",
        "1.2.840.113549.1.1.14": "sha224WithRSA", "1.2.840.10040.4.3": "dsa-with-sha1",
        "2.16.840.1.101.3.4.3.1": "dsa-with-sha224", "2.16.840.1.101.3.4.3.2": "dsa-with-sha256"}
# FIPS 205's twelve parameter sets, in the order of their object identifiers (NIST's Computer Security Objects
# Register: id-slh-dsa-sha2-128s is 2.16.840.1.101.3.4.3.20, ..., id-slh-dsa-shake-256f is .31)
for _i, _name in enumerate(f"{h}-{n}{v}" for h in ("SHA2", "SHAKE") for n in (128, 192, 256) for v in "sf"):
    OIDS[f"2.16.840.1.101.3.4.3.{20 + _i}"] = f"SLH-DSA-{_name}"
# The signature algorithms a certificate may name; one whose name holds SHA-1, MD5, MD4 or MD2 is BROKEN, and one
# not named here is reported by its identifier, as REVIEW.
_SIGNATURE_NAMES = {v for k, v in OIDS.items() if k.startswith(("1.2.840.113549.1.1.", "1.2.840.10045.4.",
                                                                 "1.2.840.10040.4.3", "2.16.840.1.101.3.4.3."))
                    and v not in ("RSA", "RSAES-OAEP")} | {"Ed25519", "Ed448"}


def _signature_status(name: str) -> str:
    low = name.lower()
    if any(h in low for h in ("sha1", "md5", "md4", "md2")):
        return "BROKEN"
    if name.startswith(("ML-DSA", "SLH-DSA")):
        return "SAFE"
    return "VULNERABLE" if name in _SIGNATURE_NAMES else "REVIEW"


def _tlv(b: bytes, i: int, strict: bool = True):
    """(tag, value, end) of the element at `b[i]`. A length is read in DER only (the short form up to 127, the long
    form with no leading zero byte beyond that): another encoding of the same length is one a DER reader refuses,
    and what is read here is what is compared with DER elsewhere. `strict=False` takes the other encodings too."""
    tag = b[i]; i += 1
    ln = b[i]; i += 1
    if ln & 0x80:
        k = ln & 0x7F
        if k == 0 or k > 4:
            raise ValueError("bad length")
        ln = int.from_bytes(b[i:i + k], "big")
        if strict and (ln < 0x80 or b[i:i + 1] == b"\x00"):
            raise ValueError("a length that is not in DER")
        i += k
    if i + ln > len(b):
        raise ValueError("truncated")
    return tag, b[i:i + ln], i + ln


def _children(b: bytes):
    i, out = 0, []
    while i < len(b):
        t, v, i = _tlv(b, i)
        out.append((t, v))
    return out


def _oid(v: bytes) -> str:
    if len(v) > 64:                       # no real OID comes near this; a longer one is input, not an identifier
        raise ValueError("object identifier too long")
    if not v or v[-1] & 0x80:
        raise ValueError("an object identifier that does not end")
    first = v[0]
    parts, acc, start = [str(first // 40), str(first % 40)], 0, True
    for x in v[1:]:
        if start and x == 0x80:           # a number written with a leading zero: not DER, and not what the sweep finds
            raise ValueError("an object identifier that is not in DER")
        acc = (acc << 7) | (x & 0x7F)
        start = not x & 0x80
        if start:
            parts.append(str(acc)); acc = 0
    return ".".join(parts)


def _oid_der(dotted: str) -> bytes:
    """The DER encoding of an object identifier, tag and length included."""
    first, second, *rest = (int(x) for x in dotted.split("."))
    body = bytes([first * 40 + second])
    for n in rest:
        chunk = [n & 0x7F]
        while n > 0x7F:
            n >>= 7
            chunk.append(0x80 | (n & 0x7F))
        body += bytes(reversed(chunk))
    return bytes([0x06, len(body)]) + body


# The key algorithms this tool names, by object identifier (Diffie-Hellman's two among them), and those identifiers
# as they stand in DER. A certificate, a request and a key name their own key, and for some algorithms their
# signature, by one of them in the places this tool reads. One of them anywhere else, in bytes this tool does not
# read (an extension, a name, an attribute, a MAC value, a string), is a key that was not read: it is named, never
# passed over. The search is one pass over the bytes.
_KEY_OIDS = {o for o, name in OIDS.items()
             if name in ("RSA", "RSASSA-PSS", "RSAES-OAEP", "EC", "Ed25519", "Ed448", "X25519", "X448", "DSA")
             or name.startswith(("ML-", "SLH-"))} | {"1.2.840.113549.1.3.1", "1.2.840.10046.2.1"}
_KEY_OID_DER = re.compile(b"|".join(re.escape(_oid_der(o)) for o in sorted(_KEY_OIDS)))
_PART_NOT_READ = "part not read"
_EXTENSIONS_NOT_READ = "extensions not read"


def _key_named_beyond(element: bytes, read: list[str]) -> bool:
    """Whether `element` names a key algorithm in more places than the ones read from it (`read`: the object
    identifiers this tool took from its key and signature fields)."""
    return len(_KEY_OID_DER.findall(element)) > sum(oid in _KEY_OIDS for oid in read)


def _algorithm(alg: bytes) -> list:
    """The elements of an AlgorithmIdentifier body: an object identifier and at most one element of parameters."""
    parts = _children(alg)
    if not 1 <= len(parts) <= 2 or parts[0][0] != 0x06:
        raise ValueError("not an AlgorithmIdentifier")
    name = OIDS.get(_oid(parts[0][1]), "")
    if len(parts) > 1 and name.startswith(_NO_PARAMETERS):
        raise ValueError("parameters where the algorithm's identifier takes none")
    if len(parts) > 1 and name in ("RSASSA-PSS", "RSAES-OAEP") and parts[1] != (0x05, b"") and not (
            parts[1][0] == 0x30 and _plain_values(parts[1][1])):
        # RFC 4055: hash and mask identifiers, a salt length, a trailer field, a label; nothing that holds a key
        raise ValueError(f"{name} parameters that are not identifiers, counts and a label")
    return parts


# The algorithms whose identifier takes no parameters (FIPS 203, 204 and 205 keys and signatures: RFC 9935, RFC
# 9881, RFC 9909; the Edwards and Montgomery curves: RFC 8410), and the size in bytes of each one's public key
_NO_PARAMETERS = ("ML-KEM-", "ML-DSA-", "SLH-DSA-", "Ed25519", "Ed448", "X25519", "X448")
_KEY_BYTES = {"ML-KEM-512": 800, "ML-KEM-768": 1184, "ML-KEM-1024": 1568, "ML-DSA-44": 1312, "ML-DSA-65": 1952,
              "ML-DSA-87": 2592, "Ed25519": 32, "X25519": 32, "Ed448": 57, "X448": 56}
# an SLH-DSA public key is two values of its security parameter's length: 32, 48 or 64 bytes
_KEY_BYTES.update({name: int(name[-4:-1]) // 4 for name in OIDS.values() if name.startswith("SLH-DSA-")})


_CURVE_OIDS = {o for o, name in OIDS.items() if name.startswith(("P-", "secp", "brainpool"))}


def _positive(value: bytes) -> int:
    """The number a DER INTEGER (or an SSH mpint) holds when it is positive and written in the fewest bytes: not
    empty, not zero, the top bit clear (a number with it set is negative), and no leading zero byte it does not
    need. Anything else raises: a negative modulus has no size."""
    if not value or value[0] & 0x80 or (value[0] == 0 and (len(value) == 1 or not value[1] & 0x80)):
        raise ValueError("not a positive integer written in the fewest bytes")
    return int.from_bytes(value, "big")


def _rsa_bits(key: bytes) -> int:
    """The modulus bit length of a PKCS #1 RSAPublicKey: SEQUENCE { modulus, publicExponent }, two positive
    integers and nothing before, between or after them."""
    tag, body, end = _tlv(key, 0)
    parts = _children(body)
    if tag != 0x30 or end != len(key) or [t for t, _v in parts] != [0x02, 0x02]:
        raise ValueError("not an RSAPublicKey")
    _positive(parts[1][1])
    return _positive(parts[0][1]).bit_length()


def _point_fits(curve: str, key: bytes) -> bool:
    """Whether the key of an EC SubjectPublicKeyInfo (the BIT STRING's bytes) is a point of the curve its
    parameter names (RFC 5480 2.2, SEC 1 2.3.3): no unused bits, then an uncompressed point (0x04, x, y) or a
    compressed one (0x02 or 0x03, x) of the curve's field size."""
    size = (int(re.search(r"[0-9]{3}", curve).group()) + 7) // 8
    point = key[1:]
    return key[:1] == b"\x00" and ((len(point) == 2 * size + 1 and point[:1] == b"\x04")
                                   or (len(point) == size + 1 and point[:1] in (b"\x02", b"\x03")))


def _spki(spki: bytes) -> tuple[str, str, str]:
    """(algorithm, detail, object identifier) from a SubjectPublicKeyInfo body: an algorithm and a key, and nothing
    beside them."""
    algseq, bitstr = _children(spki)
    if algseq[0] != 0x30 or bitstr[0] != 0x03:
        raise ValueError("not a SubjectPublicKeyInfo")
    alg = _algorithm(algseq[1])
    oid = _oid(alg[0][1])
    name = OIDS.get(oid, oid)
    if name in ("RSA", "RSASSA-PSS", "RSAES-OAEP"):          # an RSA key, whichever RSA identifier it carries
        if bitstr[1][:1] != b"\x00":
            raise ValueError("an RSA key that is not a whole number of bytes")
        if name == "RSA" and alg[1:] not in ([], [(0x05, b"")]):
            raise ValueError("rsaEncryption with parameters that are not NULL")      # RFC 3279 2.3.1
        bits = f"RSA-{_rsa_bits(bitstr[1][1:])}"
        return "RSA", bits if name == "RSA" else f"{bits}, {name}", oid
    if name == "EC" and len(alg) > 1 and alg[1][0] == 0x06:
        # the parameter of an EC key is its curve: an identifier that names something else there (a post-quantum
        # algorithm's) is given as the identifier it is, like any curve this tool does not name
        curve = _oid(alg[1][1])
        if curve in _CURVE_OIDS and not _point_fits(OIDS[curve], bitstr[1]):
            raise ValueError("an EC key that is not a point of the curve it names")
        return "EC", OIDS[curve] if curve in _CURVE_OIDS else curve, oid
    if name in _KEY_BYTES and (bitstr[1][:1] != b"\x00" or len(bitstr[1]) != _KEY_BYTES[name] + 1):
        # a key of a fixed size: bytes of another length under its identifier are not that key
        raise ValueError(f"a key that is not the size of {name}'s")
    return name, name, oid


_BASIC_CONSTRAINTS = "2.5.29.19"


def _is_ca(tbs: list) -> bool | None:
    """basicConstraints' cA flag of a certificate (RFC 5280 4.2.1.9): True, False (absent, or cA FALSE), or None when
    the extensions cannot be read. A certificate that holds the extension more than once is a CA when any of them
    says so. The extensions are read in the shape RFC 5280 gives them and no other: `[3]` holds one SEQUENCE, each
    Extension is an identifier, at most one BOOLEAN and one OCTET STRING, and basicConstraints is one SEQUENCE of
    at most a BOOLEAN and an INTEGER. Anything else (a second list, a second value) is extensions not read."""
    try:
        ca = False
        for tag, value in tbs[6:]:
            if tag != 0xA3:                  # [3] extensions; [1] and [2] are unique identifiers
                continue
            lists = _children(value)
            if [t for t, _v in lists] != [0x30]:
                raise ValueError("extensions that are not one list")
            for t, ext in _children(lists[0][1]):
                parts = _children(ext)
                if t != 0x30 or [pt for pt, _v in parts] not in ([0x06, 0x04], [0x06, 0x01, 0x04]) or (
                        len(parts) == 3 and len(parts[1][1]) != 1):
                    raise ValueError("an extension with an element beside the ones it holds")
                if _oid(parts[0][1]) != _BASIC_CONSTRAINTS:
                    continue
                value_parts = _children(parts[-1][1])
                if [vt for vt, _v in value_parts] != [0x30]:
                    raise ValueError("basicConstraints that is not one SEQUENCE")
                seq = _children(value_parts[0][1])
                if [st for st, _v in seq] not in ([], [0x01], [0x02], [0x01, 0x02]) or (
                        seq and seq[0][0] == 0x01 and len(seq[0][1]) != 1):
                    raise ValueError("basicConstraints with an element beside the ones it holds")
                ca = ca or (bool(seq) and seq[0][0] == 0x01 and seq[0][1] != b"\x00")
        return ca
    except (ValueError, IndexError):
        return None


def _sigalg(alg_seq: bytes) -> tuple[str, str]:
    """(name, object identifier) of a signature AlgorithmIdentifier body. Its parameters are NULL or absent (RFC
    3279, RFC 5758, RFC 8410, RFC 9881), RSASSA-PSS's apart, which `_algorithm` holds to what RFC 4055 gives them."""
    parts = _algorithm(alg_seq)
    oid = _oid(parts[0][1])
    name = OIDS.get(oid, oid)
    if name != "RSASSA-PSS" and parts[1:] not in ([], [(0x05, b"")]):
        raise ValueError("a signature algorithm with parameters that are not NULL")
    return name, oid


# TBSCertificate after the key (RFC 5280 4.1): issuerUniqueID [1], subjectUniqueID [2], extensions [3], each at most
# once and in this order
_AFTER_THE_KEY = {0x81: 1, 0xA1: 1, 0x82: 2, 0xA2: 2, 0xA3: 3}


# a UTCTime or GeneralizedTime as it is written: digits, at most a fraction, and Z or an offset
_TIME = re.compile(rb"[0-9]{10,14}(?:[.,][0-9]{1,9})?(?:Z|[+-][0-9]{4})?")


def _cert_or_key(der: bytes, label: str = "") -> list[tuple[str, str, bool | None]]:
    """(what, description, cA) for a certificate, a certificate request, a SubjectPublicKeyInfo or a PKCS #1 RSA
    public key; cA is set on a certificate's key row only. The first element of `der` is read: the caller passes
    one element at a time, or a `TRUSTED CERTIFICATE` with the auxiliary trust data OpenSSL writes after it. A last
    `_PART_NOT_READ` entry says the element names a key algorithm outside the key and signature fields read here
    (an alternative key in an extension, a key in a name or in parameters): that part was not read."""
    _tag, body, end = _tlv(der, 0)
    if label == "RSA PUBLIC KEY":
        return [("public key", f"RSA (RSA-{_rsa_bits(der[:end])})", None)]
    top = _children(body)
    request = label in ("CERTIFICATE REQUEST", "NEW CERTIFICATE REQUEST")
    if label == "DER" and len(top) == 3 and top[0][0] == 0x30:
        # a DER file says what it holds by its shape: a request's first part is a version, a name, a key and at
        # most its attributes, where a certificate's has six elements or more
        first = _children(top[0][1])
        request = len(first) in (3, 4) and [t for t, _v in first[:3]] == [0x02, 0x30, 0x30]
    if request:
        info = _children(top[0][1])                  # version, subject, SubjectPublicKeyInfo, [0] attributes
        if len(top) != 3 or len(info) > 4 or (len(info) == 4 and info[3][0] != 0xA0) or (
                info[0][0] != 0x02 or len(info[0][1]) != 1):
            raise ValueError("a certificate request with an element beside the ones it holds")
        (alg, det, key_oid), (sig, sig_oid) = _spki(info[2][1]), _sigalg(top[1][1])
        rows = [("certificate request key", f"{alg} ({det})", None), ("certificate request signature", sig, None)]
        read = [key_oid, sig_oid]
    elif len(top) == 2 and top[0][0] == 0x30 and top[1][0] == 0x03:
        alg, det, key_oid = _spki(body)                             # bare SubjectPublicKeyInfo
        rows, read = [("public key", f"{alg} ({det})", None)], [key_oid]
    elif len(top) != 3:
        raise ValueError("not a certificate or public key")
    else:
        tbs = _children(top[0][1])
        if tbs and tbs[0][0] == 0xA0:            # explicit version: an INTEGER of one byte, 0, 1 or 2
            if tbs[0][1] not in (b"\x02\x01\x00", b"\x02\x01\x01", b"\x02\x01\x02"):
                raise ValueError("a certificate version that is not 1, 2 or 3")
            tbs = tbs[1:]
        times = _children(tbs[3][1]) if tbs[3][0] == 0x30 else []
        if len(times) != 2 or not all(t in (0x17, 0x18) and _TIME.fullmatch(v) for t, v in times):
            # RFC 5280 4.1.2.5: notBefore and notAfter, each a UTCTime or a GeneralizedTime
            raise ValueError("a certificate validity that is not two times")
        # after the key: the two unique identifiers and the extensions, once each and in order, and nothing else
        order = [_AFTER_THE_KEY.get(tag, 0) for tag, _v in tbs[6:]]
        if 0 in order or order != sorted(set(order)):
            raise ValueError("a certificate with an element beside the ones it holds")
        if tbs[1] != top[1]:
            # RFC 5280 4.1.1.2: the algorithm the certificate is signed with is written twice and both are the same
            raise ValueError("a certificate that names two signature algorithms")
        (alg, det, key_oid), (sig, sig_oid) = _spki(tbs[5][1]), _sigalg(top[1][1])
        rows = [("certificate key", f"{alg} ({det})", _is_ca(tbs)), ("certificate signature", sig, None)]
        read = [key_oid, sig_oid, _sigalg(tbs[1][1])[1]]            # the signature algorithm is named twice
        if rows[0][2] is None:
            rows.append((_EXTENSIONS_NOT_READ, "", None))
    if _key_named_beyond(der[:end], read):
        rows.append((_PART_NOT_READ, "", None))
    return rows


_SWEEP_DEPTH = 8
# OCTET STRING and the character strings (UTF8String, PrintableString, T61String, IA5String, VisibleString,
# GeneralString, UniversalString, BMPString): a value of bytes that can hold an element
_HOLDS_BYTES = (0x04, 0x0C, 0x13, 0x14, 0x16, 0x1A, 0x1B, 0x1C, 0x1E)


def _key_inside(data: bytes, depth: int = 0) -> bool:
    """Whether an element of `data`, at any depth followed, parses as a certificate, a SubjectPublicKeyInfo or a
    PKCS #1 RSA public key. For the places where a format holds values this tool does not read (a keystore bag's
    attributes, the MAC of a PKCS #12 file, OpenSSL's trust data, a keystore alias): a certificate or key standing
    there is not one the format holds, so the caller names it and does not pass it over. Structures, octet strings
    and character strings (an alias, a friendly name) are followed `_SWEEP_DEPTH` deep, and anything nested deeper
    counts as found, since it was not looked into; so does a SEQUENCE whose length is not written in DER, which
    this tool does not read."""
    if depth > _SWEEP_DEPTH:
        return True
    i = 0
    while i < len(data):
        try:
            tag, value, end = _tlv(data, i, strict=False)
        except (ValueError, IndexError):
            return False                      # not a run of elements: bytes, not a structure
        if tag == 0x30:
            try:
                _tlv(data, i)
            except ValueError:
                return True
            for label in ("", "RSA PUBLIC KEY"):
                try:
                    if _cert_or_key(data[i:end], label):
                        return True
                except (ValueError, IndexError):
                    pass
        if (tag & 0x20 or tag in _HOLDS_BYTES) and _key_inside(value, depth + 1):
            return True
        i = end
    return False


def _holds_a_key(data: bytes) -> bool:
    """Whether bytes this tool does not read hold a key: the object identifier of a key algorithm it names, in any
    element or string, or an element that parses as a certificate or a public key."""
    return bool(_KEY_OID_DER.search(data)) or _key_inside(data)


# The places a format keeps values this tool does not read hold labels and identifiers: a friendly name, an alias,
# a key identifier, a salt, a digest, a count. A label is text of at most `_LABEL_CHARS` characters with no control
# character; an identifier, a salt or a digest is at most `_ID_BYTES` bytes (SHA-512's size); a count is at most
# eight bytes. A value of another kind or a longer one is not one of these, and the caller names the file as not
# parsed. The rule says what such a value may be and not what may hide in one: no encoding of a certificate or
# of an RSA public key of 512 bits or more is 64 bytes or shorter, and none is text free of control characters.
_LABEL_CHARS, _ID_BYTES = 256, 64
_NOT_A_LABEL = re.compile("[\x00-\x1f\x7f-\x9f]")
_LABEL_TAGS = {0x0C: "utf-8", 0x13: "ascii", 0x16: "ascii", 0x1E: "utf-16-be"}


def _is_label(raw: bytes, encoding: str, errors: str = "strict") -> bool:
    try:
        text = raw.decode(encoding, errors)
    except UnicodeDecodeError:
        return False
    return len(text) <= _LABEL_CHARS and not _NOT_A_LABEL.search(text)


def _plain_values(data: bytes, depth: int = 0) -> bool:
    """Whether every element of `data`, through its SEQUENCEs, SETs and constructed context tags, is a value of the
    kinds above: a well-formed object identifier, a label, an OCTET STRING no longer than an identifier, a short
    INTEGER, a BOOLEAN of one byte or an empty NULL. Lengths are read in DER only."""
    if depth > _SWEEP_DEPTH:
        return False
    try:
        parts = _children(data)
    except (ValueError, IndexError):
        return False
    for tag, value in parts:
        if tag & 0x20:
            # a SEQUENCE, a SET or a context-tagged group; a string written in parts is not DER
            if (tag not in (0x30, 0x31) and tag & 0xC0 != 0x80) or not _plain_values(value, depth + 1):
                return False
        elif tag in _LABEL_TAGS:
            if not _is_label(value, _LABEL_TAGS[tag]):
                return False
        elif tag == 0x04:
            if len(value) > _ID_BYTES:
                return False
        elif tag == 0x02:
            if len(value) > 8:
                return False
        elif tag == 0x06:
            try:
                _oid(value)                      # well formed, and no longer than an identifier is
            except ValueError:
                return False
        elif not ((tag == 0x05 and not value) or (tag == 0x01 and len(value) == 1)):
            return False
    return True


_TRUST_FIELDS = (0x30, 0xA0, 0x0C, 0x04, 0xA1)      # X509_CERT_AUX: trust, reject [0], alias, keyid, other [1]


def _trust_data(rest: bytes) -> bool:
    """Whether the bytes after the certificate of a `TRUSTED CERTIFICATE` block are what OpenSSL writes there: no
    bytes, or one element (its X509_CERT_AUX: trusted and rejected uses, an alias, a key identifier, other
    algorithms, each at most once and in that order) that holds no certificate and no key."""
    if not rest.strip():
        return True
    try:
        tag, value, end = _tlv(rest, 0)
        order = [_TRUST_FIELDS.index(t) for t, _v in _children(value)]
    except (ValueError, IndexError):
        return False
    return (tag == 0x30 and not rest[end:].strip() and order == sorted(set(order))
            and not _holds_a_key(rest[:end]) and _plain_values(value))


# PEM (RFC 7468). A label is up to 80 characters: printable ones other than `-`, with single spaces or hyphens
# between them (`X9.42 DH PARAMETERS`; a decoder such as Go's `encoding/pem` takes a label in any case, `Public Key`).
_PEM_BEGIN = b"-----BEGIN "
_PEM_LABEL = re.compile(rb"-----BEGIN ([!-,.-~](?:[- ]?[!-,.-~]){0,79})-----")
_PEM_PARSED = {"CERTIFICATE", "TRUSTED CERTIFICATE", "X509 CERTIFICATE", "PUBLIC KEY", "RSA PUBLIC KEY",
               "CERTIFICATE REQUEST", "NEW CERTIFICATE REQUEST"}
_PEM_NO_LABEL = "(label not read)"            # a BEGIN line whose label is longer, empty or not printable


def _pem_blocks(data: bytes) -> list[tuple[str, bytes | None, int, int]]:
    """(label, body, offset of the BEGIN line, offset after the block) for every BEGIN line, in order. The END line
    must carry the same label and come before the next BEGIN line; a BEGIN line without one has body None, and so
    has one whose label is not read (its label is `_PEM_NO_LABEL`). One pass over the data: each search stops at
    the next BEGIN line, so no part of the file is searched twice."""
    out, i = [], 0
    while True:
        s = data.find(_PEM_BEGIN, i)
        if s < 0:
            return out
        m = _PEM_LABEL.match(data, s)
        if not m or len(m.group(1)) > 80:
            i = s + len(_PEM_BEGIN)
            out.append((_PEM_NO_LABEL, None, s, i))
            continue
        label = m.group(1)
        nxt = data.find(_PEM_BEGIN, m.end())
        end_line = b"-----END " + label + b"-----"
        e = data.find(end_line, m.end(), len(data) if nxt < 0 else nxt)
        if e < 0:
            out.append((label.decode("ascii"), None, s, m.end()))
            i = m.end()
        else:
            out.append((label.decode("ascii"), data[m.end():e], s, e + len(end_line)))
            i = e + len(end_line)
_MAP = {"RSA": ("RSA", "signature/kem", "VULNERABLE"), "EC": ("ECDSA/EC", "signature/kem", "VULNERABLE"),
        "Ed25519": ("Ed25519", "signature", "VULNERABLE"), "Ed448": ("Ed448", "signature", "VULNERABLE"),
        "X25519": ("X25519", "kem", "VULNERABLE"), "X448": ("X448", "kem", "VULNERABLE"),
        "DSA": ("DSA", "signature", "VULNERABLE")}


# OpenSSH public keys: line by line in `*.pub`, `authorized_keys` and `known_hosts` (RFC 4253 6.6, RFC 5656, RFC 8709,
# OpenSSH's PROTOCOL.u2f and PROTOCOL.certkeys). (primitive, category, quantum, key description)
SSH_KEY_FILES = re.compile(r"^(authorized_keys2?|administrators_authorized_keys|known_hosts2?|ssh_known_hosts2?)$")
_SSH_KEY_TYPES = {
    "ssh-ed25519": ("Ed25519", "signature", "VULNERABLE", "Ed25519"),
    "ssh-ed448": ("Ed448", "signature", "VULNERABLE", "Ed448"),
    "sk-ssh-ed25519@openssh.com": ("Ed25519", "signature", "VULNERABLE", "Ed25519, security key"),
    "ecdsa-sha2-nistp256": ("ECDSA/EC", "signature", "VULNERABLE", "P-256"),
    "ecdsa-sha2-nistp384": ("ECDSA/EC", "signature", "VULNERABLE", "P-384"),
    "ecdsa-sha2-nistp521": ("ECDSA/EC", "signature", "VULNERABLE", "P-521"),
    "sk-ecdsa-sha2-nistp256@openssh.com": ("ECDSA/EC", "signature", "VULNERABLE", "P-256, security key"),
    "ssh-rsa": ("RSA", "signature/kem", "VULNERABLE", None),
    "ssh-dss": ("DSA", "signature", "VULNERABLE", "DSA"),
}
_SSH_CERT = "-cert-v01@openssh.com"


def _ssh_strings(blob: bytes):
    """The length-prefixed fields of an SSH wire-format key blob, in order."""
    i = 0
    while i < len(blob):
        if i + 4 > len(blob):
            raise ValueError("truncated SSH key blob")
        n = int.from_bytes(blob[i:i + 4], "big")
        if i + 4 + n > len(blob):
            raise ValueError("truncated SSH key blob")
        yield blob[i + 4:i + 4 + n]
        i += 4 + n


def _ssh_blob(b64: str) -> bytes | None:
    """The bytes of a base64 SSH key blob, or None when the text is not base64 in whole groups of four. (Python 3.11's
    own decoder takes one `=` too many after a whole group, and later versions refuse it.)"""
    if len(b64) % 4:
        return None
    try:
        return base64.b64decode(b64, validate=True) or None
    except (ValueError, binascii.Error):
        return None


def _ssh_in_key_format(blob: bytes | None) -> bool:
    """Whether `blob` is in the key format without being read as a key: every byte of it in length-prefixed
    fields, or a first field that is a key type this tool reads."""
    if blob is None:
        return False
    try:
        first = next(_ssh_strings(blob))
    except (ValueError, StopIteration):
        return False
    try:
        list(_ssh_strings(blob))
        return True
    except ValueError:
        return _ssh_base(first.decode("ascii", "replace")) in _SSH_KEY_TYPES


def _ssh_base(tok: str) -> str:
    """The key type a certificate type certifies (`ssh-rsa-cert-v01@openssh.com` is `ssh-rsa`)."""
    if tok.endswith(_SSH_CERT):
        return tok[:-len(_SSH_CERT)] + ("@openssh.com" if tok.startswith("sk-") else "")
    return tok


# What a key blob holds after its type string (RFC 4253 6.6, RFC 5656 3.1, RFC 8709 4, OpenSSH's PROTOCOL.u2f): the
# number of fields, and the size of an Edwards key.
_SSH_FIELDS = {"ssh-rsa": 2, "ssh-dss": 4, "ssh-ed25519": 1, "ssh-ed448": 1, "sk-ssh-ed25519@openssh.com": 2,
               "ecdsa-sha2-nistp256": 2, "ecdsa-sha2-nistp384": 2, "ecdsa-sha2-nistp521": 2,
               "sk-ecdsa-sha2-nistp256@openssh.com": 3}
_SSH_EDWARDS = {"ssh-ed25519": 32, "ssh-ed448": 57, "sk-ssh-ed25519@openssh.com": 32}
_SSH_POINT = {"nistp256": 65, "nistp384": 97, "nistp521": 133}       # an uncompressed point: 0x04, x, y


def _ssh_is_key(base: str, fields: list[bytes]) -> bool:
    """Whether `fields` are a key of type `base`: an RSA key's exponent and modulus and a DSA key's four numbers
    positive and in the fewest bytes, an Edwards key of its size, an ECDSA key the curve name its type gives and an
    uncompressed point of that curve's size, a security key's application a label."""
    try:
        if base in ("ssh-rsa", "ssh-dss"):
            return all(_positive(f) for f in fields)
        if base.startswith("sk-"):
            if not _is_label(fields[-1], "utf-8"):
                return False
            fields = fields[:-1]
        if base in _SSH_EDWARDS:
            return len(fields[0]) == _SSH_EDWARDS[base]
        curve = base.removeprefix("sk-").removeprefix("ecdsa-sha2-").removesuffix("@openssh.com")
        return (fields[0] == curve.encode() and len(fields[1]) == _SSH_POINT.get(curve)
                and fields[1][:1] == b"\x04")
    except ValueError:
        return False


def _ssh_key(blob: bytes | None) -> tuple[str, list[bytes]] | None:
    """(type, the key's fields) when `blob` is exactly a key of the type its first field names: the fields that
    type gives, each what `_ssh_is_key` asks of it, and nothing after them. A certificate's blob (OpenSSH's
    PROTOCOL.certkeys) holds a nonce, the key, and then the certificate's own fields to its signature, which are
    walked and not read. None for any other blob: one of no type this tool reads, a damaged one, one with a field
    or bytes more than its type holds."""
    if blob is None:
        return None
    i = 0

    def string() -> bytes:
        nonlocal i
        if i + 4 > len(blob):
            raise ValueError("truncated SSH key blob")
        n = int.from_bytes(blob[i:i + 4], "big")
        if i + 4 + n > len(blob):
            raise ValueError("truncated SSH key blob")
        i += 4 + n
        return blob[i - n:i]

    try:
        tok = string().decode("ascii")
        base = _ssh_base(tok)
        if base not in _SSH_FIELDS:
            return None
        certificate = tok.endswith(_SSH_CERT)
        if certificate:
            string()                                     # the nonce
        fields = [string() for _ in range(_SSH_FIELDS[base])]
        if not _ssh_is_key(base, fields):
            return None
        if certificate:
            # serial and type; key id and principals; valid after and before; critical options, extensions and
            # reserved; the signature key and the signature
            for fixed, strings in ((12, 2), (16, 5)):
                if i + fixed > len(blob):
                    return None
                i += fixed
                for _ in range(strings):
                    string()
        return (tok, fields) if i == len(blob) else None
    except ValueError:                                   # a truncated field, a type that is not ASCII
        return None


def _ssh_rows(rel: str, n: int, tok: str, fields: list[bytes], form: str) -> list[dict]:
    """The rows of one OpenSSH key: the key, and for a certificate a row for what signs it, which is not read."""
    prim, cat, q, desc = _SSH_KEY_TYPES[_ssh_base(tok)]
    if desc is None:
        desc = f"RSA-{_positive(fields[1]).bit_length()}"
    key = f"{tok} ({desc})"
    out = [{"file": rel, "line": n, "primitive": prim, "category": cat, "quantum": q,
            "detail": f"{form}: {key}", "key": key}]
    if tok.endswith(_SSH_CERT):
        # the key that signed a certificate and the signature are fields of the blob this tool walks and does not
        # read: a row of their own, so a certificate is never graded by its certified key alone
        out.append({"file": rel, "line": n, "primitive": "OpenSSH certificate signature (not read)",
                    "category": "key", "quantum": "REVIEW",
                    "detail": f"{form}: the key that signed the certificate and its signature are not read",
                    "key": "signing key and signature not read"})
    return out


_QUOTE_OR_SPACE = re.compile(r'["\s]')
# what is part of neither a key type nor a base64 blob (a quote, a backslash, a bracket, a comma, `_`), and an `=`
# that is not at the end of its word: base64 padding stands at a blob's end, and `name=ssh-rsa` is two words
_NOT_OF_A_KEY = re.compile(r"[^\sA-Za-z0-9@.+/=-]|(?<!=)=+(?=[A-Za-z0-9@.+/-])")


def _without_quoted(line: str, options: bool = True) -> str:
    """`line` as its words are read: without the double-quoted values of its authorized_keys options (`command="..."`:
    a quote that follows `=` in the line's first word, a backslash escaping the character after it), and with every
    other character that is part of neither a key type nor a base64 blob (a quote, a backslash, a bracket, a comma,
    an `=` before the end of its word) read as white space, so a key written inside quotes or brackets or after a
    name and `=` anywhere else on the line is read as any key is. One pass; an option value that is never closed is
    read as the rest of the line."""
    n = len(line)
    i = n - len(line.lstrip())
    out = [line[:i]]
    while options and i < n:
        m = _QUOTE_OR_SPACE.search(line, i)
        j = m.start() if m else n
        out.append(line[i:j])
        i = j
        if j == n or line[j] != '"' or j == 0 or line[j - 1] != "=":
            break                                        # the first word ends here
        k = j + 1
        while k < n and line[k] != '"':
            k += 2 if line[k] == "\\" else 1
        if k >= n:
            break
        i = k + 1
    return _NOT_OF_A_KEY.sub(" ", "".join(out) + line[i:])


# What a key blob looks like where no key is read from it: the start every blob has, the length of its type's name
# (4 to 63) in four bytes and a small letter (`AAAAB3Nz` is 7 and `ss`), or, on a line of an OpenSSH key file, any
# long run of base64 (the shortest key is 68 characters)
_BLOB_START = re.compile(r"AAAA[B-P][GHWXmn23][A-Za-z0-9+/]{2}")
_BLOB_LIKE = re.compile(_BLOB_START.pattern + r"|[A-Za-z0-9+/]{40}")


def _blob_left(toks: list[str], read: set[int], like: re.Pattern = _BLOB_LIKE) -> bool:
    """Whether a word of a line that is not the blob of a key that was read (`read`: their places) looks like one."""
    return any(i not in read and like.search(tok) for i, tok in enumerate(toks))


# the body of a PEM block, its white space taken out: base64 in groups of four, padded at the end and nowhere else
# (one rule on every Python version, whatever its decoder passes over)
_BASE64 = re.compile(rb"(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?")
_SSH2_BEGIN, _SSH2_END = "---- BEGIN SSH2 PUBLIC KEY ----", "---- END SSH2 PUBLIC KEY ----"


def _ssh_line_rows(rel: str, n: int, line: str) -> list[dict] | None:
    """The keys on one OpenSSH line (`*.pub`, `authorized_keys`, `known_hosts`), read as `_without_quoted` gives
    its words: a key
    type and, after it, a blob that is exactly a key of that type (`_ssh_key`). A type with no blob after it, with
    a damaged blob, or with a blob of another type or curve, is not a key. Every key on the line is a row; beside
    a key that is read, a type before a blob in the key format that is not a key of that type is an `unparsed` row,
    and so is any other word that looks like a key's blob (`_blob_left`: one cut short, one a full stop or a sign
    touches, one of a type this tool does not read), so what follows a key is never passed over as its comment."""
    toks = _without_quoted(line).split()
    out: list[dict] = []
    unread: list[str] = []
    seen: set[int] = set()                               # the words that are the blob of a key with a row
    for i, tok in enumerate(toks):
        if tok.startswith("x509v3-"):
            # RFC 6187 keys carry an X.509 certificate chain, which is not read: a row of its own, never dropped
            key = f"{tok} (certificate not read)"
            out.append({"file": rel, "line": n, "primitive": f"X.509 SSH key ({tok})", "category": "key",
                        "quantum": "REVIEW", "detail": f"OpenSSH public key of type {tok}: the certificate is not read",
                        "key": key})
            seen.add(i + 1)
            continue
        if _ssh_base(tok) not in _SSH_KEY_TYPES or i + 1 >= len(toks):
            continue
        blob = _ssh_blob(toks[i + 1])
        read = _ssh_key(blob)
        if read and read[0] == tok:
            # every key on the line: OpenSSH takes what follows a key as its comment, and a key written there is
            # a key the file holds all the same
            out.extend(_ssh_rows(rel, n, tok, read[1], "OpenSSH public key"))
            seen.add(i + 1)
        elif _ssh_in_key_format(blob):
            unread.append(tok)
    if out and unread:
        out.append({"file": rel, "line": n, "primitive": "unparsed OpenSSH key lines", "category": "key",
                    "quantum": "REVIEW",
                    "detail": f"line {n} names the key type {unread[0]} before a key blob that is not a key of that "
                              "type, beside a key that is read; not read"})
    elif out and _blob_left(toks, seen):
        out.append({"file": rel, "line": n, "primitive": "unparsed OpenSSH key lines", "category": "key",
                    "quantum": "REVIEW",
                    "detail": f"line {n} holds base64 text that is not a key this tool reads, beside a key that is "
                              "read; not read"})
    return out or None


def _ssh2_rows(rel: str, n: int, b64: str) -> list[dict] | None:
    """The key in one RFC 4716 block, from the type string inside its blob."""
    read = _ssh_key(_ssh_blob(b64))
    return _ssh_rows(rel, n, read[0], read[1], "SSH2 public key (RFC 4716)") if read else None


def _openssh_keys(data: bytes, rel: str) -> list[dict]:
    """Every OpenSSH public key, one per line, and every RFC 4716 block: its type, and for RSA the modulus size read
    from the key blob. The text is decoded by its byte-order mark (UTF-8 otherwise). A file with text other than
    comments from which no key is read raises ValueError, so it is listed as not parsed and never read as clean.
    In a file where some lines give keys, every other line with text (an unknown key type, a damaged blob, an RFC
    4716 block with no END line) is named in one `unparsed OpenSSH key lines` row, which the scan lists in
    `files_not_parsed`; the lines after an unterminated RFC 4716 block are read on their own."""
    lines = _reads.decode_text(data).split("\n")
    # a control character no text holds (DER written into a line) makes its line one this tool does not read, in
    # a comment and inside a block too: such a line is named, whatever else is read from it
    odd = [n for n, line in enumerate(lines, 1) if _NOT_TEXT_CHARS.search(line)]
    # and in a UTF-16 or UTF-32 file a character beyond U+00FF, which is what bytes written into a line decode
    # to there (a key in DER decodes to no control character when none of its byte pairs is one)
    wide = [n for n, line in enumerate(lines, 1) if any(ch > "\xff" for ch in line)] if data.startswith(
        (codecs.BOM_UTF16_LE, codecs.BOM_UTF16_BE, codecs.BOM_UTF32_LE, codecs.BOM_UTF32_BE)) else []
    odd = sorted(set(odd + wide))
    out, bad, text_seen, i = [], list(odd), bool(odd), 0
    while i < len(lines):
        line, n = lines[i], i + 1
        i += 1
        s = line.strip()
        if not s or s.startswith("#"):
            continue
        text_seen = True
        if s == _SSH2_BEGIN:
            body, heads, continued, after = [], [], False, None
            j = i
            while j < len(lines):
                t = lines[j].strip()
                j += 1
                if t == _SSH2_END:
                    after = j
                    break
                if t == _SSH2_BEGIN:                 # another block begins before this one ends
                    break
                if continued or ":" in t:            # a header line, or the continuation of one ending in `\`
                    continued = t.endswith("\\")
                    heads.append(j)
                    continue
                body.append(t)
            if after is None:
                bad.append(n)
                continue
            i = after
            rows = _ssh2_rows(rel, n, "".join(body))
            if not rows:
                bad.append(n)
            # a key written on a header line of the block is a key the file holds: each is read as a line is
            # and a header line that names a key type and gives no key of that type is a line with no key
            rows = rows or []
            for h in heads:
                held = _ssh_line_rows(rel, h, lines[h - 1])
                if held:
                    rows += held
                else:
                    # (a word's points, signs and padding are not part of the type it names)
                    toks = _without_quoted(lines[h - 1]).split()
                    if _blob_left(toks, set()) or any(_ssh_base(t.strip("=.@+/-")) in _SSH_KEY_TYPES for t in toks):
                        bad.append(h)
            out.extend(rows)
            continue
        else:
            rows = _ssh_line_rows(rel, n, line)
        if rows:
            out.extend(rows)
        else:
            bad.append(n)
    if text_seen and not out:
        raise ValueError("no OpenSSH or RFC 4716 public key could be read")
    if bad:
        bad = sorted(set(bad))
        shown = ", ".join(map(str, bad[:5])) + (", ..." if len(bad) > 5 else "")
        out.append({"file": rel, "line": bad[0], "primitive": "unparsed OpenSSH key lines", "category": "key",
                    "quantum": "REVIEW", "detail": f"{len(bad)} line(s) with text and no key this tool reads "
                                                   f"(line {shown})"
                                                   + (f"; {len(odd)} with a control character" if odd else "")})
    return out


def _key_rows(der: bytes, rel: str, line: int, where: str = "", label: str = "") -> list[dict]:
    """The rows of one certificate, certificate request or public key. Each carries `key`, the parsed description
    alone, which `pq_triage` classes by without reading the file around it; a certificate key row also carries
    `ca`."""
    out, held = [], ""
    for what, desc, ca in _cert_or_key(der, label):
        if what == _PART_NOT_READ:
            out.append({"file": rel, "line": line, "primitive": f"unparsed part of a {held}",
                        "category": "key", "quantum": "REVIEW",
                        "detail": f"{where}a key algorithm is named outside the key and the signature this tool "
                                  "reads (an alternative key, or a key in a part not read); that part was not read"})
            continue
        if what == _EXTENSIONS_NOT_READ:
            out.append({"file": rel, "line": line, "primitive": "unparsed extensions of a certificate",
                        "category": "key", "quantum": "REVIEW",
                        "detail": f"{where}the certificate's extensions are not in the shape this tool reads; "
                                  "whether it is a CA was not read"})
            continue
        held = held or (what if what == "public key" else what.removesuffix(" key"))
        alg = desc.split(" ")[0]
        if what.endswith("signature"):
            q = _signature_status(desc)
            prim, cat = (desc if q != "REVIEW" else f"signature algorithm {desc}"), "signature"
        else:
            prim, cat, q = _MAP.get(alg, (alg, "kem/signature", "SAFE" if alg.startswith(("ML-", "SLH")) else "REVIEW"))
        row = {"file": rel, "line": line, "primitive": prim, "category": cat, "quantum": q,
               "detail": f"{where}{what}: {desc}", "key": desc}
        if what == "certificate key":
            row["ca"] = ca
        out.append(row)
    return out


def _private_row(rel: str, line: int, kind: str, detail: str = "private key present; contents not read") -> dict:
    return {"file": rel, "line": line, "primitive": f"private key block ({kind})", "category": "key",
            "quantum": "REVIEW", "detail": detail}


def _each_element(data: bytes, rel: str, line: int, what: str, parse) -> list[dict]:
    """The rows of every DER element in `data`, one after another (a file or a block that holds several
    certificates). There must be a first element and it must parse, or this raises (a block with an empty body is
    not a block with nothing in it to report); bytes after it that are not white space and do not parse are an
    `unparsed` row, so no part of the file is passed over."""
    rows, i, count = [], 0, 0
    stop = len(data.rstrip())       # white space after the last element is not an element; found once, not per element
    if not stop:
        raise ValueError("no element: nothing, or white space only")
    while i < stop:
        try:
            _t, _v, end = _tlv(data, i)
            rows += parse(data[i:end])
        except (ValueError, IndexError):
            if not count:
                raise
            rows.append({"file": rel, "line": line, "primitive": f"unparsed {what}", "category": "key",
                         "quantum": "REVIEW", "detail": f"the bytes after element {count} could not be parsed"})
            break
        i, count = end, count + 1
    return rows


def _der_file(data: bytes, rel: str) -> list[dict]:
    """A key file with no PEM block, read as DER: certificates, SubjectPublicKeyInfos or PKCS #1 RSA public keys,
    one after another. A structure that opens with a version number and goes on with anything but a second integer
    is a private key: it is reported by its PKCS #8 algorithm where it has one, and nothing after that is read."""
    return _each_element(data, rel, 1, "DER", lambda der: _der_element(der, rel))


def _der_element(data: bytes, rel: str) -> list[dict]:
    _t, body, _e = _tlv(data, 0)
    tag, first, i = _tlv(body, 0)
    if tag != 0x02:
        return _key_rows(data, rel, 1, label="DER")
    tag2 = body[i] if i < len(body) else None
    if tag2 == 0x02 and _tlv(body, i)[2] == len(body):            # SEQUENCE { modulus, exponent }
        return _key_rows(data, rel, 1, label="RSA PUBLIC KEY")
    if tag2 == 0x30:                                                # PKCS #8: version, AlgorithmIdentifier, ...
        name = OIDS.get(_key_bag_algorithm(body), "unknown algorithm")
        return [_private_row(rel, 1, "DER", f"private key present (PKCS #8, algorithm {name}); key not read")]
    return [_private_row(rel, 1, "DER")]


_NOT_TEXT = re.compile(rb"[\x00-\x08\x0b\x0e-\x1f\x7f]")       # a control byte no text file holds
_NOT_TEXT_CHARS = re.compile(r"[\x00-\x08\x0b\x0e-\x1f\x7f]")  # the same, in text that was decoded
_OUTSIDE_PEM = "unparsed bytes outside the PEM blocks"


def _beside_pem(data: bytes, blocks: list, rel: str) -> list[dict]:
    """What a key file holds outside its PEM blocks. In a `.pub` file every line there is read as an OpenSSH key,
    with its own line number, and text that gives no key is an `unparsed OpenSSH key lines` row. In any other key
    file the text there is explanatory (the names and dumps tools write before a block) and is not read, with two
    exceptions: a line that holds an OpenSSH key (a key type this tool reads, followed by a key blob of that type)
    is a row, and bytes that are not text (a NUL or another control byte: DER written after a block) are an
    `unparsed` row, so the file is listed as not parsed."""
    rest, pos, after_cr = [], 0, False

    def put(piece: bytes) -> None:
        nonlocal after_cr
        if piece:
            rest.append(piece)
            after_cr = piece.endswith(b"\r")

    for _kind, _body, start, end in blocks:
        inside = data[start:end]
        # the block becomes one line end for each inside it; after a carriage return they are comment lines, since
        # a bare line feed there would join the carriage return into one line end. A block on one line, between a
        # carriage return and a line feed, becomes a comment line for the same reason; any other on one line becomes
        # a space, so what stands on its two sides is never read as one word, and the bytes after a block that
        # starts the file are never read as a byte-order mark.
        put(data[pos:start])
        ends = inside.count(b"\n") + inside.count(b"\r") - inside.count(b"\r\n")
        if ends:
            put((b"#\n" if after_cr else b"\n") * ends)
        elif after_cr and data[end:end + 1] == b"\n":
            put(b"#")
        else:
            put(b" ")
        pos = end
    put(data[pos:])
    outside = b"".join(rest)
    if rel.lower().endswith(".pub"):
        try:
            return _openssh_keys(outside, rel)
        except ValueError:
            return [{"file": rel, "line": 1, "primitive": "unparsed OpenSSH key lines", "category": "key",
                     "quantum": "REVIEW", "detail": "text outside the PEM blocks with no key this tool reads"}]
    out = []
    for n, line in enumerate(_reads.decode_text(outside).split("\n"), 1):
        # (no authorized_keys option stands in a PEM file: every word outside its blocks is read)
        toks = _without_quoted(line, options=False).split() if (
            "ssh-" in line or "ecdsa-" in line or "AAAA" in line) else []
        seen: set[int] = set()
        for i, tok in enumerate(toks[:-1]):
            if _ssh_base(tok) in _SSH_KEY_TYPES:
                blob = _ssh_blob(toks[i + 1])
                read = _ssh_key(blob)
                if read and read[0] == tok:
                    out.extend(_ssh_rows(rel, n, tok, read[1], "OpenSSH public key"))
                    seen.add(i + 1)
                    continue
                if _ssh_in_key_format(blob):
                    seen.add(i + 1)
                    # a key type and, after it, a blob in the key format that is not a key of that type (another
                    # type's, an ECDSA blob of another curve, one with more in it than a key): something is there
                    # and was not read
                    out.append({"file": rel, "line": n, "primitive": "unparsed OpenSSH key lines",
                                "category": "key", "quantum": "REVIEW",
                                "detail": f"a line outside the PEM blocks names the key type {tok} before a key "
                                          "blob that is not a key of that type; not read"})
        if _blob_left(toks, seen, _BLOB_START):
            # the start of a key blob in a word that gave no key: one cut short, one a full stop or a sign touches,
            # one with no type before it
            out.append({"file": rel, "line": n, "primitive": "unparsed OpenSSH key lines", "category": "key",
                        "quantum": "REVIEW",
                        "detail": "a line outside the PEM blocks holds the start of an OpenSSH key blob that is not a "
                                  "key this tool reads; not read"})
    bad = _NOT_TEXT.search(outside)
    if bad:
        ends = [outside.count(end, 0, bad.start()) for end in (b"\n", b"\r", b"\r\n")]
        out.append({"file": rel, "line": 1 + ends[0] + ends[1] - ends[2],
                    "primitive": _OUTSIDE_PEM, "category": "key", "quantum": "REVIEW",
                    "detail": "bytes outside the PEM blocks that are not text; not read"})
    return out


def _keyfile(data: bytes, rel: str, text_file: bool = False) -> list[dict]:
    """The rows of the PEM blocks in `data`. In a key file (`text_file` False) a file in UTF-16 or UTF-32 is decoded by
    its byte-order mark first, and a file with no PEM block is read as OpenSSH keys (`.pub`) or as DER; a key file
    that is neither, and holds more than white space, raises, so the scan lists it as not parsed (a file in UTF-16 or UTF-32 whose
    bytes give the `unparsed bytes outside the PEM blocks` row keeps that row, which lists it). Every block is a row: parsed,
    `private key block`, `PEM block <LABEL>` for a label not read, or `unparsed <LABEL>`; in a key file a BEGIN line
    with no END line is an `unparsed PEM block` row, and what stands outside the blocks is read as `_beside_pem`
    reads it. In source and configuration files a BEGIN line with no END line is text, not a block."""
    beside_text: list[dict] = []
    if not text_file and data.startswith(_TEXT_BOMS):
        # text in UTF-16 or UTF-32 holds no key algorithm's identifier in DER: one among the file's bytes is DER
        # written beside the text, which does not show once the bytes are decoded as characters
        text = _reads.decode_text(data)
        if _KEY_OID_DER.search(data):
            beside_text = [{"file": rel, "line": 1, "primitive": _OUTSIDE_PEM, "category": "key", "quantum": "REVIEW",
                            "detail": "the file's bytes name a key algorithm outside its text; not read"}]
        elif any(ch > "\xff" for ch in text):
            # a PEM block, an OpenSSH key and a comment in a Western language are characters up to U+00FF. Bytes
            # written beside the text (a key in DER that names no algorithm, a PKCS #1 RSA key) decode to other
            # characters, and an element in DER cannot decode to these alone
            beside_text = [{"file": rel, "line": 1, "primitive": _OUTSIDE_PEM, "category": "key", "quantum": "REVIEW",
                            "detail": "the file's text holds characters beyond U+00FF, which bytes written beside "
                                      "the text decode to; not read"}]
        data = text.encode("utf-8")
    blocks = _pem_blocks(data)
    if not blocks and not text_file:
        low = rel.lower()
        if low.endswith(".pub"):
            try:
                return _openssh_keys(data, rel) + beside_text
            except ValueError:
                if beside_text:                  # no key is read: the row for what the bytes hold stands alone
                    return beside_text
                raise
        if not data.strip():
            return beside_text
        try:
            return _der_file(data, rel) + beside_text
        except (ValueError, IndexError):
            if low.endswith((".der", ".cer", ".crt")):
                return [{"file": rel, "line": 1, "primitive": "unparsed DER", "category": "key", "quantum": "REVIEW",
                         "detail": "could not parse"}] + beside_text
            if beside_text:
                return beside_text
            raise ValueError("no PEM block, and the file does not parse as DER") from None
    out, pos, line, unlabelled = [], 0, 1, None
    if blocks and not text_file:
        out += _beside_pem(data, blocks, rel)
        if not any(r["primitive"] == _OUTSIDE_PEM for r in out):
            out += beside_text
    for kind, body, start, _end in blocks:
        # a line ends at a line feed, a carriage return or the two together
        line += data.count(b"\n", pos, start) + data.count(b"\r", pos, start) - data.count(b"\r\n", pos, start)
        pos = start
        if kind == _PEM_NO_LABEL:
            if not text_file and unlabelled is None:       # one row a file, whatever the number of such lines
                unlabelled = {"file": rel, "line": line, "primitive": "unparsed PEM block", "category": "key",
                              "quantum": "REVIEW"}
                out.append(unlabelled)
            if unlabelled is not None:
                unlabelled["count"] = unlabelled.get("count", 0) + 1
            continue
        if body is None:
            if not text_file:
                out.append({"file": rel, "line": line, "primitive": f"unparsed PEM block {kind}", "category": "key",
                            "quantum": "REVIEW", "detail": f"PEM block {kind}: no END line"})
            continue
        # a label is read in any case, as decoders that take any label read it (`Public Key`)
        kind, written = kind.upper(), kind
        if "PRIVATE" in kind:
            out.append(_private_row(rel, line, written))
            continue
        if kind not in _PEM_PARSED:
            out.append({"file": rel, "line": line, "primitive": f"PEM block {written}", "category": "key",
                        "quantum": "REVIEW", "detail": f"PEM block {written}: not read"})
            continue
        try:
            packed = b"".join(body.split())
            if not _BASE64.fullmatch(packed):
                # a decoder that passes over what is not base64 would pass over whatever stands there
                raise ValueError("a PEM body that holds a byte that is not base64")
            der = base64.b64decode(packed, validate=True)
            if kind == "TRUSTED CERTIFICATE":        # OpenSSL writes auxiliary trust data after the certificate
                out += _key_rows(der, rel, line, label=kind)
                if not _trust_data(der[_tlv(der, 0)[2]:]):
                    out.append({"file": rel, "line": line, "primitive": f"unparsed {kind}", "category": "key",
                                "quantum": "REVIEW", "detail": "the bytes after the certificate are not the trust "
                                                               "data OpenSSL writes there; not read"})
            else:
                out += _each_element(der, rel, line, kind,
                                     lambda el, line=line, kind=kind: _key_rows(el, rel, line, label=kind))
        except (ValueError, IndexError, binascii.Error):
            out.append({"file": rel, "line": line, "primitive": f"unparsed {kind}", "category": "key",
                        "quantum": "REVIEW", "detail": "could not parse"})
    if unlabelled is not None:
        unlabelled["detail"] = (f"{unlabelled.pop('count')} BEGIN line(s) with a label this tool does not read (longer "
                                "than 80 characters, empty or not printable): what follows was not read as a key")
    return out


# ------------------------------------------------------------------------------------------------- keystores
# PKCS #12 (RFC 7292) and Java's JKS / JCEKS. What is read without a password: every certificate stored in the clear
# (a PKCS #12 certificate bag outside an encrypted container; every JKS and JCEKS certificate), the algorithm of an
# unencrypted PKCS #12 key bag (the algorithm identifier only: parsing stops before the key), and the algorithms that
# protect what is encrypted. Anything encrypted, enveloped or of a kind not read is reported as unread, never dropped
# and never called safe. Rows read before a damaged part are kept, and the damage is reported beside them.
_P12_DATA, _P12_SIGNED, _P12_ENVELOPED, _P12_ENCRYPTED = ("1.2.840.113549.1.7.1", "1.2.840.113549.1.7.2",
                                                          "1.2.840.113549.1.7.3", "1.2.840.113549.1.7.6")
_BAG = "1.2.840.113549.1.12.10.1."
_BAG_KEY, _BAG_SHROUDED, _BAG_CERT = _BAG + "1", _BAG + "2", _BAG + "3"
_BAG_CRL, _BAG_SECRET, _BAG_SAFE_CONTENTS = _BAG + "4", _BAG + "5", _BAG + "6"
_X509_CERT = "1.2.840.113549.1.9.22.1"
_PBES2, _PBKDF2, _PBMAC1 = "1.2.840.113549.1.5.13", "1.2.840.113549.1.5.12", "1.2.840.113549.1.5.14"
_PBE = {  # (name, quantum) for the algorithms a keystore protects its contents with
    "2.16.840.1.101.3.4.1.42": ("AES-256-CBC", "SAFE"), "2.16.840.1.101.3.4.1.22": ("AES-192-CBC", "SAFE"),
    "2.16.840.1.101.3.4.1.2": ("AES-128-CBC", "REVIEW"),
    "1.2.840.113549.3.7": ("3DES-CBC", "BROKEN"), "1.3.14.3.2.7": ("DES-CBC", "BROKEN"),
    "1.2.840.113549.3.2": ("RC2-CBC", "BROKEN"), "1.2.840.113549.3.4": ("RC4", "BROKEN"),
    "1.2.840.113549.1.5.3": ("pbeWithMD5AndDES-CBC", "BROKEN"),
    "1.2.840.113549.1.5.6": ("pbeWithMD5AndRC2-CBC", "BROKEN"),
    "1.2.840.113549.1.5.10": ("pbeWithSHA1AndDES-CBC", "BROKEN"),
    "1.2.840.113549.1.5.11": ("pbeWithSHA1AndRC2-CBC", "BROKEN"),
    "1.2.840.113549.1.12.1.1": ("pbeWithSHAAnd128BitRC4", "BROKEN"),
    "1.2.840.113549.1.12.1.2": ("pbeWithSHAAnd40BitRC4", "BROKEN"),
    "1.2.840.113549.1.12.1.3": ("pbeWithSHAAnd3-KeyTripleDES-CBC", "BROKEN"),
    "1.2.840.113549.1.12.1.4": ("pbeWithSHAAnd2-KeyTripleDES-CBC", "BROKEN"),
    "1.2.840.113549.1.12.1.5": ("pbeWithSHAAnd128BitRC2-CBC", "BROKEN"),
    "1.2.840.113549.1.12.1.6": ("pbeWithSHAAnd40BitRC2-CBC", "BROKEN"),
}
_MAC_DIGEST = {"1.3.14.3.2.26": "SHA-1", "2.16.840.1.101.3.4.2.4": "SHA-224", "2.16.840.1.101.3.4.2.1": "SHA-256",
               "2.16.840.1.101.3.4.2.2": "SHA-384", "2.16.840.1.101.3.4.2.3": "SHA-512",
               "2.16.840.1.101.3.4.2.5": "SHA-512/224", "2.16.840.1.101.3.4.2.6": "SHA-512/256"}
_HMAC_PRF = {"1.2.840.113549.2.7": "SHA-1", "1.2.840.113549.2.8": "SHA-224", "1.2.840.113549.2.9": "SHA-256",
             "1.2.840.113549.2.10": "SHA-384", "1.2.840.113549.2.11": "SHA-512"}


def _row(rel, prim, cat, q, detail):
    return {"file": rel, "line": 1, "primitive": prim, "category": cat, "quantum": q, "detail": detail}


def _protection_parts(alg_body: bytes) -> list:
    """The elements of the AlgorithmIdentifier that protects a keystore part: an identifier and at most one
    parameter, which holds what such parameters hold (a salt, a count, an initialisation vector, the identifiers
    of the schemes under PBES2) and no key. Anything else raises, so the file is named as not parsed."""
    parts = _algorithm(alg_body)
    if _holds_a_key(alg_body) or not _plain_values(alg_body):
        raise ValueError("an encryption algorithm's parameters that are not identifiers, salts and counts")
    return parts


def _protection(alg_body: bytes) -> tuple[str, str]:
    """(description, quantum) of a PKCS #5 / #12 encryption AlgorithmIdentifier body."""
    parts = _protection_parts(alg_body)
    oid = _oid(parts[0][1])
    if oid == _PBES2:
        schemes = _children(parts[1][1]) if len(parts) > 1 else []
        if len(parts) < 2 or parts[1][0] != 0x30 or [t for t, _v in schemes] != [0x30, 0x30]:
            raise ValueError("PBES2 parameters that are not a key derivation function and an encryption scheme")
        kdf, enc = (_algorithm(v) for _t, v in schemes)
        enc_oid = _oid(enc[0][1])
        name, q = _PBE.get(enc_oid, (enc_oid, "REVIEW"))
        kdf_name = "PBKDF2" if _oid(kdf[0][1]) == _PBKDF2 else "another KDF"
        return f"PBES2, {kdf_name}, {name}", q
    return _PBE.get(oid, (oid, "REVIEW"))


def _unread(q: str) -> str:
    """What is inside an encrypted part is unread, so it cannot be called safe: REVIEW, or BROKEN when the
    protection is."""
    return "BROKEN" if q == "BROKEN" else "REVIEW"


def _cert_components(der: bytes, rel: str, where: str) -> list[dict]:
    return _key_rows(_tlv_whole(der), rel, 1, f"{where}, ")


def _tlv_whole(der: bytes) -> bytes:
    """`der` itself, after checking it is exactly one element (what `_cert_or_key` expects)."""
    _t, _v, end = _tlv(der, 0)
    if end != len(der):
        raise ValueError("trailing bytes after the certificate")
    return der


def _key_bag_algorithm(value: bytes) -> str:
    """The algorithm of a PrivateKeyInfo, read from its first two elements only: the key itself is never parsed."""
    _t, _version, i = _tlv(value, 0)
    tag, alg, _end = _tlv(value, i)
    if tag != 0x30:
        raise ValueError("not a PrivateKeyInfo")
    _t, oid_bytes, _e = _tlv(alg, 0)
    return _oid(oid_bytes)


# SafeContents bags nested in SafeContents bags: RFC 7292 sets no limit; real keystores nest once at most.
_P12_MAX_NESTING = 8


def _p12_bags(contents: bytes, rel: str, out: list, beside: list, depth: int = 0) -> None:
    """The rows of the bags in one SafeContents. `beside[0]` counts what stands where the format holds nothing: an
    element after a bag's type, value and attributes, or after a certificate bag's type and value, and a
    certificate or key among a bag's attributes (which are not read)."""
    if depth > _P12_MAX_NESTING:
        raise ValueError(f"PKCS#12 SafeContents nested more than {_P12_MAX_NESTING} deep")
    def sole(parts: list) -> tuple:
        if len(parts) != 1:              # a bag's value is one element: a second one beside it is not passed over
            raise ValueError("a PKCS #12 bag value that is not one element")
        return parts[0]

    for _bt, bag in _children(contents):
        b = _children(bag)
        beside[0] += max(0, len(b) - 3)
        if len(b) > 2 and (b[2][0] != 0x31 or _holds_a_key(b[2][1]) or not _plain_values(b[2][1])):
            beside[0] += 1
        bag_id, value = _oid(b[0][1]), sole(_children(b[1][1]))[1]
        if bag_id == _BAG_CERT:
            cb = _children(value)
            beside[0] += max(0, len(cb) - 2)
            if _oid(cb[0][1]) == _X509_CERT:
                out += _cert_components(sole(_children(cb[1][1]))[1], rel, "PKCS#12 certificate bag")
            else:
                out.append(_row(rel, "certificate (not X.509)", "key", "REVIEW",
                                "PKCS#12 certificate bag of a type other than X.509; not read"))
        elif bag_id == _BAG_SHROUDED:
            shrouded = _children(value)                  # an EncryptedPrivateKeyInfo: an algorithm and the bytes
            beside[0] += [t for t, _v in shrouded] != [0x30, 0x04]
            desc, q = _protection(shrouded[0][1])
            out.append(_row(rel, desc.split(", ")[-1], "symmetric", _unread(q),
                            f"PKCS#12 encrypted private key ({desc}); key type not read"))
        elif bag_id == _BAG_KEY:
            name = OIDS.get(_key_bag_algorithm(value), "unknown algorithm")
            out.append(_private_row(rel, 1, "PKCS#12 key bag", f"PKCS#12 UNENCRYPTED private key bag, algorithm "
                                                               f"{name}; key not read"))
        elif bag_id == _BAG_SAFE_CONTENTS:
            _p12_bags(value, rel, out, beside, depth + 1)
        elif bag_id == _BAG_SECRET:
            out.append(_row(rel, "secret bag", "symmetric", "REVIEW",
                            "PKCS#12 secret bag: a secret stored without the keystore's encryption; not read"))
        elif bag_id == _BAG_CRL:                                    # a signed list: its signature is not read
            out.append(_row(rel, "certificate revocation list", "signature", "REVIEW",
                            "PKCS#12 CRL bag: the list and the algorithm that signs it are not read"))
        else:
            out.append(_row(rel, "unknown bag", "key", "REVIEW", f"PKCS#12 bag of type {bag_id}; not read"))


def _pkcs12(data: bytes, rel: str, out: list) -> None:
    # Where the format holds one element (the file, the content of authSafe, the content of a data container),
    # this reads the first and counts any other, and where it holds a fixed number (the file's version, safe and
    # MAC; a container's type and content; a bag; the MAC) it counts what stands after them: a structure beside
    # the ones read is not passed over. The count is raised at the end, after everything readable is in the report.
    beside = [0]

    def one(parts: list) -> tuple:
        return most(parts, 1)[0]

    def most(parts: list, n: int) -> list:
        beside[0] += max(0, len(parts) - n)
        return parts

    pfx = most(_children(one(_children(data))[1]), 3)
    if len(pfx) < 2 or pfx[0] != (0x02, b"\x03"):
        raise ValueError("not a PKCS #12 file (version 3)")
    auth = most(_children(pfx[1][1]), 2)
    auth_type = _oid(auth[0][1])
    if auth_type == _P12_SIGNED:
        out.append(_row(rel, "PKCS#12 (public-key integrity mode)", "key", "REVIEW",
                        "PKCS#12 keystore whose contents are signed, not MAC'd; not read"))
        return
    if auth_type != _P12_DATA:
        raise ValueError("authSafe is neither data nor signedData")
    for _tag, ci in _children(one(_children(one(_children(auth[1][1]))[1]))[1]):
        parts = most(_children(ci), 2)                   # a container's type and content, whatever its type
        ctype = _oid(parts[0][1])
        if ctype == _P12_ENCRYPTED:
            # EncryptedData (RFC 5652 8): a version, and the content's type, its algorithm and its bytes
            enc_data = most(_children(one(_children(parts[1][1]))[1]), 2)
            if [t for t, _v in enc_data[:2]] != [0x02, 0x30] or len(enc_data[0][1]) > 8:
                raise ValueError("an encrypted container that is not a version and its encrypted content")
            enc_info = most(_children(enc_data[1][1]), 3)
            if [t for t, _v in enc_info[:3]] not in ([0x06, 0x30], [0x06, 0x30, 0x80]):
                raise ValueError("encrypted content that is not a type, an algorithm and the encrypted bytes")
            if _oid(enc_info[0][1]) != _P12_DATA:        # RFC 7292 4.1: what is encrypted is data
                raise ValueError("encrypted content of a type other than data")
            desc, q = _protection(enc_info[1][1])
            out.append(_row(rel, desc.split(", ")[-1], "symmetric", _unread(q),
                            f"PKCS#12 encrypted container ({desc}); the certificates and keys inside are not "
                            "readable without the password"))
        elif ctype == _P12_DATA:
            _p12_bags(one(_children(one(_children(parts[1][1]))[1]))[1], rel, out, beside)
        elif ctype == _P12_ENVELOPED:
            out.append(_row(rel, "enveloped container", "kem", "REVIEW",
                            "PKCS#12 container enveloped to a recipient's public key (public-key privacy mode); "
                            "the recipient's algorithm and the contents are not read"))
        else:
            out.append(_row(rel, "unknown container", "key", "REVIEW", f"PKCS#12 content of type {ctype}; not read"))
    if len(pfx) > 2:
        # the MAC is a digest (an algorithm and a value), a salt and an iteration count; its parameters are not
        # read, and a certificate or key standing among them is not one the MAC holds
        mac_data = most(_children(pfx[2][1]), 3)
        mac_alg_parts = most(_children(most(_children(mac_data[0][1]), 2)[0][1]), 2)
        beside[0] += _holds_a_key(pfx[2][1]) or not _plain_values(pfx[2][1])
        mac_oid = _oid(mac_alg_parts[0][1])
        if mac_oid == _PBMAC1 and len(mac_alg_parts) > 1:              # RFC 9579
            scheme = _oid(_children(_children(mac_alg_parts[1][1])[1][1])[0][1])
            mac, how = _HMAC_PRF.get(scheme, scheme), "PBMAC1 (RFC 9579)"
        else:
            mac, how = _MAC_DIGEST.get(mac_oid, mac_oid), "the PKCS#12 MAC"
        out.append(_row(rel, f"HMAC-{mac}", "mac",
                        "SAFE" if mac in ("SHA-256", "SHA-384", "SHA-512", "SHA-512/256") else "REVIEW",
                        f"PKCS#12 integrity MAC over the keystore, {how} with HMAC-{mac}"))
    if beside[0]:
        raise ValueError(f"{beside[0]} element(s) beside the ones a PKCS #12 file holds; not read")


_JAVA_KEY_PROTECTION = {
    "1.3.6.1.4.1.42.2.17.1.1": ("JKS key protection", "REVIEW", "the JKS proprietary SHA-1 key-protection scheme"),
    "1.3.6.1.4.1.42.2.19.1": ("PBEWithMD5AndTripleDES", "BROKEN", "PBEWithMD5AndTripleDES (Sun's JCEKS scheme)"),
}


def _java_key_protection(protected: bytes) -> tuple[str, str, str]:
    """(primitive, quantum, description) from the algorithm identifier of a JKS / JCEKS protected key: one
    EncryptedPrivateKeyInfo (an algorithm and the encrypted bytes) and nothing beside or after it."""
    tag, body, end = _tlv(protected, 0)
    parts = _children(body)
    if tag != 0x30 or end != len(protected) or [t for t, _v in parts] != [0x30, 0x04]:
        raise ValueError("a protected key that is not one EncryptedPrivateKeyInfo")
    alg = parts[0][1]
    oid = _oid(_protection_parts(alg)[0][1])
    if oid in _JAVA_KEY_PROTECTION:
        return _JAVA_KEY_PROTECTION[oid]
    desc, q = _protection(alg)
    return desc.split(", ")[-1], _unread(q), desc


def _jks(data: bytes, rel: str, out: list) -> None:
    """JKS (magic FEEDFEED) and JCEKS (CECECECE), versions 1 and 2: certificates are stored in the clear; private and
    secret keys are not read."""
    i = 0
    jceks = data[:4] == b"\xce\xce\xce\xce"
    fmt = "JCEKS" if jceks else "JKS"

    def take(n):
        nonlocal i
        if i + n > len(data):
            raise ValueError("truncated keystore")
        i += n
        return data[i - n:i]

    def utf():
        return take(int.from_bytes(take(2), "big"))

    take(4)
    version = int.from_bytes(take(4), "big")
    if version not in (1, 2):
        raise ValueError(f"{fmt} version {version}")

    def cert(where):
        ctype = utf() if version == 2 else b"X.509"                 # version 1 stores no certificate type
        body = take(int.from_bytes(take(4), "big"))
        if ctype == b"X.509":
            out.extend(_cert_components(body, rel, where))
        else:
            out.append(_row(rel, "certificate (not X.509)", "key", "REVIEW", f"{where} of another type; not read"))

    # both formats: a SHA-1 digest keyed by the store password over the file (the formats' only integrity option)
    out.append(_row(rel, f"{fmt} integrity check (SHA-1)", "hash", "REVIEW",
                    f"{fmt} keystore: integrity is a SHA-1 digest over the file and a password, the format's only "
                    "option"))
    named = secret = False               # an alias is not read: a key algorithm named in one is not passed over
    for _n in range(int.from_bytes(take(4), "big")):
        tag = int.from_bytes(take(4), "big")
        alias = utf()
        named = _holds_a_key(alias) or not _is_label(alias, "utf-8", "surrogatepass") or named
        take(8)                                                      # creation date
        if tag == 1:
            protected = take(int.from_bytes(take(4), "big"))         # an EncryptedPrivateKeyInfo; the key is not read
            prim, q, desc = _java_key_protection(protected)
            out.append(_row(rel, prim, "symmetric", q, f"{fmt} private key entry, protected with {desc}; key type "
                                                       "not read"))
            for _c in range(int.from_bytes(take(4), "big")):
                cert(f"{fmt} key entry certificate")
        elif tag == 2:
            cert(f"{fmt} trusted certificate")
        elif tag == 3 and jceks:                                     # a JCEKS secret key is a serialized Java object
            out.append(_row(rel, f"{fmt} secret key entry", "symmetric", "REVIEW",
                            f"{fmt} secret key entry; it and the entries after it are not read"))
            secret = True
            break
        else:
            raise ValueError(f"an entry of tag {tag}, which a {fmt} file does not hold")
    if not secret and len(data) - i != 20:           # after the entries the header counts: the 20-byte digest
        raise ValueError(f"{len(data) - i} bytes after the last entry where the 20-byte digest stands")
    if named:
        raise ValueError("an alias that is not a label, or names a key algorithm or holds a key; not read")


def _keystore(data: bytes, rel: str) -> list[dict]:
    out: list[dict] = []
    try:
        if data[:4] in (b"\xfe\xed\xfe\xed", b"\xce\xce\xce\xce"):
            _jks(data, rel, out)
        else:
            _pkcs12(data, rel, out)
    except (ValueError, IndexError):
        # what was read before the damage stays in the report; the rest is named as unread
        out.append(_row(rel, "unparsed keystore", "key", "REVIEW",
                        "a keystore, or the rest of one, this tool could not read (BER, another format, nesting "
                        f"deeper than {_P12_MAX_NESTING}, an element or bytes beside the structure the format "
                        "holds, or damaged)"))
    return out


_TEXT_BOMS = (codecs.BOM_UTF32_LE, codecs.BOM_UTF32_BE, codecs.BOM_UTF16_LE, codecs.BOM_UTF16_BE)


def _held(rows: list[dict]) -> list[dict]:
    """Marks the rows that stand for a thing held in a file (a key, a PEM block, a keystore entry, an OpenSSH key
    line) and not for a name on a line of text: `evidence` is `file`. `pq_triage` grades such a row from the row
    alone and never reads the line it cites, which holds encoded bytes."""
    for r in rows:
        r["evidence"] = "file"
    return rows


def _analyse(kind: str, data: bytes, rel: str) -> list[dict] | None:
    """The components of one file that was read, or None for a binary file that is not a key or keystore."""
    # a text file holds no NUL byte, unless it is UTF-16 or UTF-32 and says so with a byte-order mark
    binary = b"\x00" in data and not data.startswith(_TEXT_BOMS)
    if kind == "sshkeys" or (kind == "key" and rel.lower().endswith(".pub")):
        # OpenSSH key files are text, and may be UTF-16 or UTF-32 with a byte-order mark (Windows PowerShell's `>`
        # writes UTF-16); without one, a NUL byte makes the file binary, as it does any other text file here
        if binary:
            return None
        return _held(_keyfile(data, rel) if kind == "key" else _openssh_keys(data, rel))
    if kind == "key":
        return _held(_keyfile(data, rel))
    if kind == "keystore":
        return _held(_keystore(data, rel))
    if binary:
        return None
    text = "\n".join(source_lines(data))        # decoded by its byte-order mark; lines as `pq_triage` numbers them
    if kind == "cargo":
        return _cargo(text, rel)
    if kind == "npm":
        return _package_json(text, rel)
    out = _line_hits(text, rel, kind)
    as_utf8 = text.encode("utf-8", "replace")
    if _PEM_BEGIN in as_utf8:
        out += _held(_keyfile(as_utf8, rel, text_file=True))
    return out


def _kind(fn: str, rel: str) -> str | None:
    # a file whose whole name is an extension (`.rs`, `.pem`) is of that kind: `splitext` gives such a name none
    ext = (os.path.splitext(fn)[1] or (fn if fn.startswith(".") else "")).lower()
    return ("cargo" if fn == "Cargo.toml" else "npm" if fn == "package.json" else
            "sshkeys" if SSH_KEY_FILES.match(fn) else
            LANG.get(ext) or ("key" if ext in KEY_EXT else None) or
            ("keystore" if ext in KEYSTORE_EXT else None) or
            ("config" if CONFIG_NAMES.search("/" + rel) else None))


def _names_an_algorithm(full: str, kind: str) -> bool:
    """Whether the one line a file holds gives a row under the line rules (a configuration file's group lists
    among them). A file in scope whose whole text is a path is taken for a link checked out as text; a path can
    also be an algorithm's name (`x25519` beside a folder of that name), and then the file is read, so the link
    rule never hides a row."""
    try:
        return bool(_line_hits(_reads.read_bytes(full).decode("utf-8", "replace"), "",
                               "config" if kind == "config" else "text"))
    except OSError:
        return True                              # not readable here: left to the scan, which lists it


def _walk(root: Path):
    """(rel, full path, file name) of every file under `root` outside the skipped folders, plus the skipped folders,
    the number of links not followed and the folders that could not be listed.

    * Symbolic links, Windows junctions and mount points are counted and not followed, and so is a folder reached a
      second time (a bind mount); a file that is a link checked out as one line of text is counted as that link,
      unless it is in scope and its line names an algorithm this tool reports (or, in a configuration file, a group
      list member it does not name), when it is read.
    * On Windows a folder or file whose name ends in a dot or a space is reached by its extended-length path, which
      keeps the name as stored, so it is read as it is on Linux and macOS.
    * A folder that cannot be listed is recorded (`unlisted`), never passed over in silence.
    * Paths inside the tree use forward slashes and Unicode NFC, so one tree gives one report on every system."""
    root_s = str(root)
    files, skipped, unlisted = [], [], {}
    links, listing, seen = 0, {}, set()
    try:
        st = os.stat(root_s)
        seen.add((st.st_dev, st.st_ino))
    except OSError:
        pass
    # (folder to walk, the tree's root written the same way, that folder's parts inside the tree)
    pending: list[tuple[str, str, list[str]]] = [(root_s, root_s, [])]
    while pending:
        top, form_root, base_parts = pending.pop(0)
        parts_of: dict[str, list[str]] = {top: base_parts}

        def not_listed(exc: OSError, parts_of=parts_of, base_parts=base_parts, top=top) -> None:
            failed = exc.filename if isinstance(exc.filename, str) else top
            parts = parts_of.get(failed, parts_of.get(os.path.normpath(failed), base_parts))
            unlisted[unicodedata.normalize("NFC", "/".join(parts)) + "/" if parts else ""] = type(exc).__name__

        for dirpath, dirnames, filenames in os.walk(top, followlinks=False, onerror=not_listed):
            parts = parts_of.pop(dirpath, base_parts)
            keep = []
            for d in sorted(dirnames):
                full = os.path.join(dirpath, d)
                trailing = os.name == "nt" and d[-1:] in (".", " ") and not dirpath.startswith("\\\\?\\")
                if trailing:
                    full = _extended_path(dirpath, d)
                if _is_link(full):
                    links += 1
                    continue
                try:
                    st = os.stat(full)
                    ident = (st.st_dev, st.st_ino)
                except OSError:
                    ident = None
                if ident is not None and ident[1] and ident in seen:
                    links += 1                   # the same folder again: a mount of a folder already walked
                    continue
                if ident is not None:
                    seen.add(ident)
                if d in SKIP_DIRS or _ARCHIVE_DIR.match(d):
                    skipped.append(unicodedata.normalize("NFC", "/".join(parts + [d])))
                elif trailing:
                    pending.append((full, _long_path(root_s), parts + [d]))
                else:
                    keep.append(d)
            dirnames[:] = keep
            for d in keep:
                parts_of[os.path.join(dirpath, d)] = parts + [d]
            for fn in sorted(filenames):
                full = os.path.join(dirpath, fn)
                if os.name == "nt" and fn[-1:] in (".", " "):
                    full = _extended_path(dirpath, fn)
                stored = "/".join(parts + [fn])
                if _is_link(full) or (os.path.isfile(full) and _is_link_placeholder(full, form_root, listing,
                                                                                     own=stored)
                                      and not ((kind := _kind(fn, stored)) and _names_an_algorithm(full, kind))):
                    links += 1                   # a link, or a link checked out as a one-line text file
                    continue
                files.append((unicodedata.normalize("NFC", stored), full, fn))
    return files, skipped, links, unlisted


def scan(root: Path) -> dict:
    comps, files, unread, not_parsed = [], 0, [], []
    walked, skipped, links, unlisted = _walk(root)
    for rel, full, fn in walked:
        kind = _kind(fn, rel)
        if kind is None:
            continue
        try:
            if os.stat(full).st_size > MAX_BYTES:
                unread.append(rel)
                continue
            with _reads._open(full) as fh:       # refuses a named pipe, a socket or a device before opening it
                data = fh.read()
        except OSError:
            unread.append(rel)
            continue
        files += 1
        try:
            found = _analyse(kind, data, rel)
        except Exception as exc:                 # one file's failure is that file's, never the whole run's
            not_parsed.append({"file": rel, "detail": f"could not be parsed ({type(exc).__name__}); its "
                                                      "cryptography was not inventoried"})
            continue
        if found is None:
            files -= 1                           # binary: opened, not read for algorithms
            unread.append(rel)
            continue
        comps += found
        damaged = [c["detail"] for c in found if str(c["primitive"]).startswith("unparsed ")]
        if damaged:
            not_parsed.append({"file": rel, "detail": damaged[0]})
    for folder, why in unlisted.items():
        # a folder that could not be listed (permissions): what is under it was not read, so the result is never clean
        not_parsed.append({"file": folder or "./", "detail": f"folder could not be listed ({why}); the "
                                                             "cryptography under it was not inventoried"})
    by_path = (lambda s: s.encode("utf-8", "backslashreplace"))
    unread.sort(key=by_path)
    skipped.sort(key=by_path)
    not_parsed.sort(key=lambda d: by_path(d["file"]))
    order = {"BROKEN": 0, "VULNERABLE": 1, "REVIEW": 2, "SAFE": 3}
    comps.sort(key=lambda c: (order.get(c["quantum"], 9), by_path(c["file"]), c["line"]))
    summary = dict(sorted(Counter(c["quantum"] for c in comps).items()))
    # The clean verdict needs every file in scope read and every part of it accounted for: a file not read, a file
    # or folder not parsed, or a row this tool could not grade keeps a run at REVIEW-NEEDED.
    verdict = ("BROKEN-CRYPTO" if summary.get("BROKEN") else "MIGRATION-NEEDED" if summary.get("VULNERABLE")
               else "NOT-ANALYSED" if files == 0      # no file in scope was read, so nothing can be said
               else "REVIEW-NEEDED" if summary.get("REVIEW") or not_parsed or unread
               else "NOTHING-VULNERABLE-FOUND")
    return {"tool": "ENTROVOUCH pq_discover", "tool_version": __version__,
            "target": root.name if root.name not in ("", ".", "..") else Path(os.path.abspath(root)).name,
            "files_scanned": files, "files_not_read": unread, "files_not_parsed": not_parsed,
            "not_scanned": skipped, "symbolic_links": links, "verdict": verdict,
            "summary": summary, "components": comps, "scope_statement": SCOPE}


SCOPE = ("Line-level name matches in Rust, Go, Java/Kotlin/Scala, JavaScript/TypeScript, C/C++ source and in "
         "*.conf, *.cnf, *.nginx, haproxy.cfg, sshd_config and ssh_config, every line whatever its length, plus "
         "Cargo.toml and package.json dependencies; files of other names are outside the scope and not listed; "
         "certificates, certificate requests and public keys parsed; every other PEM block named as unread; "
         "OpenSSH public keys read; "
         "private keys reported by type, never decoded; PKCS#12, JKS and JCEKS keystores read without a password "
         "(clear certificates and the protecting algorithms; encrypted contents named as unread). Not Python (use "
         "cbom). Vendored and build folders skipped and listed; links not followed and counted. A token in a comment "
         "or string counts. A file not read or not parsed keeps the result from the clean verdict. NOT-ANALYSED "
         "means no file in scope was read. A clean result is not proof of absence.")


def render_markdown(rep: dict) -> str:
    md = [f"# ENTROVOUCH pq_discover: {markdown_cell(rep['target'][:300], in_table=False)}", "",
          f"Version {rep['tool_version']}. {rep['scope_statement']}",
          "", f"Verdict: **{rep['verdict']}**"
          + (" (no file in scope was read)" if rep["verdict"] == "NOT-ANALYSED" else "")
          + f". Files read: {rep['files_scanned']}; not read: {len(rep['files_not_read'])}; not parsed: "
          f"{len(rep.get('files_not_parsed', []))}; folders skipped: {len(rep['not_scanned'])}; "
          f"{rep.get('symbolic_links', 0)} link(s) not followed.", "",
          "| Status | Count |", "|---|---|"] + [f"| {k} | {v} |" for k, v in rep["summary"].items()]
    md += ["", "| Status | Primitive | File:line | Detail |", "|---|---|---|---|"]
    for c in rep["components"]:
        # (what a row says comes from the audited tree: nothing in it acts as markdown, as in every other report)
        at = markdown_code(f"{c['file']}:{c['line']}")
        md.append(f"| {c['quantum']} | {markdown_cell(str(c['primitive'])[:120])} | {at} | "
                  f"{markdown_cell(c['detail'][:100])} |")
    if rep.get("files_not_parsed"):
        md += ["", "Not parsed (their cryptography was not inventoried):", ""]
        md += [f"- {markdown_code(d['file'], in_table=False)}: {markdown_cell(d['detail'][:300], in_table=False)}"
               for d in rep["files_not_parsed"]]
    return "\n".join(md) + "\n"


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="python -m entrovouch.pq_discover",
                                 description="ENTROVOUCH pq_discover: cryptography in the files cbom does not read")
    ap.add_argument("--version", action="version", version=f"entrovouch {__version__}")
    ap.add_argument("target", type=Path, help="directory to inventory")
    ap.add_argument("--label", default=None, help="name of the subject in the report; default: the folder's name")
    ap.add_argument("--json", type=Path, default=None, help="write the JSON report")
    ap.add_argument("--md", type=Path, default=None, help="write the markdown report")
    args = ap.parse_args(argv)
    if not args.target.is_dir():
        emit(f"error: {args.target} is not a directory", sys.stderr)
        return 2
    problem = missing_folder(args.json, args.md, tree=args.target)
    if problem:
        emit(problem, sys.stderr)
        return 2
    rep = scan(args.target)
    if args.label:
        rep["target"] = args.label
    md = render_markdown(rep)
    try:
        if args.json:
            write_text(args.json, json.dumps(rep, indent=2))
        if args.md:
            write_text(args.md, md)
    except (OSError, ValueError) as exc:       # a file that cannot be written (read-only, a name no file has)
        emit(f"error: an output could not be written ({type(exc).__name__}: {exc})", sys.stderr)
        return 2
    emit(md)
    if rep["verdict"] == "NOT-ANALYSED":
        return 2
    return 0 if rep["verdict"] in ("NOTHING-VULNERABLE-FOUND", "REVIEW-NEEDED") else 1


if __name__ == "__main__":
    raise SystemExit(run(main))

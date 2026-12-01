"""`cbom` and its CycloneDX export: algorithm names joined into one word, hash names written as strings, messages
and names that are not uses, one status per primitive, statuses against a transcription of NIST IR 8547's tables,
the forms of a call the syntax tree shows, no source text in a report, time in proportion to the file, unique
bom-refs, and what a static reading can and cannot write into CycloneDX."""
import json
import os
import subprocess
import sys
import time
from collections import Counter
from dataclasses import asdict
from pathlib import Path

import pytest

_ROOT = Path(__file__).resolve().parents[1]
if (_ROOT / "entrovouch").is_dir():
    sys.path.insert(0, str(_ROOT))
from entrovouch import cbom  # noqa: E402
from entrovouch.cbom import build_cbom  # noqa: E402
from entrovouch.cyclonedx import to_cyclonedx  # noqa: E402
from _speed import SLOW


def _rep(tmp_path: Path, src: str, name: str = "m.py"):
    (tmp_path / name).write_text(src, encoding="utf-8")
    return build_cbom(tmp_path)


def _got(tmp_path: Path, src: str) -> set:
    return {(c["line"], c["primitive"], c["quantum"]) for c in _rep(tmp_path, src).components}


def _pairs(tmp_path: Path, src: str) -> set:
    return {(c["primitive"], c["quantum"]) for c in _rep(tmp_path, src).components}


# --- joined names: IANA suite names, OID-style signature names, JWA, curves -------------------------------------
@pytest.mark.parametrize("src, expected", [
    ("S = 'TLS_RSA_WITH_RC4_128_SHA'\n", {("RSA", "VULNERABLE"), ("RC4", "BROKEN")}),
    ("S = 'TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256'\n", {("ECDH", "VULNERABLE"), ("RSA", "VULNERABLE"),
                                                       ("AES-128", "SAFE")}),
    ("S = 'TLS_DHE_DSS_WITH_3DES_EDE_CBC_SHA'\n", {("Diffie-Hellman", "VULNERABLE"), ("DSA", "VULNERABLE"),
                                                   ("DES/3DES", "BROKEN")}),
    ("S = 'SSL_RSA_WITH_RC4_128_MD5'\n", {("RSA", "VULNERABLE"), ("RC4", "BROKEN")}),
    ("S = 'ECDHE-RSA-AES128-GCM-SHA256'\n", {("ECDH", "VULNERABLE"), ("RSA", "VULNERABLE"), ("AES-128", "SAFE")}),
    ("S = 'sha1WithRSAEncryption'\n", {("SHA-1", "BROKEN"), ("RSA", "VULNERABLE")}),
    ("S = 'sha256WithRSAEncryption'\n", {("SHA-256", "SAFE"), ("RSA", "VULNERABLE")}),
    ("S = 'ecdsa-with-SHA256'\n", {("ECDSA/EC", "VULNERABLE"), ("SHA-256", "SAFE")}),
    ("ALG = 'RSA1_5'\n", {("RSA PKCS#1 v1.5", "VULNERABLE")}),
    ("K = 'x448'\n", {("X448", "VULNERABLE")}),
    ("K = 'ed448'\n", {("Ed448", "VULNERABLE")}),
    ("CURVE = 'P-384'\n", {("ECDSA/EC", "VULNERABLE")}),
    ("JWK = {'crv': 'P-256'}\n", {("ECDSA/EC", "VULNERABLE")}),
])
def test_an_algorithm_joined_into_one_word_is_read_part_by_part(tmp_path, src, expected):
    assert _pairs(tmp_path, src) == expected


@pytest.mark.parametrize("src", [
    "rsa_key = load()\nuse_rsa = True\nRSA_PUBLIC_EXPONENT = 65537\n",   # names joined by `_` are not loosened
    "tls_rsa_with_rc4 = 1\n",                                          # the suite grammar is upper case only
    "p384 = 3\nX = 'p-256'\n",                                         # curve names are read as JOSE writes them
    "S = 'TLS_WITH_NOTHING'\n",
])
def test_ordinary_names_and_text_are_not_read_as_joined_algorithms(tmp_path, src):
    assert _rep(tmp_path, src).components == []


# --- hash names written as strings ----------------------------------------------------------------------------
@pytest.mark.parametrize("src, primitive", [
    ("HASH = 'md5'\n", "MD5"), ("H = 'SHA1'\n", "SHA-1"), ("AUTH = 'DIGEST-MD5'\n", "MD5"),
    ('H = "SHA-1"\n', "SHA-1"), ("cfg = {'hash': 'md5'}\n", "MD5"),
])
def test_md5_and_sha1_named_by_a_string_are_broken(tmp_path, src, primitive):
    rep = _rep(tmp_path, src)
    assert {(c["primitive"], c["quantum"]) for c in rep.components} == {(primitive, "BROKEN")}
    assert rep.verdict == "BROKEN-CRYPTO"


@pytest.mark.parametrize("src", [
    "md5 = compute()\n",                                   # a variable named md5
    "def sha1(path):\n    return path\n",                  # a function named sha1
    "X = 'md5sum'\nY = 'SHA-128'\n",                       # other words
    "raise ValueError('md5 is not accepted here')\n",      # a message
])
def test_a_name_or_a_message_naming_md5_or_sha1_is_not_a_finding(tmp_path, src):
    assert _rep(tmp_path, src).components == []


@pytest.mark.parametrize("src", [
    "import hashlib\nhashlib.new('md5', usedforsecurity=False)\n",
    "import hashlib\nALG = 'md5'\nh = hashlib.new(ALG, usedforsecurity=False)\n",
    "import hashlib\nhashlib.new('MD5', usedforsecurity=False)\n",
    "h = self._hashlib.new('md5', usedforsecurity=False)\n",       # a call not tied to hashlib, with the flag
])
def test_the_name_a_hashlib_call_takes_is_read_with_its_flags_once(tmp_path, src):
    # the string is the call's argument: the declaration keeps it REVIEW, and the string does not add BROKEN
    assert {c["quantum"] for c in _rep(tmp_path, src).components} == {"REVIEW"}


# --- messages and names are not uses ---------------------------------------------------------------------------
@pytest.mark.parametrize("src", [
    "log('RSA failed')\n",
    "logger.error('RSA failed')\n",
    "print('ecdsa')\n",
    "raise ValueError('RSA')\n",
    "warnings.warn(f'RSA {x}')\n",
    "assert ok, 'RSA failed'\n",
    "PS256 = 'bus line'\n",
])
def test_a_message_or_a_name_given_a_phrase_is_not_a_use(tmp_path, src):
    rep = _rep(tmp_path, src)
    assert rep.components == [] and rep.verdict == "NOTHING-VULNERABLE-FOUND"


def test_a_name_alone_after_an_algorithm_is_review_not_vulnerable(tmp_path):
    rep = _rep(tmp_path, "es256 = 1\n")
    assert {(c["primitive"], c["quantum"]) for c in rep.components} == {("ECDSA (JWS ESnnn)", "REVIEW")}
    assert rep.verdict == "REVIEW-NEEDED"


@pytest.mark.parametrize("src, expected", [
    ("ALG = 'RS256'\n", ("RSASSA-PKCS1-v1_5 (JWS RSnnn)", "VULNERABLE")),
    ('kind = "ecdsa"\n', ("ECDSA/EC", "VULNERABLE")),
    ("print(load('rsa'))\n", ("RSA", "VULNERABLE")),           # an argument inside the message is not message text
    ("RS256 = 'RS256'\n", ("RSASSA-PKCS1-v1_5 (JWS RSnnn)", "VULNERABLE")),
])
def test_a_string_that_configures_an_algorithm_is_still_read(tmp_path, src, expected):
    assert expected in _pairs(tmp_path, src)


def test_a_name_keeps_its_status_where_the_file_shows_the_algorithm(tmp_path):
    got = _got(tmp_path, "from Crypto.PublicKey import RSA\nk = RSA.generate(2048)\n")
    assert (2, "RSA", "VULNERABLE") in got and not any(q == "REVIEW" for _, _, q in got)


# --- one primitive, one status ---------------------------------------------------------------------------------
@pytest.mark.parametrize("src", [
    "from Crypto.Protocol.KDF import scrypt\n",
    "from Crypto.Protocol.KDF import PBKDF2\n",
    "import hashlib\nx = hashlib.scrypt(b'p', salt=b's', n=2, r=1, p=1)\n",
    "KDF = 'scrypt'\nK2 = 'pbkdf2'\n",
])
def test_a_password_kdf_has_one_status_on_every_path(tmp_path, src):
    by_primitive: dict = {}
    for c in _rep(tmp_path, src).components:
        by_primitive.setdefault(c["primitive"], set()).add(c["quantum"])
    assert by_primitive and all(s == {"REVIEW"} for s in by_primitive.values()), by_primitive


# --- statuses against NIST IR 8547 (final, October 2026), transcribed table by table -----------------------------
# SHA-256 of the PDF read: 3049cdfdd7c20417cf588a3d55ace6e8813982d1499502b7ef69e9593b2dc280
# (https://nvlpubs.nist.gov/nistpubs/ir/2026/NIST.IR.8547.pdf). Each row: the document's row, a source that names it,
# the primitive cbom reports, and the one status that row gives.
IR8547_ROWS = [
    # Table 2, quantum-vulnerable digital signatures: deprecated after 2030, disallowed after 2035
    ("T2 ECDSA", "ALG = 'ES256'\n", "ECDSA (JWS ESnnn)", "VULNERABLE"),
    ("T2 ECDSA", "from cryptography.hazmat.primitives.asymmetric import ec\n", "ECDSA/EC", "VULNERABLE"),
    ("T2 EdDSA", "ALG = 'EdDSA'\n", "EdDSA (JWS)", "VULNERABLE"),
    ("T2 EdDSA", "from cryptography.hazmat.primitives.asymmetric import ed25519\n", "Ed25519", "VULNERABLE"),
    ("T2 EdDSA", "K = 'ed448'\n", "Ed448", "VULNERABLE"),
    ("T2 RSA", "ALG = 'RS256'\n", "RSASSA-PKCS1-v1_5 (JWS RSnnn)", "VULNERABLE"),
    ("T2 RSA", "ALG = 'PS256'\n", "RSASSA-PSS (JWS PSnnn)", "VULNERABLE"),
    # Table 4, quantum-vulnerable key establishment: finite-field DH and MQV, EC DH and MQV, RSA (SP 800-56B)
    ("T4 FFDH", "from cryptography.hazmat.primitives.asymmetric import dh\n", "Diffie-Hellman (finite field)",
     "VULNERABLE"),
    ("T4 ECDH", "K = 'ECDH-ES'\n", "ECDH", "VULNERABLE"),
    ("T4 ECDH", "from cryptography.hazmat.primitives.asymmetric import x25519\n", "X25519/Curve25519", "VULNERABLE"),
    ("T4 RSA", "ALG = 'RSA-OAEP'\n", "RSA-OAEP (JWE)", "VULNERABLE"),
    # Table 3, post-quantum signatures (FIPS 204, FIPS 205, SP 800-208)
    ("T3 ML-DSA", "ALG = 'ML-DSA-65'\n", "ML-DSA (FIPS 204)", "SAFE"),
    ("T3 SLH-DSA", "ALG = 'SLH-DSA-SHA2-128s'\n", "SLH-DSA (FIPS 205)", "SAFE"),
    ("T3 XMSS", "ALG = 'xmss'\n", "XMSS (hash-based)", "SAFE"),
    # Table 5, post-quantum key establishment (FIPS 203)
    ("T5 ML-KEM", "ALG = 'ML-KEM-768'\n", "ML-KEM (FIPS 203)", "SAFE"),
    # Table 6, block ciphers: AES-128 category 1, AES-256 category 5 (sec. 4.1.3: 128 bits or more, no transition)
    ("T6 AES-128", "M = 'aes-128-gcm'\n", "AES-128", "SAFE"),
    ("T6 AES-256", "M = 'aes-256-gcm'\n", "AES-256", "SAFE"),
    ("T6 AES", "from Crypto.Cipher import AES\n", "AES", "SAFE"),
    # Table 8, hashes and XOFs. SHA-1: collision below 80 bits, deprecated, disallowed in FIPS-validated modules
    # after 2030 (note 4); this tool also counts it broken.
    ("T8 SHA-1", "import hashlib\nhashlib.sha1(b'x')\n", "SHA-1", "BROKEN"),
    ("T8 SHA-224", "import hashlib\nhashlib.sha224(b'x')\n", "SHA-224", "112-BIT"),
    ("T8 SHA-512/224", "import hashlib\nhashlib.new('sha512_224')\n", "SHA-512/224", "112-BIT"),
    ("T8 SHA3-224", "import hashlib\nhashlib.sha3_224(b'x')\n", "SHA3-224", "112-BIT"),
    ("T8 SHA-256", "import hashlib\nhashlib.sha256(b'x')\n", "SHA-256", "SAFE"),
    ("T8 SHA-512/256", "import hashlib\nhashlib.new('sha512_256')\n", "SHA-512/256", "SAFE"),
    ("T8 SHA-384", "import hashlib\nhashlib.sha384(b'x')\n", "SHA-384", "SAFE"),
    ("T8 SHA-512", "import hashlib\nhashlib.sha512(b'x')\n", "SHA-512", "SAFE"),
    ("T8 SHA3-256", "import hashlib\nhashlib.sha3_256(b'x')\n", "SHA3-256", "SAFE"),
    ("T8 SHA3-384", "import hashlib\nhashlib.sha3_384(b'x')\n", "SHA3-384", "SAFE"),
    ("T8 SHA3-512", "import hashlib\nhashlib.sha3_512(b'x')\n", "SHA3-512", "SAFE"),
    ("T8 SHAKE128", "import hashlib\nhashlib.shake_128(b'x')\n", "SHAKE128", "SAFE"),
    ("T8 SHAKE256", "import hashlib\nhashlib.shake_256(b'x')\n", "SHAKE256", "SAFE"),
    # secs. 2.1.1 and 2.1.2: FN-DSA and HQC are under development, not final
    ("2.1.1 FN-DSA", "ALG = 'Falcon-512'\n", "Falcon", "PQ-PENDING"),
    ("2.1.2 HQC", "ALG = 'hqc'\n", "HQC (NIST 2025 backup KEM)", "PQ-PENDING"),
]


@pytest.mark.parametrize("row, src, primitive, status", IR8547_ROWS, ids=[f"{r[0]}:{r[2]}" for r in IR8547_ROWS])
def test_each_status_is_exactly_the_one_its_ir_8547_row_gives(tmp_path, row, src, primitive, status):
    statuses = {c["quantum"] for c in _rep(tmp_path, src).components if c["primitive"] == primitive}
    assert statuses == {status}, (row, statuses)


# Not in the document's tables, each with the reason the status is what it is
OUTSIDE_IR8547 = [
    # DSA is not in Table 2 (sec. 2.1.1: the current FIPS 186 specifies ECDSA, RSA and EdDSA); still Shor-breakable
    ("ALG = 'dsa'\n", "DSA", "VULNERABLE"),
    # round-3 names are not the FIPS algorithms
    ("ALG = 'dilithium3'\n", "CRYSTALS-Dilithium (round-3 name, not FIPS 204 ML-DSA)", "REVIEW"),
    ("ALG = 'kyber768'\n", "CRYSTALS-Kyber (round-3 name, not FIPS 203 ML-KEM)", "REVIEW"),
    ("ALG = 'sphincs+'\n", "SPHINCS+ (round-3 name, not FIPS 205 SLH-DSA)", "REVIEW"),
    # hash-based signatures NIST does not approve
    ("ALG = 'lamport'\n", "Lamport OTS (hash-based, not a NIST scheme)", "REVIEW"),
    ("class MerkleSigner: pass\n", "Merkle signature (hash-based, scheme not named)", "REVIEW"),
    # not NIST algorithms and not broken
    ("from Crypto.Hash import RIPEMD160\n", "RIPEMD-160", "REVIEW"),
    ("from Crypto.Cipher import Blowfish\n", "Blowfish", "REVIEW"),
    ("from Crypto.Cipher import ARC2\n", "RC2", "REVIEW"),
    ("from cryptography.hazmat.primitives.ciphers import algorithms\nalgorithms.Blowfish(k)\n", "Blowfish", "REVIEW"),
    # broken
    ("from Crypto.Hash import MD4\n", "MD4", "BROKEN"),
    ("from Crypto.Hash import MD2\n", "MD2", "BROKEN"),
    ("from Crypto.Cipher import DES3\n", "DES/3DES", "BROKEN"),
]


@pytest.mark.parametrize("src, primitive, status", OUTSIDE_IR8547)
def test_each_status_outside_the_tables_is_the_stated_one(tmp_path, src, primitive, status):
    statuses = {c["quantum"] for c in _rep(tmp_path, src).components if c["primitive"] == primitive}
    assert statuses == {status}, statuses


def test_a_merkle_tree_is_not_a_signature(tmp_path):
    assert _rep(tmp_path, "def build_merkle_tree(leaves): pass\nmerkle_tree = 1\n").components == []


def test_a_fips_name_beside_a_round_3_package_name_is_the_fips_algorithm(tmp_path):
    assert _pairs(tmp_path, "from kyber_py.ml_kem import ML_KEM_768\n") >= {("ML-KEM (FIPS 203)", "SAFE")}
    assert not any("round-3" in p for p, _ in _pairs(tmp_path, "from kyber_py.ml_kem import ML_KEM_768\n"))


def test_the_scope_statement_says_where_dsa_stands():
    text = cbom.CBOM().scope_statement
    assert "DSA" in text and "FIPS 186" in text


# --- forms of a call the syntax tree shows -----------------------------------------------------------------------
@pytest.mark.parametrize("src, expected", [
    ("from ssl import PROTOCOL_TLSv1, CERT_NONE\nx = PROTOCOL_TLSv1\n", (2, "TLS 1.0 protocol constant", "BROKEN")),
    ("from ssl import CERT_NONE as N\nctx.verify_mode = N\n",
     (2, "TLS certificate verification disabled (CERT_NONE)", "REVIEW")),
    ("from cryptography.hazmat.primitives import hashes as H\nh = H.Hash(H.MD5())\n", (2, "MD5", "BROKEN")),
    ("from cryptography.hazmat.primitives.hashes import MD5, Hash\nh = Hash(MD5())\n", (2, "MD5", "BROKEN")),
    ("import subprocess\nsubprocess.run(args=['openssl', 'genrsa', '2048'])\n", (2, "RSA", "VULNERABLE")),
    ("import subprocess\nsubprocess.run('openssl genrsa -out k.pem 1024', shell=True)\n", (2, "RSA", "VULNERABLE")),
    ("import os\nos.system('ssh-keygen -t ed25519 -f id')\n", (2, "Ed25519", "VULNERABLE")),
    ("import hashlib\nh = getattr(hashlib, 'md5')(b'x')\n", (2, "MD5", "BROKEN")),
    ("import hashlib\nh = hashlib.new(f'md5')\n", (2, "MD5", "BROKEN")),
    ("from hashlib import *\nh = md5(b'x')\n", (2, "MD5", "BROKEN")),
    ("from hashlib import *\nh = sha256(b'x')\n", (2, "SHA-256", "SAFE")),
])
def test_the_forms_the_syntax_tree_settles_are_read(tmp_path, src, expected):
    assert expected in _got(tmp_path, src)


@pytest.mark.parametrize("src", [
    "from ssl import CERT_REQUIRED\nx = CERT_REQUIRED\n",
    "import subprocess\nsubprocess.run('echo openssl genrsa', shell=True)\n",
    "import hashlib\nh = getattr(hashlib, 'sha256')(b'x')\n",
])
def test_their_neighbours_are_not_findings(tmp_path, src):
    assert not any(q in ("BROKEN", "VULNERABLE") for _, _, q in _got(tmp_path, src))


# --- no source text in a report ----------------------------------------------------------------------------------
MARKERS = ["Zq9MARKa1", "Zq9MARKb2", "Zq9MARKc3", "Zq9MARKd4", "Zq9MARKe5", "Zq9MARKf6", "Zq9MARKg7"]
SECRETS_SRC = (
    f'DB_PASSWORD = "aes256-{MARKERS[0]}"\n'
    f'SIGNING = "HS256:{MARKERS[1]}"\n'
    f'X = "lamport-{MARKERS[2]}"\n'
    f'S = "TLS_RSA_WITH_RC4_128_SHA {MARKERS[3]}"\n'
    f'C = "sha1WithRSAEncryption:{MARKERS[4]}"\n'
    f'H = "3des-{MARKERS[5]}"\n'
    "import subprocess\n"
    f"subprocess.run(['openssl', 'pass:{MARKERS[6]}'])\n"
)


def test_no_report_carries_the_rest_of_a_literal(tmp_path):
    tree = tmp_path / "tree"
    tree.mkdir()
    (tree / "settings.py").write_text(SECRETS_SRC, encoding="utf-8")
    out = tmp_path / "out"
    out.mkdir()
    env = dict(os.environ, PYTHONIOENCODING="utf-8")
    env["PYTHONPATH"] = os.pathsep.join([str(Path(cbom.__file__).resolve().parents[1])]
                                        + [p for p in [env.get("PYTHONPATH")] if p])
    r = subprocess.run([sys.executable, "-m", "entrovouch.cbom", str(tree), "--json", str(out / "c.json"),
                        "--md", str(out / "c.md")], capture_output=True, text=True, encoding="utf-8", env=env,
                       cwd=tmp_path, timeout=300)
    r2 = subprocess.run([sys.executable, "-m", "entrovouch.cyclonedx", str(out / "c.json"), "--out",
                         str(out / "cdx.json")], capture_output=True, text=True, encoding="utf-8", env=env,
                        cwd=tmp_path, timeout=300)
    assert r2.returncode == 0, r2.stderr
    texts = {"json": (out / "c.json").read_text(encoding="utf-8"), "md": (out / "c.md").read_text(encoding="utf-8"),
             "stdout": r.stdout, "stderr": r.stderr, "cdx": (out / "cdx.json").read_text(encoding="utf-8"),
             "cdx stdout": r2.stdout}
    for where, text in texts.items():
        for marker in MARKERS:
            assert marker not in text, (marker, where)
    # the findings themselves are still there, named by their token
    rep = json.loads(texts["json"])
    got = {(c["line"], c["primitive"]) for c in rep["components"]}
    assert {(1, "AES-256"), (2, "HMAC-SHA2 (JWS HSnnn)"), (4, "RC4"), (5, "SHA-1"), (6, "DES/3DES")} <= got
    assert any(c["line"] == 1 and 'token "aes256"' in c["detail"] for c in rep["components"])


# --- time in proportion to the file ------------------------------------------------------------------------------
_FN = """
def task_{i}(items, seed=None):
    import random
    rng = random.Random(seed)
    out = []
    for j, item in enumerate(items):
        value = item.get("value", 0) * 2 + j
        out.append({{"value": value, "rank": rng.random()}})
    return out
"""


def test_a_local_import_in_every_function_takes_time_in_proportion_to_the_file(tmp_path):
    src = "".join(_FN.format(i=i) for i in range(400))
    t0 = time.perf_counter()
    rep = _rep(tmp_path, src)
    elapsed = time.perf_counter() - t0
    assert len(rep.components) == 400 and {c["primitive"] for c in rep.components} == {"random-MersenneTwister"}
    assert elapsed < 8 * SLOW, elapsed          # the walk per import made this about 30 s


def test_many_hashlib_references_take_time_in_proportion_to_the_file(tmp_path):
    src = "import hashlib\n" + "".join(f"f{i} = hashlib.sha256\n" for i in range(8000))
    t0 = time.process_time()
    rep = _rep(tmp_path, src)
    assert time.process_time() - t0 < 8 * SLOW
    assert len(rep.components) == 8000


# --- CycloneDX ---------------------------------------------------------------------------------------------------
@pytest.mark.parametrize("src", [
    'import hashlib\nopts = {"usedforsecurity": False}\n'
    'x = hashlib.md5(b"a", **opts).hexdigest() + hashlib.md5(b"b").hexdigest()\n',
    'import hashlib\nx = hashlib.md5(b"a", usedforsecurity=False).hexdigest() + hashlib.md5(b"b").hexdigest()\n',
])
def test_every_bom_ref_is_unique_and_stable(tmp_path, src):
    rep = asdict(_rep(tmp_path, src))
    refs = [c["bom-ref"] for c in to_cyclonedx(rep)["components"]]
    assert len(refs) == len(set(refs)) == len(rep["components"])
    assert refs == [c["bom-ref"] for c in to_cyclonedx(json.loads(json.dumps(rep)))["components"]]
    assert sorted(r for r in refs if "MD5" in r) == ["crypto/MD5/m.py#3~BROKEN", "crypto/MD5/m.py#3~REVIEW"] \
        or sorted(r for r in refs if "MD5" in r) == ["crypto/MD5/m.py#2~BROKEN", "crypto/MD5/m.py#2~REVIEW"]


def test_a_bom_ref_with_no_repeat_is_unchanged():
    bom = to_cyclonedx({"components": [{"file": "a/b.py", "line": 4, "primitive": "SHA-256", "category": "hash",
                                        "quantum": "SAFE", "detail": ""}]})
    assert bom["components"][0]["bom-ref"] == "crypto/SHA-256/a/b.py#4"


def test_a_backslash_in_a_file_name_is_kept():
    bom = to_cyclonedx({"components": [{"file": "dir\\evil.py", "line": 1, "primitive": "MD5", "category": "hash",
                                        "quantum": "BROKEN", "detail": ""}]})
    c = bom["components"][0]
    assert c["evidence"]["occurrences"][0]["location"] == "dir\\evil.py"
    assert c["bom-ref"] == "crypto/MD5/dir\\evil.py#1"


def test_a_notebook_finding_names_its_cell_not_a_line_of_the_json():
    bom = to_cyclonedx({"components": [{"file": "nb.ipynb", "line": 3, "primitive": "MD5", "category": "hash",
                                        "quantum": "BROKEN", "detail": ""},
                                       {"file": "m.py", "line": 3, "primitive": "MD5", "category": "hash",
                                        "quantum": "BROKEN", "detail": ""}]})
    nb, py = (c["evidence"]["occurrences"][0] for c in bom["components"])
    assert nb == {"location": "nb.ipynb", "additionalContext": "notebook code cell 3"}
    assert py == {"location": "m.py", "line": 3}


def test_where_the_algorithm_runs_is_written_as_unknown(tmp_path):
    rep = asdict(_rep(tmp_path, "import hashlib\nhashlib.sha256(b'x')\n"))
    props = to_cyclonedx(rep)["components"][0]["cryptoProperties"]["algorithmProperties"]
    assert props["executionEnvironment"] == "unknown" and props["implementationPlatform"] == "unknown"
    # both values are in the CycloneDX 1.6 schema's enums
    schema = json.loads((_ROOT / "tests" / "schemas" / "bom-1.6.schema.json").read_text(encoding="utf-8")) \
        if (_ROOT / "tests" / "schemas" / "bom-1.6.schema.json").is_file() else None
    if schema is not None:
        alg = schema["definitions"]["cryptoProperties"]["properties"]["algorithmProperties"]["properties"]
        assert "unknown" in alg["executionEnvironment"]["enum"] and "unknown" in alg["implementationPlatform"]["enum"]


# --- what the module says of itself ------------------------------------------------------------------------------
def test_the_docstring_gives_every_exit_code_and_the_weak_rng_rule():
    doc = cbom.__doc__
    assert "REVIEW-NEEDED" in doc.split("Exit code", 1)[1]
    assert "does\n                 not change the verdict" in doc or "not change the verdict" in doc


def test_weak_rng_alone_does_not_change_the_verdict(tmp_path):
    rep = _rep(tmp_path, "import random\nx = random.choice('abc')\n")
    assert [c["quantum"] for c in rep.components] == ["WEAK-RNG"] and rep.verdict == "NOTHING-VULNERABLE-FOUND"


# --- a name through which the code acts keeps its status; a name that only holds a constant is REVIEW -----------
@pytest.mark.parametrize("src, primitive, status", [
    ("from jose.constants import ALGORITHMS\ntoken = jwt.encode(claims, key, algorithm=ALGORITHMS.RS256)\n",
     "RSASSA-PKCS1-v1_5 (JWS RSnnn)", "VULNERABLE"),
    ("from jose.constants import ALGORITHMS\njwt.decode(t, k, algorithms=[ALGORITHMS.ES256])\n",
     "ECDSA (JWS ESnnn)", "VULNERABLE"),
    ("key = RSAKey(pem, ALGORITHMS.RS256)\n", "RSASSA-PKCS1-v1_5 (JWS RSnnn)", "VULNERABLE"),
    ("k = M2Crypto.RSA.gen_key(2048, 65537)\n", "RSA", "VULNERABLE"),
    ("return rust_openssl.rsa.generate_private_key(e, n)\n", "RSA", "VULNERABLE"),
    ("sk = mylib.ed25519.generate()\n", "Ed25519", "VULNERABLE"),
    ("def rc4(key, data):\n    return data\n", "RC4", "BROKEN"),
    ("class RC4:\n    pass\n", "RC4", "BROKEN"),
    ("out = cipher.rc4(key, data)\n", "RC4", "BROKEN"),
    ("def sign_ecdsa(msg, key):\n    return msg\n", "ECDSA/EC", "VULNERABLE"),
    ("rsa = load_key(path)\nsig = rsa.sign(data)\n", "RSA", "VULNERABLE"),
    ("curve_ed25519 = ellipticcurve.CurveEdTw(p, a, d, h)\n", "Ed25519", "VULNERABLE"),
    ("for rsa in keys:\n    rsa.sign(data)\n", "RSA", "VULNERABLE"),
    ('TripleDESCBC = "PBESv1 using SHA1 and 3-Key TripleDES"\n', "DES/3DES", "BROKEN"),
])
def test_a_name_through_which_the_code_acts_keeps_its_status(tmp_path, src, primitive, status):
    # the name is called, called through or passed on, so the algorithm is used and keeps its status
    assert (primitive, status) in _pairs(tmp_path, src)
    assert (primitive, "REVIEW") not in _pairs(tmp_path, src)


@pytest.mark.parametrize("src, primitive", [
    ("es256 = 1\n", "ECDSA (JWS ESnnn)"),
    ("class CT(Enum):\n    RSA = 1\n    DSA = 2\n    ECDSA = 3\n\nif t == CT.RSA:\n    pass\n", "RSA"),
    ("for rsa in a:\n    d[rsa] = [b for b in c if rsa.symbol == b.symbol]\n", "RSA"),
    ("class K(Enum):\n    RC4 = auto()\n", "RC4"),
])
def test_a_name_that_only_holds_a_constant_or_a_loop_item_is_review(tmp_path, src, primitive):
    got = _pairs(tmp_path, src)
    assert (primitive, "REVIEW") in got and not {q for p, q in got} & {"VULNERABLE", "BROKEN"}


# --- md5 and sha1 strings: a value is read, a key, a lookup, a suffix, a header or a refusal is not ----------------
@pytest.mark.parametrize("src, primitive", [
    ("def computehash(path, hashtype='md5'):\n    pass\n", "MD5"),
    ("algorithm = chal.get('algorithm', 'MD5')\n", "MD5"),
    ("if algorithm == 'MD5':\n    H = 1\n", "MD5"),
    ("U = 'http://www.w3.org/2000/09/xmldsig#rsa-sha1'\n", "SHA-1"),
    ('PREFIX = {"MD5": b"0", "SHA-256": b"1"}\n', "MD5"),
    ("for length, algorithm in ((32, 'md5'), (40, 'sha1'), (64, 'sha256')):\n    pass\n", "MD5"),
    ("SUPPORTED = ('md5', 'sha256')\n", "MD5"),
    ("x = response_digest or 'md5'\n", "MD5"),
])
def test_a_hash_name_given_as_a_value_is_broken(tmp_path, src, primitive):
    assert (primitive, "BROKEN") in _pairs(tmp_path, src)


@pytest.mark.parametrize("src", [
    'F = {"ASIMD": ("AES", "SHA1", "SHA2", "PMULL", "CRC32")}\n',
    "def check(algorithm):\n    if algorithm.lower() in {'md5', 'sha1'}:\n        raise ValueError(algorithm)\n",
    "KEYWORDS = ('load_module', 'localtime', 'make_tuple', 'md5', 'member')\n",
    "FUNCTIONS = ('lower', 'md5', 'now', 'sha1', 'upper')\n",
    'h = {"sha1": repo.head.commit.hexsha}\n',
    'v = resp.headers.get("Content-MD5")\n',
    'CONTENT_MD5 = istr("Content-MD5")\n',
    'for f in ["ETag", "Content-MD5", "Digest"]:\n    pass\n',
    'ok = name.endswith((".md5", ".sha1", ".sha256"))\n',
    'p = "checksums.md5"\n',
    'u = "https://example.com/api/md5/abc"\n',
    'df["md5"] = 1\n',
    'v = obj.get("sha1")\n',
    'v = getattr(obj, "md5")\n',
    's = f"md5={d}"\n',
    'label = "MD5 checksum"\n',
    'fmt = "sha1:%s"\n',
    'S = "NULL-MD5"\n',
])
def test_a_hash_name_that_is_not_a_value_is_not_broken(tmp_path, src):
    # each string is a key, a lookup, a suffix, a header, an address or a label: text about the hash, not a value
    rep = _rep(tmp_path, src)
    assert not {(c["primitive"], c["quantum"]) for c in rep.components} & {("MD5", "BROKEN"), ("SHA-1", "BROKEN")}
    assert rep.verdict != "BROKEN-CRYPTO"


@pytest.mark.parametrize("src, primitive", [
    ("MAC = 'hmac-sha1'\n", "SHA-1"),
    ("cfg = {'mac': 'HMAC-MD5'}\n", "MD5"),
    ("t = TOTP(secret, digest='sha1')\n", "SHA-1"),
    ("m = mylib.hmac.new(k, b, 'sha1-x')\n", "SHA-1"),
])
def test_the_hash_of_a_mac_named_by_a_string_is_review(tmp_path, src, primitive):
    assert _pairs(tmp_path, src) == {(primitive, "REVIEW")}


def test_the_mac_of_an_openssl_suite_is_not_reported_and_its_cipher_is(tmp_path):
    assert _pairs(tmp_path, "S = 'RC4-MD5'\n") == {("RC4", "BROKEN")}


# --- command words in a report ------------------------------------------------------------------------------------
def test_only_known_command_words_are_shown(tmp_path):
    src = ("import subprocess\nsubprocess.run(['openssl', 'Zq9Sup3rS3cretXy7'])\n"
           "subprocess.run(['ssh-keygen', '-t', 'Zq9Sup3rS3cretXy7'])\n"
           "subprocess.run(['openssl', 'genrsa', '2048'])\nsubprocess.run(['openssl', 'x509', '-in', 'c'])\n"
           "subprocess.run(['ssh-keygen', '-t', 'ed25519'])\n")
    details = [c["detail"] for c in _rep(tmp_path, src).components]
    assert not any("Zq9Sup3rS3cretXy7" in d for d in details)
    assert "openssl (a word not shown) via subprocess" in details
    assert "ssh-keygen -t (a word not shown) via subprocess" in details
    assert {"openssl genrsa via subprocess", "openssl x509 via subprocess", "ssh-keygen -t ed25519 via subprocess"} \
        <= set(details)


# --- a file that does not parse is named with fixed words ---------------------------------------------------------
@pytest.mark.parametrize("src, words", [
    ("def (:\n", "it is not valid Python, or it nests deeper than"),
    ("x = " + "(" * 300 + "1" + ")" * 300 + "\n", "it is not valid Python, or it nests deeper than"),
])
def test_a_file_that_does_not_parse_gives_fixed_words_and_no_exception_name(tmp_path, src, words):
    detail = _rep(tmp_path, src).files_not_parsed[0]["detail"]
    assert words in detail
    assert not any(name in detail for name in ("SyntaxError", "RecursionError", "MemoryError", "ValueError"))


def test_a_file_whose_bytes_do_not_decode_gives_fixed_words(tmp_path):
    (tmp_path / "m.py").write_bytes(b"# coding: no-such-codec\nx = 1\n")
    detail = build_cbom(tmp_path).files_not_parsed[0]["detail"]
    assert "could not decode this file as Python decodes it" in detail
    assert "Error" not in detail


# --- what the module and the report say of 3DES and DSA ----------------------------------------------------------
def test_the_3des_and_dsa_statements_cite_only_ir_8547():
    doc = " ".join(cbom.__doc__.split())
    assert "IR 8547 sec. 2.1.1 names the algorithms the current revision of FIPS 186 specifies" in doc
    assert "the class of the others is this tool's" in doc
    scope = cbom.CBOM().scope_statement
    assert "DSA, which IR 8547 does not list among the algorithms the current FIPS 186 specifies" in scope


# --- lms: a view of the message is read by its bytes, and no argument raises ---------------------------------------
def _lms_signed(tmp_path, message: bytes):
    from entrovouch import lms
    key = lms.LmsKey.create(tmp_path / "k.lms")
    return lms, key.public_key, key.sign(message)


def test_lms_reads_a_view_of_the_message_whatever_its_item_size(tmp_path):
    import array
    msg = bytes(range(64))
    lms, pub, sig = _lms_signed(tmp_path, msg)
    hpub, hsig = (1).to_bytes(4, "big") + pub, (0).to_bytes(4, "big") + sig
    for view in (msg, memoryview(msg).cast("I"), memoryview(array.array("I", msg)),
                 memoryview(msg).cast("B", (16, 4)), memoryview(bytes(x for c in msg for x in (c, 0)))[::2]):
        assert lms.lms_verify(pub, view, sig) is True
        assert lms.hss_verify(hpub, view, hsig) is True
    # the neighbour: other bytes still fail
    assert lms.lms_verify(pub, msg[:-1] + b"\x00", sig) is False


def test_lms_gives_false_for_a_released_view_and_never_raises(tmp_path):
    msg = b"m" * 40
    lms, pub, sig = _lms_signed(tmp_path, msg)
    hpub, hsig = (1).to_bytes(4, "big") + pub, (0).to_bytes(4, "big") + sig
    for which in range(3):
        args = [hpub, msg, hsig]
        view = memoryview(args[which])
        view.release()
        args[which] = view
        assert lms.hss_verify(*args) is False
        largs = [pub, msg, sig]
        view = memoryview(largs[which])
        view.release()
        largs[which] = view
        assert lms.lms_verify(*largs) is False
    assert lms.hss_verify(hpub, msg, hsig) is True


# --- a hash the code requires is a value; a refusal in any of its usual forms is not ------------------------------
@pytest.mark.parametrize("src, primitive", [
    ('def f(alg):\n    if alg != "md5":\n        raise ValueError(alg)\n', "MD5"),
    ('def f(alg):\n    if alg not in ("md5", "sha1"):\n        raise ValueError(alg)\n', "SHA-1"),
    ('def f(d):\n    if d.upper() != "MD5":\n        raise NotImplementedError\n', "MD5"),
    ('def f(a):\n    if a in ("md5", "sha1") and not LEGACY:\n        raise ValueError(a)\n', "MD5"),
    ('CHOICES = ["md5", "sha1", "sha256", "none"]\n', "MD5"),
    ('MODES = ("auto", "md5", "sha1")\n', "SHA-1"),
    ('SIZES = {"md5": 16}\n', "MD5"),
    ('SIZES = {"md5": 16, "sha1": 20, "default": 32}\n', "SHA-1"),
    ('def g():\n    yield "md5"\n', "MD5"),
    ('f = lambda: "sha1"\n', "SHA-1"),
    ('class S(Base, digest="md5"):\n    pass\n', "MD5"),
    ('run(*["md5"])\n', "MD5"),
    ('U = "http://www.w3.org/2001/04/xmldsig-more#md5"\n', "MD5"),
])
def test_a_hash_the_code_requires_or_lists_is_broken(tmp_path, src, primitive):
    assert (primitive, "BROKEN") in _pairs(tmp_path, src)


@pytest.mark.parametrize("src", [
    'REF = "https://en.wikipedia.org/wiki/MD5#Security"\n',
    'REF = "https://en.wikipedia.org/wiki/SHA-1#SHAttered"\n',
    'u = "https://example.com/api/md5/abc#top"\n',
    'p = "file:///data/checksums.md5#x"\n',
    'link(href="https://en.wikipedia.org/wiki/MD5#Collision_vulnerabilities")\n',
    'c = Column("md5", String(32))\n',
    'H = namedtuple("Hashes", ["md5", "sha1"])\n',
    'g = attrgetter("sha1")\n',
    'df = df.select("path", "md5")\n',
    'df = df.rename(columns={"hash": "md5"})\n',
    'w = ttk.Label(frame, text="MD5")\n',
    'def f(name):\n    return "md5" in name\n',
    'self.assertNotIn("MD5", name)\n',
    'req.add_header("X-Checksum-Sha1", digest)\n',
    'def ok(a):\n    if a in ("md5", "sha1"):\n        return False\n    return True\n',
    'def ok(a):\n    if a in ("md5", "sha1"):\n        log.error("weak")\n        assert False\n    return a\n',
    'def ok(a):\n    if a in ("md5", "sha1"):\n        with lock:\n            raise ValueError(a)\n',
    'ok = False if a in ("md5", "sha1") else True\n',
    'assert alg not in ("md5", "sha1"), "weak hash"\n',
    'with pytest.raises(ValueError):\n    make(alg="md5")\n',
    'LEGACY_HASHES = ("md5", "sha1")\ndef check(a):\n    if a in LEGACY_HASHES:\n        raise ValueError(a)\n',
    '_BAD = ("md5", "sha1")\n',
    'NOT_ALLOWED = ("md5", "sha1")\n',
    'GLOSSARY = {"md5": "an old hash", "sha1": "an old hash"}\n',
])
def test_a_hash_named_as_text_a_field_or_a_refusal_is_not_broken(tmp_path, src):
    got = _pairs(tmp_path, src)
    assert not got & {("MD5", "BROKEN"), ("SHA-1", "BROKEN")}, got


# --- an HMAC's hash has one reading -------------------------------------------------------------------------------
@pytest.mark.parametrize("src, primitive", [
    ("import hmac\nm = hmac.new(k, m, 'md5')\n", "MD5"),
    ("import hmac\nm = hmac.new(k, m, digestmod='sha1')\n", "SHA-1"),
    ("import hmac, hashlib\nm = hmac.new(k, m, hashlib.sha1)\n", "SHA-1"),
    ("from hmac import HMAC\nm = HMAC(k, m, 'md5')\n", "MD5"),
    ("MACS = ['hmac-sha1', 'hmac-sha2-256']\n", "SHA-1"),
    ("preferred_auths = ['CRAM-MD5', 'PLAIN', 'LOGIN']\n", "MD5"),
    ("imaplib.authenticate('CRAM-MD5', f)\n", "MD5"),
    ("supported.add('CRAM-MD5')\n", "MD5"),
])
def test_the_hash_of_a_stdlib_hmac_or_an_hmac_name_is_review(tmp_path, src, primitive):
    got = _pairs(tmp_path, src)
    assert (primitive, "REVIEW") in got and (primitive, "BROKEN") not in got


@pytest.mark.parametrize("src, primitive", [
    ("hotpath.configure(digest='sha1')\n", "SHA-1"),
    ("shotplot(digest='md5')\n", "MD5"),
    ("import hashlib\nh = hashlib.sha1(b'x')\n", "SHA-1"),
    ("AUTH = 'DIGEST-MD5'\n", "MD5"),
])
def test_a_name_that_only_contains_hmac_letters_is_not_an_hmac(tmp_path, src, primitive):
    assert (primitive, "BROKEN") in _pairs(tmp_path, src)


# --- an enum member chosen through a call keeps its status --------------------------------------------------------
_ENUM = "import enum\nclass Alg(enum.Enum):\n    RS256 = 1\n    ES256 = 2\n"


@pytest.mark.parametrize("use, primitive", [
    ("jwt.encode(c, k, headers={'alg': Alg.RS256})\n", "RSASSA-PKCS1-v1_5 (JWS RSnnn)"),
    ("def sign(m, alg=Alg.ES256):\n    return m\n", "ECDSA (JWS ESnnn)"),
    ("SIGNERS = {Alg.ES256: nacl_sign}\n", "ECDSA (JWS ESnnn)"),
    ("def f(kind, m):\n    if kind == Alg.RS256:\n        return backend.sign(m)\n", "RSASSA-PKCS1-v1_5 (JWS RSnnn)"),
])
def test_an_enum_member_that_selects_a_call_keeps_its_status(tmp_path, use, primitive):
    got = _pairs(tmp_path, _ENUM + use)
    assert (primitive, "VULNERABLE") in got and (primitive, "REVIEW") not in got


def test_an_enum_member_only_compared_is_review(tmp_path):
    got = _pairs(tmp_path, _ENUM + "def f(kind):\n    if kind == Alg.RS256:\n        x = 1\n")
    assert ("RSASSA-PKCS1-v1_5 (JWS RSnnn)", "REVIEW") in got


# --- a file that does not parse is listed on line 0 ---------------------------------------------------------------
@pytest.mark.parametrize("src", ["x = " + "-" * 1200 + "1\n", "x = " + "(" * 250 + "1" + ")" * 250 + "\n", "def (:\n"])
def test_a_file_that_does_not_parse_is_listed_on_line_0(tmp_path, src):
    rows = _rep(tmp_path, src).files_not_parsed
    assert [r["line"] for r in rows] == [0]


# --- the hash of an HMAC, a one-time password or an HMAC-based KDF: one status on the paths the reading follows ---
_PYCA = "from cryptography.hazmat.primitives import hashes, hmac\n"
_KDF = "from cryptography.hazmat.primitives import hashes\n"


@pytest.mark.parametrize("src, primitive", [
    ("import hashlib\nk = hashlib.pbkdf2_hmac('sha1', pw, salt, 1000)\n", "SHA-1"),
    ("import hashlib\nk = hashlib.pbkdf2_hmac(hash_name='md5', password=pw, salt=s, iterations=1)\n", "MD5"),
    ("from hashlib import pbkdf2_hmac\nk = pbkdf2_hmac('sha1', pw, salt, 1000)\n", "SHA-1"),
    (_PYCA + "h = hmac.HMAC(key, hashes.SHA1())\n", "SHA-1"),
    (_PYCA + "h = hmac.HMAC(key, hashes.MD5())\n", "MD5"),
    (_KDF + "from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC\n"
            "kdf = PBKDF2HMAC(algorithm=hashes.SHA1(), length=32, salt=s, iterations=1)\n", "SHA-1"),
    (_KDF + "from cryptography.hazmat.primitives.kdf.hkdf import HKDF\n"
            "kdf = HKDF(algorithm=hashes.SHA1(), length=32, salt=None, info=b'')\n", "SHA-1"),
    ("from Crypto.Hash import HMAC, SHA1\nh = HMAC.new(key, digestmod=SHA1)\n", "SHA-1"),
    ("from Crypto.Hash import HMAC, MD5\nh = HMAC.new(key, msg, MD5)\n", "MD5"),
    ("from Crypto.Protocol.KDF import PBKDF2\nfrom Crypto.Hash import SHA1\n"
     "k = PBKDF2(pw, salt, 32, count=1000, hmac_hash_module=SHA1)\n", "SHA-1"),
    ("import pyotp, hashlib\nt = pyotp.TOTP(s, digest=hashlib.sha1)\n", "SHA-1"),
    ("import pyotp, hashlib\nt = pyotp.HOTP(s, digest=hashlib.md5)\n", "MD5"),
    ("import hmac, hashlib\nhmac.new(k, m, lambda: hashlib.md5())\n", "MD5"),
    ("import hmac, hashlib\nhmac.new(k, m, lambda d=b'': hashlib.new('md5', d))\n", "MD5"),
    ("import hmac, hashlib\nhmac.new(k, m, getattr(hashlib, 'sha1'))\n", "SHA-1"),
    ("import hmac, functools\nmk = functools.partial(hmac.new, k, digestmod='md5')\n", "MD5"),
    ("import hmac\nfrom hashlib import sha1\nhmac.new(k, m, sha1)\n", "SHA-1"),
    ("import hmac\nfrom hashlib import md5\nhmac.new(k, m, digestmod=md5)\n", "MD5"),
    ('U = "http://www.w3.org/2000/09/xmldsig#hmac-sha1"\n', "SHA-1"),
    ('U = "http://www.w3.org/2001/04/xmldsig-more#hmac-md5"\n', "MD5"),
])
def test_the_hash_of_an_hmac_kdf_or_otp_is_review_in_every_library(tmp_path, src, primitive):
    got = _pairs(tmp_path, src)
    assert (primitive, "REVIEW") in got and (primitive, "BROKEN") not in got, got


@pytest.mark.parametrize("src, primitive", [
    (_KDF + "h = hashes.Hash(hashes.SHA1())\n", "SHA-1"),
    ("from Crypto.Hash import SHA1\nh = SHA1.new(data)\n", "SHA-1"),
    ("from Crypto.Hash import HMAC, SHA1\nh = HMAC.new(key, digestmod=SHA1)\nd = SHA1.new(data)\n", "SHA-1"),
    ("import hmac, hashlib\nhmac.new(hashlib.md5(k).digest(), m, 'sha256')\n", "MD5"),
    ("import hashlib\nh = hashlib.sha1(b'x')\n", "SHA-1"),
    ('U = "http://www.w3.org/2000/09/xmldsig#sha1"\n', "SHA-1"),
])
def test_a_hash_used_outside_an_hmac_stays_broken(tmp_path, src, primitive):
    assert (primitive, "BROKEN") in _pairs(tmp_path, src)


# --- a call's name positions are names; its keywords are values ---------------------------------------------------
@pytest.mark.parametrize("src, primitives", [
    ('f = Field(default="md5")\n', {"MD5"}),
    ('f = Field("sha1", description="hash")\n', {"SHA-1"}),
    ('c = Column(String(8), default="md5")\n', {"MD5"}),
    ('c = Column("alg", String(8), server_default="sha1")\n', {"SHA-1"}),
    ('r = hashers.select(algorithm="md5")\n', {"MD5"}),
    ('pool.drop(digest="sha1")\n', {"SHA-1"}),
    ('w = Label(frame, text="Hash", value="md5")\n', {"MD5"}),
    ('raises(digest="md5")\n', {"MD5"}),
    ('def f(alg):\n    if alg in ("md5", "sha1"):\n        return\n    raise ValueError(alg)\n', {"MD5", "SHA-1"}),
    ('def f(alg):\n    if alg == "md5":\n        return None\n    raise ValueError(alg)\n', {"MD5"}),
    ('ALGS = ("md5", "sha1")\np.add_argument("--alg", choices=ALGS)\ndef f(a):\n    if a in ALGS:\n        raise X\n',
     {"MD5", "SHA-1"}),
    ('CHOICES = ("none", "md5")\n', {"MD5"}),
    ('h = None if alg == "md5" else hashlib.new(alg)\n', {"MD5"}),
])
def test_a_value_beside_a_name_position_or_an_early_accept_is_read(tmp_path, src, primitives):
    got = _pairs(tmp_path, src)
    assert {(p, "BROKEN") for p in primitives} <= got, got


@pytest.mark.parametrize("src", [
    'ENABLED = {"md5": False}\n',
    'LABELS = {"md5": "MD5 (legacy)"}\n',
    'COLUMNS = ("default", "md5")\n',
    'FIELDS = ["login", "md5", "plain"]\n',
    'REF = "https://en.wikipedia.org/wiki/Cryptographic_hash_function#MD5"\n',
    'REF = "https://docs.example.org/hashes#sha-1"\n',
])
def test_a_flag_a_label_a_field_list_or_a_heading_is_not_broken(tmp_path, src):
    got = _pairs(tmp_path, src)
    assert not got & {("MD5", "BROKEN"), ("SHA-1", "BROKEN")}, got


# --- only the hash position of a known HMAC, OTP or KDF call is the MAC's hash; any other argument is a hash used ---
@pytest.mark.parametrize("src, primitive", [
    ("import hmac, hashlib\nok = hmac.compare_digest(hashlib.md5(a), b)\n", "MD5"),
    ("import hashlib\nhmac_cache.put(key, hashlib.md5(data))\n", "MD5"),
    ("import hashlib\nself.totp_store.save(hashlib.sha1(secret))\n", "SHA-1"),
    ("import hashlib\nfrom cryptography.hazmat.primitives.kdf.hkdf import HKDF\n"
     "from cryptography.hazmat.primitives import hashes\n"
     "k = HKDF(algorithm=hashes.SHA256(), length=32, salt=hashlib.md5(x), info=b'')\n", "MD5"),
    ("import hmac, hashlib\nh = hmac.new(hashlib.md5(k), m, 'sha256')\n", "MD5"),
    ("import hashlib\nf = pbkdf_fingerprint(hashlib.md5(d).digest(), hashlib.sha1)\n", "SHA-1"),
    ("import functools, hashlib\nmk = functools.partial(self.hmac_signer.sign, hashlib.md5)\n", "MD5"),
    ("sig = make_hmac(key, msg, 'sha1')\n", "SHA-1"),
    ("hmac_cache.put(key, 'md5')\n", "MD5"),
    ("from Crypto.Hash import HMAC, SHA1\nh = HMAC.new(SHA1.new(k).digest(), m)\n", "SHA-1"),
])
def test_a_hash_beside_an_hmac_that_is_not_its_hash_stays_broken(tmp_path, src, primitive):
    got = _pairs(tmp_path, src)
    assert (primitive, "BROKEN") in got and (primitive, "REVIEW") not in got, got


@pytest.mark.parametrize("src, primitive", [
    ("import hmac as H, hashlib\nH.new(k, m, hashlib.sha1)\n", "SHA-1"),
    ("import hmac as H, hashlib\nH.new(k, m, getattr(hashlib, 'md5'))\n", "MD5"),
    ("from hmac import new as mk\nmk(k, m, 'md5')\n", "MD5"),
    ("from hmac import digest\nd = digest(k, m, 'sha1')\n", "SHA-1"),
    ("from cryptography.hazmat.primitives import hashes, hmac\nh = hmac.HMAC(key, algorithm=hashes.SHA1())\n", "SHA-1"),
    ("from cryptography.hazmat.primitives.hmac import HMAC as H\nfrom cryptography.hazmat.primitives import hashes\n"
     "h = H(key, hashes.MD5())\n", "MD5"),
    ("from Crypto.Protocol.KDF import HKDF\nfrom Crypto.Hash import SHA1\nk = HKDF(secret, 32, salt, SHA1)\n", "SHA-1"),
    ("from Crypto.Protocol import KDF\nfrom Crypto.Hash import SHA1\nk = KDF.HKDF(secret, 32, salt, hashmod=SHA1)\n",
     "SHA-1"),
    ("import hmac, functools\nmk = functools.partial(hmac.new, k, m, 'md5')\n", "MD5"),
])
def test_the_hash_position_of_each_mac_library_is_review(tmp_path, src, primitive):
    got = _pairs(tmp_path, src)
    assert (primitive, "REVIEW") in got and (primitive, "BROKEN") not in got, got


def test_many_pycryptodome_imports_with_many_reads_take_time_in_proportion(tmp_path):
    n = 1024 * 1024 // 2
    src = ("from Crypto.Hash import SHA1\n" * (n // 29)) + ("HMAC.new(k, digestmod=SHA1)\n" * (n // 28))
    (tmp_path / "m.py").write_text(src, encoding="utf-8")
    t = time.process_time()
    rep = build_cbom(tmp_path)
    assert time.process_time() - t < 10 * SLOW
    assert ("SHA-1", "REVIEW") in {(c["primitive"], c["quantum"]) for c in rep.components}


# --- the keywords of a call that names fields, columns, widgets or test expectations ------------------------------
@pytest.mark.parametrize("src", [
    'from pydantic import BaseModel, Field\nclass C(BaseModel):\n    md5: str = Field(alias="MD5")\n',
    'from pydantic import Field\nh = Field(serialization_alias="sha1", validation_alias="md5")\n',
    'from sqlalchemy import Column, String\nh = Column(String(32), name="md5")\n',
    'from sqlalchemy import Column, String\nh = Column("md5", String(32), key="md5")\n',
    'df = df.drop(labels=["md5"], axis=1)\n',
    'from collections import namedtuple\nH = namedtuple(typename="H", field_names=["md5", "sha1"])\n',
    'import tkinter as tk\nw = tk.Label(root, name="md5")\n',
    'import pytest\ndef test():\n    with pytest.raises(ValueError, match="md5"):\n        f()\n',
    'import pytest\ndef test():\n    pytest.raises(ValueError, make, alg="md5")\n',
    'class T:\n    def test(self):\n        self.assertNotIn(alg, ["md5", "sha1"])\n',
    'df = df.rename({"md5": "checksum"}, axis="columns")\n',
    'df = df.rename({"md5": "checksum", "sha1": "sum"})\n',
    'M = {"md5": "checksum"}\n',
    'SPEED = {"md5": "fast", "sha1": "slow"}\n',
])
def test_a_name_keyword_of_a_field_column_or_test_call_is_not_a_value(tmp_path, src):
    got = _pairs(tmp_path, src)
    assert not got & {("MD5", "BROKEN"), ("SHA-1", "BROKEN")}, got


@pytest.mark.parametrize("src, primitive", [
    ('from pydantic import Field\nh = Field(alias="h", default="md5")\n', "MD5"),
    ('from sqlalchemy import Column, String\nh = Column(String(8), name="h", server_default="sha1")\n', "SHA-1"),
    ('w = Label(frame, name="h", value="md5")\n', "MD5"),
    ('import pytest\ndef test():\n    with pytest.raises(KeyError):\n        d["x"]\n    assert make(alg="sha1")\n', "SHA-1"),
])
def test_a_value_keyword_beside_a_name_keyword_is_read(tmp_path, src, primitive):
    assert (primitive, "BROKEN") in _pairs(tmp_path, src)


# --- tables and lists of hashes written as text -----------------------------------------------------------------
@pytest.mark.parametrize("src, expected", [
    ('PREFIX = {"md5": "3020300c06082a864886f70d020505000410", "sha1": "3021300906052b0e03021a05000414"}\n',
     {("MD5", "BROKEN"), ("SHA-1", "BROKEN")}),
    ('ENABLED = {"md5": True}\n', {("MD5", "BROKEN")}),
    ('p.add_argument("--hash", choices=["auto", "md5"])\n', {("MD5", "BROKEN")}),
    ('MECHS = ["NTLM", "CRAM-MD5"]\n', {("MD5", "REVIEW")}),
    ('preferred_auths = ["CRAM-MD5", "PLAIN", "LOGIN"]\n', {("MD5", "REVIEW")}),
    ('ALGS = ("default", "md5", "sha1")\n', {("MD5", "BROKEN"), ("SHA-1", "BROKEN")}),
])
def test_a_table_or_list_of_hashes_written_as_text_is_read(tmp_path, src, expected):
    got = _pairs(tmp_path, src)
    assert expected <= got, got


# --- an address names an algorithm only in a W3C algorithm namespace ---------------------------------------------
@pytest.mark.parametrize("src", [
    'SPEC = "https://www.w3.org/TR/xmldsig-core1/#sec-SHA-1"\n',
    'SPEC = "https://www.w3.org/TR/xmlenc-core1/#sec-SHA1"\n',
    'SPEC = "https://www.w3.org/TR/2008/REC-xmldsig-core-20080610/#sec-SHA-1"\n',
])
def test_a_w3c_specification_heading_is_not_an_algorithm(tmp_path, src):
    got = _pairs(tmp_path, src)
    assert not got & {("MD5", "BROKEN"), ("SHA-1", "BROKEN")}, got


@pytest.mark.parametrize("src, primitive", [
    ('ALG = "http://www.w3.org/2009/xmldsig11#dsa-sha1"\n', "SHA-1"),
    ('ALG = "http://www.w3.org/2001/04/xmldsig-more#rsa-md5"\n', "MD5"),
    ('ALG = "http://WWW.W3.ORG/2000/09/xmldsig#sha1"\n', "SHA-1"),
    ('ALG = "http://www.w3.org/2000/09/xmldsig#dsa-sha1"\n', "SHA-1"),
    ('ALG = "http://w3.org/2000/09/xmldsig#rsa-sha1"\n', "SHA-1"),
])
def test_a_w3c_algorithm_identifier_is_read(tmp_path, src, primitive):
    assert (primitive, "BROKEN") in _pairs(tmp_path, src)


def test_a_w3c_namespace_path_on_another_host_is_not_an_algorithm(tmp_path):
    got = _pairs(tmp_path, 'A = "https://evil.example/w3.org/2000/09/xmldsig#sha1"\n')
    assert not got & {("SHA-1", "BROKEN"), ("SHA-1", "REVIEW")}, got


# --- the hash position of each OTP, KDF and `partial` form, by the library's documented signature ----------------
_TF = "from cryptography.hazmat.primitives import hashes\nfrom cryptography.hazmat.primitives.twofactor."


@pytest.mark.parametrize("src, primitive", [
    (_TF + "totp import TOTP\nt = TOTP(key, 6, hashes.SHA1(), 30)\n", "SHA-1"),
    (_TF + "totp import TOTP\nt = TOTP(key, 6, algorithm=hashes.SHA1(), time_step=30)\n", "SHA-1"),
    (_TF + "hotp import HOTP\nt = HOTP(key, 6, hashes.SHA1())\n", "SHA-1"),
    (_TF + "hotp import HOTP\nt = HOTP(key, 6, algorithm=hashes.MD5())\n", "MD5"),
    ("from cryptography.hazmat.primitives import hashes\nfrom cryptography.hazmat.primitives.twofactor import totp\n"
     "t = totp.TOTP(key, 6, algorithm=hashes.SHA1(), time_step=30)\n", "SHA-1"),
    (_TF + "totp import *\nt = TOTP(key, 6, algorithm=hashes.SHA1(), time_step=30)\n", "SHA-1"),
    ("import pyotp, hashlib\nt = pyotp.TOTP(s, 6, hashlib.sha1)\n", "SHA-1"),
    ("import pyotp, hashlib\nt = pyotp.HOTP(s, 6, hashlib.md5)\n", "MD5"),
    ("from Crypto.Protocol.KDF import PBKDF2\nfrom Crypto.Hash import SHA1\nk = PBKDF2(pw, salt, 16, 1000, None, SHA1)\n",
     "SHA-1"),
    ("from django.utils.crypto import salted_hmac\nh = salted_hmac(key_salt, value, secret, algorithm='sha1')\n",
     "SHA-1"),
    ("from cryptography.hazmat.primitives import hashes\n"
     "from cryptography.hazmat.primitives.kdf.concatkdf import ConcatKDFHMAC\n"
     "k = ConcatKDFHMAC(hashes.SHA1(), 32, None, b'')\n", "SHA-1"),
    ("from cryptography.hazmat.primitives import hashes\nfrom cryptography.hazmat.primitives.kdf.kbkdf import KBKDFHMAC\n"
     "k = KBKDFHMAC(algorithm=hashes.SHA1(), mode=m, length=32, rlen=4, llen=4, location=c, label=b'', context=b'',"
     " fixed=None)\n", "SHA-1"),
    ("from cryptography.hazmat.primitives.hmac import *\nfrom cryptography.hazmat.primitives import hashes\n"
     "m = HMAC(key, hashes.SHA1())\n", "SHA-1"),
    ("import functools, hmac\nmk = functools.partial(functools.partial(hmac.new, k), m, 'md5')\n", "MD5"),
    ("import functools, hmac\nmk = functools.partial(functools.partial(hmac.new, k), digestmod='md5')\n", "MD5"),
    ("from functools import partial as P\nimport hmac\nmk = P(hmac.new, k, m, 'md5')\n", "MD5"),
])
def test_the_hash_of_an_otp_a_kdf_or_a_partial_is_review_at_its_documented_position(tmp_path, src, primitive):
    got = _pairs(tmp_path, src)
    assert (primitive, "REVIEW") in got and (primitive, "BROKEN") not in got, got


@pytest.mark.parametrize("src, primitive", [
    ("import hashlib\n" + _TF + "totp import TOTP\nt = TOTP(hashlib.md5(s), 6, hashes.SHA256(), 30)\n", "MD5"),
    (_TF + "totp import TOTP\nt = TOTP(key, 6, hashes.SHA256(), 30, digest=hashes.SHA1())\n", "SHA-1"),
    ("import pyotp, hashlib\nt = pyotp.TOTP(s, 6, hashlib.sha256, hashlib.md5(n))\n", "MD5"),
    ("import pyotp, hashlib\nt = pyotp.TOTP(s, algorithm=hashlib.sha1)\n", "SHA-1"),
    ("import hashlib\nfrom Crypto.Protocol.KDF import PBKDF2\nk = PBKDF2(pw, hashlib.md5(x), 16, 1000)\n", "MD5"),
    ("from django.utils.crypto import salted_hmac\nh = salted_hmac('sha1', value)\n", "SHA-1"),
    ("from cryptography.hazmat.primitives import hashes\n"
     "from cryptography.hazmat.primitives.kdf.concatkdf import ConcatKDFHash\nk = ConcatKDFHash(hashes.SHA1(), 32, b'')\n",
     "SHA-1"),
    ("from cryptography.hazmat.primitives.hmac import *\nfrom cryptography.hazmat.primitives import hashes\n"
     "m = HMAC(key, hashes.SHA256(), hashes.SHA1())\n", "SHA-1"),
    ("import functools, hmac, hashlib\nmk = functools.partial(functools.partial(hmac.new, k), hashlib.md5(m))\n",
     "MD5"),
    ("import functools, hmac, hashlib\n"
     "mk = functools.partial(functools.partial(hmac.new, k, m, 'sha256'), hashlib.md5(x))\n", "MD5"),
    ("from functools import partial as P\nimport hmac, hashlib\nmk = P(hmac.new, hashlib.md5(k))\n", "MD5"),
    ("import functools, hashlib\n"
     "k = functools.partial(functools.partial(hashlib.pbkdf2_hmac, 'sha256', pw), hashlib.md5(s))\n", "MD5"),
    ("import functools, hmac\nmk = functools.partial(functools.partial(hmac.new, *a), m, 'md5')\n", "MD5"),
    ("import hmac\nm = hmac.new(*a, k, 'md5')\n", "MD5"),
    ("from cryptography.hazmat.primitives import hashes, hmac\nh = hmac.HMAC(*a, hashes.SHA1())\n", "SHA-1"),
])
def test_a_hash_beside_an_otp_kdf_or_partial_position_stays_broken(tmp_path, src, primitive):
    got = _pairs(tmp_path, src)
    assert (primitive, "BROKEN") in got and (primitive, "REVIEW") not in got, got


# --- what a test expects to fail is not a use ---------------------------------------------------------------------
_UT = "import hashlib, hmac, unittest\nclass T(unittest.TestCase):\n    def test(self):\n"


@pytest.mark.parametrize("src", [
    _UT + "        self.assertRaises(ValueError, hashlib.new, 'md5')\n",
    _UT + "        self.assertRaises(ValueError, make, alg='sha1')\n",
    _UT + "        self.assertRaises(ValueError, lambda: hashlib.new('md5'))\n",
    _UT + "        self.assertRaisesRegex(ValueError, 'unsupported', hashlib.new, 'sha1')\n",
    _UT + "        with self.assertRaisesRegex(ValueError, 'md5'):\n            f()\n",
    _UT + "        with self.assertRaises(ValueError):\n            hashlib.new('md5')\n",
    "import hmac, pytest\ndef test():\n    with pytest.raises(ValueError):\n        hmac.new(k, m, 'md5')\n",
    "import pytest\ndef test():\n    pytest.raises(ValueError, make, 'md5')\n",
    "from pytest import raises\nimport hashlib\ndef test():\n    raises(ValueError, hashlib.new, 'md5')\n",
    "from pytest import raises as r\nimport hashlib\ndef test():\n    r(ValueError, hashlib.new, 'md5')\n",
    "import pytest as pt, hashlib\ndef test():\n    pt.raises(ValueError, hashlib.new, 'md5')\n",
    "from pytest import raises\nimport hashlib\ndef test():\n    with raises(ValueError):\n        hashlib.new('md5')\n",
])
def test_what_a_test_expects_to_fail_is_not_a_use(tmp_path, src):
    got = _pairs(tmp_path, src)
    assert not got & {("MD5", "BROKEN"), ("MD5", "REVIEW"), ("SHA-1", "BROKEN"), ("SHA-1", "REVIEW")}, got


@pytest.mark.parametrize("src, primitive", [
    ("import hashlib, pytest\ndef test():\n    with pytest.raises(KeyError):\n        d['x']\n    hashlib.new('md5')\n",
     "MD5"),
    ("import hashlib, pytest\ndef test():\n    h = hashlib.md5()\n    with pytest.raises(KeyError):\n        d['x']\n", "MD5"),
    ("import hashlib\ndef test():\n    with open('f') as f:\n        hashlib.new('md5')\n", "MD5"),
    ("import hashlib\nwith ctx.raises_on_error():\n    hashlib.new('md5')\n", "MD5"),
    ("import hashlib\ndef raises(*a):\n    pass\nraises(ValueError, hashlib.new, 'md5')\n", "MD5"),
    (_UT + "        self.assertEqual(hashlib.new('sha1').name, 'sha1')\n", "SHA-1"),
])
def test_a_use_beside_what_a_test_expects_to_fail_is_read(tmp_path, src, primitive):
    assert (primitive, "BROKEN") in _pairs(tmp_path, src)


def test_only_md5_and_sha1_are_left_unread_where_a_test_expects_a_failure(tmp_path):
    src = (_UT.replace("import hashlib", "import ssl, hashlib") + "        with self.assertRaises(ValueError):\n"
           "            ctx.maximum_version = ssl.TLSVersion.TLSv1\n"
           "        self.assertRaises(TypeError, hashlib.scrypt, b'pw')\n"
           "        with self.assertRaises(ValueError):\n            hashlib.file_digest(f, 'sha256')\n")
    got = _pairs(tmp_path, src)
    assert {("TLS 1.0 (TLSVersion)", "BROKEN"), ("scrypt", "REVIEW"), ("SHA-256", "SAFE")} <= got, got


# --- tables of placeholders, lists of choices and mechanisms, `onupdate=`, a refused `frozenset` ---------------------
@pytest.mark.parametrize("src", [
    "RATING = {'md5': 'bad', 'sha1': 'bad'}\n",
    "GRADE = {'md5': 'F', 'sha1': 'E'}\n",
    "DIGESTS = {'md5': '', 'sha1': ''}\n",
    "LABELS = {'md5': 'MD5 hash', 'sha1': 'SHA-1 hash'}\n",
    "ENABLED = {'md5': 0}\n",
    "ENABLED = {'md5': 0.0}\n",
    "WEAK = frozenset({'md5', 'sha1'})\ndef check(a):\n    if a in WEAK:\n        raise ValueError(a)\n",
    "BAD = set(['md5'])\ndef check(a):\n    if a in BAD:\n        raise ValueError(a)\n",
    "LEGACY = frozenset({'md5', 'sha1'})\ndef check(a):\n    if a in LEGACY:\n        raise ValueError(a)\n",
])
def test_a_table_of_placeholders_or_a_refused_collection_is_not_a_use(tmp_path, src):
    got = _pairs(tmp_path, src)
    assert not got & {("MD5", "BROKEN"), ("SHA-1", "BROKEN")}, got


@pytest.mark.parametrize("src, expected", [
    ("PREFIX = {'md5': '0a', 'sha1': '1f'}\n", {("MD5", "BROKEN"), ("SHA-1", "BROKEN")}),
    ("IDS = {'md5': '0x1', 'sha1': '0x2'}\n", {("MD5", "BROKEN"), ("SHA-1", "BROKEN")}),
    ("SIZES = {'md5': '16', 'sha1': '20'}\n", {("MD5", "BROKEN"), ("SHA-1", "BROKEN")}),
    ("ENABLED = {'md5': 1}\n", {("MD5", "BROKEN")}),
    ("MODES = ['off', 'md5']\n", {("MD5", "BROKEN")}),
    ("MODES = ('disabled', 'sha1')\n", {("SHA-1", "BROKEN")}),
    ("MODES = ['null', 'md5']\n", {("MD5", "BROKEN")}),
    ("MECHS = ['PLAIN', 'DIGEST-MD5']\n", {("MD5", "BROKEN")}),
    ("from sqlalchemy import Column, String\nh = Column(String, onupdate='md5')\n", {("MD5", "BROKEN")}),
    ("ALLOWED = frozenset({'md5', 'sha1'})\ndef check(a):\n    if a not in ALLOWED:\n        raise ValueError(a)\n",
     {("MD5", "BROKEN"), ("SHA-1", "BROKEN")}),
    ("LEGACY = frozenset({'md5', 'sha1'})\nchoices = LEGACY\ndef check(a):\n    if a in LEGACY:\n        raise ValueError(a)\n",
     {("MD5", "BROKEN"), ("SHA-1", "BROKEN")}),
])
def test_a_table_of_values_a_list_of_choices_or_mechanisms_and_onupdate_are_read(tmp_path, src, expected):
    got = _pairs(tmp_path, src)
    assert expected <= got, got


# --- what a test expects to fail: only the strings given straight to the expected call are left unread ----------
_PY = "import hashlib, pytest\nfrom cryptography.hazmat.primitives import hashes\ndef test():\n"


@pytest.mark.parametrize("src, primitive", [
    (_UT + "        self.assertRaises(ValueError, check, hashlib.md5(pw).hexdigest())\n", "MD5"),
    (_PY + "    pytest.raises(ValueError, f, hashlib.md5(b'x'))\n", "MD5"),
    (_PY + "    pytest.raises(ValueError, f, hashes.SHA1())\n", "SHA-1"),
    (_PY + "    with pytest.raises(ValueError):\n        tok = hashlib.sha1(secret).hexdigest()\n        check(tok)\n",
     "SHA-1"),
    (_PY + "    with pytest.raises(ValueError):\n        check(hashlib.md5(pw).hexdigest())\n", "MD5"),
    (_PY + "    with pytest.raises(ValueError):\n        hashlib.md5(b'x')\n", "MD5"),
    (_PY + "    with pytest.raises(TypeError):\n        hashlib.md5('text')\n", "MD5"),
    (_UT + "        self.assertRaises(ValueError, lambda: hashlib.md5())\n", "MD5"),
    ("import pytest, hashlib\nwith pytest.raises(ImportError):\n    import _md5\n    def fallback(b):\n"
     "        return hashlib.md5(b).digest()\n", "MD5"),
    ("import hashlib\nwith guard.raises(KeyError):\n    digest = hashlib.md5(data).hexdigest()\n", "MD5"),
    ("import hashlib\nwith guard.raises(KeyError):\n    hashlib.new('md5')\n", "MD5"),
    (_UT + "        with self.raises(ValueError):\n            hashlib.new('md5')\n", "MD5"),
    (_PY + "    with pytest.raises(ValueError):\n        use(load(x, 'md5'))\n", "MD5"),
    (_PY + "    pytest.raises(ValueError, use, load(x, 'md5'))\n", "MD5"),
    (_PY + "    with pytest.raises(ValueError):\n        for a in ('md5',):\n            hashlib.new(a)\n", "MD5"),
])
def test_a_hash_a_test_computes_beside_an_expected_failure_is_read(tmp_path, src, primitive):
    assert (primitive, "BROKEN") in _pairs(tmp_path, src)


@pytest.mark.parametrize("src", [
    "import hashlib\ndef test(case):\n    case.assertRaises(ValueError, hashlib.new, 'md5')\n",
    _UT + "        self.assertRaisesRegexp(ValueError, 'x', hashlib.new, 'md5')\n",
    "import pytest, hashlib\nasync def test():\n    async with pytest.raises(ValueError):\n        hashlib.new('md5')\n",
    _PY + "    with pytest.raises(ValueError):\n        hashlib.new('SHA-1')\n",
    _PY + "    with pytest.raises(ValueError, match='md5'):\n        f()\n",
    _PY + "    pytest.raises(ValueError, sign, 'rsa-sha1')\n",
    _PY + "    pytest.raises(ValueError, make, digestmod='hmac-sha1')\n",
])
def test_a_hash_named_to_a_call_a_test_expects_to_fail_is_not_a_use(tmp_path, src):
    got = _pairs(tmp_path, src)
    assert not got & {("MD5", "BROKEN"), ("MD5", "REVIEW"), ("SHA-1", "BROKEN"), ("SHA-1", "REVIEW")}, got


@pytest.mark.parametrize("name, primitive", [
    ("sha1WithRSAEncryption", "SHA-1"), ("MD5withRSA", "MD5"), ("ecdsa-with-SHA1", "SHA-1")])
@pytest.mark.parametrize("region", [
    _PY + "    with pytest.raises(ValueError):\n        use('{}')\n",
    _PY + "    pytest.raises(ValueError, f, '{}')\n",
    _UT + "        self.assertRaises(ValueError, f, '{}')\n",
])
def test_a_signature_name_that_holds_md5_or_sha1_is_read_where_a_test_expects_a_failure(tmp_path, region, name,
                                                                                         primitive):
    assert (primitive, "BROKEN") in _pairs(tmp_path, region.format(name))


def test_the_hash_beside_an_expected_failure_is_left_unread_at_its_call_only(tmp_path):
    # the hash the string names is not kept at the expected call; a hash given to it in another form is
    src = _PY.replace("pytest", "hmac, pytest", 1) + "    with pytest.raises(ValueError):\n" \
        "        hmac.new(b'k', 'md5', hashlib.sha1)\n"
    got = _pairs(tmp_path, src)
    assert ("SHA-1", "REVIEW") in got and not got & {("MD5", "BROKEN"), ("MD5", "REVIEW")}, got


def test_a_call_a_test_expects_to_fail_given_another_string_keeps_its_own_row(tmp_path):
    # only a string that names MD5 or SHA-1 leaves the expected call's row out; `'text'` names none
    src = _PY + "    with pytest.raises(TypeError):\n        hashlib.md5('text')\n"
    rows = {(c["line"], c["primitive"], c["detail"]) for c in _rep(tmp_path, src).components}
    assert (5, "MD5", "hashlib.md5(...)") in rows, rows


@pytest.mark.parametrize("src, status", [
    ("from cryptography.hazmat.primitives import hashes\nimport cryptography.hazmat.primitives.twofactor.totp as tt\n"
     "t = tt.TOTP(key, 6, algorithm=hashes.SHA1(), time_step=30)\n", "REVIEW"),
    ("from cryptography.hazmat.primitives import hashes\nimport cryptography.hazmat.primitives.twofactor.totp\n"
     "t = cryptography.hazmat.primitives.twofactor.totp.TOTP(key, 6, algorithm=hashes.SHA1(), time_step=30)\n",
     "REVIEW"),
])
def test_pyca_totp_under_an_import_name_or_its_dotted_name_is_pyca(tmp_path, src, status):
    assert ("SHA-1", status) in _pairs(tmp_path, src)


@pytest.mark.parametrize("src, broken", [
    ("WEAK_HASHES = frozenset({'md5', 'sha1'})\ndef names():\n    return sorted(WEAK_HASHES)\n", False),
    ("HASHES = frozenset({'md5', 'sha1'})\ndef names():\n    return sorted(HASHES)\n", True),
    ("WEAK = register({'md5', 'sha1'})\n", True),
    ("NAMES = {'md5': 'ГОСТ', 'sha1': 'ГОСТ'}\n", True),
    ("MODES = ['default', 'off', 'md5']\n", True),
    ("A = 'https://evilw3.org/2000/09/xmldsig#sha1'\n", False),
])
def test_a_refusal_name_a_non_ascii_value_a_choice_word_and_the_w3c_host_read_as_stated(tmp_path, src, broken):
    got = _pairs(tmp_path, src)
    assert bool(got & {("MD5", "BROKEN"), ("SHA-1", "BROKEN")}) is broken, got


# --- the written form decides: md5 / sha1 as a word of its own is left unread at the expected call; a signature
# algorithm's name joined with `with` is read there as anywhere ------------------------------------------------------
_REGIONS = [
    _PY + "    with pytest.raises(ValueError):\n        use('{}')\n",
    _PY + "    pytest.raises(ValueError, use, '{}')\n",
    _UT + "        self.assertRaises(ValueError, use, '{}')\n",
]


@pytest.mark.parametrize("name", ["dsa-sha1", "RSA-MD5", "sha1-rsa", "DIGEST-MD5", "SCRAM-SHA-1"])
@pytest.mark.parametrize("region", _REGIONS)
def test_a_hash_set_off_by_a_hyphen_is_left_unread_at_a_call_a_test_expects_to_fail(tmp_path, region, name):
    hashes = {("MD5", "BROKEN"), ("MD5", "REVIEW"), ("SHA-1", "BROKEN"), ("SHA-1", "REVIEW")}
    got = _pairs(tmp_path, region.format(name))
    assert not got & hashes, got
    # the same string outside a region is read
    assert _pairs(tmp_path, _PY + f"    use('{name}')\n") & hashes


@pytest.mark.parametrize("name, primitive", [("SHA1withECDSA", "SHA-1"), ("dsa-with-sha1", "SHA-1")])
@pytest.mark.parametrize("region", _REGIONS)
def test_a_signature_name_joined_with_with_is_read_where_a_test_expects_a_failure(tmp_path, region, name,
                                                                                  primitive):
    assert (primitive, "BROKEN") in _pairs(tmp_path, region.format(name))


# --- each part of the expected-failure rule, as stated: which statements of a `with` body, what a lambda gives, the
# other algorithms at the expected call, an `await`, a method named `assertRaises` on any object ----------------------
_PTH = "import hashlib, hmac, pytest\ndef test():\n"


@pytest.mark.parametrize("src, present, absent", [
    # every other algorithm at the expected call itself is read
    (_PTH + "    with pytest.raises(ValueError):\n        hmac.new(b'k', 'md5', 'sha256')\n",
     {(4, "HMAC", "SAFE"), (4, "SHA-256", "SAFE")}, {"MD5"}),
    # every statement of the body that is only a call, the first and the last
    (_PTH + "    with pytest.raises(ValueError):\n        hashlib.new('md5', data)\n        check(x)\n", set(), {"MD5"}),
    (_PTH + "    with pytest.raises(ValueError):\n        check(x)\n        hashlib.new('md5')\n", set(), {"MD5"}),
    # an `await` is another statement of the body, and is read
    ("import pytest\nasync def test(client):\n    async with pytest.raises(ValueError):\n"
     "        await client.digest('md5')\n", {(4, "MD5", "BROKEN")}, set()),
    # a lambda: only the strings given straight to the call that is its body
    (_UT + "        self.assertRaises(ValueError, lambda: use(load(x, 'md5')))\n", {(4, "MD5", "BROKEN")}, set()),
    (_UT + "        self.assertRaises(ValueError, lambda: hashlib.new('md5').digest)\n", {(4, "MD5", "BROKEN")}, set()),
    (_UT + "        self.assertRaises(ValueError, lambda: 'md5')\n", {(4, "MD5", "BROKEN")}, set()),
    # a method named assertRaises on any object, a class of the scanned code's own included; a function is not one
    ("import hashlib\nclass Rule:\n    def assertRaises(self, e, f, *a):\n        return f(*a)\n"
     "Rule().assertRaises(ValueError, hashlib.new, 'md5')\n", set(), {"MD5"}),
    ("import hashlib\ndef assertRaises(e, f, *a):\n    return f(*a)\nassertRaises(ValueError, hashlib.new, 'md5')\n",
     {(4, "MD5", "BROKEN")}, set()),
])
def test_each_part_of_the_expected_failure_rule_reads_as_stated(tmp_path, src, present, absent):
    got = _got(tmp_path, src)
    assert present <= got, got
    assert not {p for _, p, _ in got} & absent, got


def test_the_self_scan_line_names_both_checks_it_leaves_out(tmp_path):
    # a copy of this tool's own source: neither the token sweep nor the armour check is run on it, and the report
    # says both; a file with one more line is read in full
    src = Path(cbom.__file__).read_bytes()
    (tmp_path / "a").mkdir()
    (tmp_path / "a" / "copy.py").write_bytes(src)
    own = build_cbom(tmp_path / "a", label="t")
    assert own.self_scan_suppressed
    line =[ln for ln in cbom.render_markdown(own).splitlines() if "Self-scan" in ln]
    assert len(line) == 1 and "token sweep" in line[0] and "armour (PEM) check" in line[0], line
    (tmp_path / "b").mkdir()
    (tmp_path / "b" / "copy.py").write_bytes(src + b"X = 1\n")
    other = build_cbom(tmp_path / "b", label="t")
    assert not other.self_scan_suppressed
    assert len(other.components) > len(own.components)
    assert "Self-scan" not in cbom.render_markdown(other)

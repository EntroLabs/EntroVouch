"""key_provenance: key names in every spelling, archives not read to the end, no secret in any output, what a PEM body
is, YAML and JSON lists, assignment lookups in linear time, and findings in file order.

Armour and values shaped like credentials are assembled at run time, so this file holds no string a secret scanner
(this package's own included) would read as a key.
"""
from __future__ import annotations

import ast
import base64
import io
import json
import random
import re
import time
import zipfile
from pathlib import Path

import pytest

from entrovouch import key_provenance as kp
from entrovouch.key_provenance import scan_key_provenance
from _speed import SLOW

_ARM = "-----" + "BEGIN"
_END = "-----" + "END"


def _armour(kind: str = "RSA PRIVATE KEY") -> tuple[str, str]:
    return f"{_ARM} {kind}-----", f"{_END} {kind}-----"


def _body(seed: int = 7, n: int = 600) -> list[str]:
    rng = random.Random(seed)
    b64 = base64.b64encode(bytes(rng.randrange(256) for _ in range(n))).decode()
    return [b64[i:i + 64] for i in range(0, len(b64), 64)]


def _pem(kind: str = "RSA PRIVATE KEY", seed: int = 7) -> str:
    begin, end = _armour(kind)
    return begin + "\n" + "\n".join(_body(seed)) + "\n" + end + "\n"


def _scan(tmp_path: Path, files: dict) -> kp.KeyProvenanceReport:
    for rel, content in files.items():
        p = tmp_path / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(content if isinstance(content, bytes) else content.encode("utf-8"))
    return scan_key_provenance(tmp_path, label="t")


# ===================================================================================== key names in every spelling

# Every key-word name the existing key_provenance tests use, in its snake_case spelling.
SNAKE_NAMES = sorted(set("""
ADMIN_PASSWORD API_KEY API_SECRET API_TOKEN APP_SECRET AUTH_TOKEN AUTH_TOKEN_PLACEHOLDER AWS_SECRET_ACCESS_KEY BLOB_KEY
CLIENT_REQUEST_TOKEN CONFIGFILE_KEY CONTENT_TYPE_KEY DATABASE_PASSWORD DATASTREAM_SALT DBT_TAG_KEY DB_API_KEY
DB_CLIENT_SECRET DB_PASSWORD DEFAULT_TOKEN_MODEL ENT_START_TOKEN ENV_VAR_KEY EVENTS_SALT EXAMPLE_PATCH_SIGNING_KEY
FLAG_KEY GITHUB_TOKEN GOOD_KEY HKDF_INFO_HMAC HMAC_KEY ID_KEY ID_TOKEN ID_TOKEN_ISSUER JWT_SECRET KEY_FORMS KEY_ID
KEY_ORDER KEY_SCHEMA MARKUP_MODE_KEY METADATA_KEY MYSQL_PASSWORD NO_TOKEN OPENAI_API_KEY OTHER_SALT PASSWORD_FIELD
PEM_KEY PERSON_KEY POSTGRES_PASSWORD PRIVATE_KEY PVE_PASSWORD PVE_TOKEN_VALUE PYPI_PASSWORD ROBOTS_TOKEN_ONLY ROOT_KEY
RUSTFS_SECRET_KEY S3_SECRET_KEY SALT_COLUMN SECRET_FILE SECRET_KEY SIGNING_ALGORITHM SIGNING_KEY STRIPE_SECRET_KEY
TABLE_KEY TEST_FLAG_KEY TEST_KEY TEST_KEY_SIZE TOKEN_HEADER TOKEN_MANIPULATION TOKEN_URL TWINE_PASSWORD
VALIDATOR_CONFIG_KEY WEBHOOK_KEY _FAKE_DATABRICKS_TOKEN _KEY_ENV _SIGNING_SECRET _VECTOR_KEY _local_key _signing_key
aes_key api_key api_secret api_token aws_access_key_id aws_secret_access_key chap_password child_list_key
claim_hmac_key clear_key client_secret cloud_password deploy_key eval_key exclusive_start_key expected_seed_mask
ext_key_description_oid fake_token hash_key hmac_digest hmac_key jp_key key_attribute key_count key_derivation
key_expr key_expression key_handle key_height lock_key mask_token meta_schema_key my_token_value parent_key
password_cloud primary_key priv_key private_key private_key_id provider_key public_key redis_key
resident_key_requirement retrieve_token robots_token_only secret_key secret_path secret_token server_key
server_ssl_key signing_algorithm signing_key split_token storage_key stream_key super_secret_key targeting_key
token_endpoint token_value watch_key sort_key cache_key key_name partition_key foreign_key password_hint
password secret token key salt seed passphrase signing_secret db_password client_id
""".split()))

VALUES = ["Zq9Xv2Lp8RtY4mWnQ7", "customer", "user_profile_v2", "bedcfb5a011ebc84", "TestRefreshKey",
          "APP_SECRET_KEY", "config/ssl/server.key", "550e8400-e29b-41d4-a716-446655440000", "dev", "password",
          "secret", "changeit123", "${VAULT_TOKEN}", "required", "Table", "123456", "MustBe8Chars"]


def _camel(snake: str) -> str:
    lead = len(snake) - len(snake.lstrip("_"))
    parts = snake[lead:].lower().split("_")
    return "_" * lead + parts[0] + "".join(p.capitalize() for p in parts[1:])


def _pascal(snake: str) -> str:
    lead = len(snake) - len(snake.lstrip("_"))
    return "_" * lead + "".join(p.capitalize() for p in snake[lead:].lower().split("_"))


def _respellings(name: str) -> list[tuple[str, str, str]]:
    """(twin, respelled, how): camelCase and PascalCase against the lower-case snake_case twin; kebab-case and the
    dotted form against the name as written."""
    out = []
    parts = name.lstrip("_").split("_")
    if all(p and p[0].isalpha() for p in parts[1:]):
        out += [(name.lower(), _camel(name), "camel"), (name.lower(), _pascal(name), "pascal")]
    lead = len(name) - len(name.lstrip("_"))
    out += [(name, name[:lead] + name[lead:].replace("_", "-"), "kebab"),
            (name, name[:lead] + name[lead:].replace("_", "."), "dotted")]
    return [o for o in out if o[1] != o[0]]


def _identifier(name: str) -> bool:
    return name.isidentifier()


# Each container turns (name, value) into one line of a file; the finding's line maps back to the pair.
_PY = {
    "assign": lambda n, v: f'{n} = "{v}"',
    "attribute": lambda n, v: f'o.{n} = "{v}"',
    "default": lambda n, v: f'def f_(\n    {n}="{v}"): pass',
    "kwarg": lambda n, v: f'call({n}="{v}")',
    "dict": lambda n, v: f'd_ = {{"{n}": "{v}"}}',
    "subscript": lambda n, v: f'cfg["{n}"] = "{v}"',
    "setattr": lambda n, v: f'setattr(o, "{n}", "{v}")',
    "getenv": lambda n, v: f'os.getenv("{n}", "{v}")',
}
_IDENTIFIER_ONLY = {"assign", "attribute", "default", "kwarg"}
_CONFIG = {
    "yaml": ("c.yaml", lambda n, v: f"{n}: {v}"),
    "toml": ("c.toml", lambda n, v: f'{n} = "{v}"'),
    "ini": ("c.ini", lambda n, v: f"{n} = {v}"),
    "properties": ("c.properties", lambda n, v: f"{n}={v}"),
    "env": (".env", lambda n, v: f"{n}={v}"),
}


def _findings_by_pair(tmp_path: Path, container: str, names: list[str], values: list[str] = VALUES) -> dict:
    """{(name, value): sorted (kind, cryptographic_key)} for every pair, in one file per container and spelling."""
    pairs = [(n, v) for n in names for v in values]
    if container in _PY:
        lines = ["import os"]
        where = {}
        for pair in pairs:
            text = _PY[container](*pair)
            where[len(lines) + 1] = pair
            lines += text.split("\n")
        rel, src = "m.py", "\n".join(lines) + "\n"
    elif container == "json":
        rows = [f' "k{i}": {json.dumps({n: v})}' for i, (n, v) in enumerate(pairs)]
        src = "{\n" + ",\n".join(rows) + "\n}\n"
        where = {i + 2: pair for i, pair in enumerate(pairs)}
        rel = "c.json"
    else:
        rel, line = _CONFIG[container]
        head = ["[s]"] if container == "ini" else []
        src = "\n".join(head + [line(*p) for p in pairs]) + "\n"
        where = {i + 1 + len(head): pair for i, pair in enumerate(pairs)}
    d = tmp_path / f"{container}-{len(list(tmp_path.iterdir()))}"
    d.mkdir()
    (d / rel).write_text(src, encoding="utf-8")
    got: dict = {p: [] for p in pairs}
    for f in scan_key_provenance(d, label="t").findings:
        got[where[f["line"]]].append((f["kind"], f["cryptographic_key"]))
    return {p: sorted(k) for p, k in got.items()}


# Written out, not computed: snake_case names whose LAST word is a key word, so every respelling names the secret
# itself and must give exactly the answer its snake_case twin gives, for every value in TWIN_VALUES ...
TWIN_EQUAL_NAMES = ["API_KEY", "api_key", "SECRET_KEY", "secret_key", "AUTH_TOKEN", "auth_token", "DB_PASSWORD",
                    "db_password", "PRIVATE_KEY", "private_key", "SIGNING_KEY", "signing_key", "HMAC_KEY", "hmac_key",
                    "aes_key", "client_secret", "JWT_SECRET", "GITHUB_TOKEN", "OPENAI_API_KEY", "EVENTS_SALT",
                    "TABLE_KEY", "ROOT_KEY", "CONFIGFILE_KEY", "sort_key", "cache_key", "primary_key", "public_key",
                    "ADMIN_PASSWORD", "webhook_key", "signing_secret"]
# ... (every value but a lower-case path, which a respelled `*Key` name reads as naming another object)
TWIN_VALUES = ["Zq9Xv2Lp8RtY4mWnQ7", "customer", "user_profile_v2", "bedcfb5a011ebc84", "TestRefreshKey",
               "APP_SECRET_KEY", "550e8400-e29b-41d4-a716-446655440000", "dev", "password", "secret", "changeit123",
               "${VAULT_TOKEN}", "required", "Table", "123456", "MustBe8Chars"]
# ... and names whose key word stands before another word: no respelling of them is read, whatever the value.
QUIET_RESPELLED_NAMES = ["AUTH_TOKEN_PLACEHOLDER", "ID_TOKEN_ISSUER", "KEY_FORMS", "KEY_ID", "KEY_ORDER", "KEY_SCHEMA",
                         "PASSWORD_FIELD", "PVE_TOKEN_VALUE", "SALT_COLUMN", "SECRET_FILE", "SIGNING_ALGORITHM",
                         "TOKEN_HEADER", "TOKEN_URL", "TEST_KEY_SIZE", "key_attribute", "key_count", "my_token_value",
                         "token_value", "secret_path", "token_endpoint", "password_cloud", "key_name"]


@pytest.mark.parametrize("container", sorted(set(_PY) | set(_CONFIG) | {"json"}))
def test_every_spelling_of_a_key_name_gets_the_answer_its_snake_case_twin_gets(tmp_path, container):
    identifier_only = container in _IDENTIFIER_ONLY or container == "env"
    for names, values, equal in ((TWIN_EQUAL_NAMES, TWIN_VALUES, True), (QUIET_RESPELLED_NAMES, VALUES, False)):
        by_how: dict = {}
        for name in names:
            for twin, spelled, how in _respellings(name):
                if identifier_only and not (_identifier(spelled) and _identifier(twin)):
                    continue
                by_how.setdefault(how, []).append((twin, spelled))
        assert by_how, container
        for how, rows in sorted(by_how.items()):
            twins = _findings_by_pair(tmp_path, container, sorted({t for t, _ in rows}), values)
            spelled = _findings_by_pair(tmp_path, container, sorted({s for _, s in rows}), values)
            if equal:
                differ = [(t, s, v, twins[(t, v)], spelled[(s, v)]) for t, s in rows for v in values
                          if spelled[(s, v)] != twins[(t, v)]]
                if container in ("yaml", "json", "properties", "dict") or (container == "assign" and how == "camel"):
                    # the table is not empty on either side: real secrets are reported and ordinary names are not
                    assert any(twins.values()) and not all(twins.values()), (container, how)
            else:
                # (`Secret_File` and `Key_Id` in one case keep their letters: those are read as the twin is)
                differ = [(s, v, spelled[(s, v)]) for _, s in rows for v in values
                          if spelled[(s, v)] and kp._words(s) != s.lower()]
            assert not differ, (container, how, equal, differ[:10], len(differ))


# Respelled names at the edges of the rule, each with its answer written out: (file, line, findings expected).
_RESPELLED_TABLE = [
    ("c.yaml", "apiKey: Zq9Xv2Lp8RtY4mWnQ7", 1),
    ("c.yaml", "secretKey1: Zq9Xv2Lp8RtY4mWnQ7", 1),               # a digit after the last key word
    ("c.yaml", "signingKey3: Zq9Xv2Lp8RtY4mWnQ7", 1),
    ("c.yaml", "apiKeyV2: Zq9Xv2Lp8RtY4mWnQ7", 1),                 # a version word after it
    ("c.yaml", "api-key-2: Zq9Xv2Lp8RtY4mWnQ7", 1),
    ("c.yaml", "apiKeyValue: Zq9Xv2Lp8RtY4mWnQ7", 0),              # the key word is not last
    ("c.yaml", "tokenTable: tokens-v2-prod", 0),
    ("c.yaml", "existingSecret: app-postgresql", 0),               # lower-case words: another object's name
    ("c.yaml", "topologyKey: kubernetes.io/hostname", 0),
    ("c.yaml", "adminPasswordKey: postgres-password", 0),          # the entry of a Secret
    ("c.yaml", "clientSecretKey: client-secret", 0),
    ("c.yaml", "secretKey: my-secret-key", 0),                     # the stated cost of the lower-words rule
    ("c.yaml", "dbPassword: my-secret-pw", 1),                     # a password word is never a name of another object
    ("c.yaml", "login.password: Forgot your password?", 0),        # words with spaces: a label
    ("c.yaml", "admin_password_key: postgres-password", 1),        # snake_case: read as it always was
    ("c.yaml", "jwt_secret_key: super-secret-jwt-key", 1),
    ("c.yaml", "hotKey: ctrl+space", 0),                           # a key chord
    ("c.yaml", "password: Super+Secret2024", 1),                   # not a chord: one key after the modifiers
    ("c.yaml", 'password: "!QAZ2wsx3edc"', 1),                     # quoted: a string, not a tag
    ("c.yaml", "password: !QAZ2wsx3edc", 1),                       # a bare tag-shaped word is read as written
    ("c.yaml", "password: !Ref DBPassword", 0),                    # a tag in front of a value
    ("c.yaml", 'password: "{Zq9Xv2Lp8RtY4mWnQ7aB}"', 1),
    ("c.yaml", "password: {type: string, format: password}", 0),   # a flow mapping
]


@pytest.mark.parametrize("rel, line, want", _RESPELLED_TABLE)
def test_each_name_and_value_at_the_edge_of_the_rules_gets_its_written_answer(tmp_path, rel, line, want):
    rep = _scan(tmp_path, {rel: line + "\n"})
    assert len(rep.findings) == want, rep.findings


def test_the_respelling_reads_each_spelling_as_its_snake_case_words():
    for name in SNAKE_NAMES:
        for twin, spelled, _how in _respellings(name):
            assert kp._words(spelled) == kp._words(twin) == twin.lower(), (name, spelled)
    assert kp._words("APIKey") == "api_key" and kp._words("OAuthToken") == "o_auth_token"
    assert kp._words("SECRETKEY") == "secretkey"        # one case: no word boundary is invented
    assert kp._words("https://x.example/secret-key") == "https://x.example/secret-key"   # not a name: as written


_SECRET = "".join(["Zq9Xv2", "Lp8RtY4mWnQ7"])


@pytest.mark.parametrize("rel, text", [
    ("application.properties", f"spring.datasource.password={_SECRET}\n"),
    ("app.yaml", f"oauth:\n  client-secret: {_SECRET}\n"),
    ("app.yaml", f"auth:\n  clientSecret: {_SECRET}\n"),
    ("app.yml", f"apiKey: {_SECRET}\n"),
    ("c.json", json.dumps({"apiKey": _SECRET})),
    ("c.json", json.dumps({"api-key": _SECRET})),
    ("c.json", json.dumps({"db.password": _SECRET})),
    ("c.json", json.dumps({"x-api-key": _SECRET})),
    ("c.toml", f'api-key = "{_SECRET}"\n'),
    ("c.ini", f"[a]\nsecret-key = {_SECRET}\n"),
    ("m.py", f'apiKey = "{_SECRET}"\n'),
    ("m.py", f'accessToken = "{_SECRET}"\n'),
    ("m.py", f'class C:\n    authToken = "{_SECRET}"\n'),
    ("m.py", f'c = {{"clientSecret": "{_SECRET}"}}\n'),
    ("m.py", f'c = {{"x-api-key": "{_SECRET}"}}\n'),
    ("m.py", f'Client(dbPassword="{_SECRET}")\n'),
    ("m.py", f'def f(secretKey="{_SECRET}"):\n    pass\n'),
    (".env", f"privateKey={_SECRET}\n"),
])
def test_camel_kebab_and_dotted_key_names_holding_a_secret_are_reported(tmp_path, rel, text):
    rep = _scan(tmp_path, {rel: text})
    assert [f["kind"] for f in rep.findings] == ["literal-key"] and rep.verdict == "REVIEW", rep.findings


@pytest.mark.parametrize("name", ["keyboard", "monkey", "tokenizer", "passwordless", "secretary", "keyword",
                                  "primaryKey", "sortKey", "partitionKey", "foreignKey", "cacheKey", "keyName",
                                  "keyId", "publicKey", "tokenType", "passwordHint", "keyPath", "tokenEndpoint",
                                  "secretName", "hmacDigest", "primary-key", "sort.key", "key-name", "public.key",
                                  "KeyPress", "keyRelease", "keyCode", "_LegalKeyChars", "server.ssl.key-store",
                                  "keyAlias", "trustStore"])
def test_ordinary_names_with_a_key_word_inside_stay_quiet_in_every_spelling(tmp_path, name):
    files = {"c.json": json.dumps({name: _SECRET}), "c.yaml": f"{name}: {_SECRET}\n",
             "c.properties": f"{name}={_SECRET}\n", "d.py": f'd = {{"{name}": "{_SECRET}"}}\n'}
    if name.isidentifier():
        files["m.py"] = f'{name} = "{_SECRET}"\n'
    assert _scan(tmp_path, files).findings == []


# ===================================================================================== archives not read to the end

def _nested_zip(level: int) -> bytes:
    data, name = _pem("PRIVATE KEY").encode(), "k.pem"
    for i in range(level):
        bio = io.BytesIO()
        with zipfile.ZipFile(bio, "w", zipfile.ZIP_DEFLATED) as z:
            z.writestr(name, data)
        data, name = bio.getvalue(), f"l{i}.zip"
    return data


def test_an_archive_nested_past_the_limit_beside_other_files_is_not_clean(tmp_path):
    rep = _scan(tmp_path, {"a.zip": _nested_zip(5), "m.py": "x = 1\n"})
    assert rep.not_scanned["archives_not_fully_read"] == ["a.zip"] and rep.findings == []
    assert rep.verdict == "REVIEW"
    md = kp.render_markdown(rep)
    assert "Not clean" in md and "Nothing came to this tool's attention" not in md
    assert kp.main([str(tmp_path)]) == 1


def test_an_unopened_archive_and_a_too_large_one_beside_other_files_are_not_clean(tmp_path):
    rep = _scan(tmp_path / "a", {"b.7z": b"7z\xbc\xaf\x27\x1c" + bytes(64), "m.py": "x = 1\n"})
    assert rep.not_scanned["archives_not_opened"] == ["b.7z"] and rep.verdict == "REVIEW"
    rep = _scan(tmp_path / "b", {"big.zip": b"PK\x03\x04" + bytes((16 << 20) + 1), "m.py": "x = 1\n"})
    assert rep.not_scanned["too_large"] == ["big.zip"] and rep.verdict == "REVIEW"


def test_what_the_archive_limits_leave_clean_or_found_is_unchanged(tmp_path):
    # inside the depth limit the key is found; an archive alone that was read in nothing is NOT-ANALYSED; a large
    # file that is not an archive is listed and does not change the verdict; a tree with nothing unread is clean
    assert [f["kind"] for f in _scan(tmp_path / "a", {"a.zip": _nested_zip(4), "m.py": "x = 1\n"}).findings] \
        == ["key-file-in-tree"]
    assert _scan(tmp_path / "b", {"a.zip": _nested_zip(5)}).verdict == "NOT-ANALYSED"
    rep = _scan(tmp_path / "c", {"big.txt": b"a" * ((16 << 20) + 1), "m.py": "x = 1\n"})
    assert rep.not_scanned["too_large"] == ["big.txt"] and rep.verdict == "NOTHING-FOUND"
    assert _scan(tmp_path / "d", {"m.py": "x = 1\n"}).verdict == "NOTHING-FOUND"


# ===================================================================================== no secret in any output

def _marker(tag: str) -> str:
    """A unique string shaped like a secret: mixed case and digits."""
    rng = random.Random(tag)
    return "".join(rng.choice("abcdefghijkmnpqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789") for _ in range(22)) + "Q7z9"


def test_no_output_carries_a_secret_planted_in_any_finding_kind(tmp_path, capsys):
    from entrovouch import cbom, csaf, sarif, vex
    m = {k: _marker(k) for k in ("value", "json_name", "yaml_name", "dict_name", "py_name", "env_name", "kw_name",
                                  "setattr_name", "derived", "const", "param", "pem", "member", "jsonlist",
                                  "env_value", "cfg_value")}
    ghp = "gh" + "p_" + _marker("ghp") + "abcdefghij1234"
    begin, end = _armour()
    pem = begin + "\n" + m["pem"] + "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789abcdef\n" + "\n".join(_body(3)) + "\n" + end
    tree = tmp_path / "tree"
    zipped = io.BytesIO()
    with zipfile.ZipFile(zipped, "w") as z:
        z.writestr(f"keys/{m['member']}.pem", pem)
    _scan(tree, {
        "a.py": (
            "import hashlib, hmac, os\n"
            f'SECRET_KEY = "{m["value"]}"\n'
            f'token_{m["py_name"]} = "{m["value"]}x"\n'
            f'CONST = "{m["const"]}"\n'
            f'derived_key = hashlib.sha256(b"{m["derived"]}").digest()\n'
            'h = hmac.new(hashlib.sha256(CONST.encode()).digest(), b"m", "sha256")\n'
            f'def sign(body, label_{m["param"]}):\n'
            f'    return hmac.new(hashlib.sha256(label_{m["param"]}.encode()).digest(), body, "sha256")\n'
            f'cfg = {{"api_key_{m["dict_name"]}": "{m["value"]}y"}}\n'
            f'os.getenv("API_KEY_{m["env_name"]}", "{m["env_value"]}")\n'
            f'Client(api_key_{m["kw_name"]}="{m["value"]}z")\n'
            f'setattr(o, "secret_{m["setattr_name"]}", "{m["value"]}w")\n'
            f'PEM = """{pem}"""\n'
            f'GH = "{ghp}"\n'),
        "k.json": json.dumps({"token_" + ghp: m["cfg_value"], f"api_key_{m['json_name']}": m["cfg_value"] + "a",
                              "api_keys": [m["jsonlist"]]}),
        "c.yaml": f"secret_{m['yaml_name']}: {m['cfg_value']}b\npassword: {m['cfg_value']}c\n",
        "id_rsa": pem,
        "bundle.zip": zipped.getvalue(),
    })
    out = tmp_path / "out"
    out.mkdir()
    capsys.readouterr()
    assert kp.main([str(tree), "--json", str(out / "kp.json"), "--md", str(out / "kp.md"), "--label", "t"]) == 1
    printed = capsys.readouterr().out
    rep = json.loads((out / "kp.json").read_text(encoding="utf-8"))
    kinds = {f["kind"] for f in rep["findings"]}
    assert kinds == {"literal-key", "derived-from-literal", "derived-from-constant", "derived-from-parameter",
                     "key-file-in-tree"}, kinds
    # the names still stand where they hold no secret
    assert any(f["detail"].startswith("SECRET_KEY ") for f in rep["findings"])
    assert any("password is assigned" in f["detail"] for f in rep["findings"])
    assert cbom.main([str(tree), "--json", str(out / "cbom.json"), "--label", "t"]) in (0, 1)
    vex.main([str(out / "cbom.json"), "--out", str(out / "vex.json"), "--key-provenance", str(out / "kp.json")])
    csaf.main([str(out / "cbom.json"), "--out", str(out / "csaf.json"), "--publisher-name", "x",
               "--publisher-namespace", "https://example.org", "--key-provenance", str(out / "kp.json")])
    # SARIF converts the egress report only: a key-provenance report is refused, so nothing is written from it
    assert sarif.main([str(out / "kp.json"), "--out", str(out / "kp.sarif.json")]) == 2
    assert not (out / "kp.sarif.json").exists()
    printed += capsys.readouterr().out
    texts = {"stdout": printed, **{p.name: p.read_text(encoding="utf-8") for p in out.iterdir()
                                   if p.name != "cbom.json"}}
    assert {"kp.json", "kp.md", "vex.json", "csaf.json"} <= set(texts)
    for name, text in texts.items():
        for tag, secret in [*m.items(), ("ghp", ghp)]:
            assert secret not in text and secret[:16] not in text, (name, tag)


def test_a_name_is_printed_unless_it_holds_text_shaped_like_a_secret():
    for name in ("aws_secret_access_key", "spring.datasource.password", "clientSecret", "x-api-key", "SECRET_KEY",
                 "OPENAI_API_KEY", "s3_secret_access_key", "sha256_key", "keys/deploy/id_ed25519"):
        assert kp._shown(name) == name
    for name in ("token_ghp" "_a1B2c3D4e5F6g7H8i9J0a1B2c3D4e5F6g7H8i9J0", "key_0123456789abcdef0123456789abcdef",
                 "api_key_" + "x" * 60):
        assert kp._shown(name) != name


# ===================================================================================== what a PEM body is

@pytest.mark.parametrize("src", [
    # a docstring naming the armour, then an address whose path is a long run of letters and `/`
    lambda b, e: f'"""Load keys.\n\nExample:\n    {b}\n    see https://github.com/pyca/cryptography/blob/main/docs/'
                 'hazmat/primitives/asymmetric\n"""\n',
    # a detector's own code: armour, then a long identifier on the same line
    lambda b, e: f'def is_key(line):\n    return line.startswith("{b}") and '
                 'validateRSAPrivateKeyStructureAndPadding(line)\n',
    # armour, then a hex digest in a comment
    lambda b, e: f'EXPECTED = "{b}"  # fixture sha256 ' + "0123456789abcdef" * 4 + "\n",
    # armour, then a long path or name on the next line of a docstring
    lambda b, e: f'"""\n{b}\n/etc/ssl/private/some/very/long/path/to/where/keys/live\n"""\n',
    lambda b, e: f'"""\n{b}\nvalidateRSAPrivateKeyStructureAndPaddingForEveryKey\n"""\n',
])
def test_armour_followed_by_text_that_is_not_a_body_is_no_key(tmp_path, src):
    b, e = _armour()
    assert _scan(tmp_path, {"m.py": src(b, e), "notes.txt": src(b, e)}).findings == []


def _forms() -> dict:
    b, e = _armour()
    lines = _body(11)
    body = "\n".join(lines)
    der = "MIIEowIBAAKCAQEA" + "q" * 64
    return {
        "newline": f'K = """{b}\n{body}\n{e}\n"""\n',
        "yaml_block": "key: |\n  " + f"{b}\n{body}\n{e}".replace("\n", "\n  ") + "\n",
        "escaped_json": json.dumps({"private_key": f"{b}\n{body}\n{e}\n"}),
        "crlf": f"{b}\r\n" + "\r\n".join(lines) + f"\r\n{e}\r\n",
        "joined_lines": f'K = ("{b}\\n"\n     "{lines[0]}\\n"\n     "{lines[1]}\\n")\n',
        "joined_plus": f'K = ("{b}\\n" +\n     "{lines[0]}\\n" +\n     "{lines[1]}")\n',
        "bytes_joined": f'K = (b"{b}\\n"\n     b"{lines[0]}\\n"\n     b"{lines[1]}\\n")\n',
        "join_call": f'K = ("{b}\\n" + "\\n".join(["{lines[0]}"] * 6))\n',
        "list_of_lines": json.dumps({"k": [b, lines[0], lines[1], e]}),
        "proc_type": f"{b}\nProc-Type: 4,ENCRYPTED\nDEK-Info: AES-128-CBC,0123456789ABCDEF0123456789ABCDEF\n\n{body}\n{e}\n",
        "pgp_headers": f"{_ARM} PGP PRIVATE KEY BLOCK-----\nVersion: GnuPG v2\nComment: x\n\n{body}\n"
                       f"{_END} PGP PRIVATE KEY BLOCK-----\n",
        "der_start_short": f"{b}\nMIIEowIBAAKCAQEAu1SU1LfV\n{e}\n",
        "der_no_digit_run": f"{b}\n{der}\n{e}\n",
        "openssh_start": f"{_ARM} OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQ\n"
                         f"{_END} OPENSSH PRIVATE KEY-----\n",
        "one_line": f'KEY="{b} {lines[0]}{lines[1]} {e}"\n',
        "named_join": f'B64 = b"{lines[0]}"\nPEM = b"{b}\\n" + B64 + b"\\n{e}"\n',
    }


@pytest.mark.parametrize("form", sorted(_forms()))
def test_a_real_key_body_after_armour_is_still_a_key_in_every_form(tmp_path, form):
    text = _forms()[form]
    rel = "m.py" if text.startswith(("K = ", "B64")) else "k.txt"
    found = _scan(tmp_path, {rel: text}).findings
    assert [(f["kind"], f["cryptographic_key"]) for f in found] == [("key-file-in-tree", True)], (form, found)
    assert kp.pem_with_body(text) is not None


def test_the_body_search_takes_linear_time_on_armour_spam():
    b, _ = _armour()
    for unit in (b + "\nProc-Type: x\n" + "\n" * 300, b + " " + "\\n\"+" * 90, b + "\n" + "MIIE" * 100 + ":"):
        text = unit * 4000
        t0 = time.process_time()
        kp.pem_with_body(text)
        assert time.process_time() - t0 < 10 * SLOW, unit[:40]


# ===================================================================================== YAML and JSON lists, labels

def test_yaml_list_items_and_json_arrays_under_key_names_are_read(tmp_path):
    rep = _scan(tmp_path, {"a.yaml": f"users:\n  - password: {_SECRET}\n  - api_key: {_SECRET}x\n",
                           "c.json": json.dumps({"api_keys": [_SECRET + "j"], "secret": [_SECRET + "k"]}, indent=1)})
    got = sorted((f["file"], f["line"]) for f in rep.findings)
    assert got == [("a.yaml", 2), ("a.yaml", 3), ("c.json", 3), ("c.json", 6)], rep.findings


def test_list_items_that_are_not_secrets_stay_quiet(tmp_path):
    rep = _scan(tmp_path, {"mkdocs.yml": "nav:\n  - Signing: signing.md\n  - Password: password.md\n",
                           "c.json": json.dumps({"tokens": ["<s>", "</s>", "Refreshable"], "keys": ["id", "name"],
                                                 "items": [_SECRET]})})
    assert rep.findings == []


def test_a_public_key_and_a_password_hint_are_not_secrets_and_an_idempotency_key_stays_a_finding(tmp_path):
    pub = "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAE" + "a" * 40
    hint = "".join(["MustBe8", "Chars"])
    rep = _scan(tmp_path, {"m.py": f'PUBLIC_KEY = "{pub}"\nIDEMPOTENCY_KEY = "550e8400-e29b-41d4-a716-446655440000"\n',
                           "en.json": json.dumps({"password_hint": hint, "password": hint})})
    assert sorted((f["file"], f["line"]) for f in rep.findings) == [("en.json", 1), ("m.py", 2)], rep.findings


# ===================================================================================== assignment lookups in linear time

def _reference_last_assignment(tree, name, line, consts):
    """The lookup as a walk of the tree, to compare answers with."""
    scope = tree
    for fn in ast.walk(tree):
        if isinstance(fn, (ast.FunctionDef, ast.AsyncFunctionDef)) and fn.lineno <= line <= (fn.end_lineno or fn.lineno):
            if scope is tree or fn.lineno >= scope.lineno:
                scope = fn
    last = None
    for n in ast.walk(scope):
        if isinstance(n, (ast.Assign, ast.AugAssign, ast.AnnAssign)) and n.lineno <= line:
            targets = n.targets if isinstance(n, ast.Assign) else [n.target]
            if any(isinstance(x, ast.Name) and x.id == name for x in targets) and (last is None or n.lineno >= last.lineno):
                if n.lineno < line or not (isinstance(n.value, ast.Call) and n.value.lineno == line):
                    last = n
    if last is None:
        return True
    if isinstance(last, ast.AugAssign) or last.value is None:
        return False
    return kp._describe(last.value, consts) is not None or kp._is_literal_behind(last.value)


def test_the_last_assignment_lookup_gives_the_answers_a_tree_walk_gives():
    rng = random.Random(5)
    stmts = ["k = 'x{i}'", "k = h(k)", "k += b'x'", "k: bytes", "k = hashlib.sha256(b'a{i}').digest()",
             "k = os.urandom(32)", "k = k = 'y{i}'", "hmac.new(k, b'm', 'sha256')", "k = hmac.new(k, b'm').digest()"]
    for trial in range(60):
        lines, depth = ["import hmac, hashlib, os"], 0
        for i in range(rng.randrange(5, 30)):
            r = rng.random()
            if r < 0.15 and depth < 3:
                lines.append("    " * depth + f"def f{i}(a):")
                depth += 1
                lines.append("    " * depth + "pass")
            elif r < 0.25 and depth:
                depth -= 1
            else:
                lines.append("    " * depth + rng.choice(stmts).format(i=i))
        src = "\n".join(lines) + "\n"
        tree = kp._annotated_as_assigned(ast.parse(src))
        consts = kp._module_level_str_constants(tree)
        index = kp._AssignmentIndex(tree)
        for line in range(1, len(lines) + 2):
            assert kp._last_assignment_is_derived(tree, "k", line, consts, index) \
                == _reference_last_assignment(tree, "k", line, consts), (trial, line, src)


def test_many_mac_calls_keyed_by_a_local_name_take_linear_time(tmp_path):
    def src(n):
        return "import hmac\ndef f():\n" + "".join(f"    k = 'x{i}'\n    hmac.new(k, b'm', 'sha256')\n" for i in range(n))
    (tmp_path / "a").mkdir()
    (tmp_path / "a" / "m.py").write_text(src(2000), encoding="utf-8")
    t0 = time.process_time()
    rep = scan_key_provenance(tmp_path / "a", label="t")
    assert time.process_time() - t0 < 6 * SLOW
    assert sum(f["kind"] == "literal-key" for f in rep.findings) == 2000


# ===================================================================================== findings in file order

def test_findings_are_listed_in_file_line_kind_and_detail_order(tmp_path):
    a, b = "Zq9Xv2Lp8RtY4mWnQ7", "Ab1Cd2Ef3Gh4Ij5Kl6"
    rep = _scan(tmp_path, {
        "c.json": json.dumps({"dev": {"api_key": a}, "prod": {"api_key": b}}, indent=2),
        "B.py": f'SECRET_KEY = "{a}"\nAPI_KEY = "{b}"\n',
        "a.py": f'API_TOKEN = "{a}"\n',
    })
    got = [(f["file"], f["line"]) for f in rep.findings]
    assert got == [("B.py", 1), ("B.py", 2), ("a.py", 1), ("c.json", 3), ("c.json", 6)], got
    keys = [(f["file"].encode(), f["line"], f["kind"], f["detail"]) for f in rep.findings]
    assert keys == sorted(keys)


# ===================================================================================== configuration names that are not keys

# Ordinary configuration, as projects write it: no line holds a secret.
_ORDINARY_CONFIG = {
    "application.properties": (
        "spring.kafka.consumer.key-deserializer=org.apache.kafka.common.serialization.StringDeserializer\n"
        "spring.kafka.producer.key-serializer=org.apache.kafka.common.serialization.StringSerializer\n"
        "key.converter=org.apache.kafka.connect.json.JsonConverter\n"
        "jwt.token-validity=604800000\n"
        "delegation.token.max.lifetime.ms=604800000\n"
        "hibernate.cache.key_factory=org.hibernate.cache.internal.SimpleCacheKeysFactory\n"
        "server.ssl.key-store-provider=SunJSSE2\n"
        "password.min.length=12345678\n"),
    "src/main/resources/messages.properties": (
        "login.password=Password\nlogin.forgot.password=Forgot your password?\n"
        "error.invalid.token=This link is invalid or has expired (code 401).\n"
        "label.access.token=Personal access token\n"),
    "src/main/resources/messages_de.properties": "login.password=Passwort1\n",
    "application.yml": (
        "spring:\n  kafka:\n    producer:\n      key-serializer: org.apache.kafka.common.serialization.StringSerializer\n"
        "      keySerializer: org.apache.kafka.common.serialization.StringSerializer\n"),
    "values.yaml": (
        "auth:\n  adminPasswordKey: postgres-password\n  userPasswordKey: password\n"
        "  replicationPasswordKey: replication-password\n  passwordSecretKey: redis-password\n"
        "  clientSecretKey: client-secret\n  passwordsKey: mongodb-passwords\n  existingSecret: app-postgresql\n"
        "  tokenEndpointAuthMethod: client_secret_basic\n"),
    "deploy.yaml": (
        "env:\n  - name: K\n    valueFrom:\n      secretKeyRef: {name: rails-secrets, key: secret_key_base}\n"
        "affinity:\n  topologyKey: kubernetes.io/hostname\n"),
    "template.yaml": (
        "Resources:\n  Db:\n    Properties:\n      MasterUserPassword: !Ref DBPassword\n      SecretArn: !Ref Secret\n"
        "      SECRET_ARN: !GetAtt Secret.Arn\n  Spec:\n    password: {type: string, format: password}\n"),
    "serverless.yml": "provider:\n  environment:\n    tokenTable: tokens-${sls:stage}\n    apiKeyParameter: /prod/api/key1\n",
    "group_vars/all.yml": "sshKeyComment: deploy@ci-2024\n",
    "appsettings.json": json.dumps({"Identity": {"DefaultTokenProvider": "Authenticator", "PasswordHasher": "IdentityV3"}}),
    "config.toml": '[k]\nhotKey = "ctrl+space"\ntoken-service = "registry.docker.io"\n',
    "settings.py": ('hotKey = "Ctrl+Shift+K1"\ndef f(keyCol="k1"):\n    return {"passwordHash": "argon2id", '
                    '"secretKeyRef": "db-creds"}\nclass F:\n    passwordLabel = "Your password 1"\n'),
}


def test_ordinary_configuration_names_and_values_are_not_keys(tmp_path):
    rep = _scan(tmp_path, _ORDINARY_CONFIG)
    assert rep.findings == [] and rep.verdict == "NOTHING-FOUND", [(f["file"], f["line"], f["detail"])
                                                                    for f in rep.findings]


def test_a_secret_beside_ordinary_configuration_is_still_found_in_every_spelling(tmp_path):
    files = dict(_ORDINARY_CONFIG)
    files["application.properties"] += f"spring.datasource.password={_SECRET}\nserver.ssl.key-store-password={_SECRET}x\n"
    files["values.yaml"] += f"  secretKey: {_SECRET}\n  awsSecretKey: mysecretvalue1\n  dbPassword: my-secret-pw\n"
    files["c.json"] = json.dumps({"apiKey": _SECRET, "db.password": _SECRET + "a", "keySerializer": "org.a.B1"})
    files["m.py"] = f'clientSecret = "{_SECRET}"\nsecret_store = "{_SECRET}b"\napi_key_code = "{_SECRET}c"\n'
    rep = _scan(tmp_path, files)
    got = sorted((f["file"], f["line"]) for f in rep.findings)
    assert got == [("application.properties", 9), ("application.properties", 10), ("c.json", 1), ("c.json", 1),
                   ("m.py", 1), ("m.py", 2), ("m.py", 3), ("values.yaml", 10), ("values.yaml", 11),
                   ("values.yaml", 12)], got


@pytest.mark.parametrize("name", ["password_store", "secret_store", "token_alias", "public_token", "api_key_public",
                                  "public_api_key", "private_key_public_part", "api_key_code", "secret_key_code",
                                  "license_key_code", "master_key_pad", "signing_key_frame"])
def test_a_name_that_names_a_secret_keeps_its_answer(tmp_path, name):
    rep = _scan(tmp_path, {"m.py": f'{name} = "{_SECRET}"\n', "c.json": json.dumps({name: _SECRET}),
                           "c.properties": f"{name}={_SECRET}\n"})
    assert sorted(f["file"] for f in rep.findings) == ["c.json", "c.properties", "m.py"], rep.findings


@pytest.mark.parametrize("name", ["public_key", "server_public_key", "key_store", "trust_store", "key_alias",
                                  "key_code", "key_press", "password_chars", "password_hint"])
def test_a_public_key_a_store_a_keyboard_key_and_a_label_stay_quiet(tmp_path, name):
    rep = _scan(tmp_path, {"m.py": f'{name} = "{_SECRET}"\n', "c.json": json.dumps({name: _SECRET})})
    assert rep.findings == [], rep.findings


# ===================================================================================== armour behind a line prefix

def _prefixed_forms() -> dict:
    b, e = _armour()
    lines = _body(13)
    body = "\n".join(lines)
    return {
        "comment_after_armour": f'K = (\n    "{b}\\n"  # header\n    "{lines[0]}\\n"\n    "{lines[1]}\\n"\n)\n',
        "percent_assembly": f'K2 = "{b}\\n%s" % "{lines[0]}"\n',
        "mail_quote": "\n".join("> " + x for x in [b, *lines, e]) + "\n",
        "log_prefix": "\n".join("2024-01-01 12:00:00 | " + x for x in [b, *lines, e]) + "\n",
        "html_break": f"<pre>{b}<br>\n{body}\n{e}</pre>\n",
        "xml_entity": f"<key>{b}&#10;{''.join(lines)[:200]}&#10;{e}</key>\n",
        "form_encoded": f"key={b}%0A" + "".join(lines)[:200].replace("+", "%2B").replace("/", "%2F") + "%0A\n",
    }


@pytest.mark.parametrize("form", sorted(_prefixed_forms()))
def test_a_key_body_behind_a_line_prefix_is_a_key(tmp_path, form):
    text = _prefixed_forms()[form]
    rel = "m.py" if text.startswith("K") else "k.txt"
    found = _scan(tmp_path, {rel: text}).findings
    assert [(f["kind"], f["cryptographic_key"]) for f in found] == [("key-file-in-tree", True)], (form, found)


def test_cbom_reads_armour_by_the_same_rule(tmp_path):
    from entrovouch import cbom
    b, e = _armour()
    lines = _body(17)
    held = {"comment_after_armour.py": f'K = (\n    "{b}\\n"  # header\n    "{lines[0]}\\n"\n)\n',
            "newline.py": f'K = """{b}\n' + "\n".join(lines) + f'\n{e}\n"""\n'}
    not_held = {"doc.py": f'"""Load keys.\n\nExample:\n    {b}\n    see https://github.com/pyca/cryptography/blob/'
                          'main/docs/hazmat/primitives/asymmetric\n"""\n',
                "detector.py": f'def is_key(line):\n    return line.startswith("{b}") and '
                               'validateRSAPrivateKeyStructureAndPadding(line)\n',
                "digest.py": f'EXPECTED = "{b}"  # fixture sha256 ' + "0123456789abcdef" * 4 + "\n"}
    for files, want in ((held, 1), (not_held, 0)):
        d = tmp_path / str(want)
        _scan(d, files)
        rep = cbom.build_cbom(d, label="t")
        comps = [c if isinstance(c, dict) else c.__dict__ for c in rep.components]
        for rel in files:
            pem = [c for c in comps if c["file"] == rel and "PEM" in c["primitive"]]
            assert len(pem) == want, (rel, pem)
            assert (kp._armour_holding_key(files[rel]) is not None) == bool(want), rel


# ===================================================================================== names withheld, lists, archives

def test_a_withheld_name_is_said_to_be_long_or_shaped_like_a_secret():
    assert kp._WITHHELD == "a name not shown here (long, or shaped like a secret)"
    for name in ("token_3f2b8c1e-7a4d-4e5f-9b1a-2c3d4e5f6a7b", "token_xox" "b-12345678-ABCDEFGHijkl-mnopQRSTuvwx",
                 "password_Hunter2Hunter2"):
        assert kp._shown(name) == kp._WITHHELD, name
    for name in ("spring.datasource.password", "clientSecret", "x-api-key", "SECRET_KEY", "aws_secret_access_key"):
        assert kp._shown(name) == name


@pytest.mark.parametrize("name", [
    "AKIA" "QWERTYUIOPASDFGH_PASSWORD", "MY_AKIA" "QWERTYUIOPASDFGH", "AKIA" "QWERTYUIOPASDFGH_2",
    "token_" "gh" "p_" "abcdefghijklmnopqrstuvwxyz0123456789_v2", "sk" "_live_" "qwertyuiopasdfghjk_key",
])
def test_a_provider_shape_joined_to_a_name_by_an_underscore_is_withheld(name):
    assert kp._shown(name) == kp._WITHHELD


def test_an_aws_key_id_in_a_variable_name_is_not_printed(tmp_path):
    akia = "AKIA" "QWERTYUIOPASDFGH"
    rep = _scan(tmp_path, {".env": f"{akia}_PASSWORD={_SECRET}\n", "s.py": f'{akia}_PASSWORD = "{_SECRET}"\n'})
    assert len(rep.findings) == 2, rep.findings
    for f in rep.findings:
        assert akia not in f["detail"] and kp._WITHHELD in f["detail"], f


def test_a_name_holding_a_secret_is_still_read_as_a_key_name(tmp_path):
    rep = _scan(tmp_path, {"c.json": json.dumps({"token_3f2b8c1e-7a4d-4e5f-9b1a-2c3d4e5f6a7b": _SECRET,
                                                 "password_Hunter2Hunter2": _SECRET + "a"}, indent=1)})
    assert [f["line"] for f in rep.findings] == [2, 3], rep.findings
    assert all(kp._WITHHELD in f["detail"] for f in rep.findings)


def test_lists_of_secret_names_vocabulary_and_fingerprints_are_not_values(tmp_path):
    quiet = {"secrets": ["db-password", "stripe-api-key", "jwt-secret-v2", "smtp_password_2024"],
             "tokens": ["token_12345", "[unused42]"], "bad_tokens": ["foo123bar"], "gpg_keys": ["0x1234ABCD5678EF90"],
             "trusted_keys": ["9DC858229FC7DD38854AE2D88D81803C0EBFCD88"], "keys": ["ctrl+k", "a1b2c3d4e5"],
             "scopes_keys": ["read:user1"]}
    gh = "gh" + "p_" + "abcdefghijklmnopqrstuvwxyz0123456789"
    found = {"api_keys": [_SECRET], "tokens": [gh], "keys": [_SECRET + "k"], "secrets": [_SECRET + "s"]}
    rep = _scan(tmp_path, {"quiet.json": json.dumps(quiet, indent=1), "found.json": json.dumps(found, indent=1),
                           "mkdocs.yml": "nav:\n  - Token: token-v2.md\n  - Keys: guide/api-key2.md\n"})
    assert sorted((f["file"], f["line"]) for f in rep.findings) == [
        ("found.json", 3), ("found.json", 6), ("found.json", 9), ("found.json", 12)], rep.findings


def test_an_empty_archive_holds_nothing_unread_and_an_unopened_one_still_does(tmp_path):
    bio = io.BytesIO()
    with zipfile.ZipFile(bio, "w"):
        pass
    for name, data, verdict in (("a.zip", bio.getvalue(), "NOTHING-FOUND"), ("b.zip", b"", "NOTHING-FOUND"),
                                ("c.zip", b"this is not a zip\n", "NOTHING-FOUND"),
                                ("d.7z", b"7z\xbc\xaf\x27\x1c" + b"\x00" * 64, "REVIEW")):
        rep = _scan(tmp_path / name, {name: data, "m.py": "x = 1\n"})
        assert rep.verdict == verdict, (name, rep.not_scanned)
    alone = _scan(tmp_path / "alone", {"a.zip": bio.getvalue()})
    assert alone.verdict == "NOTHING-FOUND" and alone.not_scanned["archives_not_opened"] == []


# ===================================================================================== not parsed, parameter keys

def test_a_file_not_parsed_says_why_in_fixed_words(tmp_path):
    rep = _scan(tmp_path, {"bad.py": "def (:\n", "deep.py": "x = " + "(" * 1200 + "1" + ")" * 1200 + "\n"})
    details = {d["file"]: (d["line"], d["detail"]) for d in rep.files_not_parsed}
    for rel in ("bad.py", "deep.py"):
        line, detail = details[rel]
        assert line == 0 and "(it is not valid Python, or it nests deeper than 1,000 levels)" in detail, detail
        assert not re.search(r"Error|NestingTooDeep|Exception", detail), detail
    assert rep.verdict == "REVIEW"


def test_a_key_hashed_from_a_parameter_into_a_local_is_reported(tmp_path):
    src = ("import hashlib, hmac\n"
           "def sign(body, label):\n    key = hashlib.sha3_256(label.encode()).digest()\n"
           "    return hmac.new(key, body, hashlib.sha3_256)\n"
           "def sign2(body, label):\n    key = hashlib.sha256(label.encode()).digest()\n"
           "    return hmac.new(key=key, msg=body, digestmod='sha256')\n"
           "def fine(body, k):\n    key = hashlib.sha256(k).digest()\n    key = k\n"
           "    return hmac.new(key, body, 'sha256')\n")
    rep = _scan(tmp_path, {"m.py": src})
    got = [(f["line"], f["kind"], f["cryptographic_key"]) for f in rep.findings]
    assert got == [(4, "derived-from-parameter", False), (7, "derived-from-parameter", False)], rep.findings


# ===================================================================================== armour: every written form, one rule

def _line_forms() -> dict:
    """A key written out in the ways one reaches a repository: commented out line by line, joined by another
    language's operator, in markup or a listing. Each form holds the armour, the body lines and the END line."""
    begin, end = _armour()
    L = [begin, *_body(19), end]
    return {
        "py_hash_comment.py": "x = 1\n" + "".join("# " + x + "\n" for x in L),
        "yaml_hash_comment.yaml": "a: 1\n" + "".join("# " + x + "\n" for x in L),
        "env_hash_comment.env": "A=1\n" + "".join("#" + x + "\n" for x in L),
        "js_slash_comment.js": "".join("// " + x + "\n" for x in L),
        "c_block_star.c": "/*\n" + "".join(" * " + x + "\n" for x in L) + " */\n",
        "sql_dash_comment.sql": "".join("-- " + x + "\n" for x in L),
        "ini_semicolon_comment.ini": "[a]\n" + "".join("; " + x + "\n" for x in L),
        "php_dot.php": "<?php\n$k = " + " .\n    ".join(f'"{x}\\n"' for x in L) + ";\n",
        "vb_amp.vb": "Dim k = " + " & vbLf & _\n    ".join(f'"{x}"' for x in L) + "\n",
        "lua_dotdot.lua": "local k = " + " ..\n  ".join(f'"{x}\\n"' for x in L) + "\n",
        "elixir_concat.ex": "k = " + " <>\n  ".join(f'"{x}\\n"' for x in L) + "\n",
        "html_br_upper.txt": "<PRE>" + "<BR>".join(L) + "</PRE>\n",
        "html_p.txt": "".join("<p>" + x + "</p>" for x in L) + "\n",
        "xml_hex_padded.txt": "<k>" + "&#x000A;".join(L) + "</k>\n",
        "block_comment_after.txt": f'k = "{L[0]}\\n"  /* header */\n' + "".join(f'    "{x}\\n"\n' for x in L[1:]),
        "numbered.txt": "".join(f"{i + 1:3d}  {x}\n" for i, x in enumerate(L)),
        "echo_lines.sh": "".join(f'echo "{x}" >> k.pem\n' for x in L),
    }


@pytest.mark.parametrize("rel", sorted(_line_forms()))
def test_a_key_written_in_any_of_these_forms_is_a_key(tmp_path, rel):
    text = _line_forms()[rel]
    rel = ".env" if rel.endswith(".env") else rel
    found = _scan(tmp_path, {rel: text}).findings
    assert [(f["kind"], f["cryptographic_key"]) for f in found] == [("key-file-in-tree", True)], (rel, found)


def test_cbom_finds_a_key_commented_out_in_python(tmp_path):
    from entrovouch import cbom
    _scan(tmp_path, {"m.py": _line_forms()["py_hash_comment.py"]})
    comps = [c if isinstance(c, dict) else c.__dict__ for c in cbom.build_cbom(tmp_path, label="t").components]
    assert [(c["line"], c["primitive"]) for c in comps if "PEM" in c["primitive"]] == [
        (2, "RSA private key (PEM in source)")], comps


# Armour followed by a word that starts as a DER body starts, or by a long name, holds no key.
_NAMED_ONLY = {
    "comment_then_mime.py": 'HEADER = "{P}"  # PKCS#8\nMIME = "application/pkcs8"\n',
    "comment_then_minlen.py": 'RSA_HEADER = "{A}"  # PEM\nMINLEN = 2048\n',
    "comment_then_middleware.py": 'MARK = "{A}"  # marker\nMIDDLEWARE = []\n',
    "comment_then_append.py": 'MARK = "{A}"  # marker\nMIDDLEWARE.append(x)\n',
    "no_comment_then_mime.py": 'HEADER = "{P}"\nMIME = "application/pkcs8"\n',
    "long_name.py": 'H = "{A}"  # see\nRsaPrivateKeyHeaderMarkerForPkcs1FormatV2Detection = 1\n',
    "md_table.txt": "| armour | meaning |\n|---|---|\n| {A} | MIME type application/x-pem-file |\n",
    "md_quote.txt": "> {A}\n> MIGHT appear at the top of a key file.\n",
    "log.txt": "2024-01-01 12:00:00 | {A}\n2024-01-01 12:00:01 | MIME check failed\n",
    "percent.txt": "the header {A}% MIME is shown\n",
    "br_prose.txt": "<p>{A}<br>MIGHT be followed by a body.</p>\n",
}


def test_armour_followed_by_a_word_or_a_name_is_no_key_in_either_tool(tmp_path):
    from entrovouch import cbom
    a = _armour()[0]
    p = _armour("PRIVATE KEY")[0]
    files = {rel: t.replace("{A}", a).replace("{P}", p) for rel, t in _NAMED_ONLY.items()}
    assert _scan(tmp_path, files).findings == []
    comps = [c if isinstance(c, dict) else c.__dict__ for c in cbom.build_cbom(tmp_path, label="t").components]
    assert [c for c in comps if "PEM" in c["primitive"]] == []


# ===================================================================================== names, values, lists, bundles

@pytest.mark.parametrize("name, value", [("jwt_secret_key", "super-secret-jwt-key"), ("flask_secret_key", "my-flask-secret"),
                                         ("django_secret_key", "insecure-dev-secret-key"),
                                         ("session_secret_key", "keyboard-cat"), ("api_token_key", "dev-token-value"),
                                         ("admin_password_key", "hunter-two")])
def test_a_snake_case_secret_key_holding_dashed_words_is_a_weak_secret(tmp_path, name, value):
    rep = _scan(tmp_path, {"m.py": f"{name} = '{value}'\n", "c.yaml": f"{name}: {value}\n",
                           "c.json": json.dumps({name: value}), ".env": f"{name}={value}\n"})
    assert sorted(f["file"] for f in rep.findings) == [".env", "c.json", "c.yaml", "m.py"], rep.findings


@pytest.mark.parametrize("value", ["Super+Secret2024", "Meta+Pass2024x", "Alt+Zq9Xv2Lp8R", "Win+Hunter2"])
def test_a_password_with_a_plus_in_it_is_not_a_key_chord(tmp_path, value):
    rep = _scan(tmp_path, {"c.yaml": f"password: {value}\n", "m.py": f"db_password = '{value}'\n"})
    assert len(rep.findings) == 2, rep.findings


@pytest.mark.parametrize("line", ['password: "!QAZ2wsx3edc"', "db_password: '!Passw0rd2024'",
                                  'api_key: "!Zq9Xv2Lp8RtY4m"', 'password: "{Zq9Xv2Lp8RtY4mWnQ7aB}"',
                                  'dbPassword: "!QAZ2wsx3edc"'])
def test_a_quoted_yaml_value_is_a_string_whatever_it_starts_with(tmp_path, line):
    assert len(_scan(tmp_path, {"c.yaml": line + "\n"}).findings) == 1


_INTERFACE_TEXT = ("# interface text\nlogin.title=Sign in\nlogin.username=Username\nlogin.password=Password\n"
                   "login.password.confirm=Confirm\nuser.password=Passwort\naccount.token=Token\nsettings.apiKey=Key\n"
                   "settings.secret=Secret\nform.passphrase=Passphrase\nerror.password=Required\n")


@pytest.mark.parametrize("name", ["LocalStrings.properties", "Bundle_de.properties", "labels_fr.properties",
                                  "ApplicationResources.properties", "messages_zh_Hant_TW.properties",
                                  "messages_en-US.properties", "MessageResources.properties", "app.properties"])
def test_a_bundle_of_interface_text_is_labels_whatever_it_is_called(tmp_path, name):
    assert _scan(tmp_path, {"src/main/resources/" + name: _INTERFACE_TEXT}).findings == []


def test_a_secret_in_a_configuration_properties_file_is_still_found(tmp_path):
    text = ("spring.application.name=orders\nserver.port=8080\nspring.datasource.url=jdbc:postgresql://db/o\n"
            f"spring.datasource.password={_SECRET}\napp.admin.password=Secret\n")
    rep = _scan(tmp_path, {"application.properties": text})
    assert [f["line"] for f in rep.findings] == [4], rep.findings


@pytest.mark.parametrize("member", ["refresh_tokens", "bearer_tokens", "access_tokens", "api_keys"])
@pytest.mark.parametrize("value", ["Zq9Xv2Lp8RtY", "3f2b8c1e7a4d4e5f9b1a2c3d", "ZQ9XV2LP8RTY4MWNQ7ABKD3F",
                                   "3f2b8c1e-7a4d-4e5f-9b1a-2c3d4e5f6a7b", "0x3f2b8c1e7a4d4e5f9b1a2c3d4e5f6a7b"])
def test_a_token_list_holds_tokens_of_every_shape(tmp_path, member, value):
    assert len(_scan(tmp_path, {"c.json": json.dumps({member: [value]}, indent=1)}).findings) == 1


def test_a_passphrase_of_dashed_words_in_a_list_of_passwords_is_a_secret(tmp_path):
    rep = _scan(tmp_path, {"c.json": json.dumps({"passwords": ["correct-horse-battery-staple"],
                                                 "secrets": ["db-password"], "gpg_keys": ["0x1234ABCD5678EF90"]},
                                                indent=1)})
    assert [f["line"] for f in rep.findings] == [3], rep.findings


def test_cbom_and_key_provenance_give_one_file_not_parsed_the_same_line_and_words(tmp_path):
    from entrovouch import cbom
    files = {"bad.py": "def (:\n", "parens.py": "x = " + "(" * 300 + "1" + ")" * 300 + "\n",
             "unary.py": "x = " + "-" * 1200 + "1\n"}
    kp_rep = _scan(tmp_path, files)
    cb_rep = cbom.build_cbom(tmp_path, label="t")
    kp_rows = {d["file"]: (d["line"], d["detail"].split("(", 1)[1].split(")")[0]) for d in kp_rep.files_not_parsed}
    cb_rows = {d["file"]: (d["line"], d["detail"].split("(", 1)[1].split(")")[0]) for d in cb_rep.files_not_parsed}
    assert set(kp_rows) == {"bad.py"} | (set(kp_rows) & {"parens.py", "unary.py"})
    for rel in kp_rows:
        assert kp_rows[rel] == cb_rows[rel], rel
        assert kp_rows[rel][0] == 0, rel


# ===================================================================================== armour: what stands in front of a
# line does not matter; what is not a key is told by what it is

def _cbom_pem_rows(tmp_path: Path) -> list:
    from entrovouch import cbom
    comps = [c if isinstance(c, dict) else c.__dict__ for c in cbom.build_cbom(tmp_path, label="t").components]
    return [(c["file"], c["line"]) for c in comps if "PEM" in c["primitive"]]


def _written_forms() -> dict:
    """A key as patches, logs, markup, queries and listings carry it: each holds the armour, body lines, END line."""
    begin, end = _armour("PRIVATE KEY")
    L = [begin, *_body(23), end]
    one_line = lambda sep: sep.join(L)
    return {
        "removed.patch": "--- a/k.pem\n+++ /dev/null\n@@ -1,12 +0,0 @@\n" + "".join("-" + x + "\n" for x in L),
        "removed_env.diff": "--- a/.env\n+++ b/.env\n@@ -1,13 +1,1 @@\n A=1\n" + "".join("-#" + x + "\n" for x in L),
        "normal_diff.txt": "1,12d0\n" + "".join("< " + x + "\n" for x in L),
        "syslog.log": "".join(f"Jan  1 12:00:{i:02d} host app[123]: {x}\n" for i, x in enumerate(L)),
        "bracketed.log": "".join(f"[2024-01-01 12:00:{i:02d}] {x}\n" for i, x in enumerate(L)),
        "python_logging.log": "".join(f"2024-01-01 12:00:00,{i:03d} - app - DEBUG - {x}\n" for i, x in enumerate(L)),
        "level.log": "".join(f"2024-01-01T12:00:00Z INFO {x}\n" for x in L),
        "chr10.sql": "INSERT INTO k VALUES ('" + one_line("' || chr(10) || '") + "');\n",
        "char10.sql": "INSERT INTO k VALUES ('" + one_line("' + CHAR(10) + '") + "');\n",
        "linesep.py": "import os\nKEY = '" + one_line("' + os.linesep + '") + "'\n",
        "div.html": "".join("<div>" + x + "</div>" for x in L) + "\n",
        "li.html": "<ul>" + "".join("<li>" + x + "</li>" for x in L) + "</ul>\n",
        "p_class.html": "".join('<p class="x">' + x + "</p>" for x in L) + "\n",
        "newline_entity.html": "<pre>" + one_line("&NewLine;") + "</pre>\n",
        "u_brace.swift": 'let k = "' + one_line("\\u{a}") + '"\n',
        "caret.ml": "let k = " + " ^\n  ".join(f'"{x}\\n"' for x in L) + "\n",
        "grep.txt": "".join(f"keys/k.pem:{i + 1}:{x}\n" for i, x in enumerate(L)),
        "colons.bat": "".join(":: " + x + "\r\n" for x in L),
        "escaped_slash.json": '{"pk": "' + "\\n".join(x.replace("/", "\\/") for x in L) + '"}',
    }


@pytest.mark.parametrize("rel", sorted(_written_forms()))
def test_a_key_is_found_whatever_stands_in_front_of_its_lines(tmp_path, rel):
    found = _scan(tmp_path, {rel: _written_forms()[rel]}).findings
    assert [(f["kind"], f["cryptographic_key"]) for f in found] == [("key-file-in-tree", True)], (rel, found)
    if rel.endswith(".py"):
        assert _cbom_pem_rows(tmp_path) == [(rel, 2)]


def _public_der() -> str:
    """The start of an RSA public key (SubjectPublicKeyInfo) in base64, then random base64: a public key's shape."""
    rng = random.Random(5)
    return "MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEA" + base64.b64encode(
        bytes(rng.randrange(256) for _ in range(258))).decode() + "IDAQAB"


def _certificate_der() -> str:
    rng = random.Random(6)
    return "MIIDdzCCAl+gAwIBAgIEAgAAuTANBgkqhkiG9w0BAQUFADBa" + base64.b64encode(
        bytes(rng.randrange(256) for _ in range(600))).decode()


# Text that names private-key armour and holds no private key: an upper-case heading or word that starts as a DER
# body starts, then a public key, a certificate, an SSH public key or a picture further down.
_NAMED_ABOVE = {
    "heading.py": '# PEM_HEADER = "{P}"\n# ------\n# MISC\n# ------\ndef f():\n    pass\n',
    "migrations.py": 'RSA_MARKER = b"{A}"\n\n#\n# MIGRATIONS\n#\nx = 1\n',
    "mixins.js": 'const H = "{P}";\n// ----\n// MIXINS\nexport {{}};\n',
    "migration.sql": "-- marker {A}\n--\n-- MIGRATION\n--\nCREATE TABLE t (a int);\n",
    "heading.md": "The file starts with `{P}`.\n\n## MIGRATION\n\nSee below.\n",
    "misc.ini": "; header {A}\n; MISC\n[misc]\na=1\n",
    "word.txt": "{P}\nMIME\n",
    "types.py": 'TYPES = ["{P}", "MIME", "MIDI", "JSON"]\n',
    "public_comment.py": 'PRIVATE_MARKER = "{P}"\n# a public key, safe to commit\n# {PUB}\n',
    "public_list.yaml": 'reject: "{P}"\ntrusted: # pinned public keys\n  - {PUB}\n',
    "public_pem.txt": "Do not commit {A} files.\n\n{BEGIN_PUB}\n{PUB64}\n{END_PUB}\n",
    "certificate.txt": "Expected file layout:\n{P}\n{BEGIN_CERT}\n{CERT64}\n{END_CERT}\n",
    "certificate_body.py": 'MARKERS = ["{P}"]\nSAMPLE_CERT = (\n    "{CERT}"\n)\n',
    "ssh_public.yaml": 'deny_marker: "{A}"\nauthorized: # ssh keys\n  - ssh-rsa {SSH} a@b\n',
    "headers.txt": "X-Reject: {A}\nContent-Type: text/plain\n\n{PUB64}\n",
    "picture.md": "`{P}`\n\n> {PNG}\n",
}


def _named_above_files() -> dict:
    rng = random.Random(9)
    ssh = base64.b64encode(b"\x00\x00\x00\x07ssh-rsa\x00\x00\x00\x03\x01\x00\x01\x00\x00\x01\x01\x00"
                           + bytes(rng.randrange(256) for _ in range(200))).decode()
    png = base64.b64encode(b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR" + bytes(rng.randrange(256) for _ in range(90))).decode()
    pub, cert = _public_der(), _certificate_der()
    subst = {"{A}": _armour()[0], "{P}": _armour("PRIVATE KEY")[0], "{PUB}": pub, "{PUB64}": "\n".join(
        pub[i:i + 64] for i in range(0, len(pub), 64)), "{CERT}": cert[:64], "{CERT64}": "\n".join(
        cert[i:i + 64] for i in range(0, 400, 64)), "{BEGIN_PUB}": _armour("PUBLIC KEY")[0],
        "{END_PUB}": _armour("PUBLIC KEY")[1], "{BEGIN_CERT}": _armour("CERTIFICATE")[0],
        "{END_CERT}": _armour("CERTIFICATE")[1], "{SSH}": ssh, "{PNG}": png}
    out = {}
    for rel, text in _NAMED_ABOVE.items():
        for k, v in subst.items():
            text = text.replace(k, v)
        out[rel] = text
    return out


def test_armour_named_above_a_heading_a_public_key_or_a_certificate_holds_no_key(tmp_path):
    files = _named_above_files()
    assert [(f["file"], f["line"]) for f in _scan(tmp_path, files).findings] == []
    assert _cbom_pem_rows(tmp_path) == []
    for rel, text in files.items():
        assert kp._armour_holding_key(text) is None, rel


def test_a_private_key_body_where_the_public_key_stood_is_still_a_key(tmp_path):
    p = _armour("PRIVATE KEY")[0]
    lines = _body(29)
    files = {"private_comment.py": f'PRIVATE_MARKER = "{p}"\n# a key, not safe to commit\n# {lines[0]}\n# {lines[1]}\n',
             "private_list.yaml": f'reject: "{p}"\ntrusted:\n  - {"".join(lines[:4])}\n',
             "der_heading.py": f'# PEM_HEADER = "{p}"\n# ------\n# MIIEvQIBADANBgkqhkiG9w0BAQEFAASC\n'}
    rep = _scan(tmp_path, files)
    assert sorted(f["file"] for f in rep.findings if f["cryptographic_key"]) == sorted(files), rep.findings
    assert sorted(r[0] for r in _cbom_pem_rows(tmp_path)) == ["der_heading.py", "private_comment.py"]


def test_armour_joined_to_names_takes_linear_time():
    from entrovouch._pem import armour_with_key
    p = _armour("PRIVATE KEY")[0]
    text = "".join(f'K{i} = "{p}\\n" + B{i}\n' for i in range(128 * 1024 // 30))
    t0 = time.process_time()
    assert armour_with_key(text, kp._PEM_PRIVATE_RE) is None
    assert time.process_time() - t0 < 5 * SLOW
    bound = text + "B7 = '" + "".join(_body(31))[:64] + "'\n"
    assert armour_with_key(bound, kp._PEM_PRIVATE_RE) is not None


# ===================================================================================== bundles, labels and credentials

def _credentials() -> dict:
    """Credential values assembled at run time: an AWS key pair, a live payment key, a long random secret."""
    j = "".join
    return {"aws_access_key_id": j(["AK", "IA", "Q3EGRZ7KD2WXN5LV"]), "aws_secret_access_key": j(
            ["wJalr", "XUtnFEMI/K7MDENG/", "bPxRfiCYzq9XKEY"]), "stripe_api_key": j(["sk_", "live_", "4eC39HqLyjWDar",
                                                                                    "jtT1zdp7dc"]),
            "db_password": j(["Zq9Xv2", "Lp8RtY4mWn"]), "jdbc_password": j(["Hunter2", "Secret!"])}


@pytest.mark.parametrize("name", ["ConnectionStrings.properties", "ui-config.properties", "ui_local.properties",
                                  "text.properties", "ui.properties", "Resources.properties",
                                  "JdbcResources.properties", "labels-prod.properties", "messages-prod.properties",
                                  "strings-secret.properties", "bundle-secrets.properties", "text-db.properties"])
def test_a_configuration_file_is_read_whatever_word_its_name_holds(tmp_path, name):
    creds = _credentials()
    text = "server_port=8080\n" + "".join(f"{k}={v}\n" for k, v in creds.items())
    assert len(_scan(tmp_path, {name: text}).findings) == len(creds)


@pytest.mark.parametrize("rel", ["src/main/resources/messages_fr.properties", "LocalStrings_ja.properties",
                                 "Bundle_zh_Hant_TW.properties", "ValidationMessages.properties",
                                 "Messages_EN.properties", "locales/en.json", "i18n/de.properties", "strings.json"])
def test_a_credential_in_a_file_of_interface_text_is_reported_and_its_labels_are_not(tmp_path, rel):
    creds = _credentials()
    # in a bundle every value that is not interface text is read; in a translation folder or a framework's file of
    # interface text, only a value with a credential's or a key's shape (a 16-character password is not one there)
    table = rel.startswith(("locales/", "i18n/")) or rel == "strings.json"
    written = {k: v for k, v in creds.items() if k != "jdbc_password"}
    shaped = {k: v for k, v in written.items() if not (table and k == "db_password")}
    labels = {"login.password": "Mot de passe", "account.token": "Token", "form.secret": "".join(["Contrase", "\\u00f1a"])}
    if rel.endswith(".json"):
        text = json.dumps({**labels, **written}, indent=1)
    else:
        text = "".join(f"{k}={v}\n" for k, v in {**labels, **written}.items())
    rep = _scan(tmp_path, {rel: text})
    assert sorted(f["detail"].split(" ")[0] for f in rep.findings) == sorted(shaped), rep.findings


@pytest.mark.parametrize("rel, text", [
    ("application.properties", "app_name=Acme Portal\napp_title=Customer Portal\nmail_subject_welcome=Welcome to Acme\n"
                               "mail_subject_reset=Reset your password\nmail_from_name=Acme Support\n"
                               "app_footer=All rights reserved\nsmtp_password=Wonderland\n"),
    ("log4j.properties", "log4j.rootLogger=INFO, stdout, file\nlog4j.appender.stdout.layout.ConversionPattern=%d %p %c"
                         " - %m%n\nlog4j.appender.file.layout.ConversionPattern=%d %p [%t] %c - %m%n\n"
                         "log4j.logger.org.hibernate=WARN, file\nmail.smtp.password=Wonderland\n"),
    ("gradle.properties", "org.gradle.jvmargs=-Xmx2048m -Dfile.encoding=UTF-8\nkotlin.daemon.jvmargs=-Xmx1g\n"
                          "description=Sample Android App\nsystemProp.http.nonProxyHosts=localhost|127.0.0.1 a\n"
                          "mail.smtp.password=Wonderland\n"),
])
def test_a_capitalised_password_beside_phrases_in_a_configuration_file_is_a_secret(tmp_path, rel, text):
    assert [f["line"] for f in _scan(tmp_path, {rel: text}).findings] == [text.count("\n")]


def test_a_message_with_a_placeholder_is_no_key_and_a_key_beside_it_is(tmp_path):
    rep = _scan(tmp_path, {"LibreLogo_de.properties": "ERR_KEY=Unbekanntes Element: %s\nERR_ARGUMENTS=%s braucht %s"
                                                      " Argumente\nAPI_KEY=Zq9Xv2Lp8RtY4mWnQ7\n",
                           "LibreLogo_zh_TW.properties": "ERR_KEY=\\u672A\\u77E5\\u5143\\u7D20\\uFF1A%s\n"})
    assert [(f["file"], f["line"]) for f in rep.findings] == [("LibreLogo_de.properties", 3)], rep.findings


@pytest.mark.parametrize("member, entries", [
    ("password_fields", ["new-password", "current-password"]), ("password_keys", ["admin-password", "replication-password"]),
    ("password_rules", ["min-length-12", "require-digit", "no-reuse-5"]), ("passphrase_hints", ["first-pet", "home-town"]),
    ("existing_password_secrets", ["app-db-credentials", "app-redis-credentials"]),
    ("refresh_tokens", ["tokenRefreshInterval", "maxRefreshAttempts"]), ("bearer_tokens", ["Authorization"]),
    ("bot_tokens", ["TelegramBotTokenName", "SlackBotTokenName"]),
])
def test_a_list_of_field_rule_or_header_names_holds_no_secret(tmp_path, member, entries):
    assert _scan(tmp_path, {"c.json": json.dumps({member: entries}, indent=1)}).findings == []


def test_a_list_of_passwords_and_a_list_of_refresh_tokens_still_hold_secrets(tmp_path):
    rep = _scan(tmp_path, {"c.json": json.dumps({"passwords": ["correct-horse-battery-staple"],
                                                 "admin_passphrases": ["purple-monkey-dishwasher-42"],
                                                 "refresh_tokens": ["Zq9Xv2Lp8RtY"]}, indent=1)})
    assert len(rep.findings) == 3, rep.findings


@pytest.mark.parametrize("value, found", [('"{env:DB_PASSWORD}"', 0), ('"{db_password}"', 0), ("'{secret_value}'", 0),
                                          ('"{vault:secret/db#password}"', 0), ('"{DB_PASSWORD}"', 0),
                                          ('"{Zq9Xv2Lp8RtY4mWn}"', 1), ("!Passw0rd2024 # prod", 1),
                                          ("!Ref DBPassword # the stack's parameter", 0)])
def test_a_quoted_yaml_reference_is_no_literal_and_a_tag_needs_a_value(tmp_path, value, found):
    assert len(_scan(tmp_path, {"c.yaml": f"a: 1\npassword: {value}\n"}).findings) == found


@pytest.mark.parametrize("name", ["stripe_key_hint", "aws_access_key_id", "payment_token_name", "api_key_file"])
def test_a_provider_credential_is_reported_under_a_name_that_names_where_a_key_is(tmp_path, name):
    value = "sk_" + "live_" + "4eC39HqLyjWDarjtT1zdp7dc"
    rep = _scan(tmp_path, {".env": f"{name.upper()}={value}\n", "c.yaml": f"{name}: {value}\n",
                           "c.json": json.dumps({name: value}), "c.properties": f"{name}={value}\n"})
    assert sorted(f["file"] for f in rep.findings) == [".env", "c.json", "c.properties", "c.yaml"], rep.findings
    quiet = _scan(tmp_path / "q", {"c.yaml": f"{name}: Wonderland\n", "c.json": json.dumps({name: "my-key-id"})})
    assert quiet.findings == []


# ===================================================================================== weak passwords in bundles,
# locales, framework bundles, legacy encrypted keys, names and addresses after armour, and each armour rule

_WEAK = ["Welcome1", "Summer2024", "Password1"]
_PHRASES = ("app.title=Acme Portal\napp.mail.subject=Welcome to Acme\napp.footer=All rights reserved\n"
            "app.login.label=Sign in\n")


@pytest.mark.parametrize("value", _WEAK)
@pytest.mark.parametrize("rel, text", [
    ("application.properties", _PHRASES + "SMTP_PASSWORD={v}\n"),
    ("application.properties", _PHRASES + "smtp_password={v}\n"),
    ("messages.properties", "app.title=Acme\nsmtp_password={v}\n"),
    ("Bundle.properties", "app.title=Acme\nDB_PASSWORD={v}\n"),
    ("messages_dev.properties", "app.title=Acme\ndb_password={v}\n"),
])
def test_a_word_and_digits_under_a_password_name_is_a_secret_in_a_bundle(tmp_path, value, rel, text):
    text = text.replace("{v}", value)
    assert [f["line"] for f in _scan(tmp_path, {rel: text}).findings] == [text.count("\n")]


@pytest.mark.parametrize("rel, text", [
    ("src/main/resources/messages_de.properties", "login.password=Passwort1\n"),
    ("application.properties", _PHRASES + "app.login.password=Password\n"),
    ("messages.properties", "app.title=Acme\npassword=Password\nsmtp_password=Passwort\n"),
])
def test_a_label_in_a_bundle_is_still_a_label(tmp_path, rel, text):
    assert _scan(tmp_path, {rel: text}).findings == []


def test_a_word_with_digits_is_a_label_only_in_a_bundle_named_so(tmp_path):
    # in a file read as a bundle by its content, a word with digits under a dotted key is a password
    text = _PHRASES + "app.login.password=Passwort1\n"
    assert [f["line"] for f in _scan(tmp_path, {"application.properties": text}).findings] == [text.count("\n")]
    spring = ("app.name=Inventory\napp.title=Inventory Manager\napp.owner=Finance\nmail.smtp.host=smtp.example.com\n"
              "mail.smtp.user=Reports\nmail.smtp.password=Spring2024\n")
    assert [f["line"] for f in _scan(tmp_path / "s", {"application.properties": spring}).findings] == [6]
    # the neighbours: the same words in a bundle named so stay labels
    assert _scan(tmp_path / "n", {"messages_de.properties": text}).findings == []
    assert _scan(tmp_path / "z", {"messages_zh.properties": "a.title=标题\na.b=名字\na.c=提交\ndb.password=密码密码2024\n"}
                 ).findings == []


def test_a_capitalised_word_beside_dotted_phrases_is_read_under_a_name_that_is_not_dotted(tmp_path):
    text = _PHRASES + "SMTP_PASSWORD=Wonderland\napp.smtp.password=Wonderland\n"
    assert [f["line"] for f in _scan(tmp_path, {"application.properties": text}).findings] == [5]


@pytest.mark.parametrize("suffix, labels", [
    ("de", True), ("de_DE", True), ("pt_br", True), ("zh_Hant_TW", True), ("sr_Latn_RS", True), ("es_419", True),
    ("fil", True), ("EN", True), ("en-US", True),
    ("dev", False), ("qa", False), ("old", False), ("new", False), ("bak", False), ("prod", False), ("test", False),
    ("local", False), ("stg", False), ("de_dev", False), ("en_test", False),
])
def test_a_locale_is_a_language_and_an_environment_suffix_is_not(tmp_path, suffix, labels):
    rel = f"messages_{suffix}.properties"
    rep = _scan(tmp_path, {rel: "app.title=Acme\ndb_password=Wonderland\n"})
    assert [f["line"] for f in rep.findings] == ([] if labels else [2]), rep.findings


_STRUTS = ("errors.header=<UL>\nerrors.footer=</UL>\nerrors.invalid={0} is invalid.\nerrors.required={0} is required.\n"
           "errors.maxlength={0} can not be greater than {1} characters.\n"
           "errors.email={0} is an invalid e-mail address.\n"
           "index.title=Struts Starter Application\nprompt.username=Username\nprompt.password=Password\n"
           "label.password=Password\npassword=Password\ncurrent-password=Current Password\n"
           "LoginDialog_password=Password\ndb_password=Welcome1\n")


@pytest.mark.parametrize("rel", ["ApplicationResources.properties", "MessageResources.properties",
                                 "resources/ApplicationResources_de.properties", "Language.properties",
                                 "content/Language_es.properties", "plugin.properties", "plugin_fr.properties"])
def test_a_framework_bundle_is_known_by_its_name(tmp_path, rel):
    # its dotted labels (`prompt.password=Password`) are labels; a capitalised word under a name that is not dotted
    # (`password=Password`, `LoginDialog_password=Password`) is read as in any configuration file
    rep = _scan(tmp_path, {rel: _STRUTS})
    assert [f["line"] for f in rep.findings] == [11, 13, _STRUTS.count("\n")], rep.findings


@pytest.mark.parametrize("rel, labels", [
    ("messages.properties", True), ("messages_de.properties", True), ("Messages_en.properties", True),
    ("src/main/resources/messages_it.properties", True), ("messages_en_qa.properties", True),
    ("LocalStrings.properties", False), ("Bundle_de.properties", False), ("ValidationMessages.properties", False),
    ("ApplicationResources.properties", False), ("MessageResources_de.properties", False),
    ("Language.properties", False), ("Language_no.properties", False), ("plugin.properties", False),
    ("LocalStrings_st.properties", False), ("Bundle_my.properties", False), ("plugin_en_qa.properties", False),
])
def test_a_capitalised_word_under_a_name_not_dotted_is_a_label_only_in_a_bundle_named_messages(tmp_path, rel, labels):
    text = ("prompt.password=Password\nlabel.password=Password\napp.title=Acme\n"
            "smtp_password=Wonderland\nPASSWORD=Password\ndb_password=Welcome1\n")
    rep = _scan(tmp_path, {rel: text})
    assert [f["line"] for f in rep.findings] == ([6] if labels else [4, 5, 6]), rep.findings


def _legacy_encrypted(start: bytes, seed: int) -> str:
    """A legacy encrypted key (RFC 1421 headers) whose ciphertext starts with `start`."""
    rng = random.Random(seed)
    body = base64.b64encode(start + bytes(rng.randrange(256) for _ in range(1200 - len(start)))).decode()
    return ("{A}\nProc-Type: 4,ENCRYPTED\nDEK-Info: AES-256-CBC," + "%032X" % rng.getrandbits(128) + "\n\n"
            + "\n".join(body[i:i + 64] for i in range(0, len(body), 64)) + "\n{E}\n")


@pytest.mark.parametrize("start", [b"\x1f\x8b\x08", b"\x30\x1e\x02\xf6", b"\x89PNG", b"\x30\x82\x01\x22\x30\x0d\x06",
                                   b"\x00\x00\x00\x07ssh-rsa"])
@pytest.mark.parametrize("wrap", ["plain", "json"])
def test_a_legacy_encrypted_key_is_a_key_whatever_its_ciphertext_starts_with(tmp_path, start, wrap):
    begin, end = _armour()
    text = _legacy_encrypted(start, 3).replace("{A}", begin).replace("{E}", end)
    rel, content = ("k.pem", text) if wrap == "plain" else ("k.json", json.dumps({"pem": text}))
    found = _scan(tmp_path, {rel: content}).findings
    assert [f["cryptographic_key"] for f in found] == [True], found
    py = 'KEY = """' + text + '"""\n'
    _scan(tmp_path / "p", {"k.py": py})
    assert _cbom_pem_rows(tmp_path / "p") == [("k.py", 1)]


def test_a_legacy_header_with_no_ciphertext_under_it_holds_no_key(tmp_path):
    begin, end = _armour()
    text = (f"Layout:\n{begin}\nProc-Type: 4,ENCRYPTED\nDEK-Info: AES-256-CBC,0123456789ABCDEF0123456789ABCDEF\n\n"
            f"<the encrypted key goes here>\n{end}\n")
    assert _scan(tmp_path, {"README.md": text}).findings == []
    assert kp._armour_holding_key(text) is None


_NAME = "RsaPrivateKeyHeaderMarkerForPkcs1FormatV2Detection"
_NAMES_AFTER = {
    "period.py": '"""Detects {P}; see {N}.\n"""\n',
    "backticks.py": '"""Detects {P}; see `{N}`\n"""\n',
    "comma.py": "# {P} is matched by {N}, then reported\n",
    "path.py": "# {P} lives in /etc/ssl/private/ServerKeyForProductionCluster2024East1.pem\n",
    "path_no_ext.py": "# {P} lives in /etc/ssl/private/ServerKeyForProductionCluster2024East1\n",
}


def test_a_long_name_a_path_or_an_address_after_armour_is_no_key(tmp_path):
    files = {rel: t.replace("{P}", _armour()[0]).replace("{N}", _NAME) for rel, t in _NAMES_AFTER.items()}
    assert _scan(tmp_path, files).findings == []
    assert _cbom_pem_rows(tmp_path) == []


def test_a_key_body_after_a_name_or_an_address_is_still_a_key(tmp_path):
    begin, end = _armour()
    lines = _body(41)
    files = {"after_url.py": f"# {begin}\n# from https://example.com/keys/x\n" + "".join(f"# {x}\n" for x in lines),
             "after_name.py": f'K = """{begin}\n' + _NAME + ".\n" + "\n".join(lines) + f'\n{end}\n"""\n',
             "line_then_comma.txt": begin + "\n" + "\n".join(lines[:-1]) + "\n" + lines[-1] + ",\n"}
    rep = _scan(tmp_path, files)
    assert sorted(f["file"] for f in rep.findings if f["cryptographic_key"]) == sorted(files), rep.findings


def test_other_armour_after_a_line_naming_private_key_armour_starts_another_object(tmp_path):
    # a public key block's body is base64 mixing upper case, lower case and digits; it is read as that block's body
    rng = random.Random(12)
    pub = base64.b64encode(b"\x99\x01\x0d\x04" + bytes(rng.randrange(256) for _ in range(300))).decode()
    text = ("Reject files that hold " + _armour()[0] + ".\n" + _ARM + " PGP PUBLIC KEY BLOCK-----\n\n"
            + "\n".join(pub[i:i + 64] for i in range(0, len(pub), 64)) + "\n" + _END + " PGP PUBLIC KEY BLOCK-----\n")
    assert _scan(tmp_path, {"keys.txt": text}).findings == []
    assert kp._armour_holding_key(text) is None
    # a mention of the armour's first word in prose is no armour line: the key under it is still read
    begin, end = _armour("PRIVATE KEY")
    prose = begin + " (the " + _ARM + " line above starts it)\n" + "\n".join(_body(43)) + "\n" + end + "\n"
    assert kp._armour_holding_key(prose) is not None


def test_a_line_break_written_as_an_escape_is_read_as_a_break(tmp_path):
    begin, end = _armour("PRIVATE KEY")
    short = "MIIBVgIBADANBgkqhkiG9w0BAQEFAASCAUAw"        # a key's start, too short to be read as base64 alone
    found = _scan(tmp_path, {"k.json": json.dumps({"pem": begin + "\n" + short + "\n" + end})}).findings
    assert [f["cryptographic_key"] for f in found] == [True], found
    pub = _public_der()[:64]
    quiet = {"marker.json": '{"reject": "' + begin + '\\n' + pub + '"}\n'}
    assert _scan(tmp_path / "q", quiet).findings == []


def test_a_hex_digest_in_mixed_case_after_armour_is_no_key(tmp_path):
    rng = random.Random(4)
    digest = "".join(rng.choice("0123456789abcdefABCDEF") for _ in range(64))
    assert re.search("[a-f]", digest) and re.search("[A-F]", digest) and re.search("[0-9]", digest)
    text = f"# {_armour()[0]} files are rejected; checksum:\n# {digest}\n"
    assert _scan(tmp_path, {"check.py": text}).findings == []
    assert _cbom_pem_rows(tmp_path) == []


def test_a_masked_provider_credential_is_no_credential(tmp_path):
    ak = "AK" + "IA" + "X" * 16
    sk = "sk_" + "live_" + "X" * 24
    rep = _scan(tmp_path, {".env": f"AWS_ACCESS_KEY_ID={ak}\nSTRIPE_KEY_HINT={sk}\n",
                           "c.yaml": f"aws_access_key_id: {ak}\nstripe_key_hint: {sk}\n",
                           "c.json": json.dumps({"aws_access_key_id": ak, "stripe_key_hint": sk})})
    assert rep.findings == []
    real = _credentials()["aws_access_key_id"]
    assert len(_scan(tmp_path / "r", {".env": f"AWS_ACCESS_KEY_ID={real}\n"}).findings) == 1


# ===================================================================================== an address before a key body,
# prose under a legacy header, each root folder, and the bundle count

def _pkcs8_lines(seed: int) -> list[str]:
    """A PKCS#8 private key's body: the DER start of one (a SEQUENCE, then version 0), then random bytes."""
    rng = random.Random(seed)
    b64 = base64.b64encode(b"\x30\x82\x04\xbd\x02\x01\x00" + bytes(rng.randrange(256) for _ in range(900))).decode()
    return [b64[i:i + 64] for i in range(0, len(b64), 64)]


_ADDRESS = "https://example.com/docs/keys"


def _address_forms() -> dict:
    begin, end = _armour("PRIVATE KEY")
    body = _pkcs8_lines(51)
    joined = "".join(body)
    xml = lambda br: "<k>" + br.join([begin, "# from " + _ADDRESS, *body, end]) + "</k>\n"
    return {
        "lf_entity.xml": xml("&#10;"),
        "hex_entity.xml": xml("&#xA;"),
        "crlf_entity.xml": xml("&#13;&#10;"),
        "padded_hex_entity.xml": xml("&#x0D;&#x0A;"),
        "pipe.txt": begin + "|src=" + _ADDRESS + "|" + joined + "|" + end + "\n",
        "semicolon.txt": begin + ";src=" + _ADDRESS + ";" + joined + ";" + end + "\n",
        "row.csv": '"' + begin + '",' + _ADDRESS + "," + joined + "," + end + "\n",
        "tab_escape.json": '{"k": "' + begin + "\\n# from " + _ADDRESS + "\\t" + joined + "\\n" + end + '"}\n',
        "newline.txt": "\n".join([begin, "# from " + _ADDRESS, *body, end]) + "\n",
    }


@pytest.mark.parametrize("rel", sorted(_address_forms()))
def test_a_key_body_after_an_address_is_read_whatever_separates_them(tmp_path, rel):
    found = _scan(tmp_path, {rel: _address_forms()[rel]}).findings
    assert [f["cryptographic_key"] for f in found] == [True], found
    _scan(tmp_path / "p", {"k.py": 'KEY = """' + _address_forms()[rel] + '"""\n'})
    assert _cbom_pem_rows(tmp_path / "p") == [("k.py", 1)]


@pytest.mark.parametrize("sep", ["&#10;", "&#xA;", "|", ";", "\\t", "\n"])
def test_a_long_mixed_run_in_an_address_after_armour_is_read_as_a_key_body(tmp_path, sep):
    # a stated limit: a web address is read as any other text, so a run in it of 40 or more characters mixing upper
    # case, lower case and digits is read as the armour's key body; an address whose parts do not mix is not
    mixed = "https://example.com/keys/AbCdEfGhIjKlMnOpQrStUvWxYz0123456789abcdEF/info"
    text = "# " + _armour()[0] + " format: " + mixed + sep + "# see the docs" + "\n"
    assert [f["cryptographic_key"] for f in _scan(tmp_path, {"doc.py": text}).findings] == [True]
    assert _cbom_pem_rows(tmp_path) == [("doc.py", 1)]
    plain = "# " + _armour()[0] + " format: https://example.com/docs/keys/private-key-format/info" + sep + "# see\n"
    assert _scan(tmp_path / "p", {"doc.py": plain}).findings == []
    assert _cbom_pem_rows(tmp_path / "p") == []


_LEGACY_HEADER = "Proc-Type: 4,ENCRYPTED\nDEK-Info: AES-256-CBC,0123456789ABCDEF0123456789ABCDEF\n"
_PROSE_UNDER_HEADER = {
    "prose.md": "{A}\n{H}\nThe header is followed by the base64 ciphertext; interoperability with older tools.\n",
    "path.sh": "# {A}\n# {H}\n# written to /usr/local/share/keys by the installer\n",
    "placeholder.txt": "{A}\n{H}\nPasteYourEncryptedKeyBodyHere\n{E}\n",
    "parser_test.py": ('def test_reads_dek_info():\n    hdr = parse_headers("""{A}\n{H}""")\n'
                       '    assert hdr["DEK-Info"].startswith("AES")\n    assert decryptPemWithPassphrase is not None\n'),
    "headers_on_one_line.txt": "{A} " + " ".join(["DEK-Info: AES-256-CBC,ABABABABABABABAB"] * 20) + "\n",
    "iv_continued.txt": "{A}\nProc-Type: 4,ENCRYPTED\nDEK-Info: DES-EDE3-CBC,0123456789ABCDEF\n 0123456789abcdefABCD\n\n{E}\n",
    "address.md": "{A}\n{H}\nsee https://example.com/docs/legacy-encrypted-keys/rfc1421\n{E}\n",
}


@pytest.mark.parametrize("rel", sorted(_PROSE_UNDER_HEADER))
def test_prose_a_path_or_a_name_under_a_legacy_header_is_no_key(tmp_path, rel):
    begin, end = _armour()
    text = _PROSE_UNDER_HEADER[rel].replace("{A}", begin).replace("{E}", end).replace("{H}", _LEGACY_HEADER.strip())
    assert _scan(tmp_path, {rel: text}).findings == []
    assert _cbom_pem_rows(tmp_path) == []
    assert kp._armour_holding_key(text) is None


def test_a_legacy_key_with_prose_between_its_header_and_its_body_is_still_a_key(tmp_path):
    begin, end = _armour()
    text = _legacy_encrypted(b"\x89PNG", 9).replace("{A}", begin).replace("{E}", end)
    text = text.replace("\n\n", "\n# rotated yearly, see " + _ADDRESS + "; interoperability notes\n\n", 1)
    found = _scan(tmp_path, {"k.pem": text}).findings
    assert [f["cryptographic_key"] for f in found] == [True], found
    _scan(tmp_path / "p", {"k.py": 'KEY = """' + text + '"""\n'})
    assert _cbom_pem_rows(tmp_path / "p") == [("k.py", 1)]


_ROOTS = ["etc", "home", "usr", "var", "opt", "srv", "tmp", "root", "mnt", "run", "data", "app", "Users", "private",
          "Library"]


@pytest.mark.parametrize("root", _ROOTS)
def test_a_path_from_each_root_folder_after_armour_is_no_key(tmp_path, root):
    begin, end = _armour()
    text = f"# {begin} lives in /{root}/ServerKeyForProductionCluster2024East1 on the host\n"
    assert _scan(tmp_path, {"doc.py": text}).findings == []
    assert _cbom_pem_rows(tmp_path) == []
    # the key under the same line is still read
    keyed = text + "".join(f"# {x}\n" for x in _pkcs8_lines(53)) + f"# {end}\n"
    found = _scan(tmp_path / "k", {"doc.py": keyed}).findings
    assert [f["cryptographic_key"] for f in found] == [True], found


@pytest.mark.parametrize("width", [64, 76])
@pytest.mark.parametrize("punct", [".", ",", "`"])
def test_a_whole_line_of_a_key_body_followed_by_punctuation_is_still_a_key(tmp_path, punct, width):
    # one line of a body (64 characters as PEM wraps it, 76 as MIME does) with no `+`, the key's first line lost;
    # then a name of the same alphabet before the same punctuation, which is no body
    rng = random.Random(61)
    line = ""
    while "+" in line or line[:1] in ("", "M"):
        line = base64.b64encode(bytes(rng.randrange(256) for _ in range(width // 4 * 3))).decode()
    begin, end = _armour("PRIVATE KEY")
    found = _scan(tmp_path, {"k.txt": begin + "\n" + line + punct + "\n" + end + "\n"}).findings
    assert [f["cryptographic_key"] for f in found] == [True], found
    assert _scan(tmp_path / "n", {"n.py": f"# {begin} is matched by {_NAME}{punct} then reported\n"}).findings == []


@pytest.mark.parametrize("rel, labels", [
    ("plugin_de.properties", True), ("Language_pt_BR.properties", True), ("messages_de.properties", True),
    ("plugin_ci.properties", False), ("Language_dev.properties", False), ("messages_qa.properties", False),
    ("ApplicationResources_old.properties", False),
])
def test_a_dotted_label_is_a_label_in_a_bundle_with_a_locale_and_not_with_an_environment(tmp_path, rel, labels):
    rep = _scan(tmp_path, {rel: "app.title=Acme\nmail.smtp.password=Wonderland\n"})
    assert [f["line"] for f in rep.findings] == ([] if labels else [2]), rep.findings


def test_dotted_weak_passwords_do_not_make_their_own_file_a_bundle(tmp_path):
    text = ("db.password=Summer2024\nmail.smtp.password=Summer2024\nldap.bind.password=Summer2024\n"
            "app.name=Acme\n")
    assert [f["line"] for f in _scan(tmp_path, {"application.properties": text}).findings] == [1, 2, 3]
    # a bundle of phrases keeps its dotted label; a word with digits after it is a label only in a bundle named so
    labels = _PHRASES + "app.login.password=Password\n"
    assert _scan(tmp_path / "b", {"application.properties": labels}).findings == []
    assert _scan(tmp_path / "m", {"messages.properties": _PHRASES + "app.login.password=Passwort1\n"}).findings == []


# ===================================================================================== only one capitalised word is a
# label under an undotted key in `messages`; OpenSSH's line width; a key glued to an address; rules held by tests

_MESSAGES_TEXT = ("app.title=Acme\nlogin.password=Forgot your password?\napp.login.password=密码密码密码密码\n"
                  "password=Password\nsmtp_password=Wonderland\nSMTP_PASSWORD=Парольпароль\n"
                  "secret=Contrase\\u00f1a\n"
                  "SMTP_PASSWORD=Summer 2024!\npassword=P@ss w0rd 99\nsecret=密码密码密码密码\n"
                  "api_key=Correct horse battery staple\nauth_token=Welcome 2024\nclient_secret=Tr0ub4dor & 3\n"
                  "db_password=Welcome1\n")


@pytest.mark.parametrize("rel", ["messages.properties", "messages_de.properties", "MESSAGES_zh_Hant_TW.properties",
                                 "src/main/resources/messages_es_419.properties"])
def test_in_a_messages_bundle_only_one_capitalised_word_is_a_label_under_a_name_not_dotted(tmp_path, rel):
    # one capitalised word (lines 4 to 7, a `\u` escape read as its letter) and the dotted labels (2, 3) are labels; a
    # phrase, a word in a script without case and a word with digits under a name that is not dotted are read as in
    # any configuration file
    rep = _scan(tmp_path, {rel: _MESSAGES_TEXT})
    assert [f["line"] for f in rep.findings] == list(range(8, 15)), rep.findings
    config = _scan(tmp_path / "c", {"config.properties": _MESSAGES_TEXT})
    assert set(range(4, 15)) <= {f["line"] for f in config.findings}, config.findings


def _line_without_plus(rng: random.Random, width: int) -> str:
    line = ""
    while "+" in line or line[:1] in ("", "M") or line.startswith("b3Bl"):
        line = base64.b64encode(bytes(rng.randrange(256) for _ in range(width))).decode()[:width]
    return line


@pytest.mark.parametrize("punct", [".", ",", "`"])
def test_a_whole_openssh_line_followed_by_punctuation_is_still_a_key(tmp_path, punct):
    # `ssh-keygen` wraps an OpenSSH private key at 70 characters: such a line, the key's first line lost, is a body
    # line under OpenSSH armour; under PEM armour a run of 70 before the same punctuation is read as a name
    line = _line_without_plus(random.Random(67), 70)
    begin, end = _armour("OPENSSH PRIVATE KEY")
    found = _scan(tmp_path, {"k.txt": begin + "\n" + line + punct + "\n" + end + "\n"}).findings
    assert [f["cryptographic_key"] for f in found] == [True], found
    from entrovouch import cbom
    _scan(tmp_path / "p", {"k.py": 'KEY = """' + begin + "\n" + line + punct + "\n" + end + '\n"""\n'})
    comps = [c if isinstance(c, dict) else c.__dict__ for c in cbom.build_cbom(tmp_path / "p", label="t").components]
    assert [(c["file"], c["line"]) for c in comps if "OpenSSH private key" in c["primitive"]] == [("k.py", 1)]
    pem_begin = _armour("PRIVATE KEY")[0]
    name = (_NAME + "AndOpenSshKeyFormat2024")[:70]
    assert len(name) == 70
    assert _scan(tmp_path / "n", {"n.py": f"# {pem_begin} is matched by {name}{punct} then reported\n"}).findings == []
    assert _cbom_pem_rows(tmp_path / "n") == []


@pytest.mark.parametrize("sep", ["&", "=", "#", "?", ")", "-", ".", "_", ":", "@", "~", "/"])
def test_a_key_glued_to_an_address_on_one_line_is_still_a_key(tmp_path, sep):
    begin, end = _armour("PRIVATE KEY")
    text = begin + " src=" + _ADDRESS + sep + "".join(_pkcs8_lines(71)) + " " + end + "\n"
    found = _scan(tmp_path, {"k.txt": text}).findings
    assert [f["cryptographic_key"] for f in found] == [True], found
    _scan(tmp_path / "p", {"k.py": 'KEY = """' + text + '"""\n'})
    assert _cbom_pem_rows(tmp_path / "p") == [("k.py", 1)]


@pytest.mark.parametrize("address", [
    "https://bucket.example.com/o?X-Amz-Expires=300&Signature=MIx9Qz3kLmN0pR7sT2uV5wY8aB1cD4eF6gH&x=1",
    "https://example.com/MIDI/MHz-2024?q=MCP",
    "https://cdn.example.com/assets/MCq7Zt0Lk2Wm9Xr4Ys1Ub8Vn3/index.js",
    "https://example.com/#b3BlbnNoYWNrMjAyNEFiY2Rl",
    "https://example.com/t?sig=Xq7MC4CAQAwBQYDK2VwBCIEIabc&x=1",    # a key's start inside a part, not at its start
])
def test_an_address_whose_parts_start_as_a_key_starts_is_still_no_key(tmp_path, address):
    text = "# " + _armour()[0] + " format, see " + address + " for the docs\n"
    assert _scan(tmp_path, {"doc.py": text}).findings == []
    assert _cbom_pem_rows(tmp_path) == []


def test_a_header_whose_iv_is_not_hex_is_no_legacy_header(tmp_path):
    # `DEK-Info:` with a field that is not a hex IV: no ciphertext rule, and a 34-character run is no body
    begin, end = _armour()
    text = f"{begin}\nProc-Type: 4,ENCRYPTED\nDEK-Info: AES-128-CBC,ABCDEFGHIJKLMNOPQRSTUVWXYZ2024abcd\n{end}\n"
    assert _scan(tmp_path, {"k.txt": text}).findings == []
    assert kp._armour_holding_key(text) is None


def test_the_text_on_the_two_sides_of_an_address_is_read_apart(tmp_path):
    # a body line written straight before an address is read as followed by the address, not by what follows it
    begin, end = _armour("PRIVATE KEY")
    line = _line_without_plus(random.Random(73), 44)
    text = begin + "\n" + line + "/https://example.com/k,\n" + end + "\n"
    found = _scan(tmp_path, {"k.txt": text}).findings
    assert [f["cryptographic_key"] for f in found] == [True], found


def test_an_undotted_entry_does_not_count_toward_a_bundle_by_content(tmp_path):
    text = ("username=Username\ntitle=Login\ngreeting=Welcome\ndb.password=Wonderland\n"
            "mail.smtp.password=Sunshine\n")
    assert [f["line"] for f in _scan(tmp_path, {"application.properties": text}).findings] == [4, 5]


# ===================================================================================== a web address read as any other
# text; another object inside one; base64url bodies; the two halves of one capitalised word

# the DER start of private keys of several kinds (PKCS#8 Ed448, X448, ML-DSA-44 and ML-KEM-768 seeds, SLH-DSA, SEC1
# P-224 and P-256, a PBES2 encrypted PKCS#8 key), each followed by random bytes when written out
_PRIVATE_STARTS = {
    "ed448": bytes.fromhex("3047020100300506032b6571043b0439"),
    "x448": bytes.fromhex("3046020100300506032b656f043a0438"),
    "mldsa44": bytes.fromhex("3034020100300b06096086480165030403110422 8020"),
    "mlkem768": bytes.fromhex("3054020100300b060960864801650304040204428040"),
    "slhdsa128s": bytes.fromhex("3052020100300b06096086480165030403140440"),
    "sec1_p224": bytes.fromhex("306802010104 1c"),
    "sec1_p256": bytes.fromhex("30770201010420"),
    "pbes2_pkcs8": bytes.fromhex("30820535305f06092a864886f70d01050d3052303106092a864886f70d01050c30240410"),
}


def _private_b64(kind: str, seed: int, n: int = 120, alphabet=base64.b64encode) -> str:
    rng = random.Random(seed)
    return alphabet(_PRIVATE_STARTS[kind] + bytes(rng.randrange(256) for _ in range(n))).decode().rstrip("=")


@pytest.mark.parametrize("glue", ["=", "&", "#", "/", "?", "+", "%20", "%3A", "%26"])
@pytest.mark.parametrize("kind", sorted(_PRIVATE_STARTS))
def test_a_key_of_any_kind_glued_into_an_address_is_still_a_key(tmp_path, kind, glue):
    # the address is read as any other text, so a key's first line glued into it is read where it starts
    begin, end = _armour("PRIVATE KEY")
    text = begin + " src=" + _ADDRESS + "?text=here" + glue + "is" + glue + _private_b64(kind, 81) + " " + end + "\n"
    found = _scan(tmp_path, {"k.txt": text}).findings
    assert [f["cryptographic_key"] for f in found] == [True], found
    _scan(tmp_path / "p", {"k.py": 'KEY = """' + text + '"""\n'})
    assert _cbom_pem_rows(tmp_path / "p") == [("k.py", 1)]


@pytest.mark.parametrize("before", ["", "https://example.com/MIDI/docs?key="])
@pytest.mark.parametrize("glue", ["=", "&", "#", "/", "?"])
def test_an_openssh_key_glued_into_an_address_is_still_a_key(tmp_path, before, glue):
    begin, end = _armour("OPENSSH PRIVATE KEY")
    body = "b3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAABAAAAMwAAAAtzc2gtZWQyNTUxOQAAACD"
    text = begin + " " + (before or _ADDRESS + "?a=1" + glue) + body + " " + end + "\n"
    found = _scan(tmp_path, {"k.txt": text}).findings
    assert [f["cryptographic_key"] for f in found] == [True], found


_IN_ADDRESS = {
    "query": "https://example.com/x?v={O}&t=1",
    "fragment": "https://example.com/x#{O}",
}
# 64 characters of base64 that mix upper case, lower case and digits and do not start as a key starts
_RANDOM_MIXED_LINE = "q8Zt2Lk9Wm4Xr7Ys1Ub6Hd3Jf5Np0Qc8Ve2Tg7Ka4Rb9Sx1Wy6Zm3Pn5Lh0Jd8Fk"


@pytest.mark.parametrize("form", sorted(_IN_ADDRESS))
@pytest.mark.parametrize("obj", ["public", "certificate"])
def test_another_object_inside_an_address_does_not_end_the_search(tmp_path, form, obj):
    # inside a web address a public key or a certificate is passed over, so the key under the address is read, and
    # the address alone, with a placeholder, holds no key; on its own line, only a key's first line is read after it
    # (the own-line half: a key after the object is read, random base64 after it is not)
    o = (_public_der() if obj == "public" else _certificate_der())[:120]
    begin, end = _armour("PRIVATE KEY")
    address = _IN_ADDRESS[form].replace("{O}", o)
    keyed = "\n".join([begin, "# see " + address, *_pkcs8_lines(83), end]) + "\n"
    found = _scan(tmp_path, {"k.txt": keyed}).findings
    assert [f["cryptographic_key"] for f in found] == [True], found
    _scan(tmp_path / "p", {"k.py": 'KEY = """' + keyed + '"""\n'})
    assert _cbom_pem_rows(tmp_path / "p") == [("k.py", 1)]
    own_line = "\n".join([begin, o, *_pkcs8_lines(83), end]) + "\n"
    assert [f["cryptographic_key"] for f in _scan(tmp_path / "o", {"k.txt": own_line}).findings] == [True]
    random_after = "\n".join([begin, o, _RANDOM_MIXED_LINE, end]) + "\n"
    assert _scan(tmp_path / "r", {"k.txt": random_after}).findings == []
    alone = "\n".join([begin, "<paste your key here>", end, "see " + address]) + "\n"
    assert _scan(tmp_path / "a", {"k.txt": alone}).findings == []


def test_under_a_legacy_header_a_part_of_an_address_is_no_ciphertext(tmp_path):
    begin, end = _armour()
    head = begin + "\n" + _LEGACY_HEADER + "\nsee https://example.com/docs/Aes256Cbc2024Key/x\n"
    assert _scan(tmp_path, {"k.md": head + end + "\n"}).findings == []
    assert kp._armour_holding_key(head + end + "\n") is None
    keyed = head + "\nq8Zt2Lk9Wm4Xr7Ys1Ub6\n" + end + "\n"
    assert [f["cryptographic_key"] for f in _scan(tmp_path / "k", {"k.md": keyed}).findings] == [True]


@pytest.mark.parametrize("address", [
    "https://example.com/docs?id=MIIB&x=1",
    "https://example.com/cb?state=1&token=" + base64.b64encode(b"\x30\x81\x05" + bytes(range(60))).decode(),
])
def test_a_run_in_an_address_that_starts_as_a_key_starts_is_read_as_a_key(tmp_path, address):
    # a stated limit: within reach of a line naming the armour, an address is read as any other text
    text = "# " + _armour()[0] + " format, see " + address + " for the docs\n"
    assert [f["cryptographic_key"] for f in _scan(tmp_path, {"doc.py": text}).findings] == [True]


def _base64url_lines(kind: str, seed: int) -> list[str]:
    """A private key's DER in base64url, cut into 64-character lines, whose first run ends at `_`."""
    while True:
        body = _private_b64(kind, seed, 300, base64.urlsafe_b64encode)
        stop = re.search(r"[-_]", body)
        if stop and stop.group(0) == "_":
            return [body[i:i + 64] for i in range(0, len(body), 64)]
        seed += 1000


@pytest.mark.parametrize("kind", ["sec1_p256", "pbes2_pkcs8", "ed448"])
def test_a_base64url_key_under_its_armour_is_a_key_and_a_snake_case_name_is_not(tmp_path, kind):
    begin, end = _armour("PRIVATE KEY")
    lines = _base64url_lines(kind, 87)
    found = _scan(tmp_path, {"k.txt": "\n".join([begin, *lines, end]) + "\n"}).findings
    assert [f["cryptographic_key"] for f in found] == [True], found
    # one line of base64url whose long run starts after a `-` inside the line and ends at a `_`
    rng = random.Random(89)
    mixed = ""
    while not (re.search("[A-Z]", mixed) and re.search("[a-z]", mixed) and re.search("[0-9]", mixed)):
        mixed = "".join(rng.choice("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789") for i in range(41))
    line = "AbCd1234EfGh5678IjKl-" + mixed + "_x"
    assert len(line) == 64
    found = _scan(tmp_path / "m", {"k.txt": "\n".join([begin, line, end]) + "\n"}).findings
    assert [f["cryptographic_key"] for f in found] == [True], found
    # a long snake_case name that starts as DER starts and does not decode as a private key's start is a name
    names = (f"# {begin} is checked by\nMCastGroupAddressForTheProductionCluster2024East_v6 = 1\n"
             "MIDDLEWARE_CLASSES_2024_Xyz = 2\n")
    assert _scan(tmp_path / "n", {"n.py": names}).findings == []
    assert _cbom_pem_rows(tmp_path / "n") == []


_CAPITALISED = ("password=Password\nsecret=Wonderland\nsmtp_password=İstanbul\nsecret=Straßenweg\n"
                "auth_token=Ｗｏｎｄｅｒｌａｎｄ\n"
                "password=wonderland\npassword=WonderLand\npassword=PASSWORD\npassword=Wonderland密码\n"
                "password=Pa密码密码密码\npassword=Wonderlandʰʰ\n"
                "password=Wonderlandª\npassword=Wonderʼland\n")


@pytest.mark.parametrize("rel", ["messages.properties", "messages_fr.properties"])
def test_one_capitalised_word_is_an_upper_case_letter_then_lower_case_letters_only(tmp_path, rel):
    # lines 1 to 5: an upper-case letter, then lower-case letters (Latin, Turkish, German, fullwidth): labels. Lines 6
    # to 13: a lower-case first letter, a capital inside, all capitals, letters with no case, modifier letters and an
    # apostrophe letter after the capital: values, reported as in any configuration file
    rep = _scan(tmp_path, {rel: _CAPITALISED})
    assert [f["line"] for f in rep.findings] == list(range(6, 14)), rep.findings
    config = _scan(tmp_path / "c", {"config.properties": _CAPITALISED})
    assert [f["line"] for f in config.findings] == list(range(1, 14)), config.findings


# ===================================================================================== after another object, a key's
# first line; where a web address ends

def _other_objects() -> dict:
    """Objects that are not a private key, in base64: a certificate, a public key, a request, an SSH public key, a
    PNG and a gzip file."""
    rng = random.Random(3)
    return {
        "certificate": _certificate_der()[:120],
        "public": _public_der()[:120],
        "request": base64.b64encode(b"\x30\x82\x01\x17\x30\x81\xbe\x02\x01\x00"
                                    + bytes(rng.randrange(256) for _ in range(80))).decode(),
        "ssh_public": base64.b64encode(b"\x00\x00\x00\x0bssh-ed25519\x00\x00\x00\x20" + bytes(range(32))).decode(),
        "png": base64.b64encode(b"\x89PNG\r\n\x1a\n" + bytes(range(60))).decode(),
        "gzip": base64.b64encode(b"\x1f\x8b\x08\x00" + bytes(range(60))).decode(),
    }


# the object written outside a web address as `_URL` bounds one: on its own line, after an address line, after `;`,
# `,` or `|` in an address, in an address with no scheme, and in a `data:` URI
_OUTSIDE_ADDRESS = {
    "own_line": "{O}",
    "own_line_after_an_address": "see https://example.com/docs/keys\n{O}",
    "after_semicolon": "# see https://example.com/x;a=1;v={O}",
    "after_comma": "# see https://example.com/x?ids=1,{O}",
    "after_pipe": "# see https://example.com/x?a=1|{O}",
    "protocol_relative": "# see //example.com/x?v={O}",
    "no_scheme": "# see www.example.com/x?v={O}",
    "data_uri": "# see data:application/pkix-cert;base64,{O}",
}


@pytest.mark.parametrize("form", sorted(_OUTSIDE_ADDRESS))
@pytest.mark.parametrize("obj", sorted(_other_objects()))
def test_a_key_written_after_another_object_is_still_a_key(tmp_path, obj, form):
    # after another object outside a web address, a key's first line is read: the key under it is found
    begin, end = _armour("PRIVATE KEY")
    line = _OUTSIDE_ADDRESS[form].replace("{O}", _other_objects()[obj])
    text = "\n".join([begin, line, *_pkcs8_lines(91), end]) + "\n"
    found = _scan(tmp_path, {"k.txt": text}).findings
    assert [f["cryptographic_key"] for f in found] == [True], found
    _scan(tmp_path / "p", {"k.py": 'KEY = """' + text + '"""\n'})
    assert _cbom_pem_rows(tmp_path / "p") == [("k.py", 1)]


@pytest.mark.parametrize("after", ["random", "placeholder_start", "openssh_cut"])
@pytest.mark.parametrize("form", sorted(_OUTSIDE_ADDRESS))
@pytest.mark.parametrize("obj", ["certificate", "public", "ssh_public"])
def test_after_another_object_only_a_key_first_line_is_read(tmp_path, obj, form, after):
    # after the object, random base64 that mixes upper case, lower case and digits, a cut-off key start under 16
    # characters (`MIIEvQIBADAN`) and a cut-off OpenSSH start under 16 (`b3BlbnNzaC1r`) are no key, in kp and cbom
    begin, end = _armour("PRIVATE KEY")
    line = _OUTSIDE_ADDRESS[form].replace("{O}", _other_objects()[obj])
    rest = {"random": _RANDOM_MIXED_LINE, "placeholder_start": "MIIEvQIBADAN...", "openssh_cut": "b3BlbnNzaC1r..."}
    text = "\n".join([begin, line, rest[after], end]) + "\n"
    assert _scan(tmp_path, {"k.txt": text}).findings == []
    _scan(tmp_path / "p", {"k.py": 'KEY = """' + text + '"""\n'})
    assert _cbom_pem_rows(tmp_path / "p") == []


def test_inside_a_web_address_another_object_is_passed_over_and_the_text_after_it_is_read(tmp_path):
    # the neighbour of the test above: inside an address (`?v=`) the object does not end the reading, so the random
    # base64 line after it is read as any other text (a body, by the general reading)
    begin, end = _armour("PRIVATE KEY")
    text = "\n".join([begin, "# see https://example.com/x?v=" + _other_objects()["certificate"], _RANDOM_MIXED_LINE,
                      end]) + "\n"
    assert [f["cryptographic_key"] for f in _scan(tmp_path, {"k.txt": text}).findings] == [True]


def _encrypted_or_openssh(kind: str) -> tuple[str, list[str]]:
    """The armour kind and the body lines of an encrypted PKCS#8 key (PBES2, whose algorithm runs past the first
    line) or of an OpenSSH key (`b3BlbnNzaC1r...`, wrapped at 70 as `ssh-keygen` wraps it)."""
    if kind == "encrypted":
        b64 = base64.b64encode(_PRIVATE_STARTS["pbes2_pkcs8"] + bytes(random.Random(93).randrange(256)
                                                                     for _ in range(600))).decode()
        return "ENCRYPTED PRIVATE KEY", [b64[i:i + 64] for i in range(0, len(b64), 64)]
    b64 = base64.b64encode(b"openssh-key-v1\x00" + bytes(random.Random(94).randrange(256) for _ in range(400))).decode()
    return "OPENSSH PRIVATE KEY", [b64[i:i + 70] for i in range(0, len(b64), 70)]


@pytest.mark.parametrize("form", ["own_line", "after_semicolon"])
@pytest.mark.parametrize("kind", ["encrypted", "openssh"])
def test_an_encrypted_or_openssh_key_written_after_another_object_is_still_a_key(tmp_path, kind, form):
    # an encrypted key's first line reads as the start of a private key whose algorithm the line does not hold; an
    # OpenSSH key's first line starts `b3BlbnNzaC1r`: each is a key's first line after the object. The neighbour: the
    # same armour and object followed by the key's lines without its first is no key
    armour, lines = _encrypted_or_openssh(kind)
    begin, end = _armour(armour)
    line = _OUTSIDE_ADDRESS[form].replace("{O}", _other_objects()["certificate"])
    text = "\n".join([begin, line, *lines, end]) + "\n"
    found = _scan(tmp_path, {"k.txt": text}).findings
    assert [f["cryptographic_key"] for f in found] == [True], found
    from entrovouch import cbom
    assert [u.line for u in cbom._check_pem('KEY = """' + text + '"""\n', "k.py")] == [1]
    without_first = "\n".join([begin, line, *lines[1:], end]) + "\n"
    assert _scan(tmp_path / "w", {"k.txt": without_first}).findings == []
    assert cbom._check_pem(without_first, "k.py") == []


def test_an_address_needs_a_scheme(tmp_path):
    # `www.example.com/...` with no scheme is not a web address: an object written in it is read as one outside an
    # address (only a key's first line after it), and under a legacy header its parts are read as ciphertext. With a
    # scheme the same text is an address: the object is passed over and its parts are not ciphertext
    begin, end = _armour("PRIVATE KEY")
    cert = _other_objects()["certificate"]
    for host, found in (("www.example.com", []), ("https://www.example.com", [True])):
        text = "\n".join([begin, "# see https://example.com/docs and " + host + "/x?v=" + cert, _RANDOM_MIXED_LINE,
                          end]) + "\n"
        assert [f["cryptographic_key"] for f in _scan(tmp_path / ("a" + str(len(host))), {"k.txt": text}).findings] == found, host
    legacy = _armour()
    for host, found in (("www.example.com", [True]), ("https://www.example.com", [])):
        text = (legacy[0] + "\n" + _LEGACY_HEADER + "\nsee https://example.com/docs and " + host
                + "/docs/Aes256Cbc2024Key/x\n" + legacy[1] + "\n")
        assert [f["cryptographic_key"] for f in _scan(tmp_path / ("d" + str(len(host))), {"k.md": text}).findings] == found


@pytest.mark.parametrize("sep, found", [(";", [True]), (",", [True]), ("/", [])])
def test_a_web_address_ends_at_a_semicolon_or_a_comma(tmp_path, sep, found):
    # under a legacy header a part of a web address is not ciphertext; the address ends at `;` or `,`, so a part
    # written after one is read as ciphertext, and the same part after `/` is inside the address
    begin, end = _armour()
    text = begin + "\n" + _LEGACY_HEADER + "\nsee https://example.com/docs" + sep + "Aes256Cbc2024Key/x\n" + end + "\n"
    assert [f["cryptographic_key"] for f in _scan(tmp_path, {"k.md": text}).findings] == found


@pytest.mark.parametrize("tail, found", [("_returns_key", []), ("_returns_keys", [True])])
def test_a_base64url_stretch_is_64_characters_or_more(tmp_path, tail, found):
    # a run followed by `_` is the rest of a snake_case name unless it stands in a stretch of 64 or more letters,
    # digits, `_` and `-`: this name is 63 characters, a name; one character more is read as a base64url body line
    # (a stated limit: a snake_case name of 64 or more holding a 40-character mixed part)
    name = "test_ParseRsaPrivateKeyFromPem2048WithPassphraseAes" + tail
    assert len(name) == 63 + len(tail) - len("_returns_key")
    text = 'PEM_HEADER = "' + _armour("PRIVATE KEY")[0] + '"\n\n\ndef ' + name + "(self):\n    pass\n"
    assert [f["cryptographic_key"] for f in _scan(tmp_path, {"t.py": text}).findings] == found
    assert _cbom_pem_rows(tmp_path) == ([("t.py", 1)] if found else [])


# ===================================================================================== after another object, a run
# reads as it reads anywhere else; a key's first line joined by `/` or `+`; public keys with domain parameters

def _kp_and_cbom(tmp_path: Path, text: str) -> tuple[list, list]:
    """What kp reports for `text` in a file (cryptographic_key per finding) and the lines cbom's `_check_pem` gives."""
    from entrovouch import cbom
    found = [f["cryptographic_key"] for f in _scan(tmp_path, {"k.txt": text}).findings]
    return found, [u.line for u in cbom._check_pem(text, "k.txt")]


_NAME_OR_CUT_OFF = {
    "name_assigned": "MIIEvQIBADANBgkqhk = load()",
    "name_called": "MIIEvQIBADANBgkqhkiG9w0BAQEF(x)",
    "name_attribute": "MIIEvQIBADANBgkqhkiG.decode()",
    "cut_off_ed25519_v1": "MFMCAQEwBQYDK2VwBCIEIA...",
    "cut_off_x25519_prefix": "MDQCAQAwBQYDK2Vw is the prefix",
    "cut_off_ed448": "MEcCAQAwBQYDK2VxBDsEO...",
}


@pytest.mark.parametrize("where", ["alone", "after_certificate"])
@pytest.mark.parametrize("line", sorted(_NAME_OR_CUT_OFF))
def test_after_another_object_a_name_or_a_cut_off_start_reads_as_it_does_alone(tmp_path, line, where):
    # a name in code that is a key's DER start, and a cut-off private key in another DER form under 40 characters,
    # are no body alone; after a certificate a run is read as it is read anywhere else, so they are no body there too
    begin, end = _armour("PRIVATE KEY")
    head = [begin] if where == "alone" else [begin, _other_objects()["certificate"]]
    assert _kp_and_cbom(tmp_path, "\n".join([*head, _NAME_OR_CUT_OFF[line], end]) + "\n") == ([], [])


@pytest.mark.parametrize("where", ["alone", "after_certificate", "after_certificate_and_a_line_of_prose"])
def test_a_cut_off_key_start_of_16_characters_is_read_alone_and_after_another_object(tmp_path, where):
    # the neighbour of the test above: `MIIEvQIBADANBgkq` (16 characters, a PKCS#8 key's start) is a key's first line,
    # alone, right after a certificate, and after a certificate and a line of prose (every later run is asked)
    begin, end = _armour("PRIVATE KEY")
    head = {"alone": [begin], "after_certificate": [begin, _other_objects()["certificate"]],
            "after_certificate_and_a_line_of_prose": [begin, _other_objects()["certificate"], "# the key follows"]}
    assert _kp_and_cbom(tmp_path, "\n".join([*head[where], "MIIEvQIBADANBgkq...", end]) + "\n") == ([True], [1])


_KEY_STARTS = dict(_PRIVATE_STARTS, ed25519=bytes.fromhex("302e020100300506032b657004220420"),
                   pkcs8_rsa=b"\x30\x82\x04\xbd\x02\x01\x00")


@pytest.mark.parametrize("kind", sorted(_KEY_STARTS))
def test_a_key_of_any_kind_written_after_another_object_is_still_a_key(tmp_path, kind):
    # a key's first line after a certificate, whatever its first characters (`MIIE`, `MC4C`, `MHcC`, `MEcC`, `MDQC`,
    # an encrypted key's `MIIFNTBf`): the key is found; the same lines without the first are no key
    begin, end = _armour("PRIVATE KEY")
    b64 = base64.b64encode(_KEY_STARTS[kind] + bytes(random.Random(95).randrange(256) for _ in range(300))).decode()
    lines = [b64[i:i + 64] for i in range(0, len(b64), 64)]
    cert = _other_objects()["certificate"]
    assert _kp_and_cbom(tmp_path, "\n".join([begin, cert, *lines, end]) + "\n") == ([True], [1])
    assert _kp_and_cbom(tmp_path / "w", "\n".join([begin, cert, *lines[1:], end]) + "\n") == ([], [])


def test_a_base64url_key_whose_first_run_is_short_is_still_a_key_after_another_object(tmp_path):
    # an Ed25519 key in base64url whose first run (to its first `-` or `_`) is 21 to 39 characters: a key's first
    # line of 16 or more characters, found after a certificate as it is alone
    seed = 0
    while True:
        b64 = base64.urlsafe_b64encode(_KEY_STARTS["ed25519"] + bytes(random.Random(seed).randrange(256)
                                                                       for _ in range(32))).decode()
        first = re.search(r"[-_]", b64)
        if first and 21 <= first.start() < 40:
            break
        seed += 1
    begin, end = _armour("PRIVATE KEY")
    cert = _other_objects()["certificate"]
    assert _kp_and_cbom(tmp_path, "\n".join([begin, cert, b64, end]) + "\n") == ([True], [1])
    assert _kp_and_cbom(tmp_path / "a", "\n".join([begin, b64, end]) + "\n") == ([True], [1])


_JOINED_AFTER_OBJECT = {
    "address_path": "# fetched from https://vault.example.com/v1/{K}",
    "relative_path": "keys/{K}",
    "plus": "see+{K}",
    "percent_2F": "?path=keys%2F{K}",
    "address_query": "# see https://vault.example.com/v1?key={K}",
}


def _first_line_and_rest(kind: str) -> tuple[str, list[str]]:
    """The armour kind and body lines of a key whose first line starts `MIIE` (PKCS#8), `MC4C` (Ed25519), `MHcC`
    (an EC key in its traditional form), `MIIFNTBf` (encrypted, PBES2) or `b3BlbnNzaC1r` (OpenSSH)."""
    if kind in ("encrypted", "openssh"):
        return _encrypted_or_openssh(kind)
    if kind == "pkcs8":
        return "PRIVATE KEY", _pkcs8_lines(97)
    start = _KEY_STARTS["ed25519" if kind == "ed25519" else "sec1_p256"]
    b64 = base64.b64encode(start + bytes(random.Random(98).randrange(256) for _ in range(200))).decode()
    return ("PRIVATE KEY" if kind == "ed25519" else "EC PRIVATE KEY"), [b64[i:i + 64] for i in range(0, len(b64), 64)]


@pytest.mark.parametrize("kind", ["pkcs8", "ed25519", "ec_traditional", "encrypted", "openssh"])
@pytest.mark.parametrize("join", sorted(_JOINED_AFTER_OBJECT))
def test_after_another_object_a_key_whose_first_line_is_joined_to_the_text_before_it_is_still_a_key(tmp_path, join,
                                                                                                    kind):
    # after a certificate, a key's first line joined to the text before it by `/` (an address or a relative path, or
    # `%2F`), by `+`, or glued into an address after `?key=` is a key's first line: the key is found. The neighbour:
    # the same join followed by random base64 that mixes upper case, lower case and digits is no key
    armour, lines = _first_line_and_rest(kind)
    begin, end = _armour(armour)
    cert = _other_objects()["certificate"]
    joined = _JOINED_AFTER_OBJECT[join].replace("{K}", lines[0])
    assert _kp_and_cbom(tmp_path, "\n".join([begin, cert, joined, *lines[1:], end]) + "\n") == ([True], [1])
    random_joined = _JOINED_AFTER_OBJECT[join].replace("{K}", _RANDOM_MIXED_LINE)
    assert _kp_and_cbom(tmp_path / "r", "\n".join([begin, cert, random_joined, end]) + "\n") == ([], [])


def test_after_another_object_a_whole_key_on_one_line_in_an_address_path_is_still_a_key(tmp_path):
    begin, end = _armour("PRIVATE KEY")
    text = "\n".join([begin, _other_objects()["public"], "key_url = https://vault.example.com/v1/keys/"
                      + "".join(_pkcs8_lines(99)), end]) + "\n"
    assert _kp_and_cbom(tmp_path, text) == ([True], [1])


@pytest.mark.parametrize("part, found", [("MFMCAQEwBQYDK2VwBCIEIA", ([], [])), ("MC4CAQAwBQYDK2VwBCIEIA", ([True], [1]))])
def test_after_another_object_a_part_after_a_slash_is_a_first_line_as_a_run_alone_is(tmp_path, part, found):
    # the part after a `/` is read as a run alone is: under 40 characters it must start `MI`, `MH` or `MC`, so a
    # cut-off key start in another DER form (`MFMC...`, 22 characters) is not a first line and `MC4C...` is
    begin, end = _armour("PRIVATE KEY")
    line = "AbCdEfGhIjKlMnOp1234567890qrstuvwxyz/" + part
    assert _kp_and_cbom(tmp_path, "\n".join([begin, _other_objects()["certificate"], line, end]) + "\n") == found


def test_after_another_object_a_public_key_joined_by_a_slash_is_no_key(tmp_path):
    # a part after `/` that reads as another object (a public key's start) is not a key's first line
    begin, end = _armour("PRIVATE KEY")
    text = "\n".join([begin, _other_objects()["certificate"], "keys/" + _public_der()[:64], end]) + "\n"
    assert _kp_and_cbom(tmp_path, text) == ([], [])


def test_after_another_object_an_address_does_not_restore_the_general_reading(tmp_path):
    # after a certificate, an address whose path holds a 40-character mixed run is no key; without the certificate
    # the same address is read as a body (a stated limit: an address is read as any other text)
    begin, end = _armour("PRIVATE KEY")
    address = "https://example.com/keys/AbCdEfGhIjKlMnOpQrStUvWxYz0123456789abcdEF/info"
    assert _kp_and_cbom(tmp_path, "\n".join([begin, _other_objects()["certificate"], address, end]) + "\n") == ([], [])
    assert _kp_and_cbom(tmp_path / "a", "\n".join([begin, address, end]) + "\n") == ([True], [1])


def test_after_two_objects_no_key_is_read(tmp_path):
    # a certificate, then a public key on its own line: the public key's first line reads as another object, not as
    # a key's first line
    begin, end = _armour("PRIVATE KEY")
    text = "\n".join([begin, _other_objects()["certificate"], _public_der()[:64], _public_der()[64:128], end]) + "\n"
    assert _kp_and_cbom(tmp_path, text) == ([], [])


# DER starts of public keys whose algorithm carries its domain parameters, as openssl writes them: DSA (2048), Diffie-
# Hellman (PKCS#3 and X9.42) and EC with explicit parameters (P-256)
_DOMAIN_PARAMETER_STARTS = {
    "dsa": "30820342308202350607 2a8648ce380401 3082022802820101 00",
    "dh_pkcs3": "3082012030819506092a864886f70d010301 30818702818100",
    "dh_x942": "308201c03082013406072a8648ce3e0201 3082012702818100",
    "ec_explicit_p256": "3082014b3082010306072a8648ce3d0201 3081f7020101302c06072a8648ce3d0101022100",
}


def _domain_parameter_b64(kind: str) -> str:
    return base64.b64encode(bytes.fromhex(_DOMAIN_PARAMETER_STARTS[kind])
                            + bytes(random.Random(101).randrange(256) for _ in range(400))).decode()


@pytest.mark.parametrize("form", ["wrapped", "constant", "after_certificate"])
@pytest.mark.parametrize("kind", sorted(_DOMAIN_PARAMETER_STARTS))
def test_a_public_key_whose_algorithm_carries_its_parameters_is_no_private_key(tmp_path, kind, form):
    # its algorithm's parameters are a SEQUENCE that starts with an INTEGER (a prime, a curve's version): a public
    # key, read as another object, under private-key armour, as a constant beside the armour, or after a certificate
    begin, end = _armour("PRIVATE KEY")
    b64 = _domain_parameter_b64(kind)
    lines = [b64[i:i + 64] for i in range(0, len(b64), 64)]
    text = {"wrapped": "\n".join([begin, *lines, end]) + "\n",
            "constant": 'PRIVATE_HEADER = "' + begin + '"\nPUBLIC_DER_B64 = "' + b64 + '"\n',
            "after_certificate": "\n".join([begin, _other_objects()["certificate"], *lines, end]) + "\n"}[form]
    assert _kp_and_cbom(tmp_path, text) == ([], [])


@pytest.mark.parametrize("n, found", [(24, ([True], [1])), (30, ([], []))])
def test_a_public_key_cut_off_before_its_parameters_reads_as_a_key_start(tmp_path, n, found):
    # a stated limit: cut to fewer than 30 characters, a DSA public key's start does not yet show its parameters and
    # reads as an encrypted key's start does; at 30 it is a public key
    begin, end = _armour("PRIVATE KEY")
    text = "\n".join([begin, _domain_parameter_b64("dsa")[:n], end]) + "\n"
    assert _kp_and_cbom(tmp_path, text) == found


# DER starts of encrypted private keys, as openssl writes them: PBES2 (PBKDF2), PKCS#12 PBE (SHA1 and 3DES, through its
# salt, iteration count and the OCTET STRING's header), and PBES2 with scrypt
_ENCRYPTED_STARTS = {
    "pbes2": _PRIVATE_STARTS["pbes2_pkcs8"],
    "pkcs12_pbe": bytes.fromhex("308204ea301c060a2a864886f70d010c0103300e040831c32e06a774ac01020208000482 04c8"),
    "scrypt": bytes.fromhex("3082052d305706092a864886f70d01050d304a302906092b06010401da47040b301c0410"),
}


@pytest.mark.parametrize("form", ["wrapped", "after_certificate", "first_line_only", "first_40_characters"])
@pytest.mark.parametrize("scheme", sorted(_ENCRYPTED_STARTS))
def test_an_encrypted_key_of_every_scheme_is_still_a_key(tmp_path, scheme, form):
    # the neighbour of the public-key test: an encrypted key's algorithm parameters start with another algorithm or a
    # salt (PKCS#12's OCTET STRING, read at 40 characters before the algorithm ends), never an INTEGER, so its first
    # line still reads as an encrypted key's start
    begin, end = _armour("ENCRYPTED PRIVATE KEY")
    b64 = base64.b64encode(_ENCRYPTED_STARTS[scheme] + bytes(random.Random(103).randrange(256)
                                                             for _ in range(600))).decode()
    lines = [b64[i:i + 64] for i in range(0, len(b64), 64)]
    body = {"wrapped": lines, "after_certificate": [_other_objects()["certificate"], *lines],
            "first_line_only": lines[:1], "first_40_characters": [lines[0][:40]]}[form]
    assert _kp_and_cbom(tmp_path, "\n".join([begin, *body, end]) + "\n") == ([True], [1])


def test_after_another_object_a_run_that_is_itself_another_object_is_not_a_first_line(tmp_path):
    # a PNG written in base64 with a key's first line joined after a `/` in it reads as another object, alone and
    # after a certificate, as `_read` reads it anywhere
    begin, end = _armour("PRIVATE KEY")
    png = base64.b64encode(b"\x89PNG\r\n\x1a\n" + bytes(range(31))).decode()
    assert "=" not in png
    line = png + "/" + _pkcs8_lines(105)[0]
    for head in ([begin], [begin, _other_objects()["certificate"]]):
        assert _kp_and_cbom(tmp_path / str(len(head)), "\n".join([*head, line, end]) + "\n") == ([], [])


def test_after_another_object_a_run_starting_b3Bl_is_a_first_line_only_as_an_openssh_key_starts(tmp_path):
    # `b3BlbnNzaC1r` is an OpenSSH key's start; `b3Bl` followed by other base64 is not
    begin, end = _armour("PRIVATE KEY")
    cert = _other_objects()["certificate"]
    assert _kp_and_cbom(tmp_path, "\n".join([begin, cert, "b3Bl" + _RANDOM_MIXED_LINE[4:], end]) + "\n") == ([], [])


def test_after_another_object_a_part_of_40_characters_or_more_after_a_slash_is_read(tmp_path):
    # an Ed448 key (`MEcC...`, not `MI`, `MH` or `MC`) written at 48 characters a line, its first line after `keys/`:
    # the part after `/` is 48 characters, 40 or more, so it is read as a run alone is
    begin, end = _armour("PRIVATE KEY")
    b64 = base64.b64encode(_KEY_STARTS["ed448"] + bytes(random.Random(107).randrange(256) for _ in range(90))).decode()
    lines = [b64[i:i + 48] for i in range(0, len(b64), 48)]
    text = "\n".join([begin, _other_objects()["certificate"], "keys/" + lines[0], *lines[1:], end]) + "\n"
    assert _kp_and_cbom(tmp_path, text) == ([True], [1])


def _certificate_line_ending_in_a_public_key_start() -> str:
    """A certificate's body line as CA bundles hold them: the end of a subject name, then the subject's public key,
    whose first 16 characters (`MIIBIjANBgkqhkiG`) end the line."""
    der = b'1"0 \x06\x03U\x04\x03\x0c\x19Example Root Authority G2' + bytes.fromhex("30820122300d06092a864886")
    line = base64.b64encode(der).decode()
    assert len(line) == 64 and line.endswith("MIIBIjANBgkqhkiG"), line
    return line


@pytest.mark.parametrize("glue", ["", "keydata", "KEYDATA", "key2"])
def test_after_another_object_a_key_start_inside_a_run_is_not_a_first_line(tmp_path, glue):
    # after another object only the start of a run, and the part after a `/` or `+`, are asked: a certificate's body
    # line that ends with a public key's start is no key, and (a stated limit) a key whose first line is joined to the
    # letters or digits before it is not read after the object, though it is with no object before it
    begin, end = _armour("PRIVATE KEY")
    cert = _other_objects()["certificate"]
    if not glue:
        line = _certificate_line_ending_in_a_public_key_start()
        assert _kp_and_cbom(tmp_path, "\n".join([begin, cert, line, _RANDOM_MIXED_LINE, end]) + "\n") == ([], [])
        return
    lines = _pkcs8_lines(109)
    assert _kp_and_cbom(tmp_path, "\n".join([begin, cert, glue + lines[0], *lines[1:], end]) + "\n") == ([], [])
    assert _kp_and_cbom(tmp_path / "a", "\n".join([begin, glue + lines[0], *lines[1:], end]) + "\n") == ([True], [1])


# ===================================================================================== a key glued to a path from a
# root folder; public keys whose algorithm carries RSASSA-PSS or RSAES-OAEP parameters; the part test's boundaries

def _key_line_without_plus(start: bytes, size: int, seed: int) -> str:
    """Base64 of `start` and random bytes, `size` bytes in all, with no `+` in it and a `/` after its first 16
    characters (the run a path's rule reads, holding a `/` as most lines of a key body do)."""
    while True:
        rng = random.Random(seed)
        b64 = base64.b64encode(start + bytes(rng.randrange(256) for _ in range(size - len(start)))).decode()
        if "+" not in b64 and "/" in b64[16:]:
            return b64
        seed += 1


_ROOT_FOLDERS = ("/etc/ssl/private/", "/home/deploy/keys/", "/opt/app/keys/")


@pytest.mark.parametrize("where", ["alone", "after_certificate"])
@pytest.mark.parametrize("root", _ROOT_FOLDERS)
@pytest.mark.parametrize("kind", ["ed25519_one_line", "pkcs8_first_line"])
def test_a_key_glued_to_a_path_from_a_root_folder_is_a_key(tmp_path, kind, root, where):
    # a run that starts with a root folder and holds no `+` is a path, unless the part after one of its `/` starts a
    # key's first line: a one-line Ed25519 key, or a PKCS#8 key's first line, glued to the path is a key, alone and
    # after a certificate
    begin, end = _armour("PRIVATE KEY")
    if kind == "ed25519_one_line":
        lines = [_key_line_without_plus(_KEY_STARTS["ed25519"], 48, 111)]
    else:
        lines = [_key_line_without_plus(b"\x30\x82\x04\xbd\x02\x01\x00", 48, 113), *_pkcs8_lines(115)[1:]]
    head = [begin] if where == "alone" else [begin, _other_objects()["certificate"]]
    text = "\n".join([*head, root + lines[0], *lines[1:], end]) + "\n"
    assert _kp_and_cbom(tmp_path, text) == ([True], [1])


_ROOT_PATH_NO_KEY = {
    "name_without_extension": "ServerKey2024East1Rotation2025Primary",
    "public_key_start": None,
    "random_mixed": _RANDOM_MIXED_LINE[:48],
}


@pytest.mark.parametrize("rest", sorted(_ROOT_PATH_NO_KEY))
@pytest.mark.parametrize("root", _ROOT_FOLDERS)
def test_a_path_from_a_root_folder_that_holds_no_key_start_is_a_path(tmp_path, root, rest):
    # the neighbour of the test above: a path from a root folder whose parts start no key's first line (a file name
    # with no extension, a public key's start, random base64) is no key body
    begin, end = _armour("PRIVATE KEY")
    tail = _ROOT_PATH_NO_KEY[rest] or _public_der()[:48].replace("+", "x")
    assert _kp_and_cbom(tmp_path, "\n".join([begin, root + tail, end]) + "\n") == ([], [])


def _der(tag: int, content: bytes) -> bytes:
    n = len(content)
    size = bytes([n]) if n < 0x80 else (b"\x81" + bytes([n]) if n < 0x100 else b"\x82" + n.to_bytes(2, "big"))
    return bytes([tag]) + size + content


_SHA256_ALGORITHM = _der(0x30, _der(0x06, bytes.fromhex("608648016503040201")) + b"\x05\x00")
_MGF1_SHA256 = _der(0x30, _der(0x06, bytes.fromhex("2a864886f70d010108")) + _SHA256_ALGORITHM)
# the parameters of an RSA public key's algorithm (RFC 4055), opening with a context tag: RSASSA-PSS with its hash,
# mask function and salt length (as `openssl genpkey -algorithm RSA-PSS` writes them with `rsa_pss_keygen_md`,
# `_mgf1_md` and `_saltlen`), RSASSA-PSS with its hash only, and RSAES-OAEP, each opening with the hash `[0]`; and,
# with the hash left at its default so that DER leaves it out, RSASSA-PSS opening with the mask function `[1]` (as
# `rsa_pss_keygen_mgf1_md` alone writes it), with `[1]` and the salt length `[2]` (`rsa_pss_keygen_md:sha1` with
# `_mgf1_md` and `_saltlen`), with the salt length `[2]` alone, and RSAES-OAEP opening with `[1]`, alone and with its
# label source `[2]`, and with its label source `[2]` alone
_P_SOURCE = _der(0xa2, _der(0x30, _der(0x06, bytes.fromhex("2a864886f70d010109")) + _der(0x04, b"label")))
_RSA_PARAMETERS = {
    "rsa_pss": (0x0a, _der(0x30, _der(0xa0, _SHA256_ALGORITHM) + _der(0xa1, _MGF1_SHA256) + _der(0xa2, b"\x02\x01\x20"))),
    "rsa_pss_hash_only": (0x0a, _der(0x30, _der(0xa0, _SHA256_ALGORITHM))),
    "rsa_oaep": (0x07, _der(0x30, _der(0xa0, _SHA256_ALGORITHM) + _der(0xa1, _MGF1_SHA256))),
    "rsa_pss_mask_only": (0x0a, _der(0x30, _der(0xa1, _MGF1_SHA256))),
    "rsa_pss_mask_and_salt": (0x0a, _der(0x30, _der(0xa1, _MGF1_SHA256) + _der(0xa2, b"\x02\x01\x20"))),
    "rsa_pss_salt_only": (0x0a, _der(0x30, _der(0xa2, b"\x02\x01\x20"))),
    "rsa_oaep_mask_only": (0x07, _der(0x30, _der(0xa1, _MGF1_SHA256))),
    "rsa_oaep_mask_and_label": (0x07, _der(0x30, _der(0xa1, _MGF1_SHA256) + _P_SOURCE)),
    "rsa_oaep_label_only": (0x07, _der(0x30, _P_SOURCE)),
}


def _rsa_with_parameters_der(kind: str, private: bool = False) -> bytes:
    """An RSA public key (SubjectPublicKeyInfo), or its private key (PKCS#8), whose algorithm carries `kind`'s
    parameters; the key's numbers are random bytes."""
    last, params = _RSA_PARAMETERS[kind]
    algorithm = _der(0x30, _der(0x06, bytes.fromhex("2a864886f70d0101") + bytes([last])) + params)
    rng = random.Random(117)
    numbers = _der(0x30, _der(0x02, b"\x00\xc1" + bytes(rng.randrange(256) for _ in range(255)))
                   + _der(0x02, b"\x01\x00\x01"))
    if private:
        return _der(0x30, b"\x02\x01\x00" + algorithm + _der(0x04, numbers))
    return _der(0x30, algorithm + _der(0x03, b"\x00" + numbers))


@pytest.mark.parametrize("form", ["wrapped", "constant", "after_certificate", "first_40_characters"])
@pytest.mark.parametrize("kind", sorted(_RSA_PARAMETERS))
def test_an_rsa_public_key_whose_algorithm_carries_pss_or_oaep_parameters_is_no_private_key(tmp_path, kind, form):
    # the parameters are a SEQUENCE that opens with `[0]`, `[1]` or `[2]`: a public key, read as another object, under
    # private-key armour, as a constant beside the armour, after a certificate, and cut to 40 characters
    begin, end = _armour("PRIVATE KEY")
    b64 = base64.b64encode(_rsa_with_parameters_der(kind)).decode()
    lines = [b64[i:i + 64] for i in range(0, len(b64), 64)]
    text = {"wrapped": "\n".join([begin, *lines, end]) + "\n",
            "constant": 'PRIVATE_HEADER = "' + begin + '"\nPUBLIC_DER_B64 = "' + b64 + '"\n',
            "after_certificate": "\n".join([begin, _other_objects()["certificate"], *lines, end]) + "\n",
            "first_40_characters": "\n".join([begin, b64[:40], end]) + "\n"}[form]
    assert _kp_and_cbom(tmp_path, text) == ([], [])


@pytest.mark.parametrize("form", ["wrapped", "after_certificate", "first_40_characters"])
@pytest.mark.parametrize("kind", sorted(_RSA_PARAMETERS))
def test_an_rsa_private_key_whose_algorithm_carries_pss_or_oaep_parameters_is_a_key(tmp_path, kind, form):
    # the neighbour: the private key with the same algorithm starts with its version number, so it is a key
    begin, end = _armour("PRIVATE KEY")
    b64 = base64.b64encode(_rsa_with_parameters_der(kind, private=True)).decode()
    lines = [b64[i:i + 64] for i in range(0, len(b64), 64)]
    body = {"wrapped": lines, "after_certificate": [_other_objects()["certificate"], *lines],
            "first_40_characters": [b64[:40]]}[form]
    assert _kp_and_cbom(tmp_path, "\n".join([begin, *body, end]) + "\n") == ([True], [1])


# the first bytes of public keys as openssl 3.5 writes them, and the length at which their base64 first reads as a
# public key: RSA 2048 (27), RSASSA-PSS with no parameters (24), with all its parameters (27) and with parameters
# that open with the mask function (27) or the salt length (27), RSAES-OAEP with parameters that open with the mask
# function (27), a 2048-bit Diffie-Hellman key of the `ffdhe2048` group (32), and a named-curve EC key on
# brainpoolP384r1 (34)
_PUBLIC_STARTS = {
    "rsa2048": ("30820122300d06092a864886f70d01010105000382010f00", 27),
    "rsa_pss_no_parameters": ("30820120300b06092a864886f70d01010a0382010f00", 24),
    "rsa_pss": (None, 27),
    "rsa_pss_mask_only": (None, 27),
    "rsa_pss_salt_only": (None, 27),
    "rsa_oaep_mask_only": (None, 27),
    "dh_ffdhe2048": ("308202253082011706092a864886f70d010301308201080282010100ff", 32),
    "ec_brainpoolp384r1": ("307a301406072a8648ce3d020106092b240303020801010b03620004", 34),
}


@pytest.mark.parametrize("shorter", [True, False])
@pytest.mark.parametrize("kind", sorted(_PUBLIC_STARTS))
def test_a_public_key_reads_as_one_from_its_measured_length(tmp_path, kind, shorter):
    # a stated limit, pinned at its measured lengths: cut one character shorter than the length at which its first
    # bytes show the whole algorithm, or its parameters' first element, a public key's start reads as an encrypted
    # key's start does and is read; from that length it is a public key
    start, n = _PUBLIC_STARTS[kind]
    der = _rsa_with_parameters_der(kind) if start is None else bytes.fromhex(start) + bytes(range(60))
    b64 = base64.b64encode(der).decode()
    begin, end = _armour("PRIVATE KEY")
    text = "\n".join([begin, b64[:n - 1 if shorter else n], end]) + "\n"
    assert _kp_and_cbom(tmp_path, text) == (([True], [1]) if shorter else ([], []))


@pytest.mark.parametrize("n, found", [(27, ([True], [1])), (30, ([True], [1])), (33, ([True], [1])),
                                      (34, ([], [])), (None, ([], []))])
@pytest.mark.parametrize("form", ["alone", "after_certificate"])
def test_an_rsa_pss_public_key_whose_parameters_hold_only_the_trailer_field_reads_as_one_from_34(tmp_path, n, found,
                                                                                                 form):
    # a stated limit, pinned: an RSASSA-PSS public key whose parameters hold only an explicit trailerField
    # `[3] { INTEGER 1 }` (DER leaves this default out, so only a BER writer gives it) reads as an encrypted key's start
    # does up to 33 characters, alone and after a certificate, and as a public key from 34 (its BIT STRING) and whole;
    # only the parameters' first tags `[0]`, `[1]` and `[2]` are read as a public key's parameters
    algorithm = _der(0x30, _der(0x06, bytes.fromhex("2a864886f70d01010a")) + _der(0x30, _der(0xa3, b"\x02\x01\x01")))
    rng = random.Random(254)
    numbers = _der(0x30, _der(0x02, b"\x00\xc1" + bytes(rng.randrange(256) for _ in range(255)))
                   + _der(0x02, b"\x01\x00\x01"))
    b64 = base64.b64encode(_der(0x30, algorithm + _der(0x03, b"\x00" + numbers))).decode()
    run = b64 if n is None else b64[:n]
    begin, end = _armour("PRIVATE KEY")
    body = [run] if form == "alone" else [_other_objects()["certificate"], run]
    assert _kp_and_cbom(tmp_path, "\n".join([begin, *body, end]) + "\n") == found


_FILL ="Qx7kP2mZ9vR4tL8wN3cY6hB1jF5dG0sA" * 3


def _glued_after_keys(start: str, n: int) -> str:
    """`keys/`, then a run of `n` characters that starts with `start`, then `_` and 40 more characters: a key in
    base64url glued after a relative path, its first part (up to the first `_`) `n` characters long."""
    return "keys/" + (start + _FILL)[:n] + "_" + _FILL[:40]


@pytest.mark.parametrize("n, found", [(40, ([True], [1])), (39, ([], []))])
def test_after_another_object_a_part_after_a_slash_of_40_characters_is_read_and_of_39_is_not(tmp_path, n, found):
    # an Ed448 key's start (`MEcC...`: not `MI`, `MH` or `MC`) in base64url glued after `keys/`: after a certificate the
    # part after `/` is read from 40 characters (a stated limit below that); with no object the whole run is read
    begin, end = _armour("PRIVATE KEY")
    line = _glued_after_keys("MEcCAQAwBQYDK2VxBDsEO", n)
    assert _kp_and_cbom(tmp_path, "\n".join([begin, _other_objects()["certificate"], line, end]) + "\n") == found
    assert _kp_and_cbom(tmp_path / "a", "\n".join([begin, line, end]) + "\n") == ([True], [1])


@pytest.mark.parametrize("start, found", [("MIIEvQIBADANBgkqhkiG9w0BAQEFAASC", ([True], [1])),
                                          ("MHcCAQEEIB", ([True], [1])), ("MC4CAQAwBQYDK2VwBCIEI", ([True], [1])),
                                          ("MFMCAQEwBQYDK2VwBCIEI", ([], []))])
def test_after_another_object_a_short_part_after_a_slash_is_read_when_it_starts_MI_MH_or_MC(tmp_path, start, found):
    # a key's start glued after `keys/`, its part up to the first `_` 36 characters: after a certificate it is read
    # when it starts `MI` (PKCS#8), `MH` (a traditional EC key) or `MC` (Ed25519), and `MFMC...` is not (a stated
    # limit); with no object each is read as the whole run
    begin, end = _armour("PRIVATE KEY")
    line = _glued_after_keys(start, 36)
    assert _kp_and_cbom(tmp_path, "\n".join([begin, _other_objects()["certificate"], line, end]) + "\n") == found
    assert _kp_and_cbom(tmp_path / "a", "\n".join([begin, line, end]) + "\n") == ([True], [1])


def test_after_another_object_a_base64url_first_run_followed_by_underscore_is_a_body_line(tmp_path):
    # after a certificate, an Ed25519 key in base64url whose first run (41 characters) is followed by `_` inside a
    # stretch of 64 or more base64url characters is a key's first line, not the rest of a snake_case name
    begin, end = _armour("PRIVATE KEY")
    line = ("MC4CAQAwBQYDK2VwBCIEI" + _FILL)[:41] + "_" + _FILL[:40]
    assert _kp_and_cbom(tmp_path, "\n".join([begin, _other_objects()["certificate"], line, end]) + "\n") == ([True], [1])


def test_after_another_object_an_openssh_first_line_of_70_characters_before_a_period_is_a_body_line(tmp_path):
    # under OpenSSH armour a run of 70 characters is a whole body line: after a certificate, an OpenSSH key's first
    # line glued after `keys/` (70 characters in all) and followed by `.` is read
    armour, lines = _encrypted_or_openssh("openssh")
    begin, end = _armour(armour)
    first = "keys/" + lines[0].replace("+", "x")[:65]
    assert len(first) == 70
    text = "\n".join([begin, _other_objects()["certificate"], first + ".", end]) + "\n"
    assert _kp_and_cbom(tmp_path, text) == ([True], [1])


def test_an_algorithm_whose_parameters_length_is_not_a_der_length_is_read_without_error(tmp_path):
    # a run whose algorithm runs past the run and whose parameters' length (`30 83`) is no length a key has: read as
    # a cut-off key's start, as any run that may be one is
    begin, end = _armour("PRIVATE KEY")
    run = "MIICaDCBqAYKFqjrtzjtKPuAGjCGxgIEAgIwMD0wBAICMDAE0QQEAgIEBA"
    assert _kp_and_cbom(tmp_path, "\n".join([begin, run, end]) + "\n") == ([True], [1])


# ===================================================================================== a PKCS#12 file; the root path's
# rule on every part of a run; the part after a `/` read to a whole line

_PKCS7 = {name: _der(0x06, bytes.fromhex("2a864886f70d0107") + bytes([last]))
          for name, last in (("data", 1), ("signed", 2), ("enveloped", 3), ("encrypted", 6))}


def _random_bytes(seed: int, n: int) -> bytes:
    rng = random.Random(seed)
    return bytes(rng.randrange(256) for _ in range(n))


def _pkcs12_der(kind: str) -> bytes:
    """A PKCS#12 file (RFC 7292) as `openssl pkcs12 -export` lays it out: SEQUENCE { version 3, a ContentInfo of
    PKCS#7 data holding the authenticated safe, the MAC }. The safe holds the certificates in an encryptedData
    ContentInfo and the key in a data ContentInfo, in a ShroudedKeyBag (the key encrypted) or a KeyBag
    (`-keypbe NONE`); "certificates_only" holds no key (a trust store, `-nokeys`); "signed" names signedData as the
    content's type; "length_left_open" writes the ContentInfo's length as BER's open form, as some tools do."""
    pkcs8 = _der(0x30, b"\x02\x01\x00" + _der(0x30, _der(0x06, bytes.fromhex("2a864886f70d010101")) + b"\x05\x00")
                 + _der(0x04, _random_bytes(131, 600)))
    shrouded = _der(0x30, _der(0x30, _der(0x06, bytes.fromhex("2a864886f70d01050d")) + _der(0x30, _random_bytes(132, 60)))
                    + _der(0x04, _random_bytes(133, 640)))
    bag_oid, bag_value = (("2a864886f70d010c0a0101", pkcs8) if kind == "key_bag" else ("2a864886f70d010c0a0102", shrouded))
    key_safe = _der(0x30, _PKCS7["data"] + _der(0xa0, _der(0x04, _der(0x30, _der(
        0x30, _der(0x06, bytes.fromhex(bag_oid)) + _der(0xa0, bag_value))))))
    certificates = _der(0x30, _PKCS7["encrypted"] + _der(0xa0, _der(0x30, b"\x02\x01\x00" + _random_bytes(134, 700))))
    safe = _der(0x30, certificates + (b"" if kind == "certificates_only" else key_safe))
    content = _der(0xa0, _der(0x04, safe))
    oid = _PKCS7["signed" if kind == "signed" else "data"]
    info = b"\x30\x80" + oid + content + b"\x00\x00" if kind == "length_left_open" else _der(0x30, oid + content)
    return _der(0x30, b"\x02\x01\x03" + info + _der(0x30, _random_bytes(135, 60)))


_PKCS12_FORMS = ["wrapped", "one_line", "after_certificate", "constant", "first_20_characters", "first_30_characters"]


def _pkcs12_text(b64: str, form: str) -> str:
    begin, end = _armour("PRIVATE KEY")
    lines = [b64[i:i + 64] for i in range(0, len(b64), 64)]
    return {"wrapped": "\n".join([begin, *lines, end]) + "\n",
            "one_line": "\n".join([begin, b64, end]) + "\n",
            "after_certificate": "\n".join([begin, _other_objects()["certificate"], *lines, end]) + "\n",
            "constant": 'PRIVATE_HEADER = "' + begin + '"\nPKCS12_B64 = "' + b64 + '"\n',
            "first_20_characters": "\n".join([begin, b64[:20], end]) + "\n",
            "first_30_characters": "\n".join([begin, b64[:30], end]) + "\n"}[form]


@pytest.mark.parametrize("form", _PKCS12_FORMS)
@pytest.mark.parametrize("kind", ["shrouded_key_bag", "key_bag", "signed", "length_left_open", "certificates_only"])
def test_a_pkcs12_file_under_private_key_armour_is_a_key(tmp_path, kind, form):
    # a PKCS#12 file opens with the version number 3 and a ContentInfo of PKCS#7 data or signedData: it holds a private
    # key, encrypted or not, and is read as one wrapped, on one line, after a certificate, as a constant and cut short;
    # a file of certificates only starts the same way and is read the same way (a stated limit)
    b64 = base64.b64encode(_pkcs12_der(kind)).decode()
    assert _kp_and_cbom(tmp_path, _pkcs12_text(b64, form)) == ([True], [1])


def _version_3_der(kind: str) -> bytes:
    """DER that opens with a SEQUENCE whose first element is INTEGER 3 and that is no PKCS#12 file."""
    rest = _random_bytes(141, 300)
    return _der(0x30, b"\x02\x01\x03" + {
        # an SNMPv3 message: version 3, then the header data, a SEQUENCE of INTEGERs
        "snmpv3": _der(0x30, b"\x02\x04\x12\x34\x56\x78\x02\x03\x00\xff\xe3\x04\x01\x04\x02\x01\x03")
                  + _der(0x04, rest[:60]),
        # a CMS SignedData of version 3: a SET of digest algorithms
        "cms_signed_data": _der(0x31, _der(0x30, _der(0x06, bytes.fromhex("608648016503040201")) + b"\x05\x00"))
                           + _der(0x30, _PKCS7["data"]),
        # a ContentInfo of another PKCS#7 type (envelopedData, encryptedData)
        "enveloped_content": _der(0x30, _PKCS7["enveloped"] + _der(0xa0, rest[:200])),
        "encrypted_content": _der(0x30, _PKCS7["encrypted"] + _der(0xa0, rest[:200])),
        # an algorithm whose OID shares the PKCS#7 OIDs' first bytes (rsaEncryption)
        "rsa_algorithm": _der(0x30, _der(0x06, bytes.fromhex("2a864886f70d010101")) + b"\x05\x00")
                         + _der(0x03, b"\x00" + rest[:200]),
        # the data OID written directly in a SET, not in a SEQUENCE
        "data_oid_in_a_set": _der(0x31, _PKCS7["data"] + _der(0xa0, rest[:200])),
        "integer": _der(0x02, b"\x00" + rest[:128]),
    }[kind])


@pytest.mark.parametrize("form", ["wrapped", "after_certificate", "first_30_characters"])
@pytest.mark.parametrize("kind", ["snmpv3", "cms_signed_data", "enveloped_content", "encrypted_content",
                                  "rsa_algorithm", "data_oid_in_a_set", "integer"])
def test_a_der_structure_with_version_3_that_is_no_pkcs12_file_is_no_key(tmp_path, kind, form):
    # the neighbour: a SEQUENCE whose first element is INTEGER 3 and that does not go on with a ContentInfo of PKCS#7
    # data or signedData is another object, wrapped, after a certificate and cut to the length that shows it
    b64 = base64.b64encode(_version_3_der(kind)).decode()
    assert _kp_and_cbom(tmp_path, _pkcs12_text(b64, form)) == ([], [])


@pytest.mark.parametrize("root", ["/home/deploy/projects/servicename/config/keys/",
                                  "/opt/application/releases/current/config/k/"])
def test_a_public_key_glued_to_a_long_path_from_a_root_folder_is_no_key(tmp_path, root):
    # the root path's rule reads the part after every `/` of the run, not only those in its first line: an RSA public
    # key glued to a path of 43 or 46 characters is a path (its first 64 characters end in a public key's first 18 to
    # 21 characters, which read as a key's start)
    begin, end = _armour("PRIVATE KEY")
    tail = _public_der()[:64].replace("+", "x")
    assert _kp_and_cbom(tmp_path, "\n".join([begin, root + tail, end]) + "\n") == ([], [])


@pytest.mark.parametrize("run", ["deploy/app/keys/ServerKey2024East1Primary",
                                 "Qx7kP2mZ9vR4tL8wN3cY6hB1/data/F5dG0sAQx7kP2mZ9vR4tL8w"])
def test_a_run_holding_a_root_folder_after_its_first_character_is_read_as_any_run(tmp_path, run):
    # the root path's rule takes a run that starts with a root folder; a relative path holding a root folder's name
    # (a stated limit: read as a key body) and base64 holding one inside it are read as any other run
    begin, end = _armour("PRIVATE KEY")
    assert _kp_and_cbom(tmp_path, "\n".join([begin, run, end]) + "\n") == ([True], [1])


def test_after_another_object_the_part_after_a_slash_is_read_to_a_whole_line(tmp_path):
    # a public key whose algorithm (43 bytes; its parameters, constructed here, open with neither an INTEGER nor a
    # context tag) ends at the 47th byte: its BIT STRING's tag is the 48th byte, which a whole line of 64 characters
    # holds; glued after `keys/` after a certificate it reads as a public key, not as a key's first line
    algorithm = _der(0x30, _der(0x06, bytes.fromhex("2a864886f70d01010a")) + _der(0x30, _MGF1_SHA256))
    assert len(algorithm) == 43
    numbers = _der(0x30, _der(0x02, b"\x00\xc1" + _random_bytes(151, 255)) + _der(0x02, b"\x01\x00\x01"))
    der = _der(0x30, algorithm + _der(0x03, b"\x00" + numbers))
    assert der[47] == 0x03
    b64 = base64.b64encode(der).decode()
    begin, end = _armour("PRIVATE KEY")
    text = "\n".join([begin, _other_objects()["certificate"], "keys/" + b64, end]) + "\n"
    assert _kp_and_cbom(tmp_path, text) == ([], [])
    # the same key's private form glued the same way is a key
    private = _der(0x30, b"\x02\x01\x00" + algorithm + _der(0x04, numbers))
    text = "\n".join([begin, _other_objects()["certificate"], "keys/" + base64.b64encode(private).decode(), end]) + "\n"
    assert _kp_and_cbom(tmp_path / "a", text) == ([True], [1])


# ===================================================================================== a PKCS#12 file whose lengths
# are written as BER writes them; DER with the version number 3 that is no PKCS#12 file, with every length

def _ber_length(n: int, form: str) -> bytes:
    """A length of `n` bytes written as `form`: "der" (as DER writes it), "open" (BER's indefinite form; the content
    is followed by two zero bytes) or "long<k>" (BER's long form in k bytes, with leading zero bytes where DER would
    use fewer)."""
    if form == "open":
        return bytes([0x80])
    if form == "der":
        if n < 0x80:
            return bytes([n])
        k = (n.bit_length() + 7) // 8
    else:
        k = int(form[4:])
    return bytes([0x80 | k]) + n.to_bytes(k, "big")


def _ber(tag: int, content: bytes, form: str = "der") -> bytes:
    return bytes([tag]) + _ber_length(len(content), form) + content + (bytes(2) if form == "open" else b"")


def _pkcs12_ber(outer: str, info: str) -> bytes:
    """`_pkcs12_der("shrouded_key_bag")` with the file's own length written as `outer` and its ContentInfo's as
    `info`; the octets inside the ContentInfo are the same."""
    der = _pkcs12_der("shrouded_key_bag")
    assert der[1] == 0x82 and der[4:7] == b"\x02\x01\x03" and der[7:9] == b"\x30\x82"
    size = int.from_bytes(der[9:11], "big")
    content, mac = der[11:11 + size], der[11 + size:]
    return _ber(0x30, b"\x02\x01\x03" + _ber(0x30, content, info) + mac, outer)


def _pkcs12_small(outer: str, info: str) -> bytes:
    """A PKCS#12 file's frame small enough for one-byte lengths, written in BER's one- or two-byte long form."""
    info_content = _PKCS7["data"] + _der(0xa0, _der(0x04, _random_bytes(161, 16)))
    return _ber(0x30, b"\x02\x01\x03" + _ber(0x30, info_content, info) + _der(0x30, _der(0x04, _random_bytes(162, 6))),
                outer)


def _pkcs12_64_kb() -> bytes:
    """A PKCS#12 file of 64 KB or more as `openssl pkcs12 -export` writes one for a long chain: its own length and its
    ContentInfo's in three bytes (`30 83`)."""
    safe = _ber(0x30, _ber(0x30, _PKCS7["encrypted"] + _ber(0xa0, _random_bytes(163, 70000))))
    info = _ber(0x30, _PKCS7["data"] + _ber(0xa0, _ber(0x04, safe)))
    der = _ber(0x30, b"\x02\x01\x03" + info + _der(0x30, _random_bytes(164, 60)))
    assert der[1] == 0x83 and der[8:10] == b"\x30\x83"
    return der


_PKCS12_BER = {
    "file_length_left_open": lambda: _pkcs12_ber("open", "der"),
    "every_length_left_open": lambda: _pkcs12_ber("open", "open"),
    "file_length_in_three_bytes": lambda: _pkcs12_ber("long3", "der"),
    "content_info_length_in_three_bytes": lambda: _pkcs12_ber("der", "long3"),
    "both_lengths_in_four_bytes": lambda: _pkcs12_ber("long4", "long4"),
    "file_of_64_kb": _pkcs12_64_kb,
    "small_lengths_in_the_long_form": lambda: _pkcs12_small("long1", "long2"),
    "small_content_info_length_in_one_byte_of_the_long_form": lambda: _pkcs12_small("der", "long1"),
}


def _pkcs12_ber_text(b64: str, form: str) -> str:
    begin, end = _armour("PRIVATE KEY")
    lines = [b64[i:i + 64] for i in range(0, len(b64), 64)]
    if form == "after_public_key":
        return "\n".join([begin, _other_objects()["public"], *lines, end]) + "\n"
    if form == "first_20_characters_after_certificate":
        return "\n".join([begin, _other_objects()["certificate"], b64[:20], end]) + "\n"
    if form == "first_36_characters":
        return "\n".join([begin, b64[:36], end]) + "\n"
    if form == "under_encrypted_armour":
        enc_begin, enc_end = _armour("ENCRYPTED PRIVATE KEY")
        return "\n".join([enc_begin, *lines, enc_end]) + "\n"
    return _pkcs12_text(b64, form)


@pytest.mark.parametrize("form", ["wrapped", "one_line", "after_certificate", "after_public_key", "constant",
                                  "under_encrypted_armour", "first_20_characters", "first_36_characters",
                                  "first_20_characters_after_certificate"])
@pytest.mark.parametrize("kind", sorted(_PKCS12_BER))
def test_a_pkcs12_file_whose_lengths_are_written_in_ber_is_a_key(tmp_path, kind, form):
    # a PKCS#12 file's own length and its ContentInfo's may be written as BER writes them: left open, or in more
    # bytes than DER uses (openssl writes both in three bytes in a file of 64 KB or more); it is read as a key in
    # every placement a DER one is, after a certificate or a public key included, and cut short
    b64 = base64.b64encode(_PKCS12_BER[kind]()).decode()
    assert _kp_and_cbom(tmp_path, _pkcs12_ber_text(b64, form)) == ([True], [1])


def _neighbour_second_element(kind: str, form: str) -> bytes:
    """The element after the version number 3 in DER that is no PKCS#12 file, its own length written as `form`."""
    rest = _random_bytes(171, 300)
    return {
        "snmpv3": _ber(0x30, b"\x02\x04\x12\x34\x56\x78\x02\x03\x00\xff\xe3\x04\x01\x04\x02\x01\x03", form),
        "ldap_message": _ber(0x60, b"\x02\x01\x03\x04\x00\x80\x00" + rest[:40], form),
        "cms_signed_data": _ber(0x31, _der(0x30, _der(0x06, bytes.fromhex("608648016503040201")) + b"\x05\x00"), form),
        "enveloped_content": _ber(0x30, _PKCS7["enveloped"] + _der(0xa0, rest[:280]), form),
        "encrypted_content": _ber(0x30, _PKCS7["encrypted"] + _der(0xa0, rest[:280]), form),
        "digested_content": _ber(0x30, _der(0x06, bytes.fromhex("2a864886f70d010705")) + _der(0xa0, rest[:280]), form),
        "signed_and_enveloped_content": _ber(0x30, _der(0x06, bytes.fromhex("2a864886f70d010704"))
                                             + _der(0xa0, rest[:280]), form),
        "rsa_algorithm": _ber(0x30, _der(0x06, bytes.fromhex("2a864886f70d010101")) + b"\x05\x00", form),
        "data_oid_in_a_set": _ber(0x31, _PKCS7["data"] + _der(0xa0, rest[:280]), form),
        "integer": _ber(0x02, b"\x00" + rest[:128], form),
        "octet_string": _ber(0x04, rest[:200], form),
        "sequence_of_integers": _ber(0x30, b"\x02\x01\x00" + _der(0x02, b"\x00" + rest[:129]), form),
        "pkcs9_attribute": _ber(0x30, _der(0x06, bytes.fromhex("2a864886f70d010901")) + _der(0x31, rest[:60]), form),
    }[kind]


_NEIGHBOURS = ["snmpv3", "ldap_message", "cms_signed_data", "enveloped_content", "encrypted_content",
               "digested_content", "signed_and_enveloped_content", "rsa_algorithm", "data_oid_in_a_set", "integer",
               "octet_string", "sequence_of_integers", "pkcs9_attribute"]


def _neighbour(kind: str, outer: str = "der", inner: str = "der") -> str:
    tail = _random_bytes(172, 200)
    return base64.b64encode(_ber(0x30, b"\x02\x01\x03" + _neighbour_second_element(kind, inner) + tail, outer)).decode()


def _neighbour_text(b64: str, form: str) -> str:
    begin, end = _armour("PRIVATE KEY")
    lines = [b64[i:i + 64] for i in range(0, len(b64), 64)]
    if form == "wrapped":
        return "\n".join([begin, *lines, end]) + "\n"
    if form == "after_certificate":
        return "\n".join([begin, _other_objects()["certificate"], *lines, end]) + "\n"
    return "\n".join([begin, b64[:int(form.split("_")[1])], end]) + "\n"


@pytest.mark.parametrize("inner, form", [("der", "wrapped"), ("der", "after_certificate"), ("der", "first_30"),
                                         ("long4", "wrapped"), ("long4", "after_certificate"), ("long4", "first_32"),
                                         ("open", "after_certificate")])
@pytest.mark.parametrize("kind", _NEIGHBOURS)
def test_der_with_version_3_that_is_no_pkcs12_file_is_another_object_whatever_its_second_length(tmp_path, kind,
                                                                                                 inner, form):
    # a SEQUENCE whose first element is INTEGER 3 and whose second is no ContentInfo of PKCS#7 data or signedData
    # is another object, wrapped, after a certificate and once the run holds the last byte of the content type that
    # would follow (the 22nd byte, 30 characters, when its lengths are written in DER; the 24th, 32 characters, when
    # its second length is written in four bytes), whether that element's length is written in DER or in BER
    assert _kp_and_cbom(tmp_path, _neighbour_text(_neighbour(kind, "der", inner), form)) == ([], [])


@pytest.mark.parametrize("outer", ["open", "long3", "long4"])
@pytest.mark.parametrize("kind", _NEIGHBOURS)
def test_der_with_version_3_and_a_ber_length_of_its_own_that_is_no_pkcs12_file_reads_as_no_der_start(tmp_path, kind,
                                                                                                    outer):
    # with its own length left open or written in more bytes than DER uses, such a structure reads as no DER start,
    # as it reads when no PKCS#12 file is looked for: after a certificate it starts no reading, and alone it is base64
    # that mixes upper case, lower case and digits under the armour, read as a key body (a stated limit)
    b64 = _neighbour(kind, outer)
    assert _kp_and_cbom(tmp_path, _neighbour_text(b64, "after_certificate")) == ([], [])
    assert _kp_and_cbom(tmp_path / "a", _neighbour_text(b64, "wrapped")) == ([True], [1])


@pytest.mark.parametrize("version", [0, 2])
@pytest.mark.parametrize("outer", ["open", "long3"])
def test_a_ber_length_is_read_on_only_where_the_version_number_3_follows(tmp_path, version, outer):
    # a SEQUENCE with a BER length of its own, then an INTEGER other than 3 and a ContentInfo of PKCS#7 data, is no
    # PKCS#12 file and no DER start: after a certificate it starts no reading
    info = _der(0x30, _PKCS7["data"] + _der(0xa0, _der(0x04, _random_bytes(173, 400))))
    b64 = base64.b64encode(_ber(0x30, bytes([2, 1, version]) + info + _random_bytes(174, 60), outer)).decode()
    assert _kp_and_cbom(tmp_path, _neighbour_text(b64, "after_certificate")) == ([], [])


@pytest.mark.parametrize("count", [0xc0, 0xc3])
def test_an_own_length_whose_length_bytes_run_past_the_line_is_not_read_on(tmp_path, count):
    # a SEQUENCE whose own length says its length takes 64 or 67 bytes, more than a line's 48 bytes hold, is not read
    # as a PKCS#12 file's start even when the version number 3 and a ContentInfo of data stand right after that byte:
    # after a certificate it starts no reading
    info = _der(0x30, _PKCS7["data"] + _der(0xa0, _der(0x04, _random_bytes(180, 400))))
    b64 = base64.b64encode(bytes([0x30, count]) + b"\x02\x01\x03" + info + _random_bytes(181, 60)).decode()
    assert _kp_and_cbom(tmp_path, _neighbour_text(b64, "after_certificate")) == ([], [])


@pytest.mark.parametrize("n, found", [(29, ([True], [1])), (30, ([], []))])
def test_der_with_version_3_cut_off_before_the_last_byte_of_its_content_type_is_read_as_a_body(tmp_path, n, found):
    # a ContentInfo of envelopedData shares every byte with PKCS#7 data's but the last, the 22nd byte with DER
    # lengths: a run of 29 characters ends before it and reads as a PKCS#12 file's start, a run of 30 holds it
    b64 = _neighbour("enveloped_content")
    assert _kp_and_cbom(tmp_path, _neighbour_text(b64, f"first_{n}")) == found


@pytest.mark.parametrize("n, found", [(31, ([True], [1])), (32, ([], []))])
def test_der_with_version_3_and_a_long_second_length_is_read_as_a_body_until_its_last_byte(tmp_path, n, found):
    # with the ContentInfo's length in four bytes the last byte of its content type is the 24th: 31 characters end
    # before it, 32 hold it
    b64 = _neighbour("enveloped_content", "der", "long4")
    assert _kp_and_cbom(tmp_path, _neighbour_text(b64, f"first_{n}")) == found


@pytest.mark.parametrize("probe", ["oid_in_an_octet_string", "oid_with_another_length", "oid_ending_like_pkcs7"])
@pytest.mark.parametrize("form", ["wrapped", "after_certificate", "first_20"])
def test_a_second_element_read_as_a_content_type_needs_its_tag_and_length_and_every_byte(tmp_path, probe, form):
    # the content type is read where DER puts it, its tag, its length and every byte: PKCS#7 data's OID bytes in an
    # OCTET STRING, the same bytes as an OID of ten bytes, and an OID of another arc whose last bytes are PKCS#7
    # data's (`2.5.4.3` then `0d 01 07 01`) are no PKCS#12 file
    oid_bytes = bytes.fromhex("2a864886f70d010701")
    second = {"oid_in_an_octet_string": _der(0x30, _der(0x04, oid_bytes) + _random_bytes(175, 200)),
              "oid_with_another_length": _der(0x30, _der(0x06, oid_bytes + b"\x01") + _random_bytes(176, 200)),
              "oid_ending_like_pkcs7": _der(0x30, bytes.fromhex("0609550403f70d010701") + _random_bytes(177, 200)),
              }[probe]
    b64 = base64.b64encode(_der(0x30, b"\x02\x01\x03" + second + _random_bytes(178, 200))).decode()
    assert _kp_and_cbom(tmp_path, _neighbour_text(b64, form)) == ([], [])


@pytest.mark.parametrize("cut", [None, 11])
def test_a_second_length_that_is_no_ber_length_is_another_object(tmp_path, cut):
    # after the version number 3, a SEQUENCE whose length byte is `0xff` (no BER length) is no PKCS#12 file; whole, it
    # is another object, and a run of 11 characters that ends in a length byte whose known bits rule out a length
    # (`0b11`) is no key's start; the same with a ContentInfo of data whose length is in four bytes is a key
    tail = _PKCS7["data"] + _random_bytes(179, 300)
    bad = base64.b64encode(_der(0x30, b"\x02\x01\x03\x30\xff" + tail)).decode()
    good = base64.b64encode(_der(0x30, b"\x02\x01\x03\x30\x84" + len(tail).to_bytes(4, "big") + tail)).decode()
    form = "wrapped" if cut is None else f"first_{cut}"
    assert _kp_and_cbom(tmp_path, _neighbour_text(bad, form)) == ([], [])
    assert _kp_and_cbom(tmp_path / "a", _neighbour_text(good, form)) == ([True], [1])


# ===================================================================================== the long form is read up to 15
# length bytes; a length byte only partly in the run; the version number 3 is read whole, after a BER length

def _cut_after_certificate(b64: str, n: int) -> str:
    begin, end = _armour("PRIVATE KEY")
    return "\n".join([begin, _other_objects()["certificate"], b64[:n], end]) + "\n"


@pytest.mark.parametrize("form", ["after_certificate", "wrapped", "after_public_key"])
@pytest.mark.parametrize("outer, info", [("long5", "der"), ("der", "long5"), ("long15", "der"), ("der", "long15"),
                                         ("long15", "long15"), ("open", "long15")])
def test_a_pkcs12_file_whose_lengths_take_up_to_15_length_bytes_is_a_key(tmp_path, outer, info, form):
    # BER's long form is read with up to 15 length bytes for the file's own length and for its ContentInfo's: with
    # 15 for each, the last byte of the content type is the 48th, the last one a run's first 64 characters hold
    b64 = base64.b64encode(_pkcs12_ber(outer, info)).decode()
    assert _kp_and_cbom(tmp_path, _pkcs12_ber_text(b64, form)) == ([True], [1])


def test_a_pkcs12_file_whose_lengths_take_16_length_bytes_is_not_read_after_another_object(tmp_path):
    # with 16 or more length bytes the long form is not read: a file whose own length takes 16 reads as no DER start
    # (after a certificate it starts no reading; alone it is base64 that mixes upper case, lower case and digits, a
    # key body), and one whose ContentInfo's length takes 16 reads as another object, a body in no placement
    own = base64.b64encode(_pkcs12_ber("long16", "der")).decode()
    info = base64.b64encode(_pkcs12_ber("der", "long16")).decode()
    assert _kp_and_cbom(tmp_path, _pkcs12_ber_text(own, "after_certificate")) == ([], [])
    assert _kp_and_cbom(tmp_path / "a", _pkcs12_ber_text(own, "wrapped")) == ([True], [1])
    assert _kp_and_cbom(tmp_path / "b", _pkcs12_ber_text(info, "after_certificate")) == ([], [])
    assert _kp_and_cbom(tmp_path / "c", _pkcs12_ber_text(info, "wrapped")) == ([], [])


@pytest.mark.parametrize("tail", ["data_oid", "integer", "random"])
@pytest.mark.parametrize("length_byte", [0x90, 0x9c, 0x9d, 0xa7, 0xfe])
def test_a_version_3_sequence_whose_second_length_takes_16_or_more_length_bytes_is_no_key(tmp_path, length_byte,
                                                                                           tail):
    # a SEQUENCE whose first element is the version number 3 and whose second element's length byte says 16 or more
    # length bytes follow is no PKCS#12 file's start, whatever follows (PKCS#7 data's OID, an INTEGER, random bytes):
    # after a certificate it starts no reading, whole and cut to 40 characters
    rest = {"data_oid": _PKCS7["data"] + _random_bytes(182, 300), "integer": _der(0x02, b"\x00" + _random_bytes(183, 200)),
            "random": _random_bytes(184, 300)}[tail]
    b64 = base64.b64encode(b"\x30\x82\x01\x40\x02\x01\x03\x30" + bytes([length_byte]) + rest).decode()
    assert _kp_and_cbom(tmp_path, _neighbour_text(b64, "after_certificate")) == ([], [])
    assert _kp_and_cbom(tmp_path / "a", _cut_after_certificate(b64, 40)) == ([], [])


@pytest.mark.parametrize("length_byte", [0x90, 0xa7, 0xab])
def test_an_own_length_of_16_or_more_length_bytes_then_the_version_number_3_is_no_der_start(tmp_path, length_byte):
    # the same for the SEQUENCE's own length: 16 or more length bytes, then the version number 3 and a SEQUENCE,
    # read as no DER start, so after a certificate it starts no reading
    count = length_byte & 0x7f
    der = bytes([0x30, length_byte]) + bytes(count - 2) + b"\x01\x40" + b"\x02\x01\x03\x30\x82\x01\x00" \
        + _random_bytes(185, 300)
    b64 = base64.b64encode(der).decode()
    assert _kp_and_cbom(tmp_path, _neighbour_text(b64, "after_certificate")) == ([], [])


@pytest.mark.parametrize("outer, info, n, place", [
    ("open", "long4", 9, "alone"), ("open", "long8", 9, "alone"), ("open", "long15", 9, "alone"),
    ("long3", "long4", 13, "alone"), ("long3", "long8", 13, "alone"), ("long6", "long4", 17, "alone"),
    ("long6", "long4", 17, "after_certificate"), ("long6", "long15", 17, "after_certificate")])
def test_a_pkcs12_start_cut_where_its_content_info_length_byte_is_partly_in_the_run_is_read(tmp_path, outer, info,
                                                                                           n, place):
    # cut where six of the ContentInfo length byte's eight bits are in the run, a PKCS#12 file's start whose
    # ContentInfo's length takes four or more length bytes reads as a key's start, as it does one character earlier
    # and later (after a certificate a key's first line is read from 16 characters)
    b64 = base64.b64encode(_pkcs12_ber(outer, info)).decode()
    for cut in (n - 1, n, n + 1):
        text = _cut_after_certificate(b64, cut) if place == "after_certificate" else _neighbour_text(b64, f"first_{cut}")
        assert _kp_and_cbom(tmp_path / str(cut), text) == ([True], [1])


@pytest.mark.parametrize("place", ["alone", "after_certificate"])
@pytest.mark.parametrize("length_byte", [0x90, 0xa7])
def test_a_second_length_byte_partly_in_the_run_that_rules_out_the_long_form_is_no_key(tmp_path, length_byte, place):
    # cut where six bits of the second element's length byte are in the run (9 characters after an own length left
    # open; 17 after one in six bytes, after a certificate), a byte whose known bits rule out every long form of up
    # to 15 length bytes (`100100..`, `101001..`) is no PKCS#12 file's start; with a four-byte length's (`100001..`)
    # it is one
    tail = _PKCS7["data"] + _random_bytes(186, 300)
    own, n = (b"\x30\x80", 9) if place == "alone" else (b"\x30\x86\x00\x00\x00\x00\x01\x40", 17)
    for byte, found in ((length_byte, ([], [])), (0x84, ([True], [1]))):
        b64 = base64.b64encode(own + b"\x02\x01\x03\x30" + bytes([byte]) + tail).decode()
        text = _cut_after_certificate(b64, n) if place == "after_certificate" else _neighbour_text(b64, f"first_{n}")
        assert _kp_and_cbom(tmp_path / hex(byte), text) == found


@pytest.mark.parametrize("outer, n", [("open", 7), ("long3", 11), ("long4", 12), ("long5", 14)])
def test_a_pkcs12_start_whose_own_length_is_written_in_ber_is_read_from_the_character_that_ends_its_version(
        tmp_path, outer, n):
    # the version number 3 is read only when it is whole: from 7 characters with the own length left open, 11 with
    # it in three bytes, 12 in four and 14 in five; one character shorter the run is not read
    b64 = base64.b64encode(_pkcs12_ber(outer, "der")).decode()
    assert _kp_and_cbom(tmp_path, _neighbour_text(b64, f"first_{n}")) == ([True], [1])
    assert _kp_and_cbom(tmp_path / "a", _neighbour_text(b64, f"first_{n - 1}")) == ([], [])


@pytest.mark.parametrize("element", ["enumerated_3", "octet_string_3", "integer_of_two_bytes", "integer_of_five_bytes"])
def test_after_a_ber_own_length_only_the_integer_3_is_read_as_the_version_number(tmp_path, element):
    # after an own length left open, an ENUMERATED 3, an OCTET STRING holding 3, and an INTEGER of two or five bytes
    # whose second content byte is 3, each followed by a ContentInfo of PKCS#7 data, are no PKCS#12 file's start: cut
    # to 12 or 18 characters they are not read, and after a certificate they start no reading
    first = {"enumerated_3": b"\x0a\x01\x03", "octet_string_3": b"\x04\x01\x03", "integer_of_two_bytes": b"\x02\x02\x03",
             "integer_of_five_bytes": b"\x02\x05\x03"}[element]
    info = _der(0x30, _PKCS7["data"] + _der(0xa0, _der(0x04, _random_bytes(187, 400))))
    b64 = base64.b64encode(b"\x30\x80" + first + info + _random_bytes(188, 60) + bytes(2)).decode()
    for form in ("first_12", "first_18", "after_certificate"):
        assert _kp_and_cbom(tmp_path / form, _neighbour_text(b64, form)) == ([], [])

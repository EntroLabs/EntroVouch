#!/usr/bin/env python3
"""
ENTROVOUCH: key provenance detector.

Answers one question a CBOM does not: **where does the key come from?**

A cryptographic inventory that reports "HMAC-SHA3-256: SAFE" is telling the
truth about the primitive and nothing about the security of the deployment. The
primitive is quantum-safe; the deployment is worthless if the key is a string
literal on line 30. Every existing check in this package would have passed the
defect that produced it.

THE SHAPE IT LOOKS FOR
----------------------
A MAC or signature keyed by something the source itself contains: a literal, a
constant, a hash of either, a key file committed beside the code. Such a key is
public to anyone holding the source, so the artifact it protects proves integrity
and never origin. A self-attestation can legitimately work that way; a document
handed to a counterparty cannot.

WHY THE VERDICT IS `REVIEW` AND NOT `VULNERABLE`
------------------------------------------------
A publicly-derived key is legitimate for a self-attestation and indefensible for
a compliance artifact, and no static analysis can tell which one it is looking
at: that depends on who receives the document, which is not in the source.
Reporting these as VULNERABLE would be an overclaim in the opposite direction.
`REVIEW` means review. It is not a pass, and it is not an accusation.
"""
from __future__ import annotations

import ast
import hashlib
import sys
import warnings
import json
import bisect
import re
import unicodedata
from dataclasses import dataclass, field, replace
from pathlib import Path

from ._cli import missing_folder, run, write_text
from .manifests import tree_files
from . import _reads
from ._parse import MAX_JSON_DEPTH, load_json, parse_python
from ._pem import armour_with_key
from .no_egress_auditor import (
    _DISPLAY_CELL_MAGICS, _PROGRAM_CELL_MAGICS,
    _python_refusal, _subject_name, canonical_body, tree_listing_digest, markdown_cell, markdown_code, python_units,
    NotPythonNotebook, PythonNotDecodable,
)
from ._version import __version__

# Files that are key material by name, and where PEM armour is looked for.
_KEY_FILE_NAMES = {"id_rsa", "id_dsa", "id_ecdsa", "id_ed25519", "id_ecdsa_sk", "id_ed25519_sk"}
_KEY_FILE_SUFFIXES = {".pem", ".key", ".p12", ".pfx", ".jks", ".keystore", ".ppk", ".der"}
_PEM_TEXT_SUFFIXES = {".json", ".yaml", ".yml", ".txt", ".cfg", ".ini", ".toml", ".env", ".conf", ".crt", ".pem", ".key", ".ppk", ".asc", ""}
_PEM_PRIVATE_RE = re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY(?: BLOCK)?-----")


def _armour_holding_key(text: str):
    """The first private-key armour in `text` that holds a key, or None: the rule `cbom` reads armour by too (see
    `_pem.armour_with_key`)."""
    return armour_with_key(text, _PEM_PRIVATE_RE)


class _Base64Armour:
    """Private-key armour found base64-encoded (a Kubernetes Secret's `data:`), shaped like the match the PEM search
    returns: `group(0)` names it, `start()` is where the encoded text begins."""

    def __init__(self, text: str, at: int) -> None:
        self._text, self._at = text, at

    def group(self, _k: int = 0) -> str:
        return self._text

    def start(self) -> int:
        return self._at


# "-----BEGIN" in base64 at each of the three byte offsets it can fall at in the encoded data (whatever comes before
# it in that data changes the characters around it, never these), and a run of base64 characters
_B64_BEGIN_MARKERS = ("LS0tLS1CRUdJTi", "tLS0tQkVHSU4", "LS0tLUJFR0lO")
_B64_RUN_RE = re.compile(r"[A-Za-z0-9+/]{40,}={0,2}")
# base64 wrapped over lines (`base64` writes 76 characters a line, `openssl base64` 64): consecutive lines that hold
# nothing else, read as one run
_B64_WRAPPED_RE = re.compile(r"(?:^[ \t]*[A-Za-z0-9+/]{16,}={0,2}[ \t]*\r?\n){2,}(?:[ \t]*[A-Za-z0-9+/]+={0,2}[ \t]*$)?",
                             re.MULTILINE)


def _stable_base64(data: bytes) -> tuple[str, ...]:
    """The base64 characters that encode `data` whatever bytes stand before and after it, at each of the three byte
    offsets it can fall at: the groups wholly inside it."""
    import base64
    out = []
    for k in range(3):
        enc = base64.b64encode(b"\0" * k + data + b"\0\0").decode()
        first, last = -(-k // 3), (k + len(data)) // 3
        out.append(enc[first * 4:last * 4])
    return tuple(out)


# the same, for armour encoded twice (a Kubernetes Secret holding a base64 file): the first markers encoded again
_B64_TWICE_MARKERS = tuple(m for inner in _B64_BEGIN_MARKERS for m in _stable_base64(inner.encode()))


def has_base64_armour_marker(text: str) -> bool:
    """Could `text` hold private-key armour base64-encoded, wherever in the encoded data the armour starts (a PEM
    file encoded whole, or one inside an encoded JSON service-account file), on one line or wrapped over several,
    once or twice?"""
    markers = _B64_BEGIN_MARKERS + _B64_TWICE_MARKERS
    if any(m in text for m in markers):
        return True
    if "\n" not in text:
        return False
    joined = _LINE_JOIN_RE.sub("", text)
    return any(m in joined for m in markers)


# a line break with the spaces and tabs around it, and any breaks that follow: a match starts only where no space or
# tab stands before it, so a run of spaces that no line break follows is tried once, not once per space (linear time)
_LINE_JOIN_RE = re.compile(r"(?<![ \t])[ \t]*(?:\r?\n[ \t]*)+")


# what may stand between the pieces of one base64 value written over several lines: a line break and indentation (a
# YAML scalar continued), and the quotes, `+` and `\` of strings joined across lines (`"LS0t..."\n    "MIIE..."`)
# (a match starts nowhere inside a run of spaces or tabs, and the spaces on either side of `+` or `,` are one run each,
# so a run that no line break follows is tried once: linear time)
_B64_GLUE_RE = re.compile(r"""(?:(?<![ \t])|(?![ \t]))["']?[ \t]*(?:[+,][ \t]*)?\\?\r?\n[ \t]*["']?""")


def _base64_runs(text: str):
    """(offset, run) for each run of base64 in `text`: runs wrapped over lines joined first (ending at the first line
    that ends in `=`, and also without a short last line, which may be a word such as a here-document's `EOF`), then
    runs on one line, then runs found with the glue between lines removed."""
    seen = set()

    def once(at, run):
        if run not in seen:
            seen.add(run)
            yield at, run
    for b in _B64_WRAPPED_RE.finditer(text):
        lines = [ln.strip() for ln in b.group(0).splitlines() if ln.strip()]
        end = next((k + 1 for k, ln in enumerate(lines) if ln.endswith("=")), len(lines))
        yield from once(b.start(), "".join(lines[:end]))
        if end == len(lines) and len(lines) > 2 and len(lines[-1]) < len(lines[0]):
            yield from once(b.start(), "".join(lines[:-1]))
    for b in _B64_RUN_RE.finditer(text):
        yield from once(b.start(), b.group(0))
    if "\n" in text and has_base64_armour_marker(text):
        deglued = _B64_GLUE_RE.sub("", text)
        for b in _B64_RUN_RE.finditer(deglued):
            if has_base64_armour_marker(b.group(0)):
                head = text.find(b.group(0)[:16])
                yield from once(head if head >= 0 else 0, b.group(0))


def pem_with_body(text: str, _depth: int = 0):
    """The first private-key armour in `text` that holds a key (see `_armour_holding_key`), written out or
    base64-encoded (the encoded data may hold other text before it, as a service-account JSON file does; it may be
    wrapped over lines, or encoded twice)."""
    m = _armour_holding_key(text)
    if m or not has_base64_armour_marker(text):
        return m
    import base64
    for at, whole in _base64_runs(text):
        if not has_base64_armour_marker(whole):
            continue
        run = whole.rstrip("=")
        if len(run) % 4 == 1:
            run = run[:-1]                  # one character past a whole group cannot be decoded
        run += "=" * (-len(run) % 4)
        try:
            decoded = base64.b64decode(run, validate=True).decode("utf-8", "replace")
        except ValueError:
            continue
        # armour written out, or inside a JSON string with its line breaks escaped (`"private_key": "-----BEGIN...\n"`)
        inner = _armour_holding_key(decoded) or _armour_holding_key(decoded.replace("\\n", "\n"))
        if not inner and _depth == 0 and has_base64_armour_marker(decoded):
            inner = pem_with_body(decoded, 1)       # encoded twice
        if inner:
            label = inner.group(0) if not isinstance(inner, _Base64Armour) else inner.group(0).removesuffix(
                " (base64-encoded)")
            return _Base64Armour(f"{label} (base64-encoded)", at)
    return None


def _holds_private_key(value) -> bool:
    """Does a literal value hold private-key armour with a key under it (see `pem_with_body`)? A finding on such a
    literal is a private key the source holds, wherever the literal is in its file."""
    if isinstance(value, bytes):
        value = value.decode("utf-8", "replace")
    if not isinstance(value, str) or ("PRIVATE KEY" not in value and not has_base64_armour_marker(value)):
        return False
    return pem_with_body(value) is not None


_ENV_LINE_RE = re.compile(r"^\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.*)$")
# an env file's value that starts with one string in quotes (`"see vault #********"`, `"..." # note`): a `#` inside
# the quotes is text of the value, as dotenv reads it, and a comment can start only after the closing quote. In
# double quotes a backslash escapes the character after it (`"see \"vault\" #********"` is one string), as dotenv
# reads it; in single quotes it is text. The string's text is group 1 in double quotes and group 2 in single quotes
_ENV_QUOTED_VALUE = re.compile(r"""\s*(?:"((?:\\.|[^"\\])*)"|'([^']*)')""")
_CONFIG_SUFFIXES = {".yaml", ".yml", ".toml", ".ini", ".cfg", ".json", ".properties", ".jwk", ".jwks"}
# `key: value` or `key = value`: the value is the shortest text, without quotes or line feeds, before an optional
# quote, comma and trailing white space. It never ends inside a run of spaces that more text follows, so such a run
# is one step (`[^\S\n]+(?=\S)`), and the spaces after the separator are taken whole, except when only white space,
# or one quote and white space from a line feed on, follows them: then the value is their last character that is not
# a line feed. Each run is read a fixed number of times, so a line is read in linear time
_CONFIG_LINE_RE = re.compile(r"""^\s*(?:-\s+(?=["']?[A-Za-z_][\w.-]*["']?\s*[:=]))?["']?([A-Za-z_][\w.-]*)["']?\s*[:=]"""
                             r"""(?:(?=\s*$)\s*(?=[^\S\n]\s*$)|(?=\s*["'](?:\n\s*)?$)\s*(?=[^\S\n]["'])|\s*(?!\s))"""
                             r"""["']?((?:[^"'\s]|[^\S\n]+(?=\S)|[^\S\n](?=\s*$))+?)["']?,?\s*$""")
# a value in quotes, or one without quotes, then a comment (`password = "s3cr3t"  # rotated`, `password =
# "s3cr3t"# rotated`, `password: s3cr3t  # don't share`): the line above does not take a quote after the value's
# own, so such a line is read up to the comment. The quoted value ends at its closing quote and the other at the
# first white space before `#` or `;`, so each character is read a fixed number of times
_VALUE_THEN_COMMENT = re.compile(r"""^(\s*(?:-\s+)?["']?[A-Za-z_][\w.-]*["']?\s*[:=][^\S\n]*"""
                                 r"""(?:(["'])(?:(?!\2).)*\2,?|[^"'\s](?:[^"'\n]*?[^"'\s])?))"""
                                 r"""(?:(?<=["'])[^\S\n]*|[^\S\n]+)[#;]""")
# the same in YAML and TOML, where a backslash escapes the character after it in a double-quoted string
# (`password: "see \"vault\" #********"` is one string); a single-quoted string (YAML's, TOML's literal string) has no
# such escape. Each character of the string is one step of one branch, so a line is still read in linear time
_VALUE_THEN_COMMENT_ESCAPED = re.compile(r"""^(\s*(?:-\s+)?["']?[A-Za-z_][\w.-]*["']?\s*[:=][^\S\n]*"""
                                         r"""(?:(?:"(?:\\.|[^"\\\n])*"|'[^'\n]*'),?|[^"'\s](?:[^"'\n]*?[^"'\s])?))"""
                                         r"""(?:(?<=["'])[^\S\n]*|[^\S\n]+)[#;]""")
_YAML_LIST_MAPPING_RE = re.compile(r"""^\s*-\s+["']?[A-Za-z_][\w.-]*["']?\s*:""")
# a YAML local tag in front of a value (`!Ref DBPassword`, `!GetAtt Key.Arn`, `!vault |`): the value is built or
# referenced, not written (`!!str 1234` is the core string tag, and the literal after it is read; a bare `!Passw0rd`
# with nothing after it is read as written)
_YAML_TAG = re.compile(r"![A-Za-z][\w:.-]*[ \t]+[^\s#]")
# one pair of braces around a name or a `scheme:path` reference (`{db_password}`, `{env:DB_PASSWORD}`,
# `{vault:secret/db#password}`): in quotes, a reference or a format placeholder; braces around a run mixing upper
# case, lower case and digits (`{Zq9Xv2Lp8RtY4mWn}`) hold a literal
_BRACE_REFERENCE = re.compile(r"\{[A-Za-z_][\w.:/#-]*\}")
# a page of documentation, as a menu names it (`token-v2.md`, `guide/keys.html`)
_DOCUMENT_NAME = re.compile(r"[\w./-]+\.(?:md|markdown|rst|txt|html?|ipynb|pdf|adoc)")


def _names_a_kind_of_key(name) -> bool:
    """A list named for keys or tokens of a kind (`api_keys`, `secrets`, `access_tokens`, `gpg_keys`) holds them; one
    named only for `keys` or `tokens` (`tokens`, `bad_tokens`, `trusted_keys`, `sort_keys`) holds vocabulary, key
    names, identifiers or fingerprints as often as secrets, as a bare `key` or `token` name does."""
    w = _words(name)
    return _names_a_kind_of_key_by_word(w) or _TOKEN_USE.search(w) is not None


# the use a token is named for (`refresh_tokens`, `bearer_tokens`, `bot_tokens`)
_TOKEN_USE = re.compile(r"(?:^|_)(?:refresh|bearer|id|oauth|personal|deploy|bot)(?:_|$)")


def _names_a_kind_of_key_by_word(w: str) -> bool:
    return bool((set(w.lower().split("_")) & _KEY_WORDS) - {"key", "token"}) or _CRYPTO_QUALIFIER.search(w) is not None


def _names_a_token_use_only(name) -> bool:
    """The list is a kind of key only by the use of its tokens (`refresh_tokens`), not by a key word of its own."""
    return not _names_a_kind_of_key_by_word(_words(name))


# an entry that names a secret rather than holding one: words joined by `-`, `_`, `.` or `:` (`db-password`,
# `jwt-secret-v2`, `smtp_password_2024`, `read:user1`), a vocabulary entry in brackets (`[unused42]`), or a key's ID or
# fingerprint (`0x1234ABCD5678EF90`, forty upper-case hex digits)
_ENTRY_WORDS = re.compile(r"(?:[a-z]+\d{0,6}|[A-Z][a-z]+\d{0,6}|[A-Z]+\d{0,6}|\d{1,6})"
                          r"(?:[-_.:](?:[a-z]+\d{0,6}|[A-Z][a-z]+\d{0,6}|[A-Z]+\d{0,6}|\d{1,6}))+")
_ENTRY_NAME = re.compile(r"\[[^\[\]]*\]|<[^<>]*>|0x(?:[0-9A-Fa-f]{8}|[0-9A-Fa-f]{16})|(?:[0-9A-F]{4}[ :]?){9}[0-9A-F]{4}")


def _names_an_entry(value, name="") -> bool:
    """An array entry that names something rather than holding a secret. Words joined by `-`, `_`, `.` or `:` are a
    name, except in a list of passwords or passphrases (one whose name ends in the password word: `passwords`,
    `admin_passphrases`), where `correct-horse-battery-staple` is the secret; in `password_fields`,
    `password_rules` or `password_keys` such an entry is the name of a field, a rule or an entry."""
    if not isinstance(value, str):
        return False
    v = value.strip()
    if _ENTRY_NAME.fullmatch(v):
        return True
    return _ENTRY_WORDS.fullmatch(v) is not None \
        and re.search(r"(?:^|_)pass(?:word|phrase|wd)s?$", _words(name)) is None
# A value that only names where the secret comes from is not a literal: `${{ secrets.PYPI_TOKEN }}` (a pipeline's
# secret store), `{{ vault_password }}` (a template variable), `$TOKEN`, `${TOKEN}`.
_PLACEHOLDER_RE = re.compile(r"^(?:\$\{?[\w]+\}?|\$?\{\{[^{}]*\}\}$|<[^>]*>|your[-_ ]|xxx+|change[-_ ]?me|replace[-_ ]?me"
                             r"|todo$|none$|null$|example)", re.IGNORECASE)
_KEY_MAX_BYTES = 16 << 20        # the reader's own limit for a file it holds whole
# A folder of translations holds labels: `PASSWORD: Contraseña` names a form field, not a password
_TRANSLATION_FOLDERS = {"locale", "locales", "_locales", "i18n", "l10n", "lang", "langs", "languages", "translations"}
# the file a framework names for its interface text: Home Assistant and Android `strings`, a browser extension's `messages`
_TRANSLATION_FILES = {"strings.json", "strings.xml", "messages.json"}
# a locale in a bundle's file name: a language code (ISO 639-1, the three older Java codes, or one of the languages
# that have only a three-letter code), then at most a script (`Hant`) and a region (`TW`, `419`). `_dev`, `_qa`,
# `_old`, `_prod`, `_test` and `_local` name an environment or a copy, not a language.
_LANGUAGES = (
    "aa ab ae af ak am an ar as av ay az ba be bg bh bi bm bn bo br bs ca ce ch co cr cs cu cv cy da de dv dz ee el en "
    "eo es et eu fa ff fi fj fo fr fy ga gd gl gn gu gv ha he hi ho hr ht hu hy hz ia id ie ig ii ik in io is it iu iw "
    "ja ji jv ka kg ki kj kk kl km kn ko kr ks ku kv kw ky la lb lg li ln lo lt lu lv mg mh mi mk ml mn mr ms mt my na "
    "nb nd ne ng nl nn no nr nv ny oc oj om or os pa pi pl ps pt qu rm rn ro ru rw sa sc sd se sg si sk sl sm sn so sq "
    "sr ss st su sv sw ta te tg th ti tk tl tn to tr ts tt tw ty ug uk ur uz ve vi vo wa wo xh yi yo za zh zu "
    "ast ceb chr ckb dsb fil fur gsw haw hsb kab kok mai mni nds sah sat sco yue zgh").split()
_LOCALE = (r"(?:_(?i:" + "|".join(_LANGUAGES) + r")(?:[_-](?:[A-Z][a-z]{3}|(?i:hans|hant|latn|cyrl)))?"
           r"(?:[_-](?:[A-Za-z]{2}|\d{3}))?)?")
# a Java resource bundle of interface text by its name: `messages.properties`, `messages_de.properties`,
# `LocalStrings_ja.properties`, `Bundle_zh_Hant_TW.properties`, `ValidationMessages_pt_BR.properties`, a Struts
# `ApplicationResources` or `MessageResources`, a Liferay `Language`, an Eclipse `plugin` (the base name, then at most
# a locale)
_MESSAGE_BUNDLE = re.compile(r"(?i:messages|localstrings|bundle|validationmessages|applicationresources"
                             r"|messageresources|language|plugin)" + _LOCALE + r"\.properties")
# a bundle named `messages` (then at most a locale): there a capitalised word is a label under any key
# (`password=Password`); in a bundle of any other name, only under a dotted message key (`prompt.password=Password`)
_MESSAGES_BUNDLE = re.compile(r"(?i:messages)" + _LOCALE + r"\.properties")
_UNICODE_ESCAPE = re.compile(r"\\u([0-9A-Fa-f]{4})")
# text a value of interface text does not hold: a placeholder or a template (`%d`, `{0}`, `${x}`), a pipe, markup,
# an escape, an assignment
_NOT_LABEL_CHARS = set("%{}$|<>\\=")


def _label_text(value: str, dotted: bool = True) -> bool:
    """A value of interface text: a capitalised word (`Password`, `Contraseña`), a word in a script without case, or
    words with a space between that start as a sentence starts (`Forgot your password?`, `¿Olvidó su contraseña?`).
    Under a dotted message key (`login.password`, `dotted`) a capitalised word with a number after it (`Passwort1`)
    is one too; under any other name (`SMTP_PASSWORD=Welcome1`) it is a weak password. A value with a placeholder, a
    template, markup or a pipe in it, one that starts with `-` (a command-line option), or a list that starts in
    capitals (`INFO, stdout`), is not one."""
    v = _UNICODE_ESCAPE.sub(lambda m: chr(int(m.group(1), 16)), value).strip()
    if not v or v[0] == "-" or any(c in _NOT_LABEL_CHARS for c in v):
        return False
    if len(v.split()) >= 2:
        letters = [c for c in v if c.isalpha()][:2]
        return bool(letters) and (not (letters[0].isupper() or letters[0].islower())
                                  or (letters[0].isupper() and (len(letters) < 2 or not letters[1].isupper())))
    w = v.rstrip(":*：＊")      # a field label's colon or required mark (`Password:`, `Password*`, `パスワード：`)
    # (under a dotted key a number after the word is part of it, `Passwort1`, but not a number and then a mark:
    # `Summer2024*` is a password)
    w = w.rstrip("0123456789") if dotted and w == v else w
    return w.isalpha() and ((w[0].isupper() and w[1:].islower()) or not any(c.isupper() or c.islower() for c in w))


def _capitalised_word(value: str) -> bool:
    """One capitalised word and nothing else (`Password`, `Contraseña`): the only value read as a label under a key
    that is not dotted, and only in a bundle named `messages`. A phrase (`Summer 2024!`), a word in a script without
    case and a word with digits are read there as in any configuration file. The first character is an upper-case
    letter and every other one a lower-case letter, so a letter with no case, a modifier letter (`ʰ`) or an
    apostrophe (`ʼ`) in the word makes it a value, not a label."""
    v = _UNICODE_ESCAPE.sub(lambda m: chr(int(m.group(1), 16)), value).strip()
    return len(v) >= 2 and unicodedata.category(v[0]) == "Lu" and all(unicodedata.category(c) == "Ll" for c in v[1:])


def _label_bundle(text: str) -> bool:
    """A `.properties` file of interface text, whatever it is called: four or more entries, and at least three in five
    of them a dotted message key (`login.title`) holding interface text (see `_label_text`) with no digits after it. A
    configuration file's values are mostly addresses, numbers, class names, options and lower-case words, and a word
    with digits after it (`db.password=Summer2024`) is counted as a password, not as interface text."""
    entries = [(m.group(1), _before_comment(m.group(2).strip()))
               for m in map(_CONFIG_LINE_RE.match, text.splitlines())
               if m and not m.group(0).lstrip().startswith(("#", "!"))]
    return len(entries) >= 4 and 5 * sum(1 for n, v in entries
                                         if "." in n and _label_text(v, False)) >= 3 * len(entries)


def _before_comment(value: str) -> str:
    """A value's text before a comment (`#` or `;` after white space): what is read as interface text, so a comment
    after a password (`db.password=Summer2024!  # prod`) does not make it a sentence."""
    m = _COMMENT_AFTER_VALUE.search(value)
    return value[:m.start()] if m else value


def _label_table(rel: str) -> bool:
    """A file of interface text by where it is: a translation folder, or the file a framework names for it."""
    parts = rel.split("/")
    return any(part.lower() in _TRANSLATION_FOLDERS for part in parts[:-1]) or parts[-1].lower() in _TRANSLATION_FILES


def _credential_shaped(value) -> bool:
    """A value with the shape of a credential or of key material: a provider credential's published shape, a private
    key under armour, or 32 or more characters with no space mixing upper case, lower case and digits (an AWS secret
    access key, a random key; a label such as `Passw0rdLabelValue99` is shorter). It is read in every file, whatever
    the file's name or the rest of its text."""
    if not isinstance(value, str):
        return False
    v = value.strip()
    text = _UNICODE_ESCAPE.sub(lambda m: chr(int(m.group(1), 16)), v)     # text written with escapes, as it reads
    return (_provider_credential(v) or _holds_private_key(v)
            or (len(text) >= 32 and not any(c.isspace() for c in text) and _looks_like_key_material(text)))


def _provider_credential(value: str) -> bool:
    """The value has a provider credential's published shape (an AWS access key ID, a GitHub or Slack token, a live
    payment key) that is not a mask (`AKIAXXXXXXXX...`), read as in a Python literal (see `_unmasked_shape`): a
    mask in another run of the value, such as a comment after it (`# format: AKIAXXXXXXXX...`), does not hide
    the shape."""
    return any(_unmasked_shape(rx, value) for rx, _ in _CREDENTIAL_SHAPES)


# where a comment after a configuration value starts: `#` or `;` after white space
_COMMENT_AFTER_VALUE = re.compile(r"\s[#;]")
# a value that is only a comment: a mark with white space or the line's end after it (`password:  # set me`)
_EMPTY_THEN_COMMENT = re.compile(r"[#;](?:\s|$)")


def _key_after_mark(text: str) -> bool:
    """After a mark and white space at the start of a value, one run of eight or more characters that holds a digit
    (`# Zq8vRt2LmN4pXw7K`, up to a comment after it): the text of the value, as Java, `configparser` and
    python-dotenv read it, and not a note (`# set me`, `# required`) or an address (`# https://vault.example/s1`)."""
    run = _before_comment(text[1:].strip()).strip()
    return len(run) >= 8 and not any(c.isspace() for c in run) and any(c.isdigit() for c in run) \
        and "://" not in run


def _masked_value(value: str, quoted: bool = False, comment_from: int = 0) -> bool:
    """A configuration value is a mask when its text before a comment has eight or more `x`, `X` or `*` in a row
    (`********`, `AKIAXXXXXXXX...`, `Bearer ********`, `xxxxxxxx  # set me`) and no provider credential's shape
    in that same text is read as real (see `_provider_credential`: a real `AKIA...` id, a space and `xxxxxxxx` is not
    a mask). The comment after the value is read for neither: a mask in it (`Zq8vRt2LmN4pXw7K  # ********`, `... #
    format: AKIAXXXXXXXX...`) does not make the value a mask, and a shape in it (`AKIAXXXXXXXX...  # e.g.
    AKIA...`) does not make a masked value real. A value written in quotes (`quoted`) holds no comment, so a `#` or
    `;` inside the quotes is text of the value (`"see vault #********"` is masked); for a value that starts with a
    string in quotes and goes on after it, `comment_from` is where its closing quote is, and a comment starts only
    after it."""
    comment = None if quoted else _COMMENT_AFTER_VALUE.search(value, comment_from)
    text = value[:comment.start()] if comment else value
    return _MASK_RUN.search(text) is not None and not _provider_credential(text)


def _key_named_or_holds_a_credential(name, value) -> bool:
    """A configuration entry is read when its name is a key name, or when its name holds a key word and its value
    has a provider credential's shape: a hint, a store or an ID by its name (`aws_access_key_id`, `password_hint`)
    holding `AKIA...` or `sk_live_...` holds the credential."""
    return _key_named(name, value) or (isinstance(value, str) and _provider_credential(value.strip())
                                       and _KEY_NAME.search(_words(name)) is not None)


# (a width starts with a digit other than `0`: a leading `0` is read as a flag, as printf reads it, so a run of zeros
# is taken by the flags alone and is read once; any other digit, in any script, starts a width as `\d` reads it)
_FORMAT_PLACEHOLDER = re.compile(r"%(?:\d+\$)?[-#+ 0]*(?:[^\D0]\d*)?[sdif]\b|\{\d+(?:,[^{}]*)?\}")


def _message_text(value: str) -> bool:
    """A message with a placeholder in it (`Unbekanntes Element: %s`, `{0} files`, `\\u672A\\u77E5%s`): words, or
    letters of a script other than Latin, and a placeholder. It is never a key."""
    v = _UNICODE_ESCAPE.sub(lambda m: chr(int(m.group(1), 16)), value)
    return _FORMAT_PLACEHOLDER.search(v) is not None \
        and any(c.isspace() or (c.isalpha() and not c.isascii()) for c in v.strip())


def _bare_key_word(var: str, value: str) -> bool:
    """A setting named only `key` or `token` (a CloudFormation `Key: Application` tag, a grammar's `"token":
    "Refreshable"`) holding a value with no digit in it: key material has a digit (hex, base64, a number), a name, a
    header or a type word does not."""
    words = _words(var)
    if words.strip().lower() in ("key", "token") and not any(c.isdigit() for c in value):
        return True
    # `secret_key: "password"`, a vault input naming the field to read: the value names another field, not itself
    # (a field name, in any spelling but capitals alone, beside a lower-case noun; `RUSTFS_SECRET_KEY=password` in a
    # compose file is a weak password)
    field_name = str(var) == str(var).lower() or str(var) != str(var).upper()
    if value in _CREDENTIAL_NOUNS and value not in words and field_name:
        return True
    return _names_a_secret_entry(var, value) or _is_mapping_key(words, value)


def _names_a_secret_entry(var, value) -> bool:
    """`adminPasswordKey: postgres-password`, `clientSecretKey: client-secret`: the name of the entry in a store of
    secrets that holds a password or a secret (chart values name the entry inside a Kubernetes Secret this way). The
    name ends in a password word and `key`, or in `secret` or `token` and `key` after another word; the value names
    the entry in lower-case words joined by `-` or `_`, or is a credential noun. Only a respelled name (a capital
    inside it, `-` or `.`) is read this way: a snake_case name such as `jwt_secret_key` or `admin_password_key` names
    the secret itself, and a weak secret in dashed words under it (`"super-secret-jwt-key"`) is a finding."""
    s = str(var)
    if not isinstance(value, str) or _words(s) == s.lower():
        return False
    if not re.search(r"(?:^|_)(?:passwords?|passwd|passphrases?)_key$|_(?:secrets?|tokens?)_key$", _words(s)):
        return False
    return value in _CREDENTIAL_NOUNS or re.fullmatch(r"[a-z]+(?:[-_][a-z]+)+", value) is not None


_CREDENTIAL_NOUNS = {"username", "user", "password", "passwd", "token", "secret", "apikey", "api_key", "access_token",
                     "client_id", "client_secret"}


def _address_or_bracket_token(value, config: bool = False, quoted: bool = False, comment_from: int = 0) -> bool:
    """A value that is not a credential by its shape: an address without credentials in it (`https://idp.example.com`),
    a lexical token in brackets (`[START_ENT]`), a command substitution (`$(curl ...)`), a tag (`@@dbt_version`), a
    path to a file (`config/ssl/server.key`), a column type (`varbinary(16)`), a mask (`dapiXXXXXXXXXXXX`), or text of
    several lines (a fixture). A key written on several lines is private-key armour, which is judged apart. In a
    configuration line (`config`) the mask is read in the value's text before a comment (see `_masked_value`; a value
    written in quotes, `quoted`, has no comment in it), so a comment after the value does not make it a mask; in a
    Python literal it is read in the whole literal."""
    if not isinstance(value, str):
        return False
    v = value.strip()
    if re.fullmatch(r"\[[A-Z0-9_ ]+\]", v) or v.startswith(("$(", "`", "@@")):
        return True
    lines = [x.strip() for x in v.splitlines() if x.strip()]
    key_body = len(lines) >= 2 and re.fullmatch(r"\S{2,}", lines[-1]) is not None and all(
        re.fullmatch(r"[A-Za-z0-9+/=]{16,}", x) for x in lines[:-1])
    if len(v.splitlines()) >= 2 and not v.startswith("-----BEGIN") and not key_body:
        return True                    # (lines of base64 or hex are a key body written bare: judged, not skipped)
    if re.fullmatch(r"[\w.~-]*(?:/[\w.~-]+)+\.[A-Za-z]{2,5}", v) or re.fullmatch(r"\w+\(\d+(?:,\s*\d+)?\)", v):
        return True
    if _masked_value(v, quoted, max(comment_from - (len(value) - len(value.lstrip())), 0)) if config \
            else re.search(r"[Xx*]{8,}", v):
        return True
    # an expression in a path language (`a[0].b`, `a."k.c"`): brackets or quotes inside a few word characters and dots
    # (the brackets hold an index, not a long run of characters: `[abcdef12345678]` is a token in brackets)
    if re.fullmatch(r"""[\w.\[\]"'*-]{1,60}""", v) and (
            re.search(r"""["']""", v) or v.startswith(".") or v.endswith(".")
            or (re.search(r"[\[\]]", v) and all(len(g) <= 4 for g in re.findall(r"\[([^\]]*)\]", v))
                and (len(v) <= 5 or not re.search(r"[\[\]]", re.sub(r"\[[^\]]*\]", "", v))))):
        return True
    m = re.match(r"[A-Za-z][A-Za-z0-9+.-]*://([^/?#]*)", v)
    return bool(m) and "@" not in m.group(1)


def _env_name_to_field(key: str, value) -> bool:
    """`{"PVE_PASSWORD": "password"}`: an environment-variable name mapped to the name of the field it fills. The value is
    the tail of the key, written in lower case; a key with no prefix (`PASSWORD`) or a value that is more than the tail
    is not this."""
    return (isinstance(value, str) and re.fullmatch(r"[A-Z][A-Z0-9]*(?:[_.-][A-Z0-9]+)+", key) is not None
            and re.fullmatch(r"[a-z][a-z0-9]*(?:_[a-z0-9]+)*", value) is not None and _words(key).endswith("_" + value))


def _restates_name(name: str, value) -> bool:
    """A constant whose value is its own name written another way (`NO_TOKEN = 'NO-TOKEN\\r\\n'`, `KEY_SCHEMA =
    'KeySchema'`, `TABLE_KEY = 'Table'`): a sentinel, an enum member or an API field name, not a secret."""
    if not isinstance(value, str):
        return False
    spaced = re.sub(r"(?<=[a-z0-9])(?=[A-Z])", "_", value.strip())
    forms = {re.sub(r"[\s-]+", "_", x).lower() for x in (value.strip(), spaced)}    # `DataStream-Salt`, `KeySchema`
    want = name.strip("_").lower()
    if not want:
        return False
    # `TABLE_KEY = 'Table'` names a field. Only a `_key` suffix is dropped, and only from a name that says nothing about
    # a secret: `SECRET_KEY = 'secret'` and `ADMIN_PASSWORD = 'admin'` are weak credentials, not labels.
    stem = re.sub(r"_key$", "", want)
    return want in forms or (stem != want and stem in forms and not re.search(
        r"secret|passw|token|private|signing|hmac|salt|seed|auth|api|master|session|access|license", stem))
# Constructors whose first argument is key material.
_KEY_CTORS = {"Fernet", "MultiFernet", "AES", "AESGCM", "AESCCM", "AESOCB3", "AESSIV", "ChaCha20", "ChaCha20Poly1305",
              "Camellia", "TripleDES", "SigningKey", "PrivateKey", "Ed25519PrivateKey"}

# String literals with the published shape of a provider credential. The shape is the
# evidence: these prefixes are assigned by the provider and do not occur by accident.
_CREDENTIAL_SHAPES = [
    (re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"), "an AWS access key id"),
    (re.compile(r"\bgh[pousr]_[A-Za-z0-9]{36,}\b"), "a GitHub token"),
    (re.compile(r"\bgithub_pat_[A-Za-z0-9_]{22,}\b"), "a GitHub fine-grained token"),
    (re.compile(r"\bsk_live_[0-9A-Za-z]{16,}\b"), "a live payment-provider secret key"),
    (re.compile(r"\bxox[baprs]-[0-9A-Za-z-]{10,}"), "a Slack token"),
    (re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b"), "a Google API key"),
    (re.compile(r"\bBearer\s+[A-Za-z0-9._~+/=-]{20,}"), "a bearer token"),
]
_ENV_READERS = {("os", "getenv"), ("environ", "get"), ("os", "environ"), ("environ", "setdefault"),
                ("", "getenv")}
# calls that set an environment variable: `os.putenv("SECRET_KEY", "...")`
_ENV_WRITERS = {("os", "putenv"), ("", "putenv")}


def _as_assigned(node: ast.AnnAssign) -> ast.Assign:
    """`api_key: str = "..."` is the same binding as `api_key = "..."`, at module, class and function level and in a
    dataclass. A dataclass field's `field(default="...")` binds that default."""
    value = node.value
    if isinstance(value, ast.Call) and (_dotted(value.func) or "").rsplit(".", 1)[-1] in ("field", "Field"):
        default = next((kw.value for kw in value.keywords if kw.arg == "default"), None)
        if default is None and value.args and (_dotted(value.func) or "").endswith("Field"):
            default = value.args[0]          # pydantic's Field(default, ...)
        if default is not None:
            value = default
    return ast.copy_location(ast.Assign(targets=[node.target], value=value, type_comment=None), node)


def _annotated_as_assigned(tree: ast.AST) -> ast.AST:
    """Every annotated binding with a value, as a plain one. Iterative: a deep expression (500 joined literals in
    generated code) must not exhaust the recursion limit, as a recursive visitor does."""
    for node in list(ast.walk(tree)):
        for _, value in ast.iter_fields(node):
            if isinstance(value, list):
                for k, item in enumerate(value):
                    if isinstance(item, ast.AnnAssign) and item.value is not None:
                        value[k] = _as_assigned(item)
    return tree

__all__ = ["KeyFinding", "scan_key_provenance", "render_markdown"]

# Names that indicate a value is key material rather than an identifier.
_KEY_NAME = re.compile(
    r"(?:^|_)(secret|key|signing|hmac|token|password|passphrase|salt|seed)(?:$|_)",
    re.IGNORECASE,
)
# ...minus names that conventionally hold a NON-secret (an id, a filename, the
# name of an env var). Without this the detector fires on `_KEY_ENV = "APP_KEY"`,
# which is the correct pattern, and a detector that flags the fix is worse than
# no detector.
_NOT_KEY_MATERIAL = re.compile(
    r"(?:_env$|_envvar$|_var$|_id$|_name$|_file$|_filename$|_path$|_url$|_header$"
    # a value a key produced, or where to fetch one: `hmac_digest`, `token_endpoint`
    r"|_digest$|_checksum$|_signature$|_endpoint$"
    r"|_field$|_column$|_prefix$|_suffix$|_order$|_algo$|_algorithm$"
    # a sort or mapping key expression, a repr, a parser slice, an algorithm name
    r"|_expr$|_exprs$|_expression$|_fn$|_func$|_getter$|_placeholder$"
    r"|_repr$|_str$|_derivation$|_kind$|_type$|_mode$"
    # a key word naming something else: `token_model` is a model class, `KEY_CLASS` a class
    r"|_model$|_models$|_class$|_cls$|_module$"
    # an attribute, a requirement or a validation named by a key word; a key handle (an identifier); a mask; an
    # info label (`HKDF_INFO_HMAC`, `_INFO_EXTRA_KEY`)
    r"|_attribute$|_attr$|_requirement$|_validation$|_handle$|_mask$|(?:^|_)info(?:_|$)"
    # a hint shown beside a password field is a label; a public key is published, not secret (`public` as the
    # word before `key`: `public_key`, `server_public_key_pem`; `public_token` and `api_key_public` keep their answer)
    r"|_hint$|(?:^|_)public_key(?:_|$)"
    # where keys are kept and what one is called there (`key_store`, `trust_store`, `key_alias`), a set of
    # characters, and a key of a keyboard named with `key` as its first word (`key_press`, `key_code`)
    r"|(?:^|_)(?:key|trust)_store$|(?:^|_)key_alias$|_chars$|^_*key_(?:press|release|down|up|code|codes|event|events"
    r"|stroke|strokes|binding|bindings|sym|pad|frame|frames)(?:_|$))",
    re.IGNORECASE,
)

# the words a key name ends in when it names the secret itself
_KEY_WORDS = frozenset({"secret", "key", "signing", "hmac", "token", "password", "passphrase", "salt", "seed"})
_VERSION_WORD = re.compile(r"v?\d+")
_LOWER_WORDS = re.compile(r"[a-z]+(?:[-./_:][a-z]+)+")


def _respelled_name_reads(name, value=None) -> bool:
    """A name spelled with a capital inside it, a `-` or a `.` (`apiKey`, `client-secret`, `spring.datasource.password`)
    is read for a key when its last word is a key word (a last word of digits or a version such as `v2` aside), and
    when the value, if given, holds no space. Such a name names the secret itself; one whose key word stands before
    another word names what a key word describes (`keySerializer`, `jwt.token-validity`, `tokenTable`,
    `apiKeyParameter`), and a value of several words is a label (`login.password=Forgot your password?`). A
    snake_case name, or one in one case, is read by the rules as they stand, and so is a name that itself holds text
    shaped like a secret (`token_<a UUID>`, `TOKEN_Zq9Xv2...`): its words are not the words of a name."""
    s = str(name)
    w = _words(s)
    if w == s.lower() or _shown(s, None) == _WITHHELD:
        return True
    parts = [p for p in w.split("_") if p]
    while len(parts) > 1 and _VERSION_WORD.fullmatch(parts[-1]):
        parts.pop()
    if parts:
        parts[-1] = parts[-1].rstrip("0123456789") or parts[-1]       # `secretKey1` as `secret_key`
    if not parts or parts[-1] not in _KEY_WORDS:
        return False
    if not isinstance(value, str):
        return True
    v = value.strip()
    # (a `*Key` or `*Secret` setting holding lower-case words joined by `-`, `.`, `/`, `_` or `:` names another
    # object: `existingSecret: app-postgresql`, `topologyKey: kubernetes.io/hostname`, `tokenStorageKey: web.auth.token`)
    return not (any(c.isspace() for c in v)
                or (parts[-1] in ("key", "secret") and _LOWER_WORDS.fullmatch(v) is not None))


def _words(name) -> str:
    """A name in the form the key-word rules read: `apiKey`, `client-secret` and `spring.datasource.password` as
    `api_key`, `client_secret` and `spring_datasource_password`, so each spelling of a name gets the answer its
    snake_case spelling gets. Only a name made of letters, digits, `_`, `-` and `.` is respelled; a name with both
    upper and lower case letters is split where a capital starts a word (`APIKey` is `api_key`); a name in one case
    keeps its letters (`SECRETKEY` stays one word)."""
    s = str(name)
    if not _NAME_CHARS.fullmatch(s):
        return s
    if any(c.isupper() for c in s) and any(c.islower() for c in s):
        s = _CAMEL_HUMP.sub("_", s)
    return s.replace("-", "_").replace(".", "_").lower()


# (the first letter is the one the pattern names, so the part before it holds none: a name that does not fit is
# refused in one pass, not after trying every letter in it as the required one)
_NAME_CHARS = re.compile(r"[0-9_.-]*[A-Za-z][A-Za-z0-9_.-]*")
_CAMEL_HUMP = re.compile(r"(?<=[a-z0-9])(?=[A-Z])|(?<=[A-Z])(?=[A-Z][a-z])")


def _key_named(name, value=None) -> bool:
    """The name holds a key word standing as its own word, is not one of the names that hold a non-secret, and, when
    it is respelled, reads as a key name (see `_respelled_name_reads`)."""
    w = _words(name)
    return bool(_KEY_NAME.search(w)) and not _NOT_KEY_MATERIAL.search(w) and _respelled_name_reads(name, value)


# a run that looks like key material inside a name: base64 of random bytes (the URL-safe alphabet's `-` and `_`
# included) mixes cases and digits, hex is long, a UUID is hex in five groups
_SECRET_RUN = re.compile(r"[A-Za-z0-9+/=_-]{20,}")
_HEX_RUN = re.compile(r"(?<![0-9A-Fa-f])[0-9A-Fa-f]{24,}(?![0-9A-Fa-f])")
_UUID_RUN = re.compile(r"[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}")


def _in_name(rx: re.Pattern) -> re.Pattern:
    """A credential shape as it sits inside a name: `\\b` does not fall between a shape and the `_` or digit a name
    joins to it (`AKIA..._PASSWORD`, `MY_ghp_...`), so the edges are letters and digits instead."""
    src = rx.pattern
    if src.startswith(r"\b"):
        src = "(?<![0-9A-Za-z])" + src[2:]
    if src.endswith(r"\b"):
        src = src[:-2] + "(?![0-9A-Za-z])"
    return re.compile(src)


_NAME_SHAPES = [_in_name(rx) for rx, _ in _CREDENTIAL_SHAPES]


def _shown(name, longest: int | None = 64) -> str:
    """A name as a report prints it. A name is printed so a reader can find the finding; a name that is longer than
    `longest` characters, or that holds text shaped like a secret (a provider's credential shape, a long run of
    mixed-case letters and digits, a long hex run, a UUID), is not printed, so no report carries a secret."""
    s = str(name)
    secretish = ((longest is not None and len(s) > longest) or _HEX_RUN.search(s) or _UUID_RUN.search(s)
                 or any(rx.search(s) for rx in _NAME_SHAPES))
    if not secretish:
        for run in _SECRET_RUN.findall(s):
            if any(c.isupper() for c in run) and any(c.islower() for c in run) and sum(c.isdigit() for c in run) >= 2:
                secretish = True
                break
    return _WITHHELD if secretish else s


_WITHHELD = "a name not shown here (long, or shaped like a secret)"


def _shown_repr(name, longest: int | None = 64) -> str:
    """`repr(name)`, or the words that stand for a name `_shown` does not print."""
    return repr(name) if _shown(name, longest) != _WITHHELD else _WITHHELD

# ---------------------------------------------------------------------------
# THE PREFIX AND THE VALUE. An upper-case `*_KEY` constant whose value is an
# identifier, a dunder or an env-var name is a MAPPING key, not key material:
#
#     CONFIGFILE_KEY = 'pydantic-mypy'        ROOT_KEY = '__root__'
#     ENV_VAR_KEY    = "TOX_PARALLEL_ENV"     meta_schema_key = "meta schema id"
#
# Two structural tests tell those apart from a secret, instead of a suffix list
# that grows one real-world name at a time. Neither may suppress
# `SECRET_KEY = "dev"`, a true positive whose value is also a plain identifier:
# the value test is limited to shapes a secret never takes, and the name test
# looks at what is being KEYED rather than at the word "key".
# ---------------------------------------------------------------------------

# Values a secret never has: a dunder, or an ENV_VAR_SHAPED_NAME.
_NON_SECRET_VALUE = re.compile(r"^(?:__\w+__|[A-Z][A-Z0-9]*(?:_[A-Z0-9]+)+"
                               # a URN, an OID, an option word, an XML document: identifiers, never secrets
                               r"|(?i:urn:[\w:.-]+|required|preferred|discouraged|optional)|\d+(?:\.\d+){3,}"
                               r"|\s*<\?xml\b(?s:.*)"
                               # a key chord (`ctrl+k`, `Ctrl+Shift+K1`, `cmd+space`): modifiers, then one key (a
                               # character, a letter and a digit, `F1` to `F24`, or a named key); `Super+Secret2024`
                               # is not one
                               r"|(?i:(?:(?:ctrl|control|alt|shift|cmd|command|meta|super|win|option|opt|mod)\+)+"
                               r"(?:[^\s+]|[a-z]\d|f(?:[1-9]|1\d|2[0-4])|space|tab|enter|return|esc|escape|up|down"
                               r"|left|right|home|end|pageup|pagedown|pgup|pgdn|insert|ins|delete|del|backspace|plus"
                               r"|minus|comma|period)\d?))$")

# `<thing>_KEY` where <thing> is what is being keyed, not a secrecy qualifier.
# `SECRET_KEY`, `API_KEY`, `SIGNING_KEY`, `TEST_KEY` are untouched by design.
# words that say a name is cryptographic, or that its value is a stand-in for a key (`test_key = "foo"`): a lowercase
# word under such a name can still be a key
_CRYPTO_QUALIFIER = re.compile(
    r"(?:^|_)(aes|rsa|hmac|api|auth|access|private|master|session|license|jwt|encrypt\w*|decrypt\w*|crypt\w*|cipher|"
    r"sign\w*|ssh|gpg|pgp|ecdsa|ed25519|admin|client|service|shared|symmetric|wallet|fernet|gcm|des|ecc|dsa|test|dev|prod|demo|dummy|fake|mock|default|example|my|static|fixed|hardcoded)(?:$|_)",
    re.IGNORECASE)
_STORE_ENTRY_KEY = re.compile(r"(?:^|_)(?:redis|memcached|memcache|lock|queue|topic)_key$", re.IGNORECASE)
_KEYED_THING = re.compile(
    r"(?:^|_)(config|configfile|metadata|meta|root|env|envvar|var|schema|markup|"
    r"mode|cache|index|sort|group|lookup|dict|map|section|option|setting|entry|"
    r"item|record|node|param|arg|validator|partition|bucket|shard|"
    # a feature flag, a vector's entry, the subject a flag is evaluated for: identifiers, not secrets
    r"flag|feature|vector|targeting|target|metric|label|event|primary|foreign|resident)"
    r"[a-z0-9_]*_key$",
    re.IGNORECASE,
)
_KEY_ENDING = re.compile(r"_key", re.IGNORECASE)
_KEYED_TAIL = re.compile(r"[a-z0-9_]*", re.IGNORECASE)


def _names_a_keyed_thing(name: str) -> bool:
    """`_KEYED_THING.search(name)`, read in time in proportion to the name. A match ends in `_key` at the end of the
    name (or before a final line feed, where `$` also matches), and every character of it is a letter, a digit or `_`,
    so it lies inside the run of those that ends the name: a name that does not end in `_key` has none, and the
    search starts where that run starts rather than at each word before it."""
    body = name[:-1] if name.endswith("\n") else name
    if _KEY_ENDING.fullmatch(body[-4:]) is None:
        return False
    start = len(body) - _KEYED_TAIL.match(body[::-1]).end()
    return _KEYED_THING.search(name, start) is not None


# One parse for every tool: the audited file's warnings set aside, and one depth limit on every Python version
# and every stack (see _parse.py).
_parse_quietly = parse_python



def _is_mapping_key(name: str, value) -> bool:
    """True when a `*_key` name holds a MAPPING key rather than key material.

    Two independent tests, either sufficient:
      * the VALUE is a dunder or an env-var-shaped constant name
      * the NAME says what is being keyed (`CONFIGFILE_KEY`, `meta_schema_key`)

    Deliberately NOT another entry in a suffix list. The suffix list grows one
    real-world name at a time and can never be finished; these two tests are
    properties of the shape.
    """
    if isinstance(value, str) and _NON_SECRET_VALUE.match(value):
        return True
    if _names_a_keyed_thing(name):
        return True
    # the name of an entry in a store or a queue (`redis_key`, `lock_key`): where a thing is kept, not what unlocks it.
    # Only these endings: `s3_secret_access_key` and `blob_key` end in a different word and stay findings.
    if _STORE_ENTRY_KEY.search(name):
        return True
    # a name whose only key word is `key`, with nothing in it that says what kind of key, holding a lowercase word:
    # `provider_key = "mysql"`, `child_list_key = "content"` name a field or a table; key material is named for what it is
    # (`aes_key`, `api_key`) and is not usually a lowercase word. A value with digits in it and no separator
    # (`bedcfb5a011ebc84`, `abc123webhookkey`) is not a word: hex and tokens look like that.
    word = isinstance(value, str) and (
        (re.fullmatch(r"[a-z][a-z0-9_.-]{0,39}", value) and (not re.search(r"\d", value) or re.search(r"[_.-]", value)))
        or re.fullmatch(r"[a-z]+(?:[A-Z][a-z]+)+|[A-Z][a-z]+(?:[A-Z][a-z]+)*", value))   # (`shuffleId`, `FooForum`, `Table`)
    if word and not _CRYPTO_QUALIFIER.search(name):
        words = {w.lower() for w in re.findall(r"(?i)secret|key|signing|hmac|token|password|passphrase|salt|seed", name)}
        return words <= {"key"}
    return False

# WHERE KEY MATERIAL ACTUALLY SITS, PER FUNCTION.
#
# Each entry maps (module, function) -> (positional index or None, keyword name).
# `None` means the function takes key material ONLY as a keyword argument, so no
# positional argument may ever be read as a key.
#
# These are the real CPython signatures, confirmed by `inspect.signature`:
#     hmac.new(key, msg=None, digestmod='')          -> key is positional 0
#     hashlib.pbkdf2_hmac(hash_name, password, ...)  -> password is positional 1
#     hashlib.scrypt(password, *, salt, n, r, p)     -> password is positional 0
#     hashlib.blake2b(data=b'', *, key=b'', ...)     -> KEY IS KEYWORD-ONLY
#
# blake2b/blake2s take their key ONLY as a keyword, so a plain
#     hashlib.blake2b(b"just hashing data")
# must never have its DATA read as a key. Hashing a byte string is among the most
# common operations in Python, and a false positive there costs more than the finding
# is worth: this tool's claim is that REVIEW means review, and published work puts tool
# abandonment at false-positive rates above 20-30%. Positional-vs-keyword is the
# difference between naming a secret and naming a string somebody hashed.
_KEY_ARG = {
    ("hmac", "new"):          (0, "key"),
    ("hmac", "HMAC"):         (0, "key"),
    ("hmac", "digest"):       (0, "key"),
    ("hashlib", "pbkdf2_hmac"): (1, "password"),
    ("hashlib", "scrypt"):    (0, "password"),
    ("hashlib", "blake2b"):   (None, "key"),
    ("hashlib", "blake2s"):   (None, "key"),
    ("jwt", "encode"):        (1, "key"),
    ("jwt", "decode"):        (1, "key"),
    # pycryptodome's ciphers: `AES.new(key, mode)`; ChaCha20 and Salsa20 take their key only by keyword
    ("AES", "new"):           (0, "key"),
    ("DES3", "new"):          (0, "key"),
    ("DES", "new"):           (0, "key"),
    ("Blowfish", "new"):      (0, "key"),
    ("ARC4", "new"):          (0, "key"),
    ("CAST", "new"):          (0, "key"),
    ("ChaCha20", "new"):      (None, "key"),
    ("ChaCha20_Poly1305", "new"): (None, "key"),
    ("Salsa20", "new"):       (None, "key"),
    ("itsdangerous", "Signer"): (0, "secret_key"),
    ("itsdangerous", "URLSafeSerializer"): (0, "secret_key"),
    ("itsdangerous", "TimestampSigner"): (0, "secret_key"),
}
_CIPHER_MODULES = {"AES", "DES3", "DES", "Blowfish", "ARC4", "CAST", "ChaCha20", "ChaCha20_Poly1305", "Salsa20"}
_HASHES = {"sha3_256", "sha3_512", "sha256", "sha512", "shake_256", "md5", "sha1"}


def _is_ordinary_programming_noun(name: str, value) -> bool:
    """Suppress the two idioms that make 'key' and 'token' ambiguous words.

    Most occurrences of `key` and `token` in ordinary code are `key = "low"` (a
    dict lookup key) or `TOKEN_MANIPULATION = "token_manipulation"` (an enum
    member). A detector that cries wolf on the ordinary sense of a word trains
    its reader to skip it, which costs more than the findings are worth.

    Suppressed:
      1. ENUM IDIOM: the value is just the name restated
         (`ROBOTS_TOKEN_ONLY = "robots_token_only"`). Nobody writes a secret
         that way.
      2. BARE GENERIC LOCALS: a lowercase `key` / `keys` / `token` with no
         qualifier. Real key material is nearly always named for what it is
         (`_SIGNING_SECRET`, `PERSON_KEY`, `_KEYFILE`); an unqualified
         lowercase `key` is overwhelmingly a mapping key.

    Both are recall costs, taken deliberately and stated: a secret literally
    assigned to a bare `key` local is missed.
    """
    if not isinstance(value, str):
        return False
    if _restates_name(name, value):
        return True
    if name.lower() in {"key", "keys", "token", "tokens"} and not name.startswith("_"):
        return True
    # LEXICAL TOKENS, not credentials. `retrieve_token = "<RETRIEVE>"` is a
    # tokenizer symbol; in compiler and ML code this is the DOMINANT sense of the
    # word. Bracketed values are the reliable signal: nobody writes a secret as
    # "<RETRIEVE>".
    if "token" in name.lower() and value.startswith("<") and value.endswith(">"):
        return True
    return False


@dataclass
class KeyFinding:
    file: str
    line: int
    kind: str          # literal-key | derived-from-literal | derived-from-constant | derived-from-parameter | key-file-in-tree
    detail: str
    verdict: str = "REVIEW"
    # True where the source itself holds this as a cryptographic key: a private key recognised in a file, armour or
    # JSON Web Key, a literal key a key class is built with, or a key the source contains reaching the key argument
    # of a MAC, signer or cipher. False for a key-shaped value that may be a password or token, for a file named like
    # key material in which no private key was recognised, and for a key derived from a function parameter.
    cryptographic_key: bool = False


@dataclass
class KeyProvenanceReport:
    tool: str = "ENTROVOUCH key-provenance detector"
    tool_version: str = __version__
    target: str = ""
    files_scanned: int = 0
    findings: list = field(default_factory=list)
    # Python files that would not parse, and JSON files the parser refuses or that nest too deeply: their values were
    # NOT scanned for key material. Never rounds to NOTHING-FOUND.
    files_not_parsed: list = field(default_factory=list)
    # every file in the tree, by name and content: matched by VEX and CSAF against the CBOM
    tree_listing_digest: str = ""
    # what was not read for key material: skipped directories (with their file counts), files over the size limit,
    # and symbolic links
    not_scanned: dict = field(default_factory=dict)
    verdict: str = "NOTHING-FOUND"    # NOTHING-FOUND | REVIEW | NOT-ANALYSED
    # SHA3-256 over the canonical body: an edited report is refused by the adapters that read it. Unkeyed, so it
    # shows a change after writing, not who wrote it; this report is not signed.
    content_hash: str = ""
    scope_statement: str = (
        "Detects key material that originates in the source tree rather than in "
        "secret storage: string/bytes literals (directly or through a hex, base64 or "
        "repeat transform) bound to key-shaped names (plainly, with a type annotation, as a "
        "dataclass field default, as an attribute or configuration entry such as "
        "app.config['SECRET_KEY'], in a tuple of names, with :=, or with setattr) or to default "
        "arguments of functions and lambdas (a name bound by a for loop is not read), literal "
        "keys handed to MAC, KDF, cipher, token and JWT constructors or passed as a "
        "key-shaped keyword argument or dictionary value, a literal default for an "
        "environment variable with a key-shaped name or a literal it is set to, string literals with the published "
        "shape of a provider credential, MAC/KDF keys "
        "derived by hashing a literal, a module-level constant or a function parameter "
        "(a key hashed from an argument is exactly as secret as the least secret value "
        "any call site passes, which source cannot show), private-key files, PEM "
        "private-key armour holding a key body in any text file in the tree, this package's own signing-key files, and "
        "secrets assigned in .env and configuration files (JSON read as JSON). "
        "Static and name-based, so it is neither complete nor authoritative: a key read "
        "from a file outside the tree, an environment variable or a KMS is invisible to "
        "it (correctly), a secret assigned to an unconventionally-named variable is "
        "missed, in Python a name that is only key or token is not a key name (a value under it with a provider "
        "credential's published shape is still reported), and a password written inside a connection URL "
        "is not detected. Every finding is REVIEW, never a verdict: whether publicly-derivable key "
        "material is a defect depends on who receives the artifact, which is not knowable "
        "from source. It reads the files of the tree as they stand and not git history (.git is a skipped "
        "directory), so a key committed and removed in a later commit, or held only on another branch, is not "
        "reported. NOTHING-FOUND means nothing came to this tool's attention in the "
        "files it read, and what it did not read (skipped directories, files over 16 MiB, archives it could not open or "
        "read to the end, symbolic links) is listed in not_scanned; inside an archive only private-key armour is "
        "searched, so a secret assigned in an archived .env, configuration or Python file is not read and the archive "
        "is not listed for it; an archive not read to the end (past a size or depth limit, not opened, or too large "
        "to read) makes the verdict REVIEW; a Python file that would not parse, or a JSON file that holds text the "
        "parser refuses (a comment, a trailing comma, a cut-off file) or nests too deeply to read, is listed in "
        "files_not_parsed and makes the "
        "verdict REVIEW; NOT-ANALYSED means no file was read, or only archives this tool could not open."
    )


def _module_level_str_constants(tree: ast.AST) -> dict[str, str]:
    """Module-level NAME = "literal" bindings, so a key derived from one is
    traceable to a literal even when the derivation is a line away."""
    out: dict[str, str] = {}
    for node in getattr(tree, "body", []):
        v = _literal_string(node.value) if isinstance(node, ast.Assign) else None
        if v is not None:
            for t in node.targets:
                if isinstance(t, ast.Name):
                    out[t.id] = v if isinstance(v, str) else v.decode("utf-8", "replace")
    return out


def _literal_string(node: ast.AST, depth: int = 0) -> str | bytes | None:
    """The string an expression of literals always is: a literal, literals added together, or one repeated a written
    number of times (`"x" * 32`). None for anything else, or for a value longer than 4,096 characters."""
    if isinstance(node, ast.Constant) and isinstance(node.value, (str, bytes)):
        return node.value
    if depth > 20 or not isinstance(node, ast.BinOp):
        return None
    if isinstance(node.op, ast.Add):
        a, b = _literal_string(node.left, depth + 1), _literal_string(node.right, depth + 1)
        ok = a is not None and b is not None and type(a) is type(b) and len(a) + len(b) <= 4096
        return a + b if ok else None
    if isinstance(node.op, ast.Mult):
        for s, n in ((node.left, node.right), (node.right, node.left)):
            v = _literal_string(s, depth + 1)
            if v is not None and isinstance(n, ast.Constant) and type(n.value) is int and 0 < n.value \
                    and len(v) * n.value <= 4096:
                return v * n.value
    return None


def _decided_at_run_time(node: ast.AST) -> bool:
    """A plain variable (`flag.key`, `parent_key`, `cfg["k"]`) or an environment read inside the expression: its value
    is not written in the source. A function applied to literals (`sha1(b"password")`, `"a" * 27`) still is."""
    called = {id(n.func) for n in ast.walk(node) if isinstance(n, ast.Call)}
    for n in ast.walk(node):
        if isinstance(n, ast.Call) and (_dotted(n.func) or "").rsplit(".", 1)[-1] in ("getenv", "getenvb"):
            return True
        if isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute) and n.func.attr == "get"                 and (_dotted(n.func.value) or "").endswith("environ"):
            return True
        if isinstance(n, (ast.Name, ast.Attribute, ast.Subscript)) and id(n) not in called                 and not _inside_called(n, node, called):
            return True
    return False


def _inside_called(target: ast.AST, root: ast.AST, called: set) -> bool:
    """`target` is part of a callee chain: `os` and `os.path` in `os.path.join(...)`."""
    for n in ast.walk(root):
        if id(n) in called:
            if any(sub is target for sub in ast.walk(n)):
                return True
    return False


def _dotted(node: ast.AST) -> str | None:
    parts = []
    while isinstance(node, ast.Attribute):
        parts.append(node.attr)
        node = node.value
    if isinstance(node, ast.Name):
        parts.append(node.id)
        return ".".join(reversed(parts))
    return None


def _unwrap_literal_transform(node: ast.AST) -> ast.AST:
    """`bytes.fromhex("..")`, `binascii.unhexlify("..")`, `base64.b64decode("..")`, `b".." * 16`, `"..".encode()`,
    `bytearray(b"..")`: the value is still decided by a literal in the source."""
    for _ in range(4):
        if isinstance(node, ast.Call):
            fn = node.func
            name = fn.attr if isinstance(fn, ast.Attribute) else getattr(fn, "id", "")
            if name in {"fromhex", "unhexlify", "a2b_hex", "a2b_base64", "b64decode", "urlsafe_b64decode",
                        "a85decode", "b85decode", "b32decode", "b16decode", "bytearray", "bytes", "encode", "decode",
                        "strip", "lower", "upper"}:
                if name in {"encode", "decode", "strip", "lower", "upper"} and isinstance(fn, ast.Attribute):
                    node = fn.value
                    continue
                if node.args:
                    node = node.args[0]
                    continue
            return node
        if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add) and (
                _decided_at_run_time(node.left) or _decided_at_run_time(node.right)):
            return node     # `flag.key + "rollout"`: the value is decided by `flag.key`, not by the literal
        if isinstance(node, ast.BinOp) and isinstance(node.op, (ast.Mult, ast.Add)):
            left, right = node.left, node.right
            node = left if isinstance(left, (ast.Constant, ast.Call, ast.BinOp)) and not (
                isinstance(left, ast.Constant) and isinstance(left.value, int)) else right
            continue
        return node
    return node


def _is_literal_behind(node: ast.AST) -> bool:
    if isinstance(node, ast.Constant):
        return isinstance(node.value, (str, bytes))
    inner = _unwrap_literal_transform(node)
    return isinstance(inner, ast.Constant) and isinstance(inner.value, (str, bytes)) and len(str(inner.value)) >= 4


def _describe(node: ast.AST, consts: dict[str, str]) -> tuple[str, str] | None:
    """If `node` evaluates to something derivable from the source, say how."""
    # `bytes(32)`: thirty-two zero bytes, a key written in the source as plainly as a literal
    if isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id in ("bytes", "bytearray") \
            and len(node.args) == 1 and not node.keywords and isinstance(node.args[0], ast.Constant) \
            and type(node.args[0].value) is int:
        return "literal-key", f"key argument is {node.func.id}({node.args[0].value}): that many zero bytes"
    # `KEY.encode()`, `KEY.encode("utf-8")`, `bytes(KEY, "utf-8")`: the same key, as bytes
    while isinstance(node, ast.Call) and (
            (isinstance(node.func, ast.Attribute) and node.func.attr == "encode")
            or (isinstance(node.func, ast.Name) and node.func.id in ("bytes", "bytearray") and node.args)):
        node = node.func.value if isinstance(node.func, ast.Attribute) else node.args[0]
    # sha3_256("literal").digest()  /  hashlib.sha3_256(NAME).digest()
    inner = node
    if isinstance(inner, ast.Call) and isinstance(inner.func, ast.Attribute) \
            and inner.func.attr in {"digest", "hexdigest"}:
        inner = inner.func.value
    if isinstance(inner, ast.Call):
        fn = inner.func
        name = fn.attr if isinstance(fn, ast.Attribute) else getattr(fn, "id", "")
        if name in _HASHES and inner.args:
            arg = inner.args[0]
            # .encode() unwrap
            if isinstance(arg, ast.Call) and isinstance(arg.func, ast.Attribute) \
                    and arg.func.attr == "encode":
                arg = arg.func.value
            if isinstance(arg, ast.Constant) and isinstance(arg.value, (str, bytes)):
                return "derived-from-literal", f"{name}(<string literal in source>)"
            if isinstance(arg, ast.Name) and arg.id in consts:
                return ("derived-from-constant",
                        f"{name}({_shown(arg.id)}) where {_shown(arg.id)} is a module-level literal")
    if isinstance(node, ast.Constant) and isinstance(node.value, (str, bytes)):
        return "literal-key", "key argument is a literal"
    if _is_literal_behind(node):
        return "literal-key", "key argument is a literal behind a hex/base64/repeat transform"
    if isinstance(node, ast.Name) and node.id in consts and not _restates_name(node.id, consts[node.id]):
        return "derived-from-constant", f"key is {_shown(node.id)}, a module-level literal"
    return None


def _derivations(tree: ast.AST, consts: dict[str, str]) -> dict[str, tuple[str, str]]:
    """Map every NAME: module-level *or* local: to how it was derived, when the
    derivation is visible in source.

    Locals count as much as module constants. In

        def sign(body, label):
            key = hashlib.sha3_256(label.encode()).digest()
            return hmac.new(key, body, hashlib.sha3_256)

    the key is a LOCAL derived from a PARAMETER, and a detector that tracked only
    module constants would call that file clean.
    """
    out: dict[str, tuple[str, str]] = {}
    for node in ast.walk(tree):
        if not isinstance(node, ast.Assign):
            continue
        hit = _describe(node.value, consts)
        if hit is None and isinstance(node.value, (ast.Call, ast.Attribute)):
            hit = _describe_parameter_hash(node.value)
        if hit is None:
            continue
        for t in node.targets:
            if isinstance(t, ast.Name):
                out[t.id] = hit
    return out


class _AssignmentIndex:
    """Each function's span and, per scope (the module, each function), every assignment to each plain name, built
    once per file so a lookup does not walk the tree again."""

    def __init__(self, tree: ast.AST) -> None:
        self.tree = tree
        self._innermost: list | None = None
        self._by_scope: dict = {}

    def scope_of(self, line: int) -> ast.AST:
        """The function holding `line` that starts last (of two starting on one line, the later in walk order), or
        the module."""
        if self._innermost is None:
            fns = [(fn.lineno, k, fn) for k, fn in enumerate(ast.walk(self.tree))
                   if isinstance(fn, (ast.FunctionDef, ast.AsyncFunctionDef))]
            last_line = max([fn.end_lineno or fn.lineno for _, _, fn in fns], default=0)
            innermost: list = [None] * (last_line + 2)
            for start, _, fn in sorted(fns, key=lambda t: (t[0], t[1])):
                for ln in range(start, (fn.end_lineno or start) + 1):
                    innermost[ln] = fn          # painted in start order: a later start, or a later walk, wins
            self._innermost = innermost
        fn = self._innermost[line] if 0 <= line < len(self._innermost) else None
        return fn if fn is not None else self.tree

    def assignments(self, scope: ast.AST, name: str) -> list:
        """(line, walk order, node) for each assignment to `name` in `scope`, nested functions included, sorted."""
        table = self._by_scope.get(id(scope))
        if table is None:
            table = {}
            for k, n in enumerate(ast.walk(scope)):
                if isinstance(n, (ast.Assign, ast.AugAssign, ast.AnnAssign)):
                    targets = n.targets if isinstance(n, ast.Assign) else [n.target]
                    for x in {x.id for x in targets if isinstance(x, ast.Name)}:
                        table.setdefault(x, []).append((n.lineno, k, n))
            for rows in table.values():
                rows.sort(key=lambda t: (t[0], t[1]))
            self._by_scope[id(scope)] = table
        return table.get(name, [])


def _last_assignment_is_derived(tree: ast.AST, name: str, line: int, consts: dict[str, str],
                                index: _AssignmentIndex | None = None) -> bool:
    """The last assignment to `name` before `line`, in the function that holds `line`, is one `_derivations` reads.
    RFC 6979 starts K at zero bytes and then sets it from an HMAC of the private key: after that, K is not a literal."""
    index = index or _AssignmentIndex(tree)
    rows = index.assignments(index.scope_of(line), name)
    # the assignment on the highest line at or before `line` (the last in walk order among those on that line); one on
    # `line` itself counts unless its value is the call on that line
    k = bisect.bisect_right(rows, (line, float("inf")))
    last = None
    while k > 0 and last is None:
        top = rows[k - 1][0]
        group = []
        while k > 0 and rows[k - 1][0] == top:
            group.append(rows[k - 1][2])
            k -= 1
        for n in group:                     # latest in walk order first
            if n.lineno < line or not (isinstance(n.value, ast.Call) and n.value.lineno == line):
                last = n
                break
    if last is None:
        return True        # bound outside the function: the file-wide derivation stands
    if isinstance(last, ast.AugAssign) or last.value is None:
        return False
    # (the readings `_derivations` makes: a literal, a hash of a literal or constant, or a hash of a parameter)
    return _describe(last.value, consts) is not None or _is_literal_behind(last.value) or (
        isinstance(last.value, (ast.Call, ast.Attribute)) and _describe_parameter_hash(last.value) is not None)


def _describe_parameter_hash(node: ast.AST) -> tuple[str, str] | None:
    """`sha3_256(<name>.encode()).digest()` where <name> is not a known constant.

    Reported because a MAC key produced by hashing an argument is exactly as
    secret as the least secret thing any call site passes: which source cannot
    show. Nothing in such a function is wrong in isolation; a default supplied one
    frame up can still be public.
    """
    inner = node
    if isinstance(inner, ast.Call) and isinstance(inner.func, ast.Attribute) \
            and inner.func.attr in {"digest", "hexdigest"}:
        inner = inner.func.value
    if not isinstance(inner, ast.Call):
        return None
    fn = inner.func
    name = fn.attr if isinstance(fn, ast.Attribute) else getattr(fn, "id", "")
    if name not in _HASHES or not inner.args:
        return None
    arg = inner.args[0]
    if isinstance(arg, ast.Call) and isinstance(arg.func, ast.Attribute) \
            and arg.func.attr == "encode":
        arg = arg.func.value
    if isinstance(arg, ast.Name):
        return ("derived-from-parameter",
                f"{name}({_shown(arg.id)}) - key secrecy depends on every call site, "
                "which source cannot show")
    return None


def _literal_value(node: ast.AST):
    inner = _unwrap_literal_transform(node)
    return inner.value if isinstance(inner, ast.Constant) else ""


def _secret_like(value) -> bool:
    """A literal long enough to be a secret and not a placeholder, an identifier restated,
    or an environment-variable name."""
    if isinstance(value, bytes):
        value = value.decode("utf-8", "replace")
    if not isinstance(value, str):
        return False
    v = value.strip()
    return len(v) >= 8 and not _PLACEHOLDER_RE.match(v) and not _NON_SECRET_VALUE.match(v) and " " not in v


def _blank_literal(value) -> bool:
    """An empty string, or one of punctuation and space alone (`password = ""`, `split_token = "|"`): a variable that has not
    been given its value yet, or a separator. Nothing is hardcoded in it."""
    if isinstance(value, bytes):
        return not value          # (b"\x00" * 32 is a key of zero bytes, and a finding; only b"" is blank)
    return isinstance(value, str) and not any(c.isalnum() for c in value)


def _numeric_seed(name: str, value) -> bool:
    """`seed='0'`: a seed for a random generator that a test fixes is a number, not key material."""
    return isinstance(value, str) and value.isdigit() and len(value) <= 6 and re.search(r"(?i)(?:^|_)seed$", name) is not None


def _key_shaped(name: str, value) -> bool:
    if not _respelled_name_reads(name, value) or _names_a_secret_entry(name, value):
        return False
    name = _words(name)
    return bool(_KEY_NAME.search(name)) and not _NOT_KEY_MATERIAL.search(name) and not _numeric_seed(name, value) \
        and not _is_ordinary_programming_noun(name, value) and not _is_mapping_key(name, value)


def _scan_python(path: Path, rel: str, not_parsed: list | None, source: str,
                 cell: int | None = None) -> list[KeyFinding]:
    """Key material in one unit of Python the file holds (see `python_units`): the whole file, a notebook cell, a
    `.pth` file's start-up lines. A finding in a notebook cell is reported at the cell's number."""
    try:
        tree = _parse_quietly(source, str(path))
    except (SyntaxError, ValueError, LookupError, RecursionError, MemoryError):
        # A file that will not parse was not scanned for keys; it is listed, never counted as holding none. The reason
        # and the line are decided from the source, as the auditor and `cbom` decide them, so one file gives the same
        # words on every Python version and stack (the exception and the line a parser names differ between them).
        if not_parsed is not None:
            where = (f"cell {cell} of this notebook" if _reads.suffix_of(path).lower() == ".ipynb"
                     else f"the magic text at line {cell} of this file") if cell else "this file"
            why = _python_refusal(path, source, whole_file=not cell)
            not_parsed.append({"file": rel, "line": cell or 0,
                               "detail": f"could not parse {where} as Python ({why}), so it was NOT scanned for key "
                                         "material"})
        return []
    found = _scan_python_tree(tree, rel, source)
    return [replace(f, line=cell) for f in found] if cell else found


_SOURCE_LINE = re.compile(r"(.*?(?:\r\n|\n|\r|$))")     # the parser's line split, as `ast` makes it


class _SourceLines:
    """`ast.get_source_segment` for one source, with the source split into lines once. The standard function splits
    the source again on every call, so a file with many literals over several lines took time growing with the square
    of its size. The segment is cut from the lines exactly as the standard function cuts it. Each segment over several
    lines is kept by its position: Python 3.11 gives every part of an f-string (its text and its format specs) the
    whole f-string's position, so one f-string over many lines would otherwise be joined again for each of its parts."""

    def __init__(self, src: str, tree: ast.AST | None = None):
        self.src = src
        self.tree = tree
        self._lines: list[str] | None = None
        self._cut: dict[tuple[int, int, int, int], str] = {}
        # how many lines into a segment a pattern is found, kept by the segment's position and the pattern: on Python
        # 3.11 the parts of one f-string share its position, so its text is searched once per pattern, not per part
        self.found: dict[tuple[int, int, int, int, re.Pattern], int] = {}
        self._fstrings: set[tuple[int, int, int, int]] | None = None
        self._braces: dict[tuple[int, int, int, int], list[int]] = {}

    def is_fstring(self, node: ast.AST) -> bool:
        """The node has the position of an f-string of the tree, so its segment is the f-string's source, fields
        included (on Python 3.11, every part of an f-string). Without a tree, no segment is read as one."""
        if self.tree is None:
            return False
        where = (node.lineno, node.col_offset, node.end_lineno, node.end_col_offset)
        if self._fstrings is None:
            self._fstrings = {(n.lineno, n.col_offset, n.end_lineno, n.end_col_offset)
                              for n in ast.walk(self.tree) if isinstance(n, ast.JoinedStr)}
        return where in self._fstrings

    def field_braces(self, node: ast.AST, segment: str) -> list[int]:
        """The places of the fields' braces in the node's segment (see `_field_braces`) when the node has an
        f-string's position, kept by the position, so the parts of one f-string on Python 3.11 read it once; none
        otherwise."""
        if not self.is_fstring(node):
            return []
        where = (node.lineno, node.col_offset, node.end_lineno, node.end_col_offset)
        braces = self._braces.get(where)
        if braces is None:
            braces = self._braces[where] = _field_braces(segment)
        return braces

    def segment(self, node: ast.AST) -> str | None:
        try:
            if node.end_lineno is None or node.end_col_offset is None:
                return None
            lineno, end_lineno = node.lineno - 1, node.end_lineno - 1
            col_offset, end_col_offset = node.col_offset, node.end_col_offset
        except AttributeError:
            return None
        if self._lines is None:
            self._lines = [m[0] for m in _SOURCE_LINE.finditer(self.src)]
        lines = self._lines
        if end_lineno == lineno:
            return lines[lineno].encode()[col_offset:end_col_offset].decode()
        where = (lineno, col_offset, end_lineno, end_col_offset)
        text = self._cut.get(where)
        if text is None:
            text = self._cut[where] = self._join(lines, *where)
        return text

    @staticmethod
    def _join(lines: list[str], lineno: int, col_offset: int, end_lineno: int, end_col_offset: int) -> str:
        first = lines[lineno].encode()[col_offset:].decode()
        last = lines[end_lineno].encode()[:end_col_offset].decode()
        return first + "".join(lines[lineno + 1:end_lineno]) + last


_MASK_RUN = re.compile(r"[Xx*]{8,}")
_SPACE = re.compile(r"\s")
_TO_LAST_SPACE = re.compile(r".*\s", re.DOTALL)
# the start of a string literal in Python source: its prefix and its opening quote
_STRING_START = re.compile(r"""([rRbBuUfF]{0,2})('''|\"\"\"|'|")""")


def _field_braces(text: str) -> list[int]:
    """Where the fields' braces are in a source text of string literals (an f-string's segment: on Python 3.11 the
    implicit join of every literal written beside it), in order. Only an f-string has fields: a brace in a plain
    string, a doubled brace in an f-string's text (`{{`, `}}`), the braces of `\\N{...}` and a brace inside a string
    in a field are text. Every other brace of an f-string is a field's (the field's own, a nested field's in its
    format spec, a dict's in its expression): `{{{x}}}` is a brace of the text, the field `{x}` and a brace of the
    text. A literal ends at its first closing quote that no backslash escapes, as Python 3.11 reads it. Each
    character is read once."""
    edges: list[int] = []
    i, n = 0, len(text)
    while i < n:
        c = text[i]
        if c == "#":                                    # a comment between joined literals
            nl = text.find("\n", i)
            i = n if nl < 0 else nl
            continue
        m = _STRING_START.match(text, i) if c in "\"'rRbBuUfF" else None
        if not m:
            i += 1
            continue
        prefix, quote = m.group(1).lower(), m.group(2)
        fstring, raw = "f" in prefix, "r" in prefix
        i, depth = m.end(), 0
        while i < n and not text.startswith(quote, i):
            c = text[i]
            if c == "\\":
                if fstring and not raw and text.startswith("N{", i + 1):
                    close = text.find("}", i + 3)       # `\N{DIGIT ONE}`: a named character, not a field
                    i = n if close < 0 else close + 1
                elif fstring and text[i + 1:i + 2] in ("{", "}"):
                    i += 1                              # a backslash does not escape a brace
                else:
                    i += 2
            elif not fstring:
                i += 1
            elif depth == 0 and c in "{}" and text[i + 1:i + 2] == c:
                i += 2                                  # `{{` or `}}`: a brace of the text
            elif c in "{}":
                edges.append(i)
                depth = depth + 1 if c == "{" else max(depth - 1, 0)
                i += 1
            elif depth and c in "\"'":
                close = text.find(c, i + 1)             # a string inside a field: its braces are text
                i = n if close < 0 else close + 1
            else:
                i += 1
        i += len(quote)
    return edges


def _unmasked_shape(rx: re.Pattern, text: str, fields: "bool | list[int]" = False) -> "re.Match[str] | None":
    """The first place `rx` matches in `text` that is not a mask. A match is a mask when the run of characters without
    a space that holds it (the match and what touches it on either side) has eight or more `x`, `X` or `*` in a row:
    `AKIAXXXXXXXX...`, `ghp_xxxxxxxx...`, `sk_live_abcdefghijklmnop********`. A mask elsewhere in the text (a
    masked example on another line, a rule of asterisks above a key, `password=******** token=ghp_...`) does not hide
    a shape beside it. With `fields`, `text` is an f-string's source and a field's brace ends a run too, as the field
    ends the text part in the f-string's value (`fields` is then True, or the braces' places as `_field_braces` gives
    them). The run around each match is found from the last one's, so a text with many matches is read in time that
    grows with its length."""
    braces = (_field_braces(text) if fields is True else fields) or []
    start = end = 0             # the run of characters without a space around the last match: [start, end)
    seen = 0                    # the text before `seen` has been searched for the run's start
    read, masked = None, False  # the run last read for a mask, and whether it holds one
    for m in rx.finditer(text):
        before = _TO_LAST_SPACE.match(text, seen, m.start())
        last = before.end() if before else -1
        k = bisect.bisect_left(braces, m.start())
        if k and braces[k - 1] >= seen:
            last = max(last, braces[k - 1] + 1)
        if last >= 0:
            start = last
        seen = m.start()
        if m.end() > end:
            after = _SPACE.search(text, m.end())
            end = after.start() if after else len(text)
            k = bisect.bisect_left(braces, m.end())
            if k < len(braces) and braces[k] < end:
                end = braces[k]
        if read != (start, end):
            read, masked = (start, end), _MASK_RUN.search(text, start, end) is not None
        if not masked:
            return m
    return None


def _shape_line(src: "_SourceLines", node: ast.Constant, rx: re.Pattern) -> int:
    """The line a credential shape stands on inside a string literal that spans several lines (a docstring, a
    triple-quoted block, literals joined across lines): found in the literal's own source text, so escapes and
    joins cannot move it, at the first place there that is not a mask (see `_unmasked_shape`). In an f-string's
    source (on Python 3.11 the segment of every part of it) a field's brace ends a run, as the field ends the text
    part in the value. A shape that is not in that text as written, or not there as a shape that is not a mask
    (spelled with escapes, or an escape between it and a mask), keeps the literal's first line."""
    end = getattr(node, "end_lineno", None)
    if not end or end == node.lineno:
        return node.lineno
    where = (node.lineno, node.col_offset, end, node.end_col_offset, rx)
    offset = src.found.get(where)
    if offset is None:
        segment = src.segment(node)
        m = _unmasked_shape(rx, segment, src.field_braces(node, segment)) if segment else None
        offset = src.found[where] = segment.count("\n", 0, m.start()) if m else 0
    return node.lineno + offset


def _scan_python_tree(tree: ast.AST, rel: str, src: str) -> list[KeyFinding]:
    tree = _annotated_as_assigned(tree)
    consts = _module_level_str_constants(tree)
    derived = _derivations(tree, consts)
    assignments = _AssignmentIndex(tree)        # built on the first lookup
    src_lines = _SourceLines(src, tree)         # split on the first multi-line literal with a shape
    out: list[KeyFinding] = []
    # calls whose result is assigned to a key-shaped name: `signing_key = os.getenv("K", "literal")`
    env_defaults_for_keys = {
        node.value for node in ast.walk(tree)
        if isinstance(node, ast.Assign) and isinstance(node.value, ast.Call)
        and any(isinstance(t, ast.Name) and _key_shaped(t.id, "") for t in node.targets)}

    # 1. a literal (or a transformed literal) assigned to a key-shaped name, as a module or class
    #    attribute, a local, or a default argument
    for node in ast.walk(tree):
        if isinstance(node, ast.Assign) and _is_literal_behind(node.value):
            lit = _unwrap_literal_transform(node.value)
            value = lit.value if isinstance(lit, ast.Constant) else ""
            for t in node.targets:
                # `os.environ["SECRET_KEY"] = "..."`
                if isinstance(t, ast.Subscript) and (_dotted(t.value) or "").rsplit(".", 1)[-1] == "environ" \
                        and isinstance(t.slice, ast.Constant) and isinstance(t.slice.value, str) \
                        and _key_named(t.slice.value, value) and _secret_like(value):
                    out.append(KeyFinding(rel, node.lineno, "literal-key",
                                          f"environment variable {_shown(t.slice.value)} is set to a literal in source",
                                          cryptographic_key=_holds_private_key(value)))
                # (a string of punctuation alone, `split_token = "..."`, is a separator, not a secret)
                if isinstance(t, ast.Name) and _key_shaped(t.id, value) and not _address_or_bracket_token(value) \
                        and not _blank_literal(value):
                    how = "a literal" if isinstance(node.value, ast.Constant) else "a literal behind a transform"
                    out.append(KeyFinding(rel, node.lineno, "literal-key", f"{_shown(t.id)} is assigned {how} in source",
                                          cryptographic_key=_holds_private_key(value)))
        elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            args = node.args
            positional = args.posonlyargs + args.args
            for arg, default in zip(positional[len(positional) - len(args.defaults):], args.defaults):
                if _is_literal_behind(default) and _key_shaped(arg.arg, _literal_value(default)) \
                        and not _blank_literal(_literal_value(default)):
                    out.append(KeyFinding(rel, node.lineno, "literal-key",
                                          f"default argument {_shown(arg.arg)} of {_shown(node.name)}() is a literal",
                                          cryptographic_key=_holds_private_key(_literal_value(default))))
            for arg, default in zip(args.kwonlyargs, args.kw_defaults):
                if default is not None and _is_literal_behind(default) and _key_shaped(arg.arg, _literal_value(default)) \
                        and not _blank_literal(_literal_value(default)):
                    out.append(KeyFinding(rel, node.lineno, "literal-key",
                                          f"default argument {_shown(arg.arg)} of {_shown(node.name)}() is a literal",
                                          cryptographic_key=_holds_private_key(_literal_value(default))))
        elif isinstance(node, ast.Call):
            fn = node.func
            ctor = fn.attr if isinstance(fn, ast.Attribute) else getattr(fn, "id", "")
            if ctor in _KEY_CTORS and node.args and _is_literal_behind(node.args[0]):
                out.append(KeyFinding(rel, node.lineno, "literal-key",
                                      f"{_shown(ctor)}(...) is constructed with a literal key", cryptographic_key=True))
            # a literal passed under a key-shaped keyword: `Client(api_key="...")`
            known = _KEY_ARG.get((getattr(getattr(fn, "value", None), "id", ""), ctor))
            for kw in node.keywords:
                if known and kw.arg == known[1]:
                    continue        # reported once, by the MAC/KDF pass below
                if kw.arg and _is_literal_behind(kw.value):
                    value = _literal_value(kw.value)
                    if _key_shaped(kw.arg, value) and _secret_like(value):
                        out.append(KeyFinding(rel, node.lineno, "literal-key",
                                              f"keyword argument {_shown(kw.arg)} of {_shown(ctor or 'a call')}(...) "
                                              "is a literal",
                                              cryptographic_key=_holds_private_key(value)))
            # a literal default for an environment variable with a key-shaped name:
            # `os.environ.get("SECRET_KEY", "dev-secret")`, `os.getenv("API_TOKEN", "...")`
            recv = fn.value if isinstance(fn, ast.Attribute) else None
            recv_name = recv.attr if isinstance(recv, ast.Attribute) else getattr(recv, "id", "")
            # the default is the second argument or the `default=` keyword: `os.getenv("K", default="...")`
            given = node.args[1] if len(node.args) >= 2 else \
                next((kw.value for kw in node.keywords if kw.arg == "default"), None)
            if ((recv_name, ctor) in _ENV_READERS or (recv_name, ctor) in _ENV_WRITERS) and given is not None \
                    and node.args and isinstance(node.args[0], ast.Constant) and isinstance(node.args[0].value, str) \
                    and _is_literal_behind(given):
                var, value = node.args[0].value, _literal_value(given)
                named = _key_named(var, value)
                if (node in env_defaults_for_keys or named) and _secret_like(value):
                    what = "is set to a literal in source" if (recv_name, ctor) in _ENV_WRITERS \
                        else "has a literal default in source" if ctor == "setdefault" else None
                    out.append(KeyFinding(rel, node.lineno, "literal-key",
                                          f"environment variable {_shown(var)} {what}" if what else
                                          f"the default for environment variable {_shown(var)} is a literal in source",
                                          cryptographic_key=_holds_private_key(value)))
        elif isinstance(node, ast.Dict):
            # a literal under a key-shaped dictionary key: `{"api_key": "..."}`
            for key, val in zip(node.keys, node.values):
                if isinstance(key, ast.Constant) and isinstance(key.value, str) and _is_literal_behind(val):
                    value = _literal_value(val)
                    if _key_shaped(key.value, value) and _secret_like(value) and not _env_name_to_field(key.value, value):
                        out.append(KeyFinding(rel, getattr(val, "lineno", node.lineno), "literal-key",
                                              f"dictionary key {_shown_repr(key.value)} holds a literal",
                                              cryptographic_key=_holds_private_key(value)))
        elif isinstance(node, ast.Constant) and isinstance(node.value, str):
            for rx, what in _CREDENTIAL_SHAPES:
                if _unmasked_shape(rx, node.value):             # (a mask is no credential)
                    out.append(KeyFinding(rel, _shape_line(src_lines, node, rx), "literal-key",
                                          f"a string literal has the shape of {what}"))
                    break

    # 1a. the other ways Python binds a literal to a key-shaped name: an attribute or a configuration entry
    #     (`app.secret_key = ...`, `app.config["SECRET_KEY"] = ...`), a tuple of names, `:=`, `setattr`, and a
    #     lambda's default. The value must look like a secret, as for a dictionary value.
    def _bound(target: ast.AST) -> tuple[str, str] | None:
        if isinstance(target, ast.Name):
            return target.id, _shown(target.id)
        if isinstance(target, ast.Attribute):
            return target.attr, _shown(f"{_dotted(target) or '...' + '.' + target.attr}", None)
        if isinstance(target, ast.Subscript) and isinstance(target.slice, ast.Constant) \
                and isinstance(target.slice.value, str) \
                and (_dotted(target.value) or "").rsplit(".", 1)[-1] != "environ":
            return target.slice.value, f"{_shown(_dotted(target.value) or '...', None)}[{_shown_repr(target.slice.value)}]"
        return None

    def _report(line: int, target: ast.AST | None, value_node: ast.AST, name_text: tuple[str, str] | None = None):
        bound = name_text or (_bound(target) if target is not None else None)
        if not bound or not _is_literal_behind(value_node):
            return
        value = _literal_value(value_node)
        text = value.decode("utf-8", "replace") if isinstance(value, bytes) else str(value)
        # an HTTP header name (`Content-Type`) or a dotted setting name (`sasl.oauthbearer.method`) is a label; a mask
        # (`********`) hides a secret rather than holding one; an address is where a token is fetched; a public key
        # or an endpoint named with a key word is not secret material
        if re.fullmatch(r"[A-Z][A-Za-z0-9]*(?:-[A-Z][A-Za-z0-9]*)+|[a-z][a-z0-9_]*(?:\.[a-z][a-z0-9_]*){2,}|(.)\1+",
                        text) or re.match(r"[A-Za-z][A-Za-z0-9+.-]*://", text) \
                or re.search(r"(?:^|_)(?:public|endpoint|uri|plugin)(?:$|_)", _words(bound[0]), re.IGNORECASE):
            return
        # a name whose only key word is `key` holding a plain identifier (`self.collection_key = "projects"`,
        # `JWT_REFRESH_JSON_KEY = "TestRefreshKey"`) names a mapping key or a field, not key material
        words = {w.lower() for w in re.findall(r"(?i)secret|key|signing|hmac|token|password|passphrase|salt|seed",
                                               bound[0])}
        if words <= {"key"} and re.fullmatch(r"[A-Za-z_]+", text):
            return
        if _key_shaped(bound[0], value) and _secret_like(value):
            out.append(KeyFinding(rel, line, "literal-key", f"{bound[1]} is assigned a literal in source",
                                  cryptographic_key=_holds_private_key(value)))

    for node in ast.walk(tree):
        if isinstance(node, ast.Assign):
            for target in node.targets:
                if isinstance(target, (ast.Attribute, ast.Subscript)):
                    _report(node.lineno, target, node.value)
                elif isinstance(target, (ast.Tuple, ast.List)) and isinstance(node.value, (ast.Tuple, ast.List)) \
                        and len(target.elts) == len(node.value.elts):
                    for te, ve in zip(target.elts, node.value.elts):
                        _report(node.lineno, te, ve)
        elif isinstance(node, ast.NamedExpr):
            _report(node.lineno, node.target, node.value)
        elif isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id == "setattr" \
                and len(node.args) == 3 and isinstance(node.args[1], ast.Constant) \
                and isinstance(node.args[1].value, str):
            _report(node.lineno, None, node.args[2],
                    (node.args[1].value, f"setattr(..., {_shown_repr(node.args[1].value)}, ...)"))
        elif isinstance(node, ast.Lambda):
            args = node.args
            positional = args.posonlyargs + args.args
            pairs = list(zip(positional[len(positional) - len(args.defaults):], args.defaults)) \
                + [(a, d) for a, d in zip(args.kwonlyargs, args.kw_defaults) if d is not None]
            for arg, default in pairs:
                _report(node.lineno, None, default, (arg.arg, f"default argument {_shown(arg.arg)} of a lambda"))

    # 1b. a key-shaped name assigned the hash of a literal or constant, with no MAC call in sight
    for node in ast.walk(tree):
        if isinstance(node, ast.Assign) and not _is_literal_behind(node.value):
            hit = _describe(node.value, consts)
            if hit and hit[0] != "literal-key":
                for t in node.targets:
                    if isinstance(t, ast.Name) and _key_shaped(t.id, ""):
                        out.append(KeyFinding(rel, node.lineno, hit[0], f"{_shown(t.id)} is {hit[1]}"))
    # 1c. PEM private-key armour inside Python source, with a key body after it
    m = pem_with_body(src)
    if m:
        out.append(KeyFinding(rel, src.count("\n", 0, m.start()) + 1, "key-file-in-tree",
                              f"{m.group(0)} inside Python source", cryptographic_key=True))

    # 2. a MAC or KDF keyed by something the source already contains (`hmac.new(key=K, msg=m)` has no positional
    # argument at all)
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call) or not (node.args or node.keywords):
            continue
        fn = node.func
        if not isinstance(fn, ast.Attribute):
            continue
        mod = getattr(fn.value, "id", "")
        spec = _KEY_ARG.get((mod, fn.attr))
        if spec is not None:
            pos, kwname = spec
            key_arg = None
            # The keyword form is checked FIRST and is authoritative: an explicit
            # `key=` outranks any positional guess, and for blake2b it is the ONLY
            # place a key can appear.
            for kw in node.keywords:
                if kw.arg == kwname:
                    key_arg = kw.value
                    break
            if key_arg is None and pos is not None and len(node.args) > pos:
                key_arg = node.args[pos]
            if key_arg is None:
                continue          # no key material passed -> nothing to report
            hit = _describe(key_arg, consts)
            if hit is None and isinstance(key_arg, ast.Name) and key_arg.id in derived \
                    and _last_assignment_is_derived(tree, key_arg.id, node.lineno, consts, assignments):
                hit = derived.get(key_arg.id)          # local chain: key = h(...)
            if hit is None:
                hit = _describe_parameter_hash(key_arg)  # inline: hmac.new(h(x), ...)
            if hit:
                kind, how = hit
                # a MAC or signer keyed this way proves integrity but not origin; a cipher keyed this way protects
                # nothing from anyone holding the source
                cipher = fn.attr == "new" and mod in _CIPHER_MODULES
                # a key the source holds, reaching a key argument; the password of a key-derivation call is a
                # password, and a key derived from a parameter is not held by the source
                password = kwname == "password"
                out.append(KeyFinding(
                    rel, node.lineno, kind,
                    f"{mod}.{fn.attr}() keyed by {how} - reproducible by anyone holding the source; "
                    + ("what it encrypts is readable by anyone holding the source" if cipher
                       else "proves integrity, NOT origin"),
                    cryptographic_key=not password and kind != "derived-from-parameter"))
    return out


_JSON_KEY = re.compile(r'"((?:[^"\\\n]|\\.)*)"\s*:\s*')
_JSON_BODY = re.compile(r'(?:[^"\\\n]|\\.)*')


def _quoted(rx, text: str):
    """The matches `rx.finditer(text)` gives for `_JSON_KEY` or `_JSON_STRING`, read in time in proportion to the
    text. Each starts at a `"`, and the string read from it ends where its characters and escapes end, which is the
    only place its closing `"` can be. A `"` inside that string (an escaped one, `\\"`) reads the same characters from
    the next one on and ends at the same place, so when a start finds no match, none inside its string can, and the
    next start tried is where that string ends."""
    pos = 0
    while True:
        q = text.find('"', pos)
        if q < 0:
            return
        m = rx.match(text, q)
        if m:
            pos = m.end()
            yield m
        else:
            pos = _JSON_BODY.match(text, q + 1).end()


def _json_places(text: str) -> dict:
    """Where each `"key": "string"` pair is written: {(key, value): [line, line, ...]} in file order, built in one
    pass. A pair written at lines 7 and 544 is reported at 7 and at 544, never twice at 7."""
    dec = json.JSONDecoder()
    places: dict = {}
    line, last = 1, 0
    for m in _quoted(_JSON_KEY, text):
        if text[m.end():m.end() + 1] != '"':
            continue                   # only a string value can be reported; an object is not decoded here
        try:
            key = json.loads(f'"{m.group(1)}"')
            value = dec.raw_decode(text, m.end())[0]
        except ValueError:
            continue
        line += text.count("\n", last, m.start())
        last = m.start()
        places.setdefault((key, value), []).append(line)
    for lines in places.values():
        lines.reverse()                # popped from the end, so the first place comes out first
    return places


_JSON_STRING = re.compile(r'"((?:[^"\\\n]|\\.)*)"(\s*:)?')


def _json_item_places(text: str) -> dict:
    """Where each string that is not a member name is written: {(None, value): [line, ...]} in file order, built in
    one pass, read as `_json_places` is."""
    places: dict = {}
    line, last = 1, 0
    for m in _quoted(_JSON_STRING, text):
        if m.group(2):
            continue                   # a member name
        try:
            value = json.loads(f'"{m.group(1)}"')
        except ValueError:
            continue
        line += text.count("\n", last, m.start())
        last = m.start()
        places.setdefault((None, value), []).append(line)
    for lines in places.values():
        lines.reverse()
    return places


def _json_line(places: dict, var: str, value: str) -> int:
    """The first not-yet-reported line where `"var": value` is written."""
    lines = places.get((var, value))
    return lines.pop() if lines else 1


# archives this tool does not open, by their first bytes: 7z, rar, zstd, lz4, compress (.Z)
_OTHER_ARCHIVE_PREFIXES = (b"7z\xbc\xaf\x27\x1c", b"Rar!", b"\x28\xb5\x2f\xfd", b"\x04\x22\x4d\x18", b"\x1f\x9d")
# zip compression methods this tool opens: stored (0), deflate (8), bzip2 (12), lzma (14). Any other member, zstd (93)
# included, is left unread and the archive is reported as not fully read, on every Python.
_ZIP_METHODS_OPENED = frozenset({0, 8, 12, 14})
_ARCHIVE_MEMBER_LIMIT = 16 << 20       # bytes read from one member
_ARCHIVE_TOTAL_LIMIT = 64 << 20        # bytes read from one archive


_ARCHIVE_DEPTH = 4                     # archives inside archives, opened this many levels deep


def _container_kind(data: bytes) -> str | None:
    """What kind of archive or compressed stream `data` is, by its first bytes: zip, gzip, bzip2, xz, lzma (the
    older .lzma format), tar. None for anything else."""
    if data[:4] == b"PK\x03\x04":
        return "zip"
    if data[:2] == b"\x1f\x8b":
        return "gzip"
    if data[:3] == b"BZh":
        return "bzip2"
    if data[:6] == b"\xfd7zXZ\x00":
        return "xz"
    if data[:3] == b"\x5d\x00\x00":
        return "lzma"
    if data[257:262] == b"ustar":
        return "tar"
    # a zip with bytes in front of it (a `.pyz` zipapp's `#!` line, a self-extracting archive): its end record
    # is near the end of the file and its first entry somewhere after the prefix, however long the prefix is
    if b"PK\x05\x06" in data[-(1 << 16) - 22:] and b"PK\x03\x04" in data:
        return "zip"
    return None


def _decompress_all(data: bytes, kind: str, limit: int) -> tuple[bytes, bool]:
    """Every member of a gzip, bzip2, xz or lzma file one after another (pigz, pbzip2 and `cat` write several), up to
    `limit` bytes of output. Returns (output, whole): `whole` is False when the limit cut it short."""
    import bz2
    import lzma
    import zlib
    out, rest = [], data
    total = 0
    while rest:
        if kind == "gzip":
            d = zlib.decompressobj(16 + zlib.MAX_WBITS)
        elif kind == "bzip2":
            d = bz2.BZ2Decompressor()
        else:
            d = lzma.LZMADecompressor(format=lzma.FORMAT_ALONE if kind == "lzma" else lzma.FORMAT_XZ)
        chunk = d.decompress(rest, limit - total + 1)
        total += len(chunk)
        out.append(chunk)
        if total > limit:
            return b"".join(out)[:limit], False
        if kind == "gzip":
            if d.unconsumed_tail:
                return b"".join(out), False
            rest = d.unused_data
            if not d.eof:
                break
        else:
            if not d.eof:
                if not d.needs_input:
                    return b"".join(out), False
                break
            rest = d.unused_data
        # members follow one another with nothing between; what follows that is not another member is padding
        if not rest or _container_kind(rest) != kind or kind == "lzma":
            break
    return b"".join(out), True


def _archive_armour(raw: bytes, rel: str) -> tuple[list[KeyFinding], bool, bool, bool]:
    """Private-key armour inside an archive or a compressed file (zip, tar, gzip, bzip2, xz, lzma), recognised by its
    bytes and opened within the limits above, archives inside archives included. Returns (findings, opened, whole,
    read): `whole` is False when a limit, or an archive inside it this tool cannot open (an encrypted zip, a `.7z`),
    left part of it unread; `read` is False when nothing in it was read at all."""
    found: list[KeyFinding] = []
    state = {"budget": _ARCHIVE_TOTAL_LIMIT, "whole": True, "read": False}
    opened = _search_container(raw, rel, "", 0, state, found)
    return found, opened, state["whole"], state["read"]


def _search_container(data: bytes, rel: str, where: str, depth: int, state: dict, found: list) -> bool:
    """Search one archive or compressed stream; True when `data` was one and was opened."""
    import io
    import lzma
    import tarfile
    import zipfile
    import zlib
    kind = _container_kind(data)
    if kind is None:
        return False
    if depth >= _ARCHIVE_DEPTH:
        state["whole"] = False
        return True
    members: list[tuple[str, bytes]] = []
    try:
        if kind == "zip":
            with zipfile.ZipFile(io.BytesIO(data)) as zf:
                for info in zf.infolist():
                    if info.is_dir():
                        continue
                    if info.compress_type not in _ZIP_METHODS_OPENED:
                        # Python 3.14 opens a zstd member (method 93) through the libzstd it bundles; this tool reads
                        # no zstd, as it reads no zstd stream below, so such a member is left unread and named so
                        state["whole"] = False
                        continue
                    if state["budget"] <= 0:
                        state["whole"] = False
                        break
                    take = min(_ARCHIVE_MEMBER_LIMIT, state["budget"])
                    with zf.open(info) as fh:
                        body = fh.read(take + 1)
                    if len(body) > take:
                        body, state["whole"] = body[:take], False
                    state["budget"] -= len(body)
                    members.append((info.filename, body))
        elif kind == "tar":
            with tarfile.open(fileobj=io.BytesIO(data), mode="r:") as tf:
                for info in tf:
                    if not info.isfile():
                        continue
                    if state["budget"] <= 0:
                        state["whole"] = False
                        break
                    take = min(_ARCHIVE_MEMBER_LIMIT, state["budget"])
                    fh = tf.extractfile(info)
                    body = fh.read(take + 1) if fh else b""
                    if len(body) > take:
                        body, state["whole"] = body[:take], False
                    state["budget"] -= len(body)
                    members.append((info.name, body))
        else:
            body, whole = _decompress_all(data, kind, max(state["budget"], 0))
            state["budget"] -= len(body)
            state["whole"] = state["whole"] and whole
            members.append(("", body))
    except (zipfile.BadZipFile, tarfile.TarError, NotImplementedError, RuntimeError, OSError, EOFError, ValueError,
            zlib.error, lzma.LZMAError):
        if not members:
            if depth:
                state["whole"] = False      # an archive inside one, which cannot be opened: listed as not fully read
                return True
            return False
        state["whole"] = False
    for name, body in members:
        # a member is named where it sits: `'id_rsa' inside 'backup.tar' inside this compressed file`
        inside = f"{_shown_repr(name, None)} inside {where or 'this archive'}" if name else (where or "this compressed file")
        if _search_container(body, rel, inside, depth + 1, state, found):
            continue
        if any(body.startswith(h) for h in _OTHER_ARCHIVE_PREFIXES):
            state["whole"] = False          # a `.7z`, `.rar` or zstd stream inside: this tool does not open it
            continue
        state["read"] = True
        text = _reads.decode_text(body)
        if "PRIVATE KEY" in text or has_base64_armour_marker(text):
            m = pem_with_body(text)
            if m:
                found.append(KeyFinding(rel, 1, "key-file-in-tree",
                                        f"{m.group(0)} {'in' if name else 'inside'} {inside}", cryptographic_key=True))
    return True


def _cell_text(value) -> str:
    """The text a notebook keeps in a cell's outputs or a markdown cell: a list of lines is one text, as Jupyter
    writes printed output."""
    if isinstance(value, str):
        return value
    if isinstance(value, list):
        if all(isinstance(v, str) for v in value):
            return "".join(value)
        return "\n".join(_cell_text(v) for v in value)
    if isinstance(value, dict):
        return "\n".join(_cell_text(v) for v in value.values())
    return ""


def _notebook_text_armour(p: Path, rel: str, every_cell: bool = False) -> list[KeyFinding]:
    """Private-key armour a notebook keeps outside its code: printed into a cell's saved output, or written in a
    markdown cell. Reported at the cell's number."""
    try:
        data = load_json(_reads.read_text(p))
    except (OSError, ValueError, RecursionError):
        return []
    if not isinstance(data, dict):
        return []
    cells = data.get("cells")
    if not isinstance(cells, list):
        cells = [c for w in data.get("worksheets") or [] if isinstance(w, dict)
                 for c in (w.get("cells") or []) if isinstance(w.get("cells"), list)]
    out: list[KeyFinding] = []
    for number, cell in enumerate(cells, start=1):
        if not isinstance(cell, dict):
            continue
        code = cell.get("cell_type") == "code"
        source = _cell_text(cell.get("source", cell.get("input", "")))
        first = next((ln.strip() for ln in source.splitlines() if ln.strip()), "")
        m_magic = re.match(r"%%(\w+|!)", first)
        # a code cell handed to another program or displayed (`%%bash`, `%%html`) is not read as Python: its text is
        # searched here instead
        handed_over = bool(m_magic) and m_magic.group(1) in _PROGRAM_CELL_MAGICS | _DISPLAY_CELL_MAGICS | {"!"}
        handed_over = handed_over or every_cell        # another language's notebook: its code is text here
        text = "\n".join(_cell_text(v) for k, v in cell.items()
                         if not (code and k in ("source", "input") and not handed_over))
        if "PRIVATE KEY" in text or has_base64_armour_marker(text):
            m = pem_with_body(text)
            if m:
                where = "text" if (not code or (handed_over and m.group(0) in source)) else "saved output"
                out.append(KeyFinding(rel, number, "key-file-in-tree", f"{m.group(0)} in cell {number}'s {where}",
                                      cryptographic_key=True))
    # the notebook's own metadata travels with it too
    meta = _cell_text(data.get("metadata"))
    if "PRIVATE KEY" in meta or has_base64_armour_marker(meta):
        m = pem_with_body(meta)
        if m:
            out.append(KeyFinding(rel, 0, "key-file-in-tree", f"{m.group(0)} in the notebook's metadata",
                                  cryptographic_key=True))
    return out


_ARCHIVE_NAMES = (".zip", ".jar", ".whl", ".egg", ".pyz", ".tar", ".tgz", ".gz", ".bz2", ".xz", ".lzma", ".lz",
                  ".zst", ".7z", ".rar")


def _holds_nothing_unread(raw: bytes) -> bool:
    """An empty file, a zip with no members (its end record alone, whatever comment it carries), or text under an
    archive's name: what it holds was read whole as text, or there is nothing in it."""
    if not raw:
        return True
    if raw[:4] == b"PK\x05\x06" and len(raw) >= 22 and raw[8:12] == b"\0\0\0\0" \
            and len(raw) == 22 + int.from_bytes(raw[20:22], "little"):
        return True
    # (an archive recognised by its first bytes, a `.lz4` frame or a `.Z` stream, is never text here)
    if b"\0" in raw or raw[:4] == b"PK\x03\x04" or any(raw.startswith(h) for h in _OTHER_ARCHIVE_PREFIXES):
        return False
    try:
        raw.decode("utf-8")
    except UnicodeDecodeError:
        return False
    return True


def _archive_contents(raw: bytes, rel: str, unread: dict | None) -> list[KeyFinding]:
    """Armour inside an archive recognised by its bytes, whatever the file is named. One that cannot be opened, or
    was opened and only partly read, is recorded in `unread`."""
    inner, opened, whole, read = _archive_armour(raw, rel)
    if not opened and unread is not None and not _holds_nothing_unread(raw) and (
            raw[:4] == b"PK\x03\x04" or any(raw.startswith(h) for h in _OTHER_ARCHIVE_PREFIXES)
            # named as an archive and not opened (an `.lzma` written with other settings): listed, not passed over
            or rel.lower().endswith(_ARCHIVE_NAMES)):
        unread.setdefault("archives_not_opened", []).append(rel)
    elif opened and not whole and unread is not None:
        # opened, and a limit (size, depth) or an archive inside it left part of what it holds unread
        unread.setdefault("archives_not_fully_read", []).append(rel)
        if not read:
            # nothing in it was read at all: as good as not opened, where the verdict is concerned
            unread.setdefault("archives_read_nothing", []).append(rel)
    return inner


# A JSON Web Key's type and a private member, in JSON, YAML, a Python or JavaScript literal, or prose
_JWK_KTY_RE = re.compile(r"""["']?\bkty["']?\s*[:=]\s*["']?(RSA|EC|OKP|oct)\b""")
# a key value is base64url of a key's length, quoted or (in YAML) not; a value that goes on as a call or an attribute
# (`to_base64url_uint(numbers.d)`) is code that computes it, not the key
_JWK_SECRET_RE = {"d": re.compile(r"""["']?\bd["']?\s*[:=]\s*["']?([A-Za-z0-9_-]{22,})(?![\w(\[-]|\.\w)"""),
                  "k": re.compile(r"""["']?\bk["']?\s*[:=]\s*["']?([A-Za-z0-9_-]{22,})(?![\w(\[-]|\.\w)""")}


def _looks_like_key_material(value: str) -> bool:
    """Base64url of random bytes mixes upper case, lower case and digits; a name (`JWT_PRIVATE_D_FROM_VAULT`) or a
    phrase (`modular_inverse_of_e_mod_lambda`) does not. A key value of 22 characters lacks one of the three about once
    in forty; one of 43 characters (a 256-bit key) less than once in a thousand."""
    return (any(c.isupper() for c in value) and any(c.islower() for c in value)
            and any(c.isdigit() for c in value))


def _jwk_text_findings(rel: str, text: str) -> list[KeyFinding]:
    """A private or symmetric JSON Web Key written in any text: `kty` naming the key type and, within the same
    object (up to its closing brace), the private member `d` (or `k` for `oct`), with a value that looks like key
    material. One finding per file, at the first such key. Every search is bounded to the window around the key type,
    so text that repeats `kty` takes time in proportion to its length."""
    if "kty" not in text:
        return []
    # where each member's key-like values stand (start and end of the match), found once for the whole text
    values = {member: [(v.start(), v.end()) for v in rx.finditer(text) if _looks_like_key_material(v.group(1))]
              for member, rx in _JWK_SECRET_RE.items()}
    if not values["d"] and not values["k"]:
        return []
    for m in _JWK_KTY_RE.finditer(text):
        start = text.rfind("{", max(0, m.start() - 4001), m.start())
        end = text.find("}", m.end(), m.end() + 4001)
        if start < 0 or end < 0 or "\n\n" in text[start:m.start()]:
            # no object around it (a YAML mapping): the lines near the key type, up to a blank line
            nl = text.rfind("\n", max(0, m.start() - 2001), m.start())
            line_start = nl + 1 if nl >= 0 else max(0, m.start() - 2000)
            start = max(text.rfind("\n\n", max(0, line_start - 2001), m.start()), line_start - 2000, 0)
            stop = text.find("\n\n", m.end(), m.end() + 2001)
            end = min(stop if stop >= 0 else len(text), m.end() + 2000)
        member = "k" if m.group(1) == "oct" else "d"
        spans = values[member]
        k = bisect.bisect_left(spans, (start, -1))
        if k < len(spans) and spans[k][1] <= end:
            what = ("a symmetric JSON Web Key (`oct`, with its secret `k`)" if member == "k"
                    else f"a private JSON Web Key ({m.group(1)}, with its private member `d`)")
            return [KeyFinding(rel, text.count("\n", 0, m.start()) + 1, "key-file-in-tree", what,
                               cryptographic_key=True)]
    return []


def _private_jwk(data, _depth: int = 0) -> tuple[str, str] | None:
    """(what it is, the member that holds the secret) for the first private JSON Web Key in `data`: an RSA, EC or OKP
    key carrying `d` (the private exponent or scalar), or a symmetric `oct` key carrying `k`. A JWK set's `keys` and
    any other nesting are searched."""
    stack = [(data, 0)]
    while stack:
        item, depth = stack.pop()
        if isinstance(item, dict):
            kty = item.get("kty")
            if kty in ("RSA", "EC", "OKP") and isinstance(item.get("d"), str) and item["d"]:
                return f"a private JSON Web Key ({kty}, with its private member `d`)", "d"
            if kty == "oct" and isinstance(item.get("k"), str) and item["k"]:
                return "a symmetric JSON Web Key (`oct`, with its secret `k`)", "k"
            if depth < 32:
                stack += [(v, depth + 1) for v in item.values() if isinstance(v, (dict, list))]
        elif isinstance(item, list) and depth < 32:
            stack += [(v, depth + 1) for v in item if isinstance(v, (dict, list))]
    return None


def _not_readable(unread: dict | None, rel: str, exc: OSError) -> None:
    """Record a file that could not be opened (`PermissionError`, a sharing violation), by the kind of error."""
    if unread is not None:
        unread.setdefault("not_readable", []).append((rel, type(exc).__name__))


def _scan_key_files(p: Path, rel: str, read: list | None = None, unread: dict | None = None) -> list[KeyFinding]:
    """Private-key files by name, PEM private-key armour in text files, and secrets in .env files. A file not read
    is recorded in `unread` (`too_large`)."""
    out: list[KeyFinding] = []
    name = p.name.lower()
    suffix = _reads.suffix_of(p).lower()
    try:
        size = p.stat().st_size
    except OSError as exc:
        _not_readable(unread, rel, exc)
        return out
    named_key = name in _KEY_FILE_NAMES or suffix in _KEY_FILE_SUFFIXES
    is_env = name in (".env", ".envrc") or name.startswith(".env.") or name.endswith(".env")
    if size > _KEY_MAX_BYTES:
        if named_key:          # its name says what it is; nothing needs reading
            out.append(KeyFinding(rel, 1, "key-file-in-tree",
                                  "a file named like key material is in the tree (too large to read)"))
        elif unread is not None:
            unread.setdefault("too_large", []).append(rel)
        return out
    if not (named_key or is_env or suffix in _PEM_TEXT_SUFFIXES or suffix in _CONFIG_SUFFIXES):
        # any other text file (source in another language, documentation, a test fixture): private-key armour that
        # holds a key body
        try:
            text = _reads.read_text(p)
        except OSError as exc:
            _not_readable(unread, rel, exc)
            return out
        # a file with NUL bytes is searched too: armour pasted into it is still armour. An archive is recognised by
        # its bytes, whatever its name (`.war`, `.docx`, `.apk` are zip files): zip and gzip are opened and what
        # they hold is searched, within the size limit; any other archive is named in not_scanned.
        raw = _reads.read_bytes(p)
        inner = _archive_contents(raw, rel, unread)
        if read is not None:
            read.append(rel)
        if inner:
            return out + inner          # found inside: the same armour seen in the stored bytes is not repeated
        if "PRIVATE KEY" in text or has_base64_armour_marker(text):
            m = pem_with_body(text)
            if m:
                out.append(KeyFinding(rel, text.count("\n", 0, m.start()) + 1, "key-file-in-tree",
                                      f"{m.group(0)} in a file committed to the tree", cryptographic_key=True))
        if not out:
            out += _jwk_text_findings(rel, text)
        return out
    try:
        text = _reads.read_text(p)
        raw = _reads.read_bytes(p)
    except OSError as exc:
        _not_readable(unread, rel, exc)
        if named_key:          # its name says what it is, read or not
            out.append(KeyFinding(rel, 1, "key-file-in-tree",
                                  "a file named like key material is in the tree (it could not be opened)"))
        return out
    if read is not None:
        read.append(rel)
    if _container_kind(raw) is not None or any(raw.startswith(h) for h in _OTHER_ARCHIVE_PREFIXES):
        # an archive under a text or key file's name (`backup.txt`, `keys.json`): what it holds is searched
        inner = _archive_contents(raw, rel, unread)
        if inner:
            return out + inner
        if named_key:
            out.append(KeyFinding(rel, 1, "key-file-in-tree",
                                  "a file named like key material is in the tree (no private key was recognised in its contents)"))
        return out
    # armour that holds a key, written out or base64-encoded: a header with no key under it (`<paste your key here>`)
    # is a placeholder, as it is in a README
    m = pem_with_body(text)
    if m:
        out.append(KeyFinding(rel, text.count("\n", 0, m.start()) + 1, "key-file-in-tree",
                              f"{m.group(0)} in a file committed to the tree", cryptographic_key=True))
    elif named_key:
        out.append(KeyFinding(rel, 1, "key-file-in-tree",
                              "a file named like key material is in the tree (no private key was recognised in its contents)"))
    if not m and suffix not in (".json", ".jwk", ".jwks"):
        jwk_found = _jwk_text_findings(rel, text)
        if jwk_found:
            return [f for f in out if not f.detail.startswith("a file named like key material")] + jwk_found
    if suffix in (".json", ".jwk", ".jwks"):
        try:
            data = load_json(text)
        except RecursionError:
            # nested deeper than the parser goes: its values were not read, so the file is listed as not parsed
            data = None
            if unread is not None:
                unread.setdefault("json_too_deep", []).append(rel)
        except ValueError:
            # not JSON as the parser reads it (a comment, a trailing comma, a cut-off file, an integer longer than
            # Python converts): its values were not read, so the file is listed as not parsed. A file holding only
            # white space holds nothing to read.
            data = None
            if unread is not None and text.strip():
                unread.setdefault("json_not_parsed", []).append(rel)
        if isinstance(data, dict) and {"seed", "height", "next_index"} <= set(data):
            out.append(KeyFinding(rel, 1, "key-file-in-tree",
                                  "an ENTROVOUCH signing-key file (seed, height, next_index) is in the tree",
                                  cryptographic_key=True))
            return out
        jwk = _private_jwk(data)
        if jwk:
            out = [f for f in out if not f.detail.startswith("a file named like key material")]
            out.append(KeyFinding(rel, text.count("\n", 0, max(text.find('"' + jwk[1] + '"'), 0)) + 1,
                                  "key-file-in-tree", jwk[0], cryptographic_key=True))
            return out
        stack = [data]
        places = None          # built on the first finding
        item_places = None     # where each string inside an array is written, built on the first such finding
        label_table = _label_table(rel)
        while stack:
            item = stack.pop()
            if isinstance(item, dict):
                for var, value in item.items():
                    if isinstance(value, (dict, list)):
                        stack.append(value)
                    elif isinstance(value, str) and _key_named_or_holds_a_credential(var, value) \
                            and _secret_like(value) and (not label_table or _credential_shaped(value)) \
                            and not _bare_key_word(var, value):
                        if places is None:
                            places = _json_places(text)
                        line = _json_line(places, var, value)
                        out.append(KeyFinding(rel, line, "literal-key",
                                              f"{_shown(var)} is assigned a value in a configuration file in the tree",
                                              cryptographic_key=_holds_private_key(value)))
                    if isinstance(value, list):
                        # `"api_keys": ["..."]`: each string in an array under a key-named member (or a member named
                        # with the plural of one) is judged as if assigned to the singular name
                        one = str(var)[:-1] if str(var)[-1:] in ("s", "S") and not _key_named(var) else str(var)
                        # (a list named only for `keys` or `tokens` holds vocabulary and identifiers as often as
                        # secrets: there an entry is read when it has the published shape of a provider credential, or
                        # is 16 or more characters mixing upper case, lower case and digits, as random key text does)
                        if _key_named(one):
                            kind = _names_a_kind_of_key(one)
                            # (a list named for tokens of a use, `refresh_tokens`, `bearer_tokens`, holds header and
                            # setting names too: there an entry is read when it holds a digit, as token text does)
                            token_use = kind and _names_a_token_use_only(one)
                            for v in value:
                                if isinstance(v, str) and _secret_like(v) and not _bare_key_word(one, v) \
                                        and (not label_table or _credential_shaped(v)) \
                                        and _key_named(one, v) and not _names_an_entry(v, one) \
                                        and ((kind and (not token_use or any(c.isdigit() for c in v)))
                                             or (len(v) >= 16 and _looks_like_key_material(v))
                                             or any(rx.search(v) for rx, _ in _CREDENTIAL_SHAPES)):
                                    if item_places is None:
                                        item_places = _json_item_places(text)
                                    out.append(KeyFinding(
                                        rel, _json_line(item_places, None, v), "literal-key",
                                        f"an entry of {_shown(var)} is a value in a configuration file in the tree",
                                        cryptographic_key=_holds_private_key(v)))
            elif isinstance(item, list):
                stack.extend(v for v in item if isinstance(v, (dict, list)))
        return out
    if is_env or suffix in _CONFIG_SUFFIXES:
        what = "an env file" if is_env else "a configuration file"
        # a bundle of interface text, by its name or by what it holds; a translation folder or a framework's file of
        # it: there a value is read only when it has a credential's or a key's shape. A label stands under a dotted
        # message key in every bundle; under a key that is not dotted, only one capitalised word (`password=Password`)
        # and only in a bundle named `messages`. Any other value there (`SMTP_PASSWORD=Summer 2024!`) and any value
        # under such a key in a bundle of another name are read as in any configuration file
        named_bundle = suffix == ".properties" and _MESSAGE_BUNDLE.fullmatch(rel.rsplit("/", 1)[-1]) is not None
        content_bundle = suffix == ".properties" and not named_bundle and _label_bundle(text)
        messages_bundle = named_bundle and _MESSAGES_BUNDLE.fullmatch(rel.rsplit("/", 1)[-1]) is not None
        table = _label_table(rel)
        for i, line in enumerate(text.splitlines(), 1):
            mm = _ENV_LINE_RE.match(line) if is_env else _CONFIG_LINE_RE.match(line)
            if not mm and not is_env:
                head = (_VALUE_THEN_COMMENT_ESCAPED if suffix in (".yaml", ".yml", ".toml")
                        else _VALUE_THEN_COMMENT).match(line)
                mm = _CONFIG_LINE_RE.match(head.group(1)) if head else None
            if not mm or line.lstrip().startswith(("#", ";", "//")):
                continue
            var, value = mm.group(1), mm.group(2).strip().strip("'\",")
            if "${{" in value or "{{" in value:
                continue    # `key: sessions-${{ github.sha }}`: the value is built when the pipeline runs
            if value.startswith("-----BEGIN"):
                continue    # armour: judged above by whether a key stands under it (a placeholder body is no key)
            if not is_env and _YAML_LIST_MAPPING_RE.match(line) and (
                    not any(c.isdigit() for c in value) or _DOCUMENT_NAME.fullmatch(value)):
                # `- password: X`, a mapping in a YAML list: a menu's entries (`- Signing: signing.md`,
                # `- Token: token-v2.md`) are written the same way, so here the value must hold a digit, as key
                # material does, and must not be the name of a page
                continue
            # `!Ref DBPassword`, `{name: db, key: password}`: a reference or a mapping, not a literal; written in
            # quotes (`"!QAZ2wsx3edc"`), the same text is a string
            quoted = mm.start(2) > 0 and line[mm.start(2) - 1] in "\"'"
            if suffix in (".yaml", ".yml") and not quoted and (
                    _YAML_TAG.match(value) or (value.startswith("{") and value.endswith("}"))):
                continue
            if suffix in (".yaml", ".yml") and quoted and _BRACE_REFERENCE.fullmatch(value) \
                    and not _looks_like_key_material(value[1:-1]):
                continue    # `"{env:DB_PASSWORD}"`, `"{db_password}"`: a reference or a format placeholder
            shaped = _credential_shaped(value)
            dotted = "." in var
            lead = _before_comment(value)
            # a word with digits after it (`Passwort1`) is a label only in a bundle named so: in a file read as a
            # bundle by its content it is a password (`mail.smtp.password=Spring2024` in `application.properties`)
            if not shaped and (((named_bundle or content_bundle) and dotted and _label_text(lead, named_bundle))
                               or (messages_bundle and not dotted and _capitalised_word(lead))):
                continue    # interface text in a bundle of it (`login.password=Password`)
            # an env value that starts with a string in quotes: one string is read whole, and after it a comment
            # starts only past the closing quote (`value` has lost its opening quote, and the quote characters and
            # commas at the start of the string)
            head = _ENV_QUOTED_VALUE.match(mm.group(2)) if is_env else None
            one_string = head is not None and not mm.group(2)[head.end():].strip()
            inner = head and (head.group(1) if head.group(1) is not None else head.group(2))
            comment_from = len(inner.lstrip("'\",")) if head and not one_string else 0
            # a name read only when its value holds no space (`adminPassword`, `db.password`) is read by the value's
            # text before a comment, so a comment after a value without quotes does not make the value a label
            cut = None if quoted or one_string else _COMMENT_AFTER_VALUE.search(value, comment_from)
            if not shaped and _message_text(value if cut is None else value[:cut.start()]):
                continue    # a message with a placeholder; one in a comment (`... # see {0}`) does not make one
            named = _key_named_or_holds_a_credential(var, value) or (
                cut is not None and _key_named(var, value[:cut.start()]))
            # a value whose text before its comment is empty assigns nothing (`password:  # set me`, `PASSWORD=""
            # # required`): the comment is all the line holds after the separator or the empty string. The line's own
            # text is read, not `value`, which has lost its opening quote (`DB_PASSWORD= "#..."` is a string), and a
            # mark with text directly after it is the value (`password = #Zq8v...`, as `.properties`, INI and
            # python-dotenv read it), and so is a mark, white space and one run with a digit (`password = # Zq8v...`),
            # except a `#` in YAML, where it always starts a comment
            empty = (cut is not None and not value[:cut.start()].strip()) or (
                ((_EMPTY_THEN_COMMENT.match(mm.group(2)) is not None and not _key_after_mark(mm.group(2)))
                 or (suffix in (".yaml", ".yml") and mm.group(2)[:1] == "#"))
                and line[mm.start(2) - 1:mm.start(2)].isspace())
            if named and not empty and len(value) >= 8 \
                    and not _PLACEHOLDER_RE.match(value) and not _NON_SECRET_VALUE.match(value) \
                    and (shaped or not table) and not _bare_key_word(var, value) and not _address_or_bracket_token(
                        value, config=True, quoted=quoted or one_string, comment_from=comment_from):
                out.append(KeyFinding(rel, i, "literal-key", f"{_shown(var)} is assigned a value in {what} in the tree"))
    return out


def scan_key_provenance(target: Path, label: str | None = None) -> KeyProvenanceReport:
    """Where the key material in `target` comes from. Each file is read as one version for the whole run."""
    with _reads.one_read_per_file():
        return _scan_key_provenance(target, label)


def _scan_key_provenance(target: Path, label: str | None = None) -> KeyProvenanceReport:
    target = Path(target)
    rep = KeyProvenanceReport(target=label or _subject_name(target))
    findings: list[KeyFinding] = []
    not_parsed: list[dict] = []
    scanned = 0
    read: list[str] = []          # key, .env and configuration files read
    unread: dict = {}             # what was not read: `too_large`
    walk = tree_files(target)
    for rel, p in walk.files:
        try:
            units = python_units(p)
        except ValueError as exc:
            scanned += 1
            if isinstance(exc, PythonNotDecodable):
                not_parsed.append({"file": rel, "line": 0,
                                   "detail": "could not decode this file as Python decodes it, so it was NOT scanned for "
                                             "key material"})
                continue
            if isinstance(exc, NotPythonNotebook):
                # its code is not Python; its text (cells, outputs, metadata) is still searched for key armour
                not_parsed.append({"file": rel, "line": 0,
                                   "detail": f"could not read this notebook ({exc.args[0]}) as code, so its cells "
                                             "were searched for private-key armour only"})
                try:
                    findings += _notebook_text_armour(p, rel, every_cell=True)
                except RecursionError:
                    pass
                continue
            not_parsed.append({"file": rel, "line": 0,
                               "detail": "could not read this notebook (not JSON, or not a notebook layout this tool reads), so it was NOT scanned for key material"})
            continue
        except OSError as exc:
            _not_readable(unread, rel, exc)
            if p.name.lower() in _KEY_FILE_NAMES or _reads.suffix_of(p).lower() in _KEY_FILE_SUFFIXES:
                # its name says what it is, read or not
                findings.append(KeyFinding(rel, 1, "key-file-in-tree",
                                           "a file named like key material is in the tree (it could not be opened)"))
            continue
        if units is not None:
            scanned += 1
            for src, cell in units:
                findings += _scan_python(p, rel, not_parsed, source=src, cell=cell)
                if cell is None:
                    findings += _jwk_text_findings(rel, src)     # a JSON Web Key written as a dict literal
            if _reads.suffix_of(p).lower() == ".ipynb":
                try:
                    findings += _notebook_text_armour(p, rel)
                except RecursionError:
                    # cell text nested deeper than Python's stack: the code cells were read; the rest is listed
                    not_parsed.append({"file": rel, "line": 0,
                                       "detail": "a notebook's output or metadata nested too deeply to read"})
        else:
            findings += _scan_key_files(p, rel, read, unread)
    scanned += len(read)
    for rel, why in sorted(unread.get("not_readable", [])):
        # a file the run could not open (permissions, a lock held by another program): never a clean result
        not_parsed.append({"file": rel, "line": 0,
                           "detail": f"could not be opened ({why}), so it was NOT scanned for key material"})
    for rel, why in walk.unlisted.items():
        # a folder the run could not list (permissions): nothing under it was read, so never a clean result
        not_parsed.append({"file": rel, "line": 0,
                           "detail": f"folder could not be listed ({why}), so nothing under it was scanned for key "
                                     "material"})
    for rel in sorted(set(unread.get("json_too_deep", []))):
        not_parsed.append({"file": rel, "line": 0,
                           "detail": f"JSON nested deeper than {MAX_JSON_DEPTH} levels, so its values were NOT scanned "
                                     "for key material"})
    for rel in sorted(set(unread.get("json_not_parsed", []))):
        not_parsed.append({"file": rel, "line": 0,
                           "detail": "could not be parsed as JSON, so its values were NOT scanned for key material "
                                     "(it was searched for private-key armour only)"})
    rep.tree_listing_digest = tree_listing_digest(walk.files)
    rep.not_scanned = {"skipped_directories": dict(sorted(walk.skipped.items())),
                       "too_large": sorted(unread.get("too_large", [])),
                       "archives_not_opened": sorted(unread.get("archives_not_opened", [])),
                       "archives_not_fully_read": sorted(unread.get("archives_not_fully_read", [])),
                       "symbolic_links": walk.symlinks}
    rep.files_scanned = scanned
    # one tree lists a finding once: two matches that give the same file, line, kind, detail and fields are one
    # finding; listed in file, line, kind and detail order (paths compared as bytes, as on every operating system)
    unique = {json.dumps(f.__dict__, sort_keys=True): f.__dict__ for f in findings}
    rep.findings = [unique[k] for k in sorted(unique, key=lambda k: (
        unique[k]["file"].encode("utf-8", "backslashreplace"), unique[k]["line"], unique[k]["kind"],
        unique[k]["detail"], k))]
    rep.files_not_parsed = not_parsed
    # an archive this tool did not read to the end: opened and cut short by a size or depth limit, not opened, or
    # too large to read at all. What it holds beyond that was not searched, so the result is not clean.
    archives_not_whole = (set(unread.get("archives_not_fully_read", [])) | set(unread.get("archives_not_opened", []))
                          | {r for r in unread.get("too_large", []) if r.lower().endswith(_ARCHIVE_NAMES)})
    if findings or not_parsed:
        rep.verdict = "REVIEW"
    elif scanned == 0 or scanned <= len(set(unread.get("archives_not_opened", []))
                                        | set(unread.get("archives_read_nothing", []))):
        # nothing read, or nothing read but archives this tool could not open (an encrypted zip, a `.7z`)
        rep.verdict = "NOT-ANALYSED"
    elif archives_not_whole:
        rep.verdict = "REVIEW"
    else:
        rep.verdict = "NOTHING-FOUND"
    rep.content_hash = hashlib.sha3_256(canonical_body(dict(rep.__dict__))).hexdigest()
    return rep


_cell = markdown_cell


def _not_read_lines(ns: dict) -> list[str]:
    """What was not read for key material, named so a reader knows what NOTHING-FOUND does not cover."""
    out = []
    skipped = ns.get("skipped_directories") or {}
    if skipped:
        shown = ", ".join(markdown_code(k, in_table=False) for k in list(skipped)[:12])
        more = f", and {len(skipped) - 12} more" if len(skipped) > 12 else ""
        out.append(f"- **Skipped directories (not read):** {shown}{more}")
    if ns.get("too_large"):
        shown = ", ".join(markdown_code(k, in_table=False) for k in ns["too_large"][:12])
        out.append(f"- **Files too large to read ({len(ns['too_large'])}):** {shown}")
    if ns.get("archives_not_opened"):
        shown = ", ".join(markdown_code(k, in_table=False) for k in ns["archives_not_opened"][:12])
        out.append(f"- **Archives not opened ({len(ns['archives_not_opened'])}):** {shown}")
    if ns.get("archives_not_fully_read"):
        shown = ", ".join(markdown_code(k, in_table=False) for k in ns["archives_not_fully_read"][:12])
        out.append(f"- **Archives opened but not read to the end, past a size or depth limit "
                   f"({len(ns['archives_not_fully_read'])}):** {shown}")
    if ns.get("symbolic_links"):
        out.append(f"- **Symbolic links not followed:** {ns['symbolic_links']}")
    return out


def render_markdown(rep: KeyProvenanceReport) -> str:
    lines = [f"# ENTROVOUCH Key Provenance: {rep.verdict}", "",
             f"- **Target:** {markdown_code(rep.target, in_table=False)}",
             f"- **Files scanned:** {rep.files_scanned} (Python in every form the auditor reads, and every other "
             f"text file)",
             f"- **Findings:** {len(rep.findings)}",
             *([f"- **Files NOT parsed:** {len(rep.files_not_parsed)} (not scanned for key material)"]
               if rep.files_not_parsed else []),
             *_not_read_lines(rep.not_scanned or {}),
             "",
             f"> **Scope:** {rep.scope_statement}", ""]
    if rep.findings:
        lines += ["| File | Line | Kind | Detail |", "|---|---|---|---|"]
        for f in rep.findings:
            lines.append(f"| {markdown_code(f['file'])} | {f['line']} | {f['kind']} | {_cell(f['detail'])} |")
        lines += ["", "**REVIEW means review.** Publicly-derivable key material is "
                  "legitimate for a self-attestation and indefensible for an artifact "
                  "handed to a counterparty. Source cannot distinguish the two."]
    elif rep.verdict == "NOT-ANALYSED":
        lines.append("**No Python file was read**, so this report says nothing about where keys come from.")
    elif rep.verdict == "REVIEW" and not rep.files_not_parsed:
        lines.append("**Not clean:** an archive in the tree was not read to the end (listed above), so what it holds "
                     "past that point was not searched for key material.")
    elif not rep.files_not_parsed:
        lines.append("**Nothing came to this tool's attention** in the files it read. That is limited assurance; "
                     "see the scope statement.")
    if rep.files_not_parsed:
        lines += ["", "## Files not parsed (NOT scanned for key material)", "",
                  "| File | Line | Why |", "|---|---|---|"]
        for d in rep.files_not_parsed:
            lines.append(f"| {markdown_code(d['file'])} | {d['line']} | {_cell(d['detail'])} |")
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    import argparse, sys, json
    ap = argparse.ArgumentParser(prog="python -m entrovouch.key_provenance", description="ENTROVOUCH key-provenance detector")
    ap.add_argument("--version", action="version", version=f"entrovouch {__version__}")
    ap.add_argument("target", type=Path)
    ap.add_argument("--json", type=Path, default=None, help="write the JSON report")
    ap.add_argument("--md", type=Path, default=None, help="write the markdown report")
    ap.add_argument("--label", default=None,
                    help="the subject name written into the report instead of the scanned path")
    args = ap.parse_args(argv)
    try:  # a non-ASCII path in a report must not crash a console or a redirected stdout on Windows
        sys.stdout.reconfigure(encoding="utf-8", errors="backslashreplace")
    except Exception:
        pass
    if not args.target.is_dir():
        print(f"error: {args.target} is not a directory", file=sys.stderr)
        return 2
    problem = missing_folder(args.json, args.md, tree=args.target)
    if problem:
        print(problem, file=sys.stderr)
        return 2
    rep = scan_key_provenance(args.target, label=args.label)
    md = render_markdown(rep)
    if args.json:
        write_text(args.json, json.dumps(rep.__dict__, indent=2))
    if args.md:
        write_text(args.md, md)
    print(md)
    if rep.verdict == "NOT-ANALYSED":
        return 2
    return 1 if rep.verdict == "REVIEW" else 0


if __name__ == "__main__":
    raise SystemExit(run(main))

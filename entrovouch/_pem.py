"""Private-key armour that holds a key, one rule for every tool that reports one.

A search string (`text.find(b"-----BEGIN EC PRIVATE KEY")`), an assertion on a line of output or a docstring
names the armour and holds no key. The armour holds one when a key body stands under it, or when the text joins it to
a name the same file binds to a base64 literal (`b"-----BEGIN RSA PRIVATE KEY" + b"-----\\n" + B64PRIV_DER`).

The body is looked for anywhere in the 400 characters after the armour, up to the next `-----END` or the next armour
line (`-----BEGIN CERTIFICATE-----`), whatever stands in front of each line (a comment marker, a quote, a log prefix,
markup, a diff's `-`), with a line break written as an escape (`\\n`, `%0A`) read as a break. A web address
is read as any other text, except that another object written inside one is passed over as any other run.
Under a legacy encrypted key's `DEK-Info:` header, a run after the header of 16 or more base64 characters that mixes
upper case, lower case and digits and is not hex is the body, with no other test, unless it is part of a web address. Elsewhere a run is a candidate
when it is 40 or more characters, or starts as a DER body starts (`MI`, `MH`, `MC`), or as an OpenSSH key does; a
candidate is a body unless it is shown to be something else: a name in code (followed by ` =`, `(`, `.name`, `_` or
`: `, except a run followed by `_` in an unbroken stretch of 64 or more letters, digits, `_` and `-`, a line of
base64url), a run under 40 characters that starts as DER and does not decode as a DER start (`MISC`, `MIGRATIONS`), a hex
digest in mixed case, a name or a path in prose (a run with no `+` and no padding followed by `.`, `,` or a backtick,
or a path from a folder at the root such as `/etc/` or `/home/` in which no key's first line starts right after a
`/`, unless it is 64 or 76 characters long, a whole line of PEM or MIME base64, or 70 under OpenSSH armour, as
`ssh-keygen` wraps), a run of 40 or more that does not mix upper case, lower case and digits, or (16 characters or
more) a public key or a certificate under 64 KB (DER of 64 KB or more, whose own length takes three bytes, reads as
no DER start), an SSH public key or a picture or archive written in base64 (an RSA, EC, DSA,
Diffie-Hellman, ML-DSA or ML-KEM public key reads as one once the run holds its whole algorithm, or the first element
of the parameters it carries, DSA's, Diffie-Hellman's, an explicit curve's, RSASSA-PSS's or RSAES-OAEP's: from 24 to
34 characters by kind). After a public key, a certificate or such a file, unless it is written inside a web address,
only a key's first line is read: a run that is a body by the tests above and starts, at its first character or right
after a `/` or `+` in it where the part after it is 40 or more characters or starts `MI`, `MH` or `MC`, with 16 or
more characters that read as the start of a private key's DER, an encrypted one included, or as an OpenSSH key's
start.
A run that decodes as the start of a private key is a body at any length from 4 characters (`MIIB`, `MIIEow...`). A
PKCS#12 file (a SEQUENCE whose first element is the version number 3, then a ContentInfo of PKCS#7 data or
signedData, its own length and the ContentInfo's written in DER or in BER, left open or in the long form of up to 15
length bytes) reads as a private key, whatever it holds (a private key, a secret key, or certificates only).
"""
import binascii
import bisect
import re

_RUN = re.compile(r"[A-Za-z0-9+/]+")
# a line break written as an escape that runs straight into the next line's base64 (`\nMIIE`, `\012MIIE`, `%0AMIIE`),
# and `+`, `/` and `=` written in a form encoding: read as the break and the characters they stand for (a character
# reference such as `&#10;` ends in `;`, which no base64 run crosses)
_GLUED = re.compile(r"\\r\\n|\\[nr]|\\u000[aAdD]|\\x0[aAdD]|\\0?1[25](?![0-7])|`[nr]|%0[aAdD]|%2[BbFf]|%3[Dd]")
_GLUED_AS = {"%2b": "+", "%2f": "/", "%3d": "="}
# the next `-----END`, or the next armour (`-----BEGIN CERTIFICATE-----`); a mention of `-----BEGIN` alone in prose
# does not start another object
_END_OR_BEGIN = re.compile(r"-----(?:END|BEGIN [A-Z0-9 ]{1,40}-----)")
_JOINED = re.compile(r"\+\s*([A-Za-z_]\w*)")
_BOUND = re.compile(r"(?m)^[ \t]*(\w+)[ \t]*=[ \t]*b?[\"'][A-Za-z0-9+/]{40,}={0,2}[\"']")
# what follows a name in code or prose: an assignment, a call, an attribute, the rest of a snake_case name, a type
# annotation or a mapping key
_AFTER_NAME = re.compile(r"[ \t]+=(?!=)|[ \t]*\(|\.[A-Za-z_]|_|:(?:[ \t]|$)", re.M)
# a stretch of 64 or more base64url characters (letters, digits, `_` and `-`): a whole line or more of a body written
# in base64url, longer than the rest of a snake_case name
_URL_SAFE_LINE = re.compile(r"[A-Za-z0-9_-]{64,}")
# a legacy encrypted key's header (RFC 1421): `DEK-Info: AES-256-CBC,<hex IV>`; the first run after it of 16 or more
# base64 characters that mixes upper case, lower case and digits and is not hex is the ciphertext body
_DEK_INFO = re.compile(r"DEK-Info:[ \t]*[A-Za-z0-9-]+[ \t]*,[ \t]*[0-9A-Fa-f]+(?![A-Za-z0-9+/])")
_ENCRYPTED_BODY = re.compile(r"[A-Za-z0-9+/]{16,}")
# a path from one of the folders at a file system's root (`/etc/ssl/private/...`, `/home/...`, `/Users/...`); random
# base64 starts with one of these in about one line of 100 million (nine of them are 5 characters: 9 / 64**5)
_ROOT_PATH = re.compile(r"/(?:etc|home|usr|var|opt|srv|tmp|root|mnt|run|data|app|Users|private|Library)/")
# a web address, from its scheme to the next space, quote, markup, backslash, `|`, `;` or `,`; its runs are read as
# any other text, except that another object inside it does not end the search and, under `DEK-Info:`, a part of it
# is not ciphertext
_URL = re.compile(r"[A-Za-z][A-Za-z0-9+.-]{0,30}://[^\s<>\"'`\\|;,]*")
_HEX = re.compile(r"[0-9A-Fa-f]+")
# the length of a whole line of a key body: PEM wraps base64 at 64 characters and MIME at 76; `ssh-keygen` wraps an
# OpenSSH private key at 70
_LINE_WIDTHS = (64, 76)
_OPENSSH_LINE_WIDTHS = (64, 70, 76)
# the first bytes of a file of another kind written in base64 (PNG, GIF, JPEG, PDF, ZIP, gzip)
_OTHER_FILE = (b"\x89PNG", b"GIF8", b"\xff\xd8\xff", b"%PDF", b"PK\x03\x04", b"\x1f\x8b")
# an SSH public key in its wire form starts with the length of its type name, then the name
_SSH_TYPE = (b"ssh-", b"ecds", b"sk-s", b"sk-e")


def _bits(run: str):
    """The bytes the first 64 characters of `run` decode to, and how many leading bits of them are known."""
    run = run[:64]
    whole = len(run) // 4 * 4
    text = run if whole == len(run) else run[:whole] + (run[whole:] + "AAA")[:4]
    return binascii.a2b_base64(text), len(run) * 6


def _byte(data: bytes, known: int, i: int):
    """Byte `i` and how many of its top bits are known (0 to 8); the bits not known read as 0."""
    n = max(0, min(8, known - 8 * i))
    return (data[i] if i < len(data) else 0), n


def _may_be(data: bytes, known: int, i: int, want: int) -> bool:
    v, n = _byte(data, known, i)
    return n == 0 or (v >> (8 - n)) == (want >> (8 - n))


def _length(data: bytes, known: int, i: int):
    """The DER length at byte `i`: (content start, content length); content length -1 when too little is known to
    tell; None when it is not a length a key body has (indefinite, not minimal, or 64 KB or more; a PKCS#12 file's
    lengths, which may be any of these, are read by `_ber_content`)."""
    first, n = _byte(data, known, i)
    if n < 8:
        top = first >> (8 - n) if n else 0
        possible = n == 0 or top >> (n - 1) == 0 or top in (0x81 >> (8 - n), 0x82 >> (8 - n))
        return (i + 1, -1) if possible else None
    if first < 0x80:
        return i + 1, first
    if first == 0x81:
        v, m = _byte(data, known, i + 1)
        if m == 0 or (m < 8 and v >> 7):
            return i + 2, -1
        return (i + 2, v) if m == 8 and v >= 0x80 else None
    if first == 0x82:
        hi, m = _byte(data, known, i + 1)
        lo, m2 = _byte(data, known, i + 2)
        if m == 8 and hi == 0:
            return None
        return i + 3, ((hi << 8 | lo) if m2 == 8 else -1)
    return None


def _ber_content(data: bytes, known: int, i: int):
    """Where the content starts after a length at byte `i` that BER allows and `_length` does not take: the length
    left open (`0x80`), or a length in the long form of up to 15 length bytes (`0x81` to `0x8f`, whose low bits give
    the number of length bytes) that is not minimal or takes three bytes or more; None when the byte is not fully
    known, or is a long form of 16 or more length bytes or no BER length. Four length bytes describe 4 GB; with 16 or
    more, the bytes that follow could stand past the 48 bytes a run's first 64 characters hold."""
    first, n = _byte(data, known, i)
    if n < 8 or not 0x80 <= first <= 0x8f:
        return None
    return i + 1 + (first & 0x7f)


def _der_start(run: str) -> str:
    """How a run that starts with `M` reads as DER: "private" (a private key: a SEQUENCE whose first element is the
    version number 0 or 1, an encrypted private key: an algorithm, then an OCTET STRING, or a PKCS#12 file: the
    version number 3, then a ContentInfo of PKCS#7 data or signedData), "other" (a DER structure
    that is not a private key: a public key, a public key whose algorithm carries domain parameters, a certificate, a
    request), "invalid" (not the start of a DER structure), or "unknown" (a valid start, too short to tell)."""
    data, known = _bits(run)
    if _byte(data, known, 0) != (0x30, 8):
        return "invalid"
    outer = _length(data, known, 1)
    if outer is None:
        # a PKCS#12 file's own length may be written as BER writes it: left open, or in more bytes than DER uses, up
        # to 15 (openssl writes a file of 64 KB or more with three); read on only where the version number 3 follows,
        # fully known, and read any other such structure as no DER start
        c = _ber_content(data, known, 1)
        if c is None or known < 8 * (c + 3) or data[c:c + 3] != b"\x02\x01\x03":
            return "invalid"
        kind = _pkcs12(data, known, c + 3)
        return "invalid" if kind == "other" else kind
    c = outer[0]
    tag, n = _byte(data, known, c)
    if n < 8:
        return "unknown" if _may_be(data, known, c, 0x02) or _may_be(data, known, c, 0x30) else "invalid"
    if tag == 0x02:
        size, m = _byte(data, known, c + 1)
        if m < 8:
            return "unknown" if _may_be(data, known, c + 1, 0x01) else "other"
        if size != 0x01:
            return "other"              # a public RSA key's modulus, or domain parameters
        version, m = _byte(data, known, c + 2)
        if m < 8:
            return "unknown" if _may_be(data, known, c + 2, 0x00) or _may_be(data, known, c + 2, 0x01) else "other"
        if version == 3:
            return _pkcs12(data, known, c + 3)
        return "private" if version in (0, 1) else "other"
    if tag != 0x30:
        return "invalid"
    inner = _length(data, known, c + 1)
    if inner is None:
        return "invalid"
    first, n = _byte(data, known, inner[0])
    if n < 8:
        return "unknown"
    if first != 0x06:
        return "other"                  # a certificate or a request: the inner SEQUENCE is not an algorithm
    if inner[1] < 0:
        return "unknown"
    after, n = _byte(data, known, inner[0] + inner[1])
    if n < 8:
        # the algorithm runs past what the run holds: an encrypted key's (PBES2), or a public key's whose parameters
        # are written in the key (DSA, Diffie-Hellman, an EC key with explicit domain parameters, RSASSA-PSS or
        # RSAES-OAEP with its parameters)
        return "other" if _domain_parameters(data, known, inner[0]) else "unknown"
    return "private" if after == 0x04 else "other"    # after the algorithm, 0x03 (a BIT STRING) is a public key


# a PKCS#12 file's content (RFC 7292): its authenticated safe is a ContentInfo whose OID is PKCS#7 data
# (1.2.840.113549.1.7.1) or signedData (1.2.840.113549.1.7.2); the OID's tag, length and bytes up to its last byte
_PKCS7_CONTENT = bytes.fromhex("06092a864886f70d0107")


def _pkcs12(data: bytes, known: int, at: int) -> str:
    """How a SEQUENCE whose first element is the version number 3 reads after it, from byte `at`: "private" when a
    ContentInfo of PKCS#7 data or signedData follows (a PKCS#12 file, which usually holds a private key and its
    certificates), "unknown" when the run ends before that shows, "other" otherwise."""
    if not _may_be(data, known, at, 0x30):
        return "other"
    content = _length(data, known, at + 1)
    # the ContentInfo's length as DER writes it, or as BER writes it (left open, or in more bytes: openssl writes it
    # in three in a file of 64 KB or more)
    oid = content[0] if content is not None else _ber_content(data, known, at + 1)
    if oid is None:
        v, n = _byte(data, known, at + 1)
        # a length byte only partly in the run whose known bits can still be one `_ber_content` takes (`0x80` to
        # `0x8f`): too short to tell
        if 0 < n < 8 and any(b >> (8 - n) == v >> (8 - n) for b in range(0x80, 0x90)):
            return "unknown"
        return "other"
    for i, want in enumerate(_PKCS7_CONTENT):
        if not _may_be(data, known, oid + i, want):
            return "other"
    last = oid + len(_PKCS7_CONTENT)
    if not (_may_be(data, known, last, 0x01) or _may_be(data, known, last, 0x02)):
        return "other"
    return "private" if _byte(data, known, last)[1] == 8 else "unknown"


def _domain_parameters(data: bytes, known: int, at: int) -> bool:
    """The algorithm whose OID starts at byte `at` has parameters that are a SEQUENCE starting with an INTEGER or
    with the context tag `[0]`, `[1]` or `[2]`: the parameters a public key carries (DSA's and Diffie-Hellman's
    prime, an explicit curve's version number, and the first of RSASSA-PSS's and RSAES-OAEP's: the hash `[0]`, or,
    with the hash left at its default, the mask function `[1]` or the salt length or label source `[2]`). An
    encrypted private key's algorithm has parameters that start with another algorithm (PBES2) or a salt (PBES1,
    PKCS#12), never with an INTEGER or a context tag."""
    size, n = _byte(data, known, at + 1)
    if n < 8 or size >= 0x80:
        return False
    tag = _byte(data, known, at + 2 + size)
    if tag != (0x30, 8):
        return False
    params = _length(data, known, at + 3 + size)
    return params is not None and _byte(data, known, params[0]) in ((0x02, 8), (0xa0, 8), (0xa1, 8), (0xa2, 8))


def _other_encoded(run: str) -> bool:
    """`run` is base64 of something that is not a private key: an SSH public key in its wire form, or a file of
    another kind."""
    data, _ = _bits(run[:24])
    if data[:3] == b"\x00\x00\x00" and 0 < data[3] < 40 and data[4:8] in _SSH_TYPE:
        return True
    return data.startswith(_OTHER_FILE)


def _inside(spans: list, at: int) -> bool:
    """`at` lies inside one of `spans`, a sorted list of (start, end) that do not overlap."""
    i = bisect.bisect_right(spans, (at, float("inf"))) - 1
    return i >= 0 and spans[i][0] <= at < spans[i][1]


def _read(after: str, run: re.Match, widths: tuple = _LINE_WIDTHS, url_safe: list = ()):
    """Whether this run of base64 is a key body: True, False (not a body; read on), or None (another object: a
    public key, a certificate or a file; this armour holds no body past it). `widths` are the lengths of a whole
    line of this armour's body; `url_safe` the stretches of base64url of 64 or more characters in `after`."""
    word, end = run.group(0), run.end()
    pad = end
    while pad < len(after) and after[pad] == "=":
        pad += 1
    if word.startswith("b3BlbnNzaC1r") and len(word) >= 16:
        return True
    long = len(word) + (pad - end) >= 40
    if not (long or (word[:1] == "M" and word[1:2] in ("I", "H", "C") and len(word) >= 4)):
        return False
    if pad == end and "+" not in word and "/" not in word and _AFTER_NAME.match(after, end) \
            and not (after[end] == "_" and _inside(url_safe, run.start())):
        return False                    # a name in code: `MIME = ...`, `MIDDLEWARE.append`, `SomeLongName2 = 1`
    if word[0] == "M":
        kind = _der_start(word)
        if kind in ("private", "unknown"):
            return True                 # a DER key, or its start cut off where the text ends (`"MIIEow..."`)
        if kind == "other":
            return None if len(word) >= 16 else False
    if not long or len(word) < 16:
        return False                    # a word that starts as a DER body starts and does not decode as one
    if _other_encoded(word):
        return None
    if _HEX.fullmatch(word):
        return False                    # a hex digest in mixed case (one in a single case fails the next test)
    if pad == end and "+" not in word and len(word) not in widths \
            and (after[end:end + 1] in (".", ",", "`") or (_ROOT_PATH.match(word) and not _starts_key(word))):
        return False                    # a name or a path in prose: `...V2Detection.`, `` `...V2Detection` ``,
        #                                 `/etc/ssl/private/ServerKey2024East1.pem`; a run of one of `widths` is a
        #                                 whole line of the body (64 or 76, and 70 under OpenSSH armour), and a
        #                                 path whose part after a `/` starts a key's first line holds a key glued
        #                                 to it (`/etc/ssl/private/MC4CAQAw...`)
    return _mixes(word)


def _mixes(word: str) -> bool:
    """Base64 of key material mixes upper case, lower case and digits; a word, a long name or a path does not."""
    return any(c.isupper() for c in word) and any(c.islower() for c in word) and any(c.isdigit() for c in word)


def _holds_body(after: str, widths: tuple = _LINE_WIDTHS) -> bool:
    """The text after an armour holds a key body (see the module's docstring); `widths` as for `_read`. A web address
    is read as any other text, except that another object written inside one (a certificate or a picture in a query
    value) does not end the search: the address names it, and a body after the address is still read. After another
    object outside an address, only a run that `_read` takes and that starts a key's first line (`_starts_key`) is
    read, so random base64 after a certificate is not a body, a key written after one is, and a name in code reads as
    it reads anywhere else."""
    after = _GLUED.sub(lambda g: _GLUED_AS.get(g.group(0).lower(), "\n"), after)
    addresses = [u.span() for u in _URL.finditer(after)] if "://" in after else []
    dek = _DEK_INFO.search(after)
    if dek:
        for run in _ENCRYPTED_BODY.finditer(after, dek.end()):
            if _inside(addresses, run.start()):
                continue                # a part of a web address is not ciphertext; the reading below still sees it
            if _mixes(run.group(0)) and not _HEX.fullmatch(run.group(0)):
                return True             # a legacy encrypted key: its body is ciphertext, read by no other test
    # a run followed by `_` inside a stretch of 64 or more base64url characters is not the rest of a snake_case name
    url_safe = [u.span() for u in _URL_SAFE_LINE.finditer(after)] if "_" in after else []
    ended = False
    for run in _RUN.finditer(after):
        if ended:
            if _starts_key(run.group(0)) and _read(after, run, widths, url_safe) is True:
                return True             # a key's first line after the other object, read as it is read anywhere
            continue
        said = _read(after, run, widths, url_safe)
        if said is None:
            if not _inside(addresses, run.start()):
                ended = True            # another object outside a web address: only a key's first line is read on
            continue
        if said:
            return True
    return False


def _first_line(word: str) -> bool:
    """`word` starts as a key's body starts: 16 or more characters that read as a private key's DER, or as its start
    where the algorithm runs past what the run holds (an encrypted key's PBES2 parameters), or an OpenSSH key's
    `b3BlbnNzaC1r`. These are the DER readings `_read` takes as a key."""
    if len(word) < 16:
        return False
    return word.startswith("b3BlbnNzaC1r") or (word[0] == "M" and _der_start(word) in ("private", "unknown"))


def _starts_key(word: str) -> bool:
    """A key's first line starts `word`, or starts right after a `/` or `+` in it (a path `keys/MIIE...`, an address
    `.../v1/MIIE...`, a form value `see+MIIE...`); the part after the `/` or `+` is 40 or more characters or starts
    `MI`, `MH` or `MC`, as a run read alone must be."""
    if _first_line(word):
        return True
    for i, ch in enumerate(word):
        if ch in "+/":
            part = word[i + 1:i + 65]   # `_first_line` reads no more than a line's 64 characters
            if (len(word) - i - 1 >= 40 or part[1:2] in ("I", "H", "C")) and _first_line(part):
                return True
    return False


def armour_with_key(text: str, armour: re.Pattern):
    """The first match of `armour` in `text` that holds a key, or None: a key body stands under it (see
    `_holds_body`), or the text joins it to a name the same file binds to a base64 literal."""
    bound = None
    for m in armour.finditer(text):
        after = text[m.end():m.end() + 400]
        # the key is what stands before this armour's own END line: a certificate or a digest after a placeholder
        # (`<paste your key here>` then `-----END PRIVATE KEY-----`, then other text) is not this key's body, and
        # other armour (`-----BEGIN CERTIFICATE-----`) starts another object
        cut = _END_OR_BEGIN.search(after)
        if cut:
            after = after[:cut.start()]
        if _holds_body(after, _OPENSSH_LINE_WIDTHS if "OPENSSH" in m.group(0) else _LINE_WIDTHS):
            return m
        names = _JOINED.findall(after)
        if names:
            if bound is None:           # the names the file binds to base64, read once for every armour
                bound = {b.group(1) for b in _BOUND.finditer(text)}
            if any(name in bound for name in names):
                return m
    return None

# What each tool reads and reports

The detail behind the README's `## Use` section. The reading rules of `no_egress_auditor` are in
[WHAT_IS_READ.md](WHAT_IS_READ.md), and the adapters are in [ADAPTERS.md](ADAPTERS.md).

## Output

Each scanner takes a directory, prints a markdown report, writes JSON with `--json` and markdown with `--md`, and
takes `--label`. Output files are written with LF line endings on every system.

`no_egress_auditor`, `cbom` and `sbom` take `--key PATH` and sign their report with that key, which `verify` then
checks; without `--key` the report is unsigned. Making a key: [SIGNING.md](SIGNING.md). `key_provenance` takes no
key: its report carries a content hash and is not signed. `no_egress_auditor --hash-based` is accepted and changes
nothing, since the hash-based signer is the only one. `cyclonedx` and `sbom` take `--serial urn:uuid:<UUID>` and
write that value as the CycloneDX `serialNumber`; without it the document carries none, and the tool does not make
one up.

These are errors before anything is signed:

- an output whose folder does not exist, or an output that is a folder;
- an output that is the signing key's own file, or another output of the same run;
- an output that is a file of the scanned tree, or a hard link to one, and is not a file this tool wrote;
- a CycloneDX `--serial` that is not `urn:uuid:` and a UUID.

A file name that is not valid UTF-8 is written escaped. Text taken from the audited tree (names, paths, lines) is
escaped in the markdown, and an address in it is set as code, so a file in the tree cannot put a link, an image or a
tag into a report. A control character or a line break in a name (a line feed, an escape sequence, U+0085, U+2028,
U+2029) is written out (`\x0a`, `\u2028`), so a name cannot start a line of its own in the report or on the console.

A report lists a finding once. In `no_egress_auditor` and `key_provenance`, two matches that give the same file, line,
kind and detail (and, for `key_provenance`, the same `cryptographic_key`) are one finding: several `key` fields on one
line of a minified JSON file, or several addresses in one notebook cell's saved output, are listed once. Matches that
differ in any of those are listed separately. A `cbom` component is one primitive with one status on one line.

## `key_provenance`

It reads:

- Python, key files, `.env` and `.envrc` files, and configuration files (`.json`, `.jwk`, `.jwks`, `.yaml`, `.yml`,
  `.toml`, `.ini`, `.cfg`, `.properties`; a `.conf`, `.jsonc` or `.json5` file is searched for armour only, as any
  other text file is);
- private-key armour in any text file up to 16 MiB, written out or base64-encoded (including a base64 service-account
  JSON file, wherever the armour starts in the encoded data), on one line, wrapped over lines (a YAML scalar
  continued, strings joined across lines) or encoded twice;
- notebook cells, output and metadata;
- private-key armour inside zip files (with bytes in front allowed, as in a zipapp), tar, gzip, bzip2, xz and lzma
  files, recognised by their bytes, and archives inside archives to four levels; an archive nested deeper is listed
  as not fully read, and the result is not clean. An archive not opened, opened and read only in part, or over
  16 MiB under an archive's name makes the verdict `REVIEW`, or `NOT-ANALYSED`, exit 2, when the tree holds nothing
  else and nothing in it could be read (an archive over 16 MiB, one it cannot open, or one holding only such archives
  or archives nested past the fourth level); a file over 16 MiB under another name (`.war`, `.apk`)
  is listed as too large and does not. Inside an archive only armour is searched: a secret assigned in an archived
  `.env`, configuration or Python file is not read, and an archive read to the end is not listed in `not_scanned` for
  it.

It reads the files of the tree as they stand and not git history: `.git/` is a skipped directory, so a key committed
and removed in a later commit, or committed only on another branch, is not reported. The tree left is reported as any
tree is: a tree holding only a README is `NOTHING-FOUND`, exit 0; a JSON file the parser refuses makes it `REVIEW`,
exit 1, with no finding, and so does an archive it cannot open or read to the end beside a file it reads; and it is
`NOT-ANALYSED`, exit 2, when nothing is left that it reads (only `.git/` and other skipped directories, files over
16 MiB, or archives it cannot open or that hold only archives nested past the fourth level, as above).

A key name is read in any spelling. A name in snake_case or in one case (`api_key`, `API_KEY`) is read as it is
written. In Python a name that is only `key` or `token`, in any case (`KEY`, `token`), is not a key name, since such
names hold identifiers and vocabulary as often as secrets: `KEY = "..."`, `KEY = base64.b64decode("...")` and
`def connect(host, token="...")` are not reported unless the value has a provider credential's published shape
(`TOKEN = "ghp_..."` is); a module-level `KEY` handed to a MAC or cipher (`hmac.new(KEY, ...)`) is reported. In a
configuration or `.env` file a value under such a name is read when it holds a digit. `PASSWD`, `pwd`, `credentials`
and `bearer` are not key names in any file. A name with a capital inside it, a `-` or a `.` (`apiKey`, `ApiKey`,
`api-key`, `api.key`, `spring.datasource.password`) is read when a key word is its last word and its value (in a
configuration or `.env` file, its text before a comment) holds no space, in Python, JSON, YAML, TOML, INI and
`.properties` files alike; a name whose key word stands before another word (`keySerializer`, `tokenTable`,
`apiKeyValue`) is not read. In a `.env` file a camelCase name is read, and a name with a hyphen or a dot is not. A name for where keys are kept or what one is called there (`keyStore`, `key-alias`), a set of characters
(`_chars`), a keyboard key (`KeyPress`, `key_code`), a public key (`PUBLIC_KEY`, `"public_key"`) and a password hint
(`password_hint`) are not key material in any spelling, unless the value has a provider credential's published shape
(see below). A key chord (`ctrl+k`, `Ctrl+Shift+K1`: modifiers and one key) is not a secret; `Super+Secret2024` is. A
mapping inside a YAML list (`- password: X`) is reported when its value holds a digit and is not the name of a page,
since menus are written the same way (`- Token: token-v2.md`). A string in a JSON array is reported when the array's
member is named for a key (`"api_keys": ["..."]`); an array in YAML or in Python is not read this way. In such an
array an entry of words joined by `-`, `_`, `.` or `:` is a name (`new-password` in `password_fields`), except in a
list named for passwords or passphrases (its name ends in the word: `passwords`, `admin_passphrases`), where it is the
secret; a bracketed vocabulary entry (`[unused42]`), a key ID (`0x` and 8 or 16 hex digits) and a forty-digit
fingerprint are names too. In a list named only for a use of tokens (`refresh_tokens`, `bearer_tokens`, `bot_tokens`),
an entry is reported only when it holds a digit. In YAML a value written with a tag in front (`!Ref DBPassword`) or as
a flow mapping is a reference, and a tag with only a comment after it (`!Passw0rd2024 # prod`) is the literal itself.
In quotes the same text is a string and is read, except one pair of braces around a name or a `scheme:path` reference
that does not mix upper case, lower case and digits (`"{env:DB_PASSWORD}"`, `"{db_password}"`), which is a reference.
Findings are listed by file, then line, kind and detail.

In a configuration or `.env` file, a value with a provider credential's published shape (`AKIA...`, `sk_live_...`,
`xoxb-...`) is reported under any name that holds a key word, a hint, an ID, a store, a file or a path name included
(`aws_access_key_id`, `stripe_key_hint`, `api_key_file`), with one known miss: in a configuration or `.env` file
(YAML, `.env`, INI, JSON and TOML alike), an `sk_live_` value of lower-case letters and digits only is reported under a
password name and not under `stripe_key`, `STRIPE_KEY` or `stripe_key_hint` (the same value in Python is reported, and
so is a mixed-case one in any of these files). A shape is read as masked as in a Python literal, when the
run of characters without a space that holds it has eight or more `x`, `X` or `*` in a row (`AKIAXXXXXXXX...`),
and a value is read as masked when its text before a comment (`#` or `;` after white space) holds such a run
(`********`, `Bearer ********`) and no shape in that text is read as real. The comment is read for neither: a mask in
it does not hide the value (`password: Zq8vRt2LmN4pXw7K  # ********`, `# format: AKIAXXXXXXXX...`), and a shape
in it does not make a masked value real (`aws_access_key_id: AKIAXXXXXXXX...  # e.g. AKIAIOSFODNN7...` is not
reported). A value in quotes holds no comment: a `#` or `;` inside the quotes is text of the value (`password: "see
vault #********"` is masked). In a double-quoted string in a `.env`, YAML or TOML file a quote escaped with a
backslash is text of the string (`PASSWORD="see \"vault\" #********"` is masked); in a single-quoted string there, and
in a quoted value in an INI, `.cfg` or `.properties` file, a backslash is text, so a quote after it ends the string.
In a YAML, TOML, INI, `.cfg` or `.properties` file a value that holds a quote character inside it (`password:
"Zq8vRt2L\"mN4pXw7K"`, `password: Zq8v"Rt2LmN4pXw7K`) is not read, and neither is a TOML multi-line string
(`password = """Zq8vRt2LmN4pXw7K"""`). Outside a `.env` file, a value in quotes with a comment after it (`password =
"Zq8vRt2LmN4pXw7K"  # rotated`) is read as it is without the comment. A masked value is not reported, except one
without a space in a JSON file under a key name (`"password": "********"`, among the known false findings in the
README). A value of fewer than eight characters is not reported, and the comment of a value without quotes counts
toward the eight: such a value is read to the end of its line, its comment included, unless a quote follows in the
line. So `password: root  # local` is reported, and `password: root`, `password: root  # don't share` and `password:
"root"  # local` are not. In a `.env` file the value is the rest of the line, a quoted value's comment included, so
`PASSWORD="root"  # local` is reported there. A value whose text before its comment is empty assigns nothing and is
not reported (`password:  # set me`, `PASSWORD=""  # required`); a `#` or `;` with text directly after it at the start
of a value without quotes is read as the value, as Java reads a `.properties` file, Python's `configparser` an INI file
by default and python-dotenv a `.env` file, so `password = #Zq8vRt2LmN4pXw7K` is reported; in YAML such a `#` starts a
comment (`password: #Zq8vRt2LmN4pXw7K` is not reported). A mark, white space and then one run of eight or more
characters holding a digit and no `://` is the value too (`password = # Zq8vRt2LmN4pXw7K` is reported outside YAML);
any other text after a mark and white space is read as a comment, so `password = # required`, `password = # p@ssword`
and `password = # s3://bucket/key1` are not reported, though Java and `configparser` assign each of them.

A `.properties` file is read as a bundle of interface text when its name says so (`messages`, `LocalStrings`,
`Bundle`, `ValidationMessages`, the Struts names `ApplicationResources` and `MessageResources`, Liferay's `Language`
or Eclipse's `plugin`, in any case, then at most a locale: a language code, then a script and a region, as in
`messages_de.properties`, `Bundle_zh_Hant_TW.properties`, `Language_pt_BR.properties`), or when it holds four or more
entries and at least three in five of them are dotted message keys holding interface text with no digits after it. A
suffix that names an environment or a copy (`messages_dev`, `messages_qa`, `messages_old`, `messages_prod`) is not a
locale, and such a file is read as configuration. Interface text is a capitalised word (`Password`, `Contraseña`), a
word in a script without case, or words that start as a sentence starts (`Forgot your password?`), with none of `% { }
$ | < > \ =` in it, and a field label's colon or `*` after one such word is part of it (`Password:`, `Password*`,
`パスワード：`); under a dotted message key in a bundle named so, a capitalised word or a word in a script without
case with digits 0 to 9 after it (`login.password=Passwort1`, `db.password=密码密码2024` in `messages_de.properties`)
is interface text too, though not with a colon or `*` after the digits (`prompt.password=Summer2024*` in
`ApplicationResources.properties` is reported). In a file read as a bundle by its content such a word is a password
(`mail.smtp.password=Spring2024` in an `application.properties` of interface text is reported), and it does not
count toward the three in five, so a file of dotted passwords (`db.password=Summer2024`) is read as configuration. Interface text is read on a value's text before a comment (`#`
or `;` after white space), so `db.password=Summer2024  # prod` is a password too. Under a dotted message key,
interface text is a label in every bundle, so `prompt.password=Password` and `prompt.password=Password:` in
`ApplicationResources.properties` are not reported. Under a key that is not dotted, a value is a label only when it is one capitalised word, an upper-case
letter followed only by lower-case letters, and only in a bundle named `messages` (`password=Password` there). Every
other value is read as in any `.properties` file, so `SMTP_PASSWORD=Summer 2024!`, `secret=密码密码密码密码`, `password=Wonderland密码` and `password=Forgot
your password?` in `messages.properties`, `password=Password` in `ApplicationResources.properties`, and
`SMTP_PASSWORD=Welcome1` in every bundle are reported.

In a translation folder (`locale/`, `locales/`, `i18n/`, `l10n/`, `lang/`, `translations/`) and in a framework's file
of interface text (`strings.json`, `messages.json`), a value is read only when it has the shape of a credential or of
key material: a provider credential's published shape, a private key, or 32 or more characters without a space mixing
upper case, lower case and digits; a password or a shorter key there is not reported.

In a configuration or `.env` file, a value whose text before a comment holds a format placeholder (`%s`, `%1$d`,
`{0}`) and a space or a letter of a script other than Latin (`Unbekanntes Element: %s`, `{0} files`) is a message, not
a key; a placeholder in the comment does not make the value a message (`password: Zq8vRt2LmN4pXw7K  # see {0}` is
reported).

Armour with no key under it, such as a placeholder like `<paste your key here>`, is not reported as a key in any file.
The body is looked for in the 400 characters after the armour, up to the next `-----END` or the next armour line
(`-----BEGIN CERTIFICATE-----`), whatever stands in front of each line (a comment marker, a quote, a diff's `-` or
`<`, a log prefix, markup, a line number) and however its line breaks are written (`\n`, `\u000a`, `%0A`, `<br>`,
`&#10;`, the join of strings in any language). A web address (`https://...`, `file://...`: a scheme and `://`, up to
the next space, quote, markup, backslash, `|`, `;` or `,`) is read as any other text, so a body after an address in
the next line or field is read, and so is a key glued to an address on one line, whatever the key's kind
(`...?key=MIIEvQ...`, `...#b3BlbnNzaC1r...`, `...?text=see+MEcCAQAw...`). Text with no scheme (`www.example.com/...`,
`//example.com/...`, a `data:` URI) is not a web address. Under a legacy encrypted key's headers (`Proc-Type:
4,ENCRYPTED`, `DEK-Info: AES-256-CBC,...`, the RFC 1421 headers that the encoding of RFC 7468, section 2, does not
permit), a run after the `DEK-Info:` line of 16 or more base64 characters that
mixes upper case, lower case and digits and is not hex is the key body, whatever it decodes to; a word, a path or a
placeholder that does not mix them, a part of a web address, and another header's IV, is not, and a `DEK-Info:` field
that is not a hex IV starts no such reading. Elsewhere a run of base64 is a key body when it is 40 or more characters
long or starts as a DER or OpenSSH key starts, unless it is shown to be something else: a name in code (`MIME = ...`,
`MIDDLEWARE.append`, a long identifier followed by `=`), a short upper-case word or heading that starts as DER starts
and does not decode as DER (`MISC`, `MIGRATIONS`), a hex digest, a long name followed by `.`, `,` or a backtick, a
path from a folder at the root (`/etc/ssl/private/ServerKey2024East1Primary`, `/home/...`) in which no key's first
line starts right after a `/`, a run of 40 or more characters that does not mix upper case, lower case and digits, or
a public key or a certificate under 64 KB, an SSH public key or a PNG, GIF, JPEG, PDF, ZIP or gzip file written in
base64, a public key whose algorithm carries its parameters (DSA, Diffie-Hellman, an EC key with explicit parameters,
RSASSA-PSS, RSAES-OAEP) included. Inside a web address such an object is passed over and the text after it is read as
any other text; anywhere else only a key's first line is read after it: a run that is a body by the tests above and
that starts, at its first character, or right after a `/` or `+` in it where the part after that character is 40 or
more characters or starts `MI`, `MH` or `MC`, with 16 or more characters that read as the start of a private key's
DER, an encrypted key's or a PKCS#12 file's included, or as an OpenSSH key's start. So a key written in DER under 64
KB, or a PKCS#12 file, after a certificate or a public key is found, on its own line, glued into an address
(`...?key=MIIEvQ...`), in a path (`keys/MIIEvQ...`, `/etc/ssl/private/MIIEvQ...`,
`https://vault.example.com/v1/MIIEvQ...`, `?path=keys%2FMIIEvQ...`) or after `+` (`see+MIIEvQ...`), and random base64,
a name in code (`MIIEvQIBADANBgkqhk = load()`), a cut-off key in another DER form (`MFMCAQEw...`) or a key in
base64url whose first part after the `/`, up to its first `-` or `_`, is shorter than 40 characters and starts
otherwise (`keys/MF8CAQEE...`) after one is not. A run of 64 or 76 characters, a whole line of PEM (RFC 7468, section
2: every line but the last holds exactly 64) or MIME base64, and
under OpenSSH armour a run of 70, a whole line as `ssh-keygen` wraps it, is read as a body line even when `.`, `,` or
a backtick follows it or it starts with a root folder. A key written in base64url (`-` and `_` in place of `+` and
`/`) is read the same way: a run followed by `_` inside a stretch of 64 or more letters, digits, `_` and `-` is part
of a body line, not the rest of a snake_case name. A run starting `MI`, `MH` or `MC` that can be the start of a
private key is a body at any length from four characters (`MIIB`, `MIIEow...`). A PKCS#12 file (`.p12`, `.pfx`)
written in base64 is read as a key, whatever it holds (a private key, encrypted or not, a secret key, or certificates
only): it opens with the version number 3 and a ContentInfo of PKCS#7 data or signedData (RFC 7292, sections 4 and 4.1), and
its own length and the
ContentInfo's are read as DER writes them or as BER does (left open, or in the long form of up to 15 length bytes, as
openssl writes both, in three bytes, in a file of 64 KB or more). Other base64 within reach of a line that names the
armour and that mixes upper case, lower case and digits, such as a random test fixture or a base64 digest, is read as
a key body. `cbom` reads armour by the same rule.

A file named like key material (`.pem`, `.key`, `id_rsa` and the others) in which no private key was recognised is
reported with those words: a certificate, a certificate request or DH parameters stored under such a name is one, and
so is a key in a form the tool does not read. What the tool did not read, or read only in part, is listed.

A Python string literal holding a provider credential's published shape (`AKIA...`, `ghp_...`) is reported. A shape
is read as masked, and is not reported, when the run of characters without a space that holds it in the literal's
value has eight or more `x`, `X` or `*` in a row (`AKIAXXXXXXXX...`, `ghp_xxxxxxxx...`, `sk_live_...********`,
`********AKIA...`); a mask in another run of the literal (a masked example on another line, a rule of asterisks,
`password=********` before a token) does not hide a shape. In the value, a backslash at the end of a line inside a
string, and literals joined across lines with no white space at the join, make the text on both lines one run, so
`("id=AKIA...,"` with `"pw=********")` on the next line is one masked run and is not reported. A credential shape
inside a string that spans lines, a docstring included, is reported on the first line of its source text where a
shape of its kind is written as it stands and is not a mask there: in that text each line is its own run, and
inside an f-string a field's brace ends a run as white space does (a doubled brace, a brace of a plain string joined
to the f-string and a brace inside a string in a field are text), so a shape joined to a mask on the next line can
take the line of a finding that another shape in the string makes. When no shape of its kind is written so, as for a
shape spelled with escapes (`\x41KIA...`) or one an escape joins to a mask in the source text
(`xxxxxxxx\tAKIA...`), the finding is on the first line of the string, or of its part inside an f-string; in an
f-string, text with no field between it, a plain string joined to the f-string included, is one part. On
Python 3.11, which gives every part of an f-string the f-string's own position, a shape inside an f-string can be
reported on another line of that f-string ([REPRODUCING.md](REPRODUCING.md), "One tree, one report"). A field
written with `=` (`{key=}`) puts its own text (`key=`) in the value, joined to the text before it, so a shape written
directly before such a field (`f"AKIA...{key=}"`) is read with that text after it, and an `AKIA...` id there is not
read as one. A value read by the name it is given as a keyword argument or a parameter's default
(`connect(password="...")` with the keyword on its own line, `def __init__(self, password="...")` over several
lines) is reported on the line where its call or its `def` starts, not on the line the value is written on.

Each finding carries `cryptographic_key`: `true` where the source itself holds a cryptographic key (a private key
recognised in a file, in armour or in a JSON Web Key, and every literal holding private-key armour with a key under it,
the second and later keys of a file as much as the first; a literal a key class is built with; a key the source holds
reaching the key of a MAC, signer or cipher), `false` otherwise (a key-shaped value that may be a password or a token,
a key-named file in which no private key was recognised, a key-derivation password, a key derived from a function
parameter). VEX and CSAF read it to choose `CWE-321` or `CWE-798`.

Any finding makes its verdict `REVIEW`, never a pass: whether key material anyone can derive is a defect depends on who receives the
artifact, and source code cannot tell you that. Its report carries a content hash and is not signed. A key handed to
a MAC as bytes (`KEY.encode()`, `bytes(KEY, "utf-8")`), by position or as `key=`, is traced back to its literal. It
does not detect a password written inside a connection URL (`postgresql://user:secret@host`) or passed in a tuple
(`requests.get(u, auth=("admin", "..."))`).

A report prints the names of what it reports, never a value. A name that itself holds text shaped like a secret (a
provider's credential shape, joined to the rest of the name by `_` or not, a long run of mixed letters and digits, a
long hex run, a UUID), and a name longer than 64 characters, is not printed either: the finding says "a name not
shown here (long, or shaped like a secret)". File paths are printed as they are.

These are read as described, and not as a reader might expect:

- Base64 that mixes upper case, lower case and digits within reach of a line naming private-key armour is read as that
  armour's key body: a random test fixture, a base64 digest, a CMS signed or enveloped message (`.p7s`, `.p7m`, as
  `openssl cms` and `openssl smime` write one: it opens with its content type, not with a version), a value in the
  same minified line, and a web address or a path on the lines after the armour in which 40 or more letters, digits,
  `+` and `/` stand together and mix upper case, lower case and digits, unless they hold no `+` and `.`, `,` or a
  backtick follows them. An address's path is read as one such run from the last part of its host name to the next
  other character, so an ordinary address is read as a key body when that run reaches 40 characters
  (`https://github.com/GettingStarted/blob/2/Certificates/PKCS8/rsa/`,
  `https://example.com/keys/AbCdEf...0123456789abcdEF/info`), and so is a public key or a certificate written in an
  address's path (`https://example.com/MIIB...`); `https://example.com/Keys/v2/Rotate` and the same GitHub address
  ending in `README.md` are not. So is a placeholder, or a part of a web address, that starts as a key starts
  (`MIIEvQ...`, `?id=MIIB`), including a message in an address whose DER starts as a key's does (an SNMP or LDAP
  message). Under a `DEK-Info:` header, a word, name, path or placeholder of 16 or more characters that mixes upper
  case, lower case and digits (`Aes256CbcWithPkcs7Padding`, `/opt/keys/Server2024Key`, `PasteYourKey2048BodyHere`) is
  read as the key body.
- A long name that mixes upper case, lower case and digits and is followed by a space, and a path that does not start
  at a root folder and whose last part has no extension, written within reach of a line naming the armour, are read as
  a key body when 40 or more of their letters, digits and `/` stand together
  (`ServerKeyForProductionCluster2024East1BlueGreen here`, `ssl/private/ServerKeyForProductionCluster2024East1`,
  `C:\keys\ServerKeyForProductionCluster2024East1BlueGreen`); such a path ending in a file name with an extension
  (`ssl/private/ServerKeyForProductionCluster2024East1.pem`) is not, and neither is a shorter one that does not start
  `MI`, `MH` or `MC` (`ssl/private/ServerKey2024East1`, `C:\keys\ServerKey2024East1`).
- A run with no `+` followed by `.`, `,` or a backtick is read as a name unless it is 64 or 76 characters long, or 70
  under OpenSSH armour. So a body line of another width (60, 72, 80, or 70 under other armour) written alone before
  such punctuation is not read as a body, and a name or a path from a root folder of one of those widths written there
  is read as a body line.
- Outside a `DEK-Info:` header, a run shorter than 40 characters, its `=` padding counted, that does not start `MI`,
  `MH`, `MC` or an OpenSSH key's `b3BlbnNzaC1r` (the start of the base64 of `openssh-key-v1`, the magic that opens
  the format in OpenSSH's `PROTOCOL.key`) is not read as a body, so a key's last line of that length written
  alone, inside an address or not, is not read, and a short key written in base64url (Ed448, X448, an EC key on P-224
  or P-192) is not read when no run between its `-` and `_` characters is 40 or more characters long, a run inside its
  body that starts `MI`, `MH` or `MC` and does not decode as a key's start included: of 2,400 such keys, one line or
  wrapped at 64, about a fifth are not read (a mean of 533 in 55 draws, measured by the maintainers on keys OpenSSL
made; the script is not in this repository, and an outside reader's 240 keys, each written
both ways, gave 91 of 480 not read, 19%).
- A run of 16 or more characters whose first bytes read as a public key, a certificate or a file of another kind is
  not a body, and outside a web address only a key's first line is read after it, so random base64 under private-key
  armour that starts that way, or follows such a run, with no `DEK-Info:` header, is not read as a key, and neither is
  a key's body written after such a run without its first line. A certificate and an Ed25519, X25519 or Ed448 public
  key read that way from 16 characters; an RSA, EC, DSA, Diffie-Hellman, ML-DSA or ML-KEM public key only once the run
  holds its whole algorithm, or the first element of the parameters it carries (DSA's, Diffie-Hellman's, an explicit
  curve's, RSASSA-PSS's or RSAES-OAEP's), which is from 24 to 34 characters by kind (an RSA key 27, 26 at 1024 bits;
  an RSA-PSS key 24 without parameters, and an RSA-PSS or RSA-OAEP key 27 with them as DER writes them (a trailer
  field only, which DER leaves out: 34), 26 at 1024 bits; a DSA key 30; a Diffie-Hellman key 30, and 32 in its PKCS#3
  form at 2048 bits and more; an EC key with explicit parameters 27 to 30; a named-curve EC key on P-384 28, on P-521
  30, on brainpoolP384r1 34; an ML-DSA or ML-KEM key 24), and cut off shorter than that it reads as an encrypted key's
  start does and is read as a body (a P-256 key's start, `MFkw...`, is under 40 characters and does not start `MI`,
  `MH` or `MC`, so it is not read at all). DER whose content is 64 KB or more (a long CRL, a certificate with many
  names, a large public key, or a private key of that size), whose own length DER writes in three bytes or more, does
  not read that way: it reads as no DER start, so written alone under private-key armour it is base64 that mixes and
  is read as a key body (the first limit above), and after another object it is not read. A private key's DER under 64
  KB, an encrypted one included, whatever its first characters (`MIIE`, `MC4C`, `MEcC`, `MDQC`), a PKCS#12 file, and
  an OpenSSH key's `b3Bl` do not read that way, and those are read. A private key written in BER (its own length, or
  an encrypted key's algorithm's, left open or written in more bytes than DER uses) is read as other base64 is: a body
  on its own when it is a run of 40 or more characters that mixes upper case, lower case and digits, and not after a
  certificate or a public key; a key or a PKCS#12 file whose version number is written with a length in BER's long
  form, and a PKCS#12 file whose content type is, read as another object and are not read when the own length is
  written in DER under 64 KB, and read as no DER start, as such a key does, when that length is written in BER or is
  64 KB or more. A PKCS#12 file that holds no private key (a trust store of certificates only, or a store of a secret
  key) opens as one that holds a private key does, and is read as a key too. A PKCS#12 file whose own length is
  written in BER reads as a key's start once the run holds its version number: from 7 characters with that length left
  open, 11 with it in three bytes, 12 in four; a run cut shorter (`MIACAQ`, `MIMC`) is not read as a body. Its lengths
  are read in the long form of up to 15 length bytes: one whose own length takes 16 or more reads as no DER start, and
  one whose ContentInfo's length does reads as another object when its own length is written in DER under 64 KB, and
  as no DER start when that length is written in BER or is 64 KB or more. Other DER whose first element is the version
  number 3 (an SNMPv3 message, an LDAP message whose id is 3, a CMS SignedData of version 3 written without its
  ContentInfo) is told from a PKCS#12 file's start once the run holds the byte that tells them apart, at most the last
  byte of the content type that would follow the version: by its first 30 characters when its lengths are written in
  DER under 64 KB, and a character or two later for each further length byte (31 when DER writes its own length in
  three bytes, at 64 KB or more, and 32 when it writes both so; 32 when its second length is written in BER's long
  form of four bytes, and 47 with 15). From that byte on it reads as another object when its own length is written in
  DER under 64 KB, and as no DER start when that length is written in BER or is 64 KB or more: a run of 40 or more
  characters that mixes upper case, lower case and digits is then a body (the first limit above), a shorter run is
  not, and after another object it is not read. Cut off before that byte, it reads as a PKCS#12 file's start does:
  written alone it is read as a body when the run starts `MI`, `MH` or `MC` (from four characters when its own length
  is written in DER under 64 KB, and once the run holds the version number when that length is written in BER or is 64
  KB or more) or is 40 or more characters long, and a shorter run that starts otherwise (`MD4CAQMw...`) is not.
- After a public key, a certificate or a file of another kind written outside a web address, a key whose first line is
  joined to the letters or digits before it (`keydataMIIEvQ...`, `key2MIIEvQ...`,
  `https://vault.example.com/v1/keydataMIIEvQ...`) is not read, though the same text with no such object before it is.
  A key's first line joined by `/` (a path from a root folder included), `%2F` or `+` is read there when the run it
  stands in is read as a body (the length rule above: 40 or more characters, or a start `MI`, `MH` or `MC`) and the
  part after the join is 40 or more characters or starts `MI`, `MH` or `MC`; so a key in base64url glued after `keys/`
  whose first part, up to its first `-` or `_`, is shorter and starts otherwise (`keys/MF8CAQEE...`, a P-192 key) is
  not: of 100 P-192 keys written that way on one line after a certificate, about two in five are read (a mean of 39 in
  45 draws), and nearly all with no object before them (a mean of 97 in those draws; measured by the maintainers,
  the script is not in this repository). A key's first line written after
  a space, `=`, `?`, `;` or `,` is read there when it is read with no such object and its first 16 or more characters
  read as a key's start.
- Inside a stretch of 64 or more letters, digits, `_` and `-`, a run followed by `_` is read as part of a base64url
  body line, so a snake_case name of 64 or more characters that holds a part of 40 or more characters mixing upper
  case, lower case and digits (`test_ParseRsaPrivateKeyFromPem2048WithPassphraseAes_returns_the_expected_key`), in a
  definition, a call or an assignment, is read as a key body within reach of a line naming private-key armour; the
  same name under 64 characters is not.
- A cut-off private key in another DER form shorter than 40 characters (`MFMCAQEw...`) is not read as a body, after a
  public key or a certificate as anywhere else. Under a `DEK-Info:` header, a run of 16 or more characters that does
  not mix upper case, lower case and digits, such as a cut-off ciphertext of one line
  (`n+lrDhJMcMtvoFzBCbNdfuleVMkj/dTtoIWFkguS`), is not read as a body.
- In a file named `messages`, then at most a locale, one capitalised word, an upper-case letter followed only by
  lower-case letters, under any key (`password=Password`, `smtp_password=Wonderland`) is read as a label; under a key
  that is not dotted there, a phrase, a word in a script without case, a word with digits, and a word holding a letter
  without case, a modifier letter or an apostrophe letter (`Wonderland密码`, `Wonderʼland`) are reported. A language
  code is read as a locale wherever it stands after the name, so `messages_it`, `messages_no` and `messages_en_qa` are
  such files. In any bundle, a capitalised word or a word in a script without case, and words that start as a
  sentence starts, digits and symbols included, under a dotted key (`mail.smtp.password=Wonderland`,
  `mail.smtp.password=Summer 2024!`) are read as a label, and in a bundle named so, such a word with digits 0 to 9
  after it too (`app.login.password=Passwort1`, `db.password=密码密码2024`).
- A `.properties` file not named as a bundle that holds fewer than four entries, or whose entries are mostly messages
  with placeholders or markup, passwords with digits, or keys that are not dotted, is read as configuration, so
  `login.password=Password` there is reported.
- In a `.properties` file only `=` and `:` are read as the separator of a name and its value, so an entry written
  with white space alone between them (`password Zq8vRt2LmN4pXw7K`), which Java reads as an assignment, is not
  read.
- A key chord is read as a chord under any name, so `password: Ctrl+Alt+Delete` is not reported, and a value of two
  keys after a modifier (`Ctrl+C+V`) is read as a value. In YAML, a tag followed by a word (`!QAZ 2wsx3edc`) is read
  as a tag, and an encrypted Spring value (`"{cipher}..."`) as a literal.
- A respelled `*Key` or `*Secret` name holding lower-case words joined by `-`, `.` or `/` names another object, so
  `secretKey: my-secret-key` is not reported; a name with a digit joined to its key word (`secret`, `key`,
  `signing`, `hmac`, `token`, `password`, `passphrase`, `salt` or `seed`) is not read as a key name in any spelling or
  file (`apiKey2`, `api_key2`, `DB_PASSWORD1`, `GITHUB_TOKEN2`, `TOKEN1`), unless another key word stands as a word
  of its own in it (`SECRET_KEY1` is read, through `SECRET`), and a digit after its own `_` is read (`API_KEY_2`,
  `DB_PASSWORD_2`); a password hint holding anything but a provider credential's shape (`password_hint: Wonderland1`)
  is not reported.

## `cbom`

`cbom` knows cryptography by the libraries, calls and algorithm names on its lists. Code that uses a cryptography
package not on them, or does its cryptography in a native library, is not in the CBOM, so `NOTHING-VULNERABLE-FOUND`
means nothing it knows was found vulnerable.

It reports `REVIEW-NEEDED` when nothing it found is classified vulnerable or broken and something needs a person to
classify it: a library whose algorithm is chosen at the call, ECB mode, a verification switch, or a name that
only holds a number or a loop's item and is named after an algorithm (`es256 = 1`). A verification switch written
as a keyword argument (`verify=False`) is reported on the line where its call starts, not on the keyword's own line
when the call goes on over several lines.

Each component carries a post-quantum status. The statuses follow NIST IR 8547, *Transition to Post-Quantum
Cryptography Standards* (final, October 2026, https://doi.org/10.6028/NIST.IR.8547; the PDF read is
https://nvlpubs.nist.gov/nistpubs/ir/2026/NIST.IR.8547.pdf, SHA-256
`3049cdfdd7c20417cf588a3d55ace6e8813982d1499502b7ef69e9593b2dc280`, fetched 2026-11-24):

| Status | What it covers | Source |
|---|---|---|
| `SAFE` | ML-KEM, ML-DSA, SLH-DSA by their FIPS names, LMS and XMSS, HMAC; AES at every key size; SHA-256, SHA-384, SHA-512, SHA-512/256, SHA3-256, SHA3-384, SHA3-512, SHAKE128, SHAKE256 | IR 8547 Table 3 (ML-DSA, SLH-DSA, LMS, XMSS), Table 5 (ML-KEM), Table 6 (AES) and Table 8 (the hashes); section 4.1.3: symmetric primitives with at least 128 bits of classical security meet Category 1 or above |
| `112-BIT` | SHA-224, SHA-512/224, SHA3-224 | IR 8547 Table 8 (collision category below 1) and section 4.1.3: the 112-bit level is disallowed in 2030 |
| `PQ-PENDING` | Falcon (FN-DSA), HQC | IR 8547 sections 2.1.1 and 2.1.2: their standards are under development |
| `VULNERABLE` | RSA, ECDSA, EdDSA, Ed25519, Ed448, ECDH, X25519, X448, finite-field DH; DSA | IR 8547 Table 2 (ECDSA, EdDSA, RSA) and Table 4 (finite-field and elliptic-curve DH and MQV, RSA), sections 4.1.1 and 4.1.2: deprecated after 2030, disallowed after 2035. DSA is not in Table 2; section 2.1.1 names ECDSA, RSA and EdDSA as what the current FIPS 186 specifies. It is classed with the other public-key schemes a quantum computer breaks; FIPS 186-5 (February 2023, https://doi.org/10.6028/NIST.FIPS.186-5), sections 1 and 4, also does not approve DSA for making signatures and allows it only to verify signatures made before |
| `BROKEN` | MD5, MD4, MD2, SHA-1, DES and 3DES, RC4, SSL and TLS before 1.2, a string holding a JWS header written `"alg": "none"` (not read: a header built as a dictionary or written as a bytes literal, as `b'{"alg": "none", "typ": "JWT"}'`, since no bytes literal is searched for algorithm names; a header string that reads as a phrase by the rule below the table, as `'{"alg": "none", "use": "sig"}'`, whose `use` is one of that rule's function words; one longer than 64 characters, or longer than 40 with a space inside it (white space only at its ends does not count), as `'{"alg": "none", "typ": "JWT", "cty": "JWT"}'`; one that is the text of a message as described below the table, written in the call itself, as in `print('{"alg": "none"}')` or `raise ValueError('{"alg": "none"}')` (one held in a name first and printed later is read); and one held in a list, tuple or set named for what it refuses, as described below the table, as in `REJECTED_HEADERS = [H]`); MD5 and SHA-1 as the hash of an HMAC, a one-time password or an HMAC-based KDF, at the positions listed below, are `REVIEW` | this tool's class, flagged whatever a quantum computer does. IR 8547 Table 8 lists SHA-1 as deprecated and disallowed in FIPS-validated modules after 2030; it names none of the others. Other references are listed below the table |
| `WEAK-RNG` | `random` (Mersenne Twister) | not a cryptographic generator. Reported; it does not change the verdict, since whether a value from `random` keys anything is not shown by the source |
| `REVIEW` | a library whose algorithm is chosen at the call, ECB mode written as an attribute (`modes.ECB()`, `AES.MODE_ECB`) in a file whose text holds `from cryptography`, `import cryptography`, `from Crypto`, `import Crypto`, `from Cryptodome` or `import Cryptodome` (a comment holding one counts; no other mode is reported: `AES.new(k, AES.MODE_CBC, iv)` gives AES `SAFE` alone; a mode imported by name is not read either: `from Crypto.Cipher.AES import MODE_ECB`, then `AES.new(k, MODE_ECB)`, gives AES `SAFE` alone, and `from cryptography.hazmat.primitives.ciphers.modes import ECB`, then `ECB()`, gives no ECB component), a verification switch, most password hashes and KDFs (scrypt and PBKDF2 by every route), a JWT library call given the algorithm `none`; MD5 and SHA-1 as the hash of an HMAC, a one-time password or an HMAC-based KDF, at the positions listed below; ciphers and hashes that are not NIST algorithms and are not classed by strength (Blowfish, RC2, CAST5, IDEA, SEED, RIPEMD-160, SM3); Lamport and an unnamed Merkle signature; Kyber, Dilithium and SPHINCS+ by their round-3 names; a name that only holds a number or a loop's item and is named after a vulnerable or broken algorithm | needs a person |

BLAKE2, ChaCha20, Salsa20, Camellia and Poly1305 are not NIST algorithms. IR 8547 does not classify them, and
`cbom` classes them `SAFE` by the same rule (128 bits of classical security or more). `SAFE` is not a statement
about NSA's CNSA 2.0, which sets its own parameters for national security systems. A hash declared non-security
(`usedforsecurity=False`) is `REVIEW` only where the declaration decides something, for `BROKEN` and `112-BIT`
hashes. `112-BIT` and `PQ-PENDING` are reported and do not change the verdict.

Where these statuses are stricter than, or read less than, other published references:

- SHA-1 is `BROKEN` outside the HMAC, one-time password and HMAC-based KDF positions because collisions in it are
  practical: the first was published in 2017 (Stevens, Bursztein, Karpman, Albertini and Markov, *The first collision
  for full SHA-1*, CRYPTO 2017, https://eprint.iacr.org/2017/190), and NIST announced on 15 December 2022 that it
  will transition away from the use of SHA-1 for applying cryptographic protection in all applications by
  31 December 2030
  (https://www.nist.gov/news-events/news/2022/12/nist-transitioning-away-sha-1-all-applications). SP 800-131A
  Rev. 2 (March 2019, https://doi.org/10.6028/NIST.SP.800-131Ar2), the revision in force, still lists SHA-1 as
  acceptable in applications other than digital signatures (section 9, Table 8), so a use that needs no collision
  resistance is `BROKEN` here and acceptable there: `hashlib.sha1(b'content-address')` gives SHA-1 `BROKEN` and the
  verdict `BROKEN-CRYPTO`.
- MD5 is `BROKEN`, and MD5 as the hash of an HMAC is `REVIEW`, as RFC 6151 (March 2011) separates them: MD5 is no
  longer acceptable where collision resistance is required (section 2), and the known attacks on HMAC-MD5 do not show
  a practical weakness in it as a MAC (section 2.3).
- HMAC's `SAFE` covers the algorithm. The key's length is not read, and SP 800-131A Rev. 2, section 10, Table 9,
  disallows making an HMAC with a key shorter than 112 bits: `hmac.new(b'k', b'msg', hashlib.sha256)`, an 8-bit key,
  gives HMAC `SAFE` and `NOTHING-VULNERABLE-FOUND`.
- A JWS header written `"alg": "none"` is `BROKEN` whether or not something else protects the token, where it is
  read (the status table names forms that are not). RFC 8725, *JSON Web Token Best Current Practices*
  (February 2020), section 3.2, accepts `none` when the token is cryptographically protected by other means, such as
  TLS; that case is not detected, so `'{"alg": "none", "typ": "JWT"}'` is `BROKEN` in it too.
- DES and 3DES are `BROKEN` whether the code encrypts or decrypts: the two are not told apart
  (`DES3.new(k, DES3.MODE_CBC, iv)` then `.decrypt(d)` is `BROKEN`), and SP 800-131A Rev. 2, section 2, Table 1,
  keeps three-key TDEA decryption for legacy use while it disallows encryption after 2023.
- DSA is `VULNERABLE` whether the code signs or verifies, though FIPS 186-5 allows only verification.

- A hash named by a string is read in every spelling hashlib accepts (`'SHA-1'`, `'sha-256'`, `'md5-sha1'`), through
  `hashlib.new`, `hmac.new`, `hashlib.file_digest` and their from-imports (`from hmac import HMAC`), including a name
  bound once to a hash's name. The names read are every one in `hashlib.algorithms_guaranteed` and `sha512_224`
  and `sha512_256`; a name only some OpenSSL builds provide (`ripemd160`, `sm3`, `md4`, `whirlpool`) gives no
  component.
- A hash classed `BROKEN` or `112-BIT` that a `hashlib` constructor or `hashlib.new` is called for with
  `usedforsecurity=False` is `REVIEW`, with the author's declaration named, never dropped. The flag is read as a keyword and inside a `**` dictionary when the file settles it: written out
  with string keys, `dict(...)`, either one through `typing.cast`, or under a name the file binds once and uses only
  as `**name`. A name that is bound again anywhere in the file (a parameter, a local, a loop), has an item set, has a
  method called on it, is passed to a call or is aliased settles nothing, since any of those could change the
  dictionary. A dictionary with any other key, or one built elsewhere, settles nothing, and the hash keeps its own
  status.
- MD5 and SHA-1 named in a string are read where the string is a value: an assignment, a default, an argument, a
  dictionary's value, a return, a `yield`, a comparison that does not refuse it, and a list or table of algorithm
  names (`HASH = 'md5'`, `if alg != 'md5': raise`, `CHOICES = ['md5', 'sha256']`, `{'MD5': b'...', 'SHA-1': b'...'}`).
  They are `BROKEN`, and `REVIEW` when the string is passed with `usedforsecurity=False` or is the hash of an HMAC
  (below). These are not read: a dictionary key, except in a table keyed only by algorithm names whose values are
  neither words for people nor placeholders, a value being one when it is empty, holds white space, or holds an ASCII
  letter and is neither an algorithm's name nor hex with a digit in it (`{'md5': 16}`, `{'md5': True}`, `{'md5':
  '3020300c...', 'sha1': '3021...'}`, `{'md5': '0a', 'sha1': '1f'}` and `{'md5': 'ГОСТ', 'sha1': 'ГОСТ'}` are read;
  `{'md5': 'MD5 (legacy)'}`, `{'md5': 'checksum'}`, `{'md5': 'bad', 'sha1': 'bad'}`, `{'md5': 'F', 'sha1': 'E'}`,
  `{'md5': '', 'sha1': ''}`, `{'md5': False}` and `{'md5': 0}` are not); a subscript; the name a lookup takes
  (`obj.get('sha1')`); a field, column, widget or header name, given by position or by any keyword other than
  `default`, `server_default`, `onupdate`, `value`, `algorithm` and `digest` (`Column('md5', ...)`, `Column(String,
  name='md5')`, `Field(alias='MD5')`, `namedtuple('H', ['md5'])`, `df.drop(labels=['md5'])`,
  `add_header('X-Checksum-Sha1', v)`); label text (`text='MD5'`); the left side of `in`; a file suffix; an address,
  other than an algorithm identifier in a W3C XML signature or encryption namespace on `w3.org`
  (`http://www.w3.org/2000/09/xmldsig#sha1` is read; `https://www.w3.org/TR/xmldsig-core1/#sec-SHA-1` and
  `https://example.org/w3.org/2000/09/xmldsig#sha1` are not); what a test expects to be absent (`assertNotIn(alg,
  ['md5'])`); `md5`, `sha1` or `sha-1` standing in a string as a word of its own, alone or set off from the rest by a
  hyphen (`'md5'`, `'SHA-1'`, `'rsa-sha1'`, `'dsa-sha1'`, `'RSA-MD5'`, `'sha1-rsa'`, `'hmac-sha1'`, `'DIGEST-MD5'`,
  `'SCRAM-SHA-1'`), where the string is given straight to a call a test expects to fail: an argument of a method named
  `assertRaises`, `assertRaisesRegex` or `assertRaisesRegexp` on any object (unittest's, or one of a class in the
  scanned code) or of pytest's `raises`, under any name an import gives pytest or its `raises`, an argument of the
  call a `lambda` given to one of them makes, and, in the body of a `with` or `async with` over one of them, an
  argument of every statement of the body that is only a call, whichever of them the test expects to fail
  (`self.assertRaises(ValueError, hashlib.new, 'md5')`, `pytest.raises(ValueError, make, alg='md5')`, `with
  pytest.raises(ValueError, match='md5')`, `with pytest.raises(ValueError): hashlib.new('md5')`, and a `with
  pytest.raises(ValueError)` body of `hashlib.new('md5', data)` then `check(x)`, where the `'md5'` is not read); a
  hash a check refuses (an `if` that ends in `raise`, `return False` or `assert False`, `assert alg not in (...)`, and
  a list, tuple or set bound once to a name, written as it is or made by `frozenset`, `set`, `tuple` or `list` from
  one, that only such checks read: `LEGACY = frozenset({'md5', 'sha1'})`, then `if a in LEGACY: raise`); and a list,
  tuple or set, in either of those forms, assigned to a name that says it holds what is refused, wherever the code
  reads it, and a list, tuple or set checked with `in` inside a function so named (`WEAK_HASHES = ['md5', 'sha1']`;
  `WEAK = frozenset({'md5'})`, then `hashlib.new(sorted(WEAK)[0])`; `def is_weak(alg): return alg in ('md5',
  'sha1')`). Such a name holds, as a word of its own, one of `weak`, `insecure`, `unsafe`, `broken`, `bad`,
  `deprecated`, `unsupported`, `banned`, `blocked`, `blocklist`, `blacklist`, `deny`, `denied`, `denylist`,
  `disallow`, `disallowed`, `forbid`, `forbidden`, `prohibited`, `reject`, `rejected`, `refuse`, `refused`, `exclude`
  or `excluded`, or `not`, `no` or `non` before an allow word, and no other allow word (`allow`, `allowed`, `allows`,
  `enable`, `enabled`, `permit`, `permitted`, `accept`, `accepted`, `support`, `supported`, `use`, `used`, `uses`,
  `default`, `defaults`): `NOT_ALLOWED` is such a name, `ALLOW_WEAK_HASHES` and `BLOCKCHAIN_HASHES` are not, and their
  hashes are read. Where a test expects a call to fail, a signature algorithm's name that joins the hash and the
  scheme with `with` is read, as it is anywhere (`'sha1WithRSAEncryption'`, `'MD5withRSA'`, `'SHA1withECDSA'`,
  `'ecdsa-with-SHA1'`, `'dsa-with-sha1'`), and so is what the test computes or passes in another form: a hash made in
  an argument or given as hashlib's constructor or pyca's hash (`self.assertRaises(ValueError, check,
  hashlib.md5(pw).hexdigest())`, `with pytest.raises(ValueError): hashlib.md5(b'x')`), a string given to a call inside
  the expected call or inside a lambda's call (`use(load(x, 'md5'))`, `lambda: use(load(x, 'md5'))`), a lambda whose
  body is not a call (`lambda: hashlib.new('md5').digest`), any other statement of the body, an `await` among them
  (`tok = hashlib.sha1(secret).hexdigest()`, `await client.digest('md5')`), the body of a `with` over any other call
  named `raises` (`with self.raises(ValueError)`), a call to a function, not a method, named `assertRaises`, and every
  other algorithm, at the expected call too (`hmac.new(b'k', 'md5', 'sha256')` there keeps SHA-256). A list that holds
  `default`, `plain`, `login` or a SASL mechanism name (`ntlm`, `gssapi`, `anonymous`, `external`, `xoauth2`,
  `oauthbearer`) beside a single bare hash name (`('default', 'md5')`, `('PLAIN', 'md5')`) is taken for a list of
  field names and its hash is not read; a list that holds `none`, `auto`, `off`, `disabled` or `null` beside the hash
  is a list of choices and is read, also when it holds one of those field-name words (`['off', 'md5']`, `['default',
  'off', 'md5']`), and a list whose hashes are all mechanism names is a list of mechanisms and is read (`['PLAIN',
  'DIGEST-MD5']` is `BROKEN`, `['NTLM', 'CRAM-MD5']` is `REVIEW`). An `if` that ends in a bare `return`, `return
  None`, `sys.exit()` or `continue` may be the branch that accepts, so what it compares is read. A variable or
  function named `md5` is not a finding. A hash reached through `getattr(hashlib, 'md5')`, `hashlib.new(f'md5')` or
  `from hashlib import *` is read; one reached through `importlib` is not.
- MD5 or SHA-1 given as the hash of an HMAC, a one-time password or an HMAC-based KDF, at the positions named here, is
  `REVIEW` ("the hash of an HMAC"). The positions are each library's documented signature: the third argument or
  `digestmod=` of `hmac.new`, `hmac.HMAC` and PyCryptodome's `HMAC.new`; the third argument or `digest=` of
  `hmac.digest`; the second argument or `algorithm=` of pyca's `hmac.HMAC`; the first argument or `algorithm=` of
  pyca's `PBKDF2HMAC`, `HKDF`, `HKDFExpand`, `ConcatKDFHMAC` and `KBKDFHMAC`; the third argument or `algorithm=` of
  pyca's `TOTP` and `HOTP`; the fourth argument or `hashmod=` of PyCryptodome's `HKDF`, and the sixth argument or
  `hmac_hash_module=` of its `PBKDF2`; the first argument or `hash_name=` of `hashlib.pbkdf2_hmac`; the third argument
  or `digest=` of pyotp's `TOTP` and `HOTP`; and `algorithm=` of Django's `salted_hmac`. Each is read under any name
  an import gives it (`import hmac as h`, `from hmac import new`, `from cryptography.hazmat.primitives.hmac import *`,
  `from cryptography.hazmat.primitives.twofactor import totp`), through `functools.partial` (under any name an import
  gives it, one inside another included), and with the hash given as a string, as hashlib's constructor
  (`hashlib.sha1`, `from hashlib import sha1`), as pyca's hash (`hashes.SHA1()`), by `getattr` or in a lambda. `TOTP`
  and `HOTP` are pyotp's unless an import says pyca's, and a position after a starred argument is not read
  (`hmac.new(*a, k, 'md5')` is `BROKEN`). A PyCryptodome hash module imported by name (`from Crypto.Hash import SHA1`)
  is `REVIEW` where every use of it in the file is such a hash; one imported by its dotted name (`import
  Crypto.Hash.SHA1`) keeps its status. The names `hmac-sha1`, CRAM-MD5 and SCRAM-SHA-1, alone or in a list of
  mechanisms (`['NTLM', 'CRAM-MD5']`), and an XML signature identifier `...xmldsig#hmac-sha1` are `REVIEW` too. The
  same hash anywhere else is `BROKEN`: another argument of these calls (`hmac.new(hashlib.md5(k), m, 'sha256')`,
  `HKDF(..., salt=hashlib.md5(x))`), `hmac.compare_digest`, a hash that reaches an HMAC or a KDF through a variable
  (`D = hashlib.sha1`, then `hmac.new(k, m, D)`), a library that computes an HMAC under another name (itsdangerous's
  `Signer(digest_method=hashlib.sha1)`), a KDF built on a hash and not on an HMAC (pyca's `ConcatKDFHash`), and a
  function or method of the code's own (`make_hmac(key, msg, 'sha1')`, `hmac_cache.put(k, hashlib.md5(d))`). A
  function, class or method of the code's own that has one of the names above (`HMAC`, `HKDF`, `HKDFExpand`, `PBKDF2`,
  `PBKDF2HMAC`, `ConcatKDFHMAC`, `KBKDFHMAC`, `pbkdf2_hmac`, `salted_hmac`, `TOTP`, `HOTP`, or `new` called on a name
  or attribute named `hmac` in any case, such as `self.hmac.new`) is read as that library's, so a hash at its position
  is `REVIEW`. pyca's hash given as a class rather than an instance (`hashes.SHA1`) is not read.
- Algorithm names joined into one word are read part by part: an IANA cipher suite name
  (`TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256` is ECDH, RSA and AES-128), a signature name that joins a hash and a scheme
  (`sha1WithRSAEncryption`), the JWA name `RSA1_5`, `ECDHE` and `DHE` in OpenSSL suite strings, and the curve names
  `P-224`, `P-256`, `P-384` and `P-521`. The hash at the end of a suite name, its MAC or PRF hash, is not reported,
  and a suite name written in lower case is not read as a suite: only the names found in it word by word are reported
  (`aes_128`, `ecdsa`, `chacha20`), and `ecdhe` and `rsa` there are not.
- The text of a message is not a use: a string given by position to a function or method named `print`, `log`,
  `debug`, `info`, `warning`, `warn`, `error`, `exception`, `critical`, `fatal`, `echo`, `secho`, `fail`, `skip` or
  `xfail`, or to a call whose name ends in `Error`, `Exception` or `Warning`, with the literal parts of an f-string
  or of `+` that builds it, or a string on either side of a `%` that builds it (a tuple or dictionary on the
  right of `%` is read: `log.info('%s failed' % ('RSA',))` gives RSA), or given as an `assert`'s message, is not
  read (`log.info('RSA failed')`, `raise ValueError('RSA failed')`). A string given to any other call is read as any string is:
  `raise E('RSA failed')` for a class named `E`, `sys.stderr.write('RSA failed')` and `log.info(msg='RSA failed')`
  give RSA. Nor is a name assigned a phrase that names no algorithm read (`PS256 = 'bus line'`). A
  string that reads as a phrase is not read either, wherever it stands and whatever it names: two or more words one of
  which is an English function word (`a`, `an`, `the`, `not`, `no`, `is`, `are`, `use`, `for`, `or`, `and`, `with`,
  `of`, `to`, `be`, `new`, `please`, `must`, `should`, `only`); three or more words two of which are lower-case words
  of three letters or more, or that end in a full stop; or a string starting `not-`, `no-`, `not_` or `no_` in any
  case (`'falling back to RSA'`, `'SHA1 with RSA'`, `'aes 128 cbc'`, `'not-a-scrypt-hash'`). Nor is a string longer
  than 64 characters, or longer than 40 with a space inside it (white space only at its ends does not count),
  searched for algorithm names, except an OpenSSL cipher
  list written with `:` between its items and no white space, each item at most 64 letters, digits and
  `+ ! @ = . _ -` with an upper-case letter among them, an empty item (a `:` at either end, or `::`) skipped as
  OpenSSL skips it: such a list is read item by item, as a short one is read
  (`ctx.set_ciphers('ECDHE-RSA-AES128-GCM-SHA256:ECDHE-RSA-AES256-GCM-SHA384:DES-CBC3-SHA:RC4-SHA:AES128-SHA')` gives
  3DES and RC4 `BROKEN`, ECDH and RSA `VULNERABLE`, AES-128 and AES-256 `SAFE`, as
  `ctx.set_ciphers('DES-CBC3-SHA:RC4-SHA')` gives 3DES and RC4 `BROKEN`). A list longer than 64 characters written
  with spaces or commas between its items gives no component. Where such a string also holds a `:` and an item
  excluded with `!` or `-`, the excluded items are dropped and the rest is read as a list written with `:`: in full
  where commas separate the items
  (`'ECDHE-RSA-AES128-GCM-SHA256,ECDHE-RSA-AES256-GCM-SHA384,DES-CBC3-SHA,RC4-SHA,AES128-SHA:!aNULL'` gives the
  components of the list above), and where white space does, only when what remains is 64 characters or less. In an
  f-string, a long list with an empty item, as where a `:` stands beside an interpolation
  (`f'{base}:ECDHE-RSA-AES128-GCM-SHA256:ECDHE-RSA-AES256-GCM-SHA384:DES-CBC3-SHA:RC4-SHA:AES128-SHA'`), gives no
  component unless an item of it is excluded with `!` or `-`; a short one is read
  (`f'{base}:DES-CBC3-SHA:RC4-SHA'` gives 3DES and RC4 `BROKEN`). A shorter label held in a
  variable first and printed later is read (`MSG = 'Unsupported ECDSA curve'`, `'RSA 2048'`, `'Load RSA key'`). A name that only holds a number or a loop's item and
  is named after a vulnerable or broken algorithm is `REVIEW` where nothing else in its file shows that algorithm
  (`es256 = 1`). A name the code calls, calls through, passes on, gives as a default, uses to key a table of functions
  or compares before making a call keeps its status (`rsa.sign(m)`, `sign(rsa)`, `def f(k=rsa)`, `{Kind.RSA: sign}`),
  as does a function or class whose name is read as an algorithm's name, which depends on the spelling (`def rsa(m)`,
  `def ecdsa(m)`, `def rc4(x)`, `class Ed25519Signer`, `class EcdsaSigner` are read; `class RsaSigner`,
  `class RSASigner`, `def rsa_sign(m)` and `def des(x)` give no component, and neither does a hash's name, as in
  `def sha1(x)` or `class MD5Hasher`). A name bound to a number and passed on through another variable (`chosen = Alg.RS256`, then
  `sign(algorithm=chosen)`) is `REVIEW`.
- A bytes literal is not searched for algorithm names: `X = b'RSA'`, `ALGS = [b'md5', b'sha1']` and
  `H = b'{"alg": "none", "typ": "JWT"}'` give no component, and `hmac.new(k, m, b'md5')` gives HMAC alone.
- A one-word string naming an algorithm, in a list or as an argument (`labels = ['rsa', 'ecdsa']`, `load('dsa')`), is
  read as configuration: it cannot be told from a list of supported algorithms.
- Kyber, Dilithium and SPHINCS+ by those names are `REVIEW`, named as the round-3 schemes: they are not FIPS 203, 204
  and 205, and where the same text names the FIPS algorithm (`kyber_py.ml_kem`) that is what is reported. Lamport and
  an unnamed Merkle signature (`MerkleSigner`) are `REVIEW`; a Merkle tree is not a signature, and `xmss` is XMSS.
- A component found by name shows the matched token (`token "aes256" in a string literal`), never the rest of the
  string.
- Falcon counts as the signature scheme only with its parameter set or its FIPS 206 name (`Falcon-512`, `FN-DSA`),
  never as the web framework.
- A JWT decoded with its signature check turned off is found through any import of PyJWT or python-jose, and through
  an options dict bound to a name.

## Both `cbom` and `key_provenance`

A Python file either tool cannot parse is listed in `files_not_parsed`. Its contents were not read, so the result
cannot be `NOTHING-VULNERABLE-FOUND` or `NOTHING-FOUND`. `key_provenance` lists a `.json`, `.jwk` or `.jwks` file the same
way when the parser refuses its text (a comment, a trailing comma, a cut-off file, an integer of more than 4,300 digits), as
`tsconfig.json` and `.vscode/settings.json` are often written; it searches such a file for private-key armour only.
An empty JSON file, or one holding only white space, holds nothing to read and is not listed.

A tree in which `key_provenance` read nothing but archives it could not open (an encrypted zip, a zip member compressed with a method other than stored, deflate,
bzip2 or lzma, such as zstd, a `.7z`, or an
archive holding only such an archive) is `NOT-ANALYSED`, exit 2. An archive holding one it cannot open is listed as
not fully read, and `key_provenance` gives `REVIEW`. `cbom` does not open archives.

## `sbom`

`sbom` emits CycloneDX 1.6 from the dependencies the tree declares, before any build and at the top level only.
[Regulation (EU) 2024/2847](https://eur-lex.europa.eu/eli/reg/2024/2847/oj) (the Cyber Resilience Act), Annex I
Part II(1), asks for a software bill of materials in a commonly used machine-readable format covering at least the
top-level dependencies, from 11 December 2027. This one covers that scope, read from the declarations rather than
from a build. Incident reporting under the same Act is outside this command.

It does not hash a built artifact, does not walk transitive dependencies, and does not claim conformance to the CISA
2026 minimum elements. The document labels those gaps `unknown`.

`sbom` exits 0 if it ran and read every manifest; whether the BOM lists components is in the document. It has no
`NOT-ANALYSED`: a tree with no manifest it reads, an empty folder included, is `EMPTY`, exit 0. A manifest it
could not open or parse, or a manifest of an ecosystem it does not read (`go.mod`, `Cargo.toml`, `pom.xml`,
`build.gradle`, `Gemfile`, `composer.json`, a `.csproj`, among others), makes the verdict `INCOMPLETE` and the exit
code 1, and is named in the document's unknown fields: the inventory does not cover what it declares.

Every command lists a file it could not open (permissions, a lock held by another program) and never reports a clean
result over it. The auditor reports such a file as `unparseable-source`, and the subject digest records it as unread.

Every command applies one set of limits on every Python version and machine. Python whose expressions nest deeper
than 1,000 levels, Python source longer than 4,194,304 characters, JSON nested deeper than 900 levels and TOML deeper
than 100 is not read and is reported the same way as a file that will not parse. The reasons are in [WHAT_IS_READ.md](WHAT_IS_READ.md).
A JSON file holding an integer longer than Python converts (4,300 digits by default) is reported as a file that could
not be parsed, and the rest of the tree is read. A version in a package file is read in ASCII digits: one written in
other digits is `unknown` in the SBOM, and a digit run longer than 4,300 digits is kept as written.

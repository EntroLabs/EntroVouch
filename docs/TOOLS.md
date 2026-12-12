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
- an output that is the signing key's own file, or another output of the same run (two hard links to one file, and
  two names in one folder that differ only in case, in Unicode form or in the dots and spaces at their end, are
  one file, on every system; case is compared as Unicode folds it, so `ß` is `ss`);
- an output that is a file the run reads (a report, a policy), or on Windows a stream of a file (`r.json::$DATA`);
- an output that is a file of the scanned tree, or a hard link to one, and is not a file this tool wrote (a
  report under one of its titles, or a JSON document that names it as its tool);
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

## `pq_discover` (1.1.7)

`cbom` reads Python; `pq_discover` reads what `cbom` does not: Rust, Go, Java, Kotlin, Scala, JavaScript, TypeScript,
C and C++ source, TLS and SSH configuration files, `Cargo.toml` and `package.json` dependencies, PEM and DER
certificates, certificate requests and public keys, OpenSSH public keys and keystores. It writes the component shape
`cbom` writes (file, line, primitive, category, quantum, detail), so `pq_triage` grades both.

**What is in scope, by name.** A file is read when its name is one of these, and only then.

| Read as | Names |
|---|---|
| Source | `.rs` · `.go` · `.java` `.kt` `.kts` `.scala` `.sc` · `.js` `.mjs` `.cjs` `.jsx` `.ts` `.mts` `.cts` `.tsx` · `.c` `.h` `.cc` `.cpp` `.cxx` `.c++` `.hpp` `.hh` `.hxx` `.h++` `.ipp` `.inl` |
| Configuration | every `*.conf` and `*.cnf`, `*.nginx`, `haproxy.cfg`, `sshd_config`, `ssh_config` |
| Keys | `.pem` `.crt` `.cer` `.der` `.key` `.pub`, and `authorized_keys`, `authorized_keys2`, `administrators_authorized_keys`, `known_hosts`, `known_hosts2`, `ssh_known_hosts`, `ssh_known_hosts2` |
| Keystores | `.p12` `.pfx` `.jks` `.jceks` `.keystore` `.truststore` |
| Manifests | `Cargo.toml` and `package.json`, by those exact names |

A file whose whole name is one of those extensions (`.rs`, `.pem`) is read as that kind. A file of any other name is
outside the scope: YAML, `.env`, a Dockerfile, `pom.xml`, `build.gradle`, `go.mod`,
`java.security`, a lock file, a `.bks` keystore, C#, Swift. It is not read and not listed, and a clean result says
nothing about it.

**Source and configuration.** Names are matched at the line: a name in a comment, a string or an identifier counts
as a call does, and no data flow is followed. Every line is read, whatever its length (a minified script is one
line), and the time a line takes grows with its length and no faster. A file in UTF-16 or UTF-32 is decoded by its
byte-order mark; a file with a NUL byte and no byte-order mark is binary and is listed in `files_not_read`. Lines
are numbered as an editor numbers them: a line ends at a line feed, a carriage return or the two together. The bytes
FF FE 00 00 open both a UTF-32 file and a UTF-16 file that starts with U+0000: the file is read as UTF-32 when it
decodes as UTF-32, and as UTF-16 otherwise. The rules
name the common APIs of each language and are not complete, so a clean result is not proof of absence. RSA, ECDSA,
ECDH, Ed25519, Ed448, EdDSA, X25519 and X448 are matched as a word and as a whole part of an identifier
(`Ed25519KeyPair`, `mbedtls_rsa_gen_key`, `KEY_ALGORITHM_RSA`, `TLS_DHE_RSA_WITH_AES_256_GCM_SHA384`). A part
ends at an underscore, before a capital that follows a lower-case letter or a digit, and before a capital that a
lower-case letter follows (`RSAKey` is `RSA` and `Key`; `ED25519X_INIT` is `ED25519`, `X` and `INIT`). DSA,
Diffie-Hellman and a bare EC are matched by the names the rules list (`DSAKeyPairGenerator`, `EVP_EC_gen`,
`KEY_ALGORITHM_EC`, `CryptoPP::DH`, `mbedtls_dhm_init`), not inside any identifier. OpenSSL's cipher-string names
`EECDH`, `AECDH`, `EDH`, `DHE`, `ADH`, `aDH`, `kDHr`, `kDHd` and `aDSS`, written in that case, a `dhparam` file,
and `default_bits` (the RSA key size of a `req` section) are rows; a name is a row wherever it stands in a cipher
string, after `!` or `-` too. A
curve below 256 bits or a binary curve (`secp224r1`, `P-192`, `sect571r1`) is a row. In a configuration file a TLS
group list is accounted for member by member: after `ssl_ecdh_curve`, `ssl_conf_command Groups` or `Curves` (and
nginx's `proxy_ssl_conf_command`, `grpc_ssl_conf_command` and `uwsgi_ssl_conf_command`), `SSLOpenSSLConfCmd Groups`
or `Curves`, `ssl-default-bind-curves`, `ssl-default-server-curves`, `Groups =` and `Curves =`, a member no rule
names is a `REVIEW` row `group not named by this tool` (one a line, on the directive's line, naming the first five),
so such a list is never graded by its known members alone. The words of a directive may stand any white space apart
(`Groups         = ...`), and the option name may be quoted (`SSLOpenSSLConfCmd "Groups" "..."`,
`"Groups" = ...`), as may the directive's own name (`"ssl_ecdh_curve" ...`). A directive starts a line or follows white space, `;`, `{` or `}`. A
list ends at a `;` and where the next directive starts, so a directive's name is no member of the list before it. A
list is read
with the file's `#` comments taken out: a comment is no member, and a directive in a comment is no list. The two
words of a directive may stand a line end apart, after a backslash too (`ssl_conf_command` on one line and `Groups`
on a later one). A member is named
when a rule matches the whole of it: `X25519MLKEM768junk` and `BogusMLKEM768` hold a known name and are not one.
`DEFAULT` and `auto` stand for the library's own list, which the tool does not know, so they are members it does not
name. `?` and `*` before a name are list syntax, and a name after `-` is taken out of the list, not added. A list
goes on to the next line after a backslash at the end of its line, and, for a directive that takes its list as an
argument, when its own line holds no member; eight lines are followed past the line the directive's words end on,
blank and comment lines among them (a blank or comment line is passed over, after a backslash too, and the list
goes on with the line after it), and a list that goes on past them is a row that says so. Any other list (SSH `KexAlgorithms`, haproxy's per-bind `curves`, a list in source code) is read by
the names in it and nothing more. An RSA row's
`key_size=` is the smallest size its line states: a size keyword that is a whole name (`bits`, `key_size`,
`rsa_bits`, `default_bits`, `modulusLength`), OpenSSL's `rsa:` (`-newkey rsa:4096`), the `-b` option of an
`ssh-keygen` command on the line (another command's `-b` is not a size), or a literal of the generating call; a
number after a keyword that ends another name (`hashbits = 1024`,
`aes_key_size = 1024`) or follows a qualifier (`aes.key_size = 1024`) only lowers it. A size is a whole decimal
number in the digits `0` to `9` (a digit of another script ends it): one
written with a digit separator, a fraction or an exponent (`4096_000`, `4096.5`, `4096e3`) states none, and neither
does one that starts with `0` (`04000` is an octal number in C, Go and Java, `0x1000` a hexadecimal one).

A `key_size=` is what the text of a line states and no more: the tool does not work out an expression, follow a
value to another line or know what a program does with the number, so `pq_triage` grades no row as a key of
3072 bits or more on it (below). A
size of 3072 or more is shown only where the number is seen to end. The rule
names what ends a number and nothing else does: the end of the line, a closing bracket, a comma, a semicolon, a
quote, a `#` or `//` comment (`##`, which pastes two tokens together in C, ends nothing), a template's end (`%}`),
each after the type suffix a language lets a number carry
(`4096u32;`, `4096UL)`) and after a `/* */` comment closed on the line (`4096 /* RSA */;`). So a number written in code that anything
else follows states no size: an operator after any run of white space (`4096         * n`), an operator after a
type suffix (`4096u32 * n`), `4096.e3`, `4096.`, a word (`4096 if strong else n`), a path, a comment that an operator
follows (`4096 /* base */ * n`). A number at the end of its line, before a comment that ends the line, or before a backslash that ends the
line, states
none where the next line starts with an operator (`*`, `/`, `%`, `+`, `<`, `>`, `&`, `|`, `^`, `?`, `.`, or `-`
and a number or a bracket, as below), unless the number's own line starts as a comment does (`#`, `//`, `/*`, `*`, `--`,
`;`); `-` and a word on the next line is taken for a list item or an option. A next line that starts with `/` is
taken for the rest of the expression also when it starts a comment. One line after the number's own is looked at
and no more: an expression that goes on past a blank line, a comment line or a line that starts with a word is not
followed. A number written the way a command line or a sentence writes it, with
no `=` after a name, no `(` and no `:` and white space before it (`-b 4096`, `rsa:4096`, `rsa_keygen_bits:4096`,
`--rsa-key-size 4096`, `--rsa-key-size=4096`), is ended as well by an option (`4096 -t rsa`), a word
(`4096 bits`, `4096-bit`), a full stop that ends a sentence, and a redirection, a pipe, `&&` or `||` before
something that is not a number (`4096 >> log`, `4096 && chmod 600 key`); a name and `:` with no white space after it is read this way in every
file, a struct or object field included (`{modulusLength:4096 >> n}` shows 4096). What follows the character that ends a
number is not read (`f(4096) * n`, `"-b 4096" + suffix`). The `-b` of an `ssh-keygen` command is read up to a `$`,
a backtick or a bracket, so a size inside a command substitution on that line is not its size. A number below
3072, which can only lower a row's size, is taken wherever it is whole and no arithmetic operator and operand
follow it: `*`, `**` or `+` before a number, a name or a bracket; `-`, `/` or `%` before a number or a bracket, or before a name with white space right after the operator; `//`, `<<` or `>>` before a number or a bracket; a bracket is `(`, `[` or `{`; the operand may carry signs, with white space after them,
or start with a point, three or more dashes in a row are no operator, and white space of any length may stand before the operator
(`4096 / 2`, `2048 * 2` and `2048 ** n` state none; `2048 in the old build` lowers). No other operator is looked
for after it, since a pipe, a redirection or a here-document follows a size on a command line
(`genrsa 2048 > key.pem`): `2048 << n`, `2048 | 4096` and `2048 > n` lower too. A hybrid group name (`X25519MLKEM768`,
`mlkem768x25519-sha256`) is a row of its own and its classical half is not read out of it; a classical group named
beside it (`X25519MLKEM768:X25519`, `mlkem768x25519-sha256,curve25519-sha256`) is a row of its own. The hybrid
names read are `X25519MLKEM768`, `SecP256r1MLKEM768` or `P256MLKEM768`, `SecP384r1MLKEM1024` or `P384MLKEM1024`,
with `-` or `_` between any two of the parts or nothing (`P256-MLKEM-768`, `x25519_mlkem768`), `mlkem768x25519` and
`sntrup761x25519`, and the Kyber drafts; `pq_triage` reads the same names. A name
in another spelling (`P-256-MLKEM768`, `X25519-ML-KEM-768`) is read as its halves, each a row. nginx's
`ssl_ecdh_curve` directive is not itself an ECDH row; the groups it names are rows. The round-3 names Kyber,
Dilithium and SPHINCS+ (`pqcrypto_kyber::kyber_768`, `OQS_KEM_alg_kyber_768`, `OQS_SIG_alg_dilithium_3`) are rows of
their own and are never read as ML-KEM, ML-DSA or SLH-DSA. `Cargo.toml` dependencies are read from the parsed file:
`[dependencies]`, `[dev-dependencies]`, `[build-dependencies]` (and the spellings `[dev_dependencies]` and
`[build_dependencies]`, which Cargo took before the 2024 edition), `[workspace.dependencies]` and
`[target.*.dependencies]`, as a table (`[dependencies.rsa]`), a dotted key (`p256.workspace = true`) or a renamed
dependency (by its `package`). A dependency row, from `Cargo.toml` or `package.json`, carries a `dependency` field
(the package) and names a library, not a key: `pq_triage` grades it from its primitive alone, so no number on its
line and no name it was given states a key size, and a dependency on a package of one algorithm (`p384`,
`ed25519-dalek`) is graded as that algorithm is. Its line is a pointer for the reader: the first line where the name
stands as a key (`rsa = ...`, `[dependencies.rsa]`, `dependencies.rsa = ...`, with or without white space around
the dots and inside the brackets), which may be a key of the same name in
another table, and line 1 when none is found. In `package.json` it is the first line that starts with the name as a
key (`"node-forge":`), which may be that key in another object; else the first line that holds the quoted name; else
line 1. The search for those lines has a budget of characters read in proportion to the file's
size, and in a manifest built to exhaust it the remaining rows cite line 1. Every dependency is a row either way. A
file of many keys, tables or rows takes time in proportion to their number.

**Certificates and keys.** Certificates, certificate requests and public keys are parsed for key type, RSA modulus
size (the bit length of the modulus, RSASSA-PSS keys included; the modulus and the exponent are positive numbers
written in the fewest bytes, and a key with a negative one is an `unparsed` row), curve (P-192, P-224, P-256, P-384, P-521, secp256k1
and brainpoolP256r1/P384r1/P512r1; a key on another curve is named by the curve's object identifier and is a
`REVIEW` row in the policy check, and so is an EC key whose parameter is the identifier of something that is not
a curve, a post-quantum algorithm's included; a key on a curve the tool names is a point of that curve,
uncompressed or compressed, of the curve's size, and bytes of another length are an `unparsed` row), signature
algorithm and basicConstraints' cA flag (the `ca` field
of a certificate key row). A certificate that holds basicConstraints more than once is a CA when any of them says
so. The extensions are read in the shape RFC 5280 gives them: one list, each extension an identifier, at most one
critical flag of one byte and one value, and basicConstraints one structure of at most the flag and a path length. A `ca` of
null means the extensions are in another shape (a second list, a second value) or could not be read: the flag was
not read, the certificate gains an `unparsed extensions of a certificate` row and the file is listed in
`files_not_parsed`, and `pq_triage` grades the key as an end-entity key. A signature algorithm whose name holds SHA-1, MD5, MD4 or MD2 is `BROKEN`; one the tool does
not name is a `REVIEW` row that gives its object identifier. A certificate names its signature algorithm twice (RFC
5280 4.1.1.2); one whose two names differ is an `unparsed` row. The parts that stand between the ones read are
held to their shapes too: a certificate's version is 1, 2 or 3 and its validity two times, a request's version is
one byte, a signature algorithm's parameters are NULL or absent, and the parameters of an RSASSA-PSS or RSAES-OAEP
identifier, a key's or a signature's, are NULL or the identifiers, counts and label RFC 4055 gives them (held as a
keystore's attributes are, under Keystores below); one written otherwise is an `unparsed` row. An ML-KEM, ML-DSA, SLH-DSA, Ed25519, Ed448, X25519
or X448 key is the size FIPS 203, 204 and 205 and RFC 8410 give it and its identifier carries no parameters: bytes
of another length, or parameters, under such an identifier are an `unparsed` row. The PEM labels parsed are `CERTIFICATE`,
`TRUSTED CERTIFICATE`, `X509 CERTIFICATE`, `PUBLIC KEY`, `RSA PUBLIC KEY`, `CERTIFICATE REQUEST` and
`NEW CERTIFICATE REQUEST`, in any case (`Public Key` is read as `PUBLIC KEY`, as a decoder that takes any label
reads it). A private key block is reported by type and line and never decoded. Any other label
(`PKCS7`, `CMS`, `X509 CRL`, `DH PARAMETERS` and the rest) is a `REVIEW` row named `PEM block <LABEL>`, and a block
that does not parse, whose body holds a byte that is neither base64 nor white space, or that holds no element (an
empty body, white space, padding alone), is an `unparsed <LABEL>` row listed in `files_not_parsed`: a body is
base64 in groups of four, padded at its end and nowhere else, and nothing in it is passed over. In a key file a BEGIN line whose
label the tool does not read (longer than 80 characters in all, its spaces and hyphens counted; empty; not
printable; or with two spaces or hyphens
together) is an `unparsed PEM block` row, one a file with the number of such lines, and the file is listed in
`files_not_parsed`: no block is dropped. A key file
(`.pem`, `.crt`, `.cer`, `.der`, `.key`, `.pub`) in UTF-16 or UTF-32 is decoded by its byte-order mark; one with no
PEM block is read as DER (certificates, certificate requests, public keys), a `.pub` file as OpenSSH keys (below);
one that is neither is listed in `files_not_parsed`, unless it holds nothing: no bytes, white space alone, or a
byte-order mark of UTF-16 or UTF-32 alone. A DER file or a PEM
block that holds several certificates one after another gives the rows of each; bytes after one that do not parse are
an `unparsed` row. A certificate, a certificate request and a public key hold the elements their formats give them:
one with an element beside those is an `unparsed` row and is not read further. That covers an algorithm identifier
of more than an identifier and one parameter, an optional field of a certificate (an issuer or subject identifier,
the extensions) that stands twice or out of order, an RSA key that is not exactly two integers with nothing
after them (its size is read from the modulus of such a key and from nothing else), and an RSA key whose
`rsaEncryption` identifier carries parameters other than NULL or none (RFC 3279). A length and an object
identifier are read as DER writes them and in no other encoding: a short length written in the long form, a length
with a leading zero byte, or an identifier with a number written with a leading zero byte makes the element an
`unparsed` row, so every identifier this tool reads is one the sweep below finds.

What the tool does not read is swept for the object identifiers of the key algorithms it names (RSA, RSASSA-PSS,
RSAES-OAEP, elliptic-curve keys, Ed25519, Ed448, X25519, X448, DSA, Diffie-Hellman, ML-KEM, ML-DSA and SLH-DSA),
as those identifiers stand in DER. A certificate, a request or a public key that names one more often than its key
and its signature algorithms account for (an alternative key in an extension, a key among a request's attributes)
keeps its rows and gains an `unparsed part of a certificate` row (`of a certificate request`, `of a public key`),
and the file is listed in `files_not_parsed`. The sweep finds an identifier written as it stands in DER: a key
under an identifier the tool does not name, or encoded again inside a part not read (compressed, or as text), is
not found, and a key written with no identifier (the two numbers of an RSA key alone) is not looked for in the
parts that are not read: a name, a serial number, a signature's value, a unique identifier, a request's attribute,
the value of an extension and the numbers of a DSA key's parameters. After the certificate of a
`TRUSTED CERTIFICATE` block the trust data OpenSSL writes is expected and not read (its fields once each and in
OpenSSL's order, each a label, an identifier or a list of object identifiers, as under Keystores below); anything
else there, a value of another kind or a longer one, a certificate or public key inside it, and
a key algorithm's identifier anywhere in it, is an `unparsed TRUSTED CERTIFICATE` row beside the certificate's
rows. In a
key file that holds PEM blocks, what stands outside them (on the two sides of a block on one line too, as words
apart) is the text tools write around a block and is not read,
with two exceptions: a line that holds an OpenSSH key (a type this tool reads, followed by a blob that is exactly
a key of that type, as under OpenSSH keys below) is a row (a type followed by a blob in the key format, its bytes
length-prefixed fields or its first field a key type this tool reads, that is not exactly a key of that type, one
of another type or curve or one that holds more than its key, is an `unparsed OpenSSH key lines` row, and so is
any other word that holds the start every key blob has, `AAAA` and the length and first letters of a type's
name, such as a blob cut short, one a full stop or a sign touches, or one with no type before it), and bytes
that are not text (a NUL or another control byte, as DER written after a block) are an
`unparsed bytes outside the PEM blocks` row, with the file listed in `files_not_parsed`. A key file in UTF-16 or
UTF-32 is swept before it is decoded, with or without PEM blocks, so a key algorithm's identifier among its bytes
is that row too, whatever characters the bytes decode to; and so is any character beyond U+00FF in its decoded
text, which is what bytes written beside the text decode to (a PKCS #1 RSA key names no algorithm), so a comment in
such a file in a script beyond Latin-1 gives the row too. An X448 key is a row like
an X25519 key. Every row that describes a key or a signature algorithm this tool parsed (of a certificate, a
certificate request, a public key, an OpenSSH key, a certificate in a keystore) carries a `key` field holding the
parsed description and nothing else, which `pq_triage` grades alone; a row for a part that was not read (a private
key, an encrypted key or container, a check value) carries none, but for two `REVIEW` rows whose `key` field says
what was not read: an OpenSSH certificate's signing key and signature, and an X.509 SSH key's certificate. Every row that stands for a thing held in a file and not for a name on a line of
text (a key, a certificate, a PEM block in any file, a keystore entry, an OpenSSH key line, an `unparsed` row of
one) carries `evidence: "file"`: `pq_triage` grades it from the row alone and does not read the line it cites,
which holds encoded bytes.

**OpenSSH keys.** Public keys in `*.pub`, `authorized_keys`, `administrators_authorized_keys`, `known_hosts` and
`ssh_known_hosts` (and `authorized_keys2`, `known_hosts2` and `ssh_known_hosts2`) are read line by line, whatever its length, and RFC 4716 (SSH2) public key blocks are read too; a file in UTF-16 or
UTF-8 with a byte-order mark is decoded. The types read are `ssh-ed25519`, `ssh-ed448`,
`sk-ssh-ed25519@openssh.com`, `ecdsa-sha2-nistp256/384/521`, `sk-ecdsa-sha2-nistp256@openssh.com`, `ssh-dss` and
`ssh-rsa`, and their OpenSSH certificate types. A line is a key when a type this tool reads is followed by a blob
that is exactly a key of that type: the blob names the type, holds the fields that type gives a key and no field or
byte after them. An `ssh-rsa` key is an exponent and a modulus and an `ssh-dss` key four numbers, each a positive
number written in the fewest bytes; an Ed25519 key is 32 bytes and an Ed448 key 57; an ECDSA key is the curve name
its type gives and an uncompressed point of that curve's size (RFC 5656); a security key also holds its
application, a label. The size of an `ssh-rsa` key is the bit length of that modulus. A type with no blob after it,
a blob that is not base64 or is cut short, a blob of another type or curve, a number written as a negative one or
with a zero byte it does not need, and a blob that holds a field or bytes more than its key (a second key written
after the first) is not a key, and a line with text and no key is a line with no key this tool reads. Every key
on a line is a row, one written after another key included: OpenSSH takes what follows a key as its comment, and a
key written there is a key the file holds all the same. Beside a key that is read, a word that looks like a key
blob and is not one read (it holds the start every key blob has, above, or 40 base64 characters in a row: a blob
cut short, one a full stop, a sign or one `=` too many touches, one of a type not read, one with no type before
it) is an `unparsed OpenSSH key lines` row, so a comment that holds a long path or a digest is one too. An
OpenSSH certificate is its certified key, read as above, and the certificate's own fields,
which are walked to the end of the blob and not read: the key that signed the certificate and its signature are a
`REVIEW` row of their own, `OpenSSH certificate signature (not read)`, so a certificate is never graded by its
certified key alone. An RFC 4716 block is read by the same rule, from the type its blob names, and each of its
header lines (a line with a `:`, and the lines that continue one) is read as a line is, so a key written in a
header is a row. An `x509v3-*` key
(RFC 6187) is a `REVIEW` row of category `key`; its certificate is not read. In a
`.pub` file that holds PEM blocks, the lines outside them are read as OpenSSH keys too, each on the line number an
editor gives it. The words of a line are what stands between white space and any character that is part of
neither a key type nor base64 (a quote, a backslash, a bracket, a comma, `_`; an `=` before the end of its word,
since base64 padding stands at a blob's end), so a key written inside quotes or brackets, or after a name and
`=`, is read as any key is. One thing is taken out of a line of an OpenSSH key file first: the double-quoted value
of an authorized_keys option (`command="..."`, a quote that follows `=` in the line's first word), which is never
read as a key; outside the blocks of a `.pem`, `.crt`, `.cer` or `.key` file nothing is taken out. A header line
of an RFC 4716 block that gives no key and names a key type (a word that is one, the points, signs and `=` at its
ends apart) or holds such a word counts as a line with text and no key. A key file with text and no readable key is listed in `files_not_parsed`, and so is one where some lines
give keys and other lines with text do not (an unknown type, a type with no key of that type after it, a damaged
blob, an RFC 4716 block with no END line):
the first five such line numbers and their count are named. A line that holds a control character no text holds
(a NUL or another control byte, as DER written into a line) is such a line wherever it stands, in a comment and
in a `.pub` file beside PEM blocks too, whatever else is read from it; in a UTF-16 or UTF-32 file a character
beyond U+00FF, which is what bytes written into a line decode to there, makes its line such a line as well. An empty or comments-only file with no
such line is not listed.
`sshd_config` and `ssh_config` are read as configuration, `HostKey` paths named `ssh_host_<type>_key` included.

**Keystores.** `.p12`, `.pfx`, `.jks`, `.jceks`, `.keystore` and `.truststore` files are read without a password:
every certificate stored in the clear (a PKCS #12 certificate bag outside an encrypted container, every JKS
certificate, and every JCEKS certificate that stands before a secret key entry), the algorithm of an unencrypted PKCS #12 key bag (named in a `private key block` row, `REVIEW`;
never the key), and the algorithm protecting
each encrypted part, which is reported `REVIEW` (its contents are unread, so they cannot be called safe) or `BROKEN`
for RC2, RC4 and triple DES, in PKCS #12's own schemes and under PBES2; the PKCS #12 integrity MAC and JKS's SHA-1
check are named. A PKCS #12 file holds one
structure at each level (the file, its authenticated safe, a data container, a bag value) and the elements RFC 7292
gives each structure (a container's type and content, whatever its type; an encrypted container's version, and its content's type (data),
algorithm and bytes, each of its own kind; an encrypted key bag's algorithm and bytes; a bag's type, value and attributes; a certificate bag's type
and value; the MAC's digest, salt and count), the algorithm that protects a part is an identifier and one
parameter of identifiers, salts and counts (under PBES2 always a key derivation function and an encryption scheme, each
such an algorithm), and a JKS or JCEKS file
ends with its 20-byte digest after the entries its header counts, each private key entry one protected key (an
algorithm and the encrypted bytes) and its certificates: an element or bytes beside those are not read,
and the file gets an `unparsed keystore` row beside the rows that were read and is listed in `files_not_parsed`.
A JKS file holds private key entries and trusted certificates and no other kind of entry, and a header that counts
more entries than the file holds is read into the digest: both are that `unparsed keystore` row. A JCEKS file holds
secret key entries too. One is a serialized Java object with no length written before it, so it is a `REVIEW` row,
`JCEKS secret key entry`, and neither it nor the entries after it in the file are read; the row says so.
A bag's attributes, the MAC's values and a JKS or JCEKS alias are not read, and they are held to what such a
place holds: a label (a friendly name, an alias: text of at most 256 characters with no control character, in a
BMPString, UTF8String, PrintableString or IA5String, or a JKS alias in UTF-8), an identifier, a salt or a digest
(an OCTET STRING of at most 64 bytes), a count (an INTEGER of at most 8 bytes), an object identifier (well formed,
of at most 64 bytes), a BOOLEAN of one byte or an empty NULL, in SEQUENCEs, SETs and context-tagged groups. A value of another kind (a BIT STRING, another string type), a longer one, a
value that is a certificate or a public key whole, and a key algorithm's object identifier anywhere in them
(inside a string or a number too) is an element the format does not hold there. The rule says what a label or an identifier
may be, and nothing is searched for inside one: bytes that make text of that length are a label whatever they
were written to hold, text is not decoded, and data spread over several values is not put together. Where the tool looks for a key, a SEQUENCE whose length is not written in DER counts as one, since
it is not read. A PKCS #12 CRL bag is a `REVIEW` row, `certificate revocation list`: the list and the algorithm that signs
it are not read.
Tested against nine
keystores OpenSSL 3.5.9 and the JDK's keytool wrote, held to what those tools print (`tests/vectors/keystores/`).
Keystores are not in set 54, so their precision on real trees is not measured.

**What is not read, and what that does to the verdict.** Vendored and build folders (names matched
case-sensitively) are not read and are listed in `not_scanned`, and so are folders named `archive`, `archives` or
`archived`, in any case and with or without `_` in front, alone or followed by a separator (`-`, `_`, `.`, a space)
or a digit (`_archives`, `Archive`, `ARCHIVED-2024`); a folder named
`archiver` is read. Symbolic links, Windows junctions and mount points are not followed and are counted in
`symbolic_links`, by the same rule `cbom` uses, and the markdown says how many links were not followed. Under that
rule a file whose whole text is one path naming a file in the tree counts as a link that git checked out as text;
here such a file in scope is read when its line names an algorithm this tool reports (`curve.conf` holding
`x25519` beside a folder of that name) or, in a configuration file, a group list member it does not name, so the
rule hides no row. On Windows,
folders and files whose names end in a dot or a space are read. Files over 2,000,000 bytes, binary files (a NUL
byte and no byte-order mark) and anything that is not a regular file (a named pipe or a device, which is never opened) are listed in
`files_not_read`. A PKCS #12 file whose SafeContents nest more than 8 deep, a `package.json` or `Cargo.toml` that
does not parse, a key file with no key the tool reads, or any other file that cannot be parsed, is listed in
`files_not_parsed` and the scan goes on; so is a folder that cannot be listed, by name, since the cryptography under
it was not inventoried.

Verdicts: `BROKEN-CRYPTO`, `MIGRATION-NEEDED`, `REVIEW-NEEDED`, `NOTHING-VULNERABLE-FOUND`, and `NOT-ANALYSED` when
no file in scope was read (the report gives the number of files read). `NOTHING-VULNERABLE-FOUND` needs every file
in scope read and every part of it accounted for: a file in `files_not_read` or `files_not_parsed`, a folder that
could not be listed, or a `REVIEW` row gives `REVIEW-NEEDED`. Exit code 0 when nothing quantum-vulnerable or broken
was found, 1 when something was, 2 when the run did not complete or no file in scope was read, as `cbom` does.

On set 54 (PRECISION_CORPUS.md), read on a pre-release build, every one of 792 rows named the algorithm at its line;
250 of the 550 source rows were on comment lines, so a row says a line names an algorithm, not that the code uses it.
This build has no precision measurement of its own.

## `pq_triage` (1.1.7)

`python -m entrovouch.pq_triage REPORT.json [...] --root TREE [--policy NAME|FILE] [--date YYYY-MM-DD]` gives each
component of a `cbom` or `pq_discover` report one class: `CURVE-256-CA`, `CURVE-256`, `EDDSA`, `CURVE-OTHER`,
`RSA-LT-3072`, `RSA-SIZE-UNKNOWN`, `RSA-SIZE-STATED`, `DH-OR-DSA`, `CLASSICAL-ROOT-SIZE`, `PQ-PRE-STANDARD`,
`HYBRID-RFC10024`,
`HYBRID-TOP`, `PQ-BELOW-TOP`, `PQ-TOP`, `PQ-LEVEL-UNSTATED`, `HASH-BASED-SIG` or `OTHER`. The classes follow the asks
published in the week of 2026-11-30: the NSA's inventory list of 2026-12-02 and the statement of the Cryptography Incident
Review Group (CIRG, cirg.org, 2026-11-30) asking for the highest security level an application supports.

**A report is taken as given.** The classes are only as good as the report: a hand-edited report (a `key` or a
detail naming another algorithm than the row's primitive) is outside what this tool checks.

**How a row gets its class.** A row's class comes from its own primitive and detail. The cited line refines that
primitive only: the parameter sets of the same post-quantum family, the curves named for an elliptic-curve or EdDSA
primitive that names none, an RSA modulus, and a hybrid group the primitive is one half of. Another algorithm on the
same line never moves a row, so an X25519 row on a line that also names ML-KEM-1024 is `CURVE-256` and the
ML-KEM-1024 row is `PQ-TOP`; an X25519 row whose line names `X25519MLKEM768`, and no X25519 on its own, is
`HYBRID-RFC10024`. A row that names a library and, in brackets, the algorithms it holds
(`libsodium/NaCl (Curve25519/Ed25519)`) is no half of a group: a hybrid's name on the line of an import does
not move it. A half stands on its own when the line names it outside the hybrid's name, in a spelling read
here or as the token the row quotes in its detail (a `CURVEP256` row beside `SecP256r1MLKEM768` is `CURVE-256`). A
token a row quotes that stands on its line only inside a hybrid group's name (`MLKEM1024`, a part of
`SecP384r1MLKEM1024`) is the group's and states no level for a name that stands on its own: an ML-KEM row on
`ML-KEM, or SecP384r1MLKEM1024` is `PQ-LEVEL-UNSTATED`, on `ML-KEM-512, or SecP384r1MLKEM1024` it is
`PQ-BELOW-TOP`, and on a line that names the group alone it takes the group's class. A row the report calls
`VULNERABLE` or `BROKEN` is of the family its primitive names: a curve's name inside the detail of a row whose
primitive is of no elliptic-curve family (the token `RSA_P256_SIGN` of an RSA row) states no curve, a
Diffie-Hellman or DSA word inside the detail of an RSA or elliptic-curve row (`RSA_FFDHE_GROUP`) states no family, and a
post-quantum, hybrid or hash-based name inside its detail (the token `RSA_MLKEM1024_select`, the argument in
`EVP_PKEY_CTX_new_from_name(app->lms, "EC"`) never makes a classical row post-quantum or hash-based. Where the
line names several levels of the row's family, the weakest is taken, and a hybrid row takes
the weakest of the hybrids its line names (a `SecP384r1MLKEM1024` row on a line that also accepts `X25519MLKEM768`
is `HYBRID-RFC10024`, and on a line that also accepts `mlkem768x25519` it is `PQ-BELOW-TOP`). Weakest is by this
order, which is not the order a report lists its rows in: `CURVE-256-CA`, `CURVE-256`, `EDDSA`, `CURVE-OTHER`,
`RSA-LT-3072`, `DH-OR-DSA` (the classes the built-in policies deny), `RSA-SIZE-UNKNOWN`, `RSA-SIZE-STATED`,
`PQ-PRE-STANDARD`, `PQ-LEVEL-UNSTATED`, `OTHER` (the ones neither passes), `CLASSICAL-ROOT-SIZE`,
`HYBRID-RFC10024`, `PQ-BELOW-TOP` (allowed to a date), `HYBRID-TOP`, `HASH-BASED-SIG`, `PQ-TOP`. A file name on the
line counts as text: `see mlkem1024.go` gives a generic ML-KEM row the level 1024. A row with a `key` field (a key,
certificate or keystore entry parsed by `pq_discover`) is graded from its primitive and that field alone: no line,
subject, alias or neighbouring key is read for it. A key the report calls `VULNERABLE` or `BROKEN` is of the family
its primitive names there too: a post-quantum name in its `key` field never makes it post-quantum. A row with a `dependency` field (a `Cargo.toml` or `package.json`
dependency) is graded from its primitive alone: it names a library, so its line, its detail and the name it was
given state no key size and no level. A row whose `evidence` is `file` (a PEM block, a keystore entry, an OpenSSH
key line) is graded from its primitive and detail alone: no number and no name beside it on its line is read for
it. A line that starts with `#`, `//`, `/*`, `*`, `--` or `;` keeps its class and is marked `comment line`; a C
preprocessor line starts with `#` and carries the mark too.

**RSA sizes.** A row parsed from a key (a certificate, a public key, an OpenSSH key, a keystore entry) has the
length of its modulus, whatever that length is: `RSA-LT-3072` below 3072 bits (a 384-bit key too) and
`CLASSICAL-ROOT-SIZE` from 3072 (a 20000-bit key too). Every other RSA row has
only what text states, and text never makes a row `CLASSICAL-ROOT-SIZE`: a stated size below 3072 is `RSA-LT-3072`, a
stated size of 3072 or more is `RSA-SIZE-STATED`, and no stated size is `RSA-SIZE-UNKNOWN`. The built-in policies
give both of the last two REVIEW. `RSA-LT-3072` is the class of every RSA key below 3072 bits, which
`top-level-2026-12` fails and `transitional-ir8547` allows until 2030-12-31, so under the transitional policy a
line that states a small size moves its row from REVIEW to that allowance (a small number before an operator
that is not looked for, `2048 << n`, too), and under neither policy does text
give an RSA row a PASS that lasts past it. A number on a line is an operand of whatever the code goes on to do with it
(`4096 / 2` on the next line, a later assignment), and a smaller number needs no name to be reported by, so a
stated size is shown to the reviewer and is not a measurement; a policy of your own can allow `RSA-SIZE-STATED`
if a line of text is evidence enough for you. A size is stated by the report's `key_size=`, by a size keyword that is a whole name in the row's
detail or on the cited line (`key_size=`, `bits`, `rsa_bits`, `default_bits`, `modulusLength`, `RSA-2048`, `RSA4096`;
not `hashbits`, `aes_key_size`, `aes.key_size` or the token `RSA_HASHBITS4096`; after `rsa` the number ends the
name, so `rsa_4096_vectors` states none), or by a literal argument of the
generating call on that line (`Rsa::generate(2048)`, `rsa.GenerateKey(rand.Reader, 2048)`, Java's `initialize(2048)`
on that line or the next when the line names RSA, `generateKeyPairSync('rsa', { modulusLength: 2048 })`,
`RSA_generate_key_ex`, `EVP_RSA_gen`, `EVP_PKEY_CTX_set_rsa_keygen_bits`). Of several, the smallest is the row's
size. Any other number after a size keyword, at the end of another name or on the two lines either side, can only lower
it (a number before the keyword is not its size): one below 3072 is taken, one of 3072 or more states nothing. So a key sized by a variable is `RSA-SIZE-UNKNOWN`
whatever large number stands near it. A row parsed from a key has its parsed size alone (`RSA-3072`), of any
length. In text a whole
decimal number from 512 to 16384 is taken; a variable, a longer number, a number written with a digit separator, a
fraction or an exponent, a number that starts with `0` (`04000`, `0x1000`), a number that an arithmetic operator
and its operand follow (`4096 / 2`, `4096 * n`, `4096 >> 1`; after a number below 3072 the operators looked for are
the ones `pq_discover` looks for, above), or a value outside that range gives `RSA-SIZE-UNKNOWN`. A
number of 3072 or more is stated (`RSA-SIZE-STATED`) only where it is seen to end, by the rule `pq_discover`
reads sizes with (above):
the end of the line, a closing bracket, a comma, a semicolon, a quote, a comment or a template's end, and for a
number written as a command line or a sentence writes it an option, a word or a full stop; anything else after it
(`4096         * n`, `4096u32 * n`, `4096.e3`, `4096 if strong else n`, an operator at the start of the next
line) gives `RSA-SIZE-UNKNOWN`. In a `.py`, `.pyw`, `.pyi`, `.lua` or `.jl` file `//` is an operator and ends no
number (`key_size=4096 // n`). A type suffix leaves a whole number what it is (`Rsa::generate(4096usize)`,
`Rsa::generate(4096_u32)`, `EVP_RSA_gen(4096UL)`, `rsa_bits = 4096u32;`). In a generating call the literal is the whole argument: up to eight
white-space characters and the closing bracket or comma follow it.

**Curves and levels.** Curve names are read with their boundaries (`P-256`, `P256`, `nistp256`, `secp256r1`,
`prime256v1`, `CurveP256`, `EcdsaP256Sha256`; not `app-256`, `gp256` or `p2560`). On an elliptic-curve row the JWS
names `ES256` and `ES256K` are `CURVE-256`, and `ES384` and `ES512` are `CLASSICAL-ROOT-SIZE`. Brainpool curves are
`CURVE-256` at 256 bits and `CURVE-OTHER` at 384 or 512, also when written `brainpool_p256r1` or `brainpool256r1`.
`EDDSA` is EdDSA named with no curve size, Ed448 included; Ed25519 and X25519 are `CURVE-256`.
`CURVE-OTHER` is also X448 and every curve below 256 bits or binary: P-192, P-224, `secp160r1`, `prime239v1`,
`sect571r1`, `c2pnb163v1`. The classes follow the post-quantum asks and do not grade classical strength: RSA-1024
shares a class with RSA-2048, and P-192 with P-224, so a policy that allows the class until a date allows both.
A level written with a space (`ML-KEM 768`) or after the top level and a `/` (`ML-KEM-1024/768`,
`SLH-DSA-SHAKE-256f/128f`) lowers a row that another name gives the top level; alone it states none, since the
number may count something else (`ML-KEM 768 bytes`). An SLH-DSA level is the number followed by `s` or `f` in its parameter set (`SLH-DSA-SHA2-128s` is `PQ-BELOW-TOP`,
`SLH-DSA-SHAKE-256f` is `PQ-TOP`); the hash name's number is not a level. ML-KEM, ML-DSA or SLH-DSA named with no
parameter set is `PQ-LEVEL-UNSTATED`. `HASH-BASED-SIG` is the stateful schemes: LMS, HSS and XMSS.
`PQ-PRE-STANDARD` is a round-3 name, which is not the FIPS 203, 204 or 205 algorithm: Kyber512/768/1024, Dilithium,
SPHINCS+, the draft hybrids X25519Kyber768Draft00 and SecP256r1Kyber768Draft00, and OpenSSH's `sntrup761x25519`;
OpenSSH's `mlkem768x25519` is graded at ML-KEM-768's level, `PQ-BELOW-TOP`.

**P-256 CA keys.** `CURVE-256-CA` is a CA certificate with a P-256 key. The Chrome Root Program's notice of
2026-12-03 says Chrome stops trusting certificate chains that contain such a key from 2027-03-15; the keys of
end-entity certificates are outside that notice, and so are CA keys on secp256k1 or brainpoolP256r1, which are
`CURVE-256`. The class needs the `ca` field `pq_discover` writes (a `cbom` report has none) and is read from the
certificate file alone: whether that certificate sits in a chain a browser's root store trusts, or in a private one
the notice does not reach, is not read. A key whose `ca` is null (the flag could not be read) is graded as an
end-entity key; `pq_discover` gives that certificate an `unparsed extensions of a certificate` row, which is
REVIEW.

**Reading the cited lines.** `--root` is read as `pq_discover` read it: each part of a cited path is matched against
the folder's own listing by its Unicode NFC form (a name stored decomposed is found; where a folder holds two names
of one NFC form, the report's path names both, so neither is opened); on Windows a name ending
in a dot or a space is reached by its extended-length path; a link, a junction, `..` or an absolute path is never
followed; anything that is not a regular file is never opened. Lines are decoded and numbered as `pq_discover` does
it. A row whose cited line cannot be read carries the hint `cited line not read`, is classed from its primitive and
detail alone, and is never PASS. One line is read for at most 100 of the rows that cite it (`pq_discover` gives a
line one row a primitive, far fewer); the rows past that carry the same hint. Rows that say the same of a line
(one primitive, detail, status, category and `ca`) are graded once, and what a cited line and the two lines either
side of it hold is read once for that line, not once for each row. A file is read once and its lines
are counted by the file, under whatever spellings of its name a report cites it. So a cited line is read at most
100 times whatever the report holds, and the time a report takes is bounded by its size plus 100 readings of the
lines it cites. Without `--root` no cited line is read, a warning says so, and no
row that cites a line is PASS; a row parsed from a key, a dependency row, a row whose `evidence` is `file` and a
row that cites no line (its line is 0, or the row has no `line`) are graded from the row alone, with or without `--root`.

**The policy check.** With a policy, each row gets FAIL, REVIEW or PASS and the command exits 1 on any FAIL, so it
can run as a CI gate. Two draft policies are built in, `top-level-2026-12` and `transitional-ir8547`; they are
written from the advisories and are no authority's policy. `transitional-ir8547` takes its two dates from IR 8547,
which deprecates the quantum-vulnerable algorithms after 2030 and disallows them after 2035; which class ends at
which of the two is this draft's choice: `CLASSICAL-ROOT-SIZE` is allowed to the later date and the other classical
classes to the earlier.

| Class | `top-level-2026-12` | `transitional-ir8547` |
|---|---|---|
| `CURVE-256-CA` | FAIL | PASS until 2027-03-14 |
| `CURVE-256`, `EDDSA`, `CURVE-OTHER`, `RSA-LT-3072`, `DH-OR-DSA` | FAIL | PASS until 2030-12-31 |
| `CLASSICAL-ROOT-SIZE` | PASS until 2031-12-31 | PASS until 2035-12-31 |
| `HYBRID-RFC10024` | PASS until 2030-12-31 | PASS for key establishment |
| `PQ-BELOW-TOP` | PASS until 2030-12-31 | PASS for key establishment and signatures |
| `HYBRID-TOP` | PASS for key establishment | PASS for key establishment |
| `PQ-TOP` | PASS for key establishment and signatures | PASS for key establishment and signatures |
| `HASH-BASED-SIG` | PASS for signatures | PASS for signatures |
| `PQ-PRE-STANDARD`, `PQ-LEVEL-UNSTATED`, `RSA-SIZE-UNKNOWN`, `RSA-SIZE-STATED`, `OTHER` | REVIEW for key establishment or signatures | REVIEW for key establishment or signatures |

A status of `BROKEN` is FAIL under both. A class allowed for one purpose is REVIEW for the other, and a row that
may be either (its category is `signature/kem`) passes on a class allowed for both; a `HYBRID-` class is
key establishment's, since such a row is the half of a group its line names (a hybrid group of another class,
`mlkem768x25519` or a pre-standard one, passes such a row on a class allowed for both). The check fails
closed: a row that is neither key establishment nor a signature is PASS only when its status says what it is (`SAFE`,
or `cbom`'s `112-BIT` and `WEAK-RNG`, which are not quantum findings), and an allowance until a date passes key
establishment and signature rows only: a private key in source is not read, and the class a name beside it gives
it passes nothing. A row whose kind or contents were not read (a
private key, an encrypted keystore part, a library of more than one algorithm, a block that did not parse), a
key establishment or signature row that names a library and, in brackets, the algorithms it holds with `/`
between them, as `cbom` and `pq_discover` write one
(`NaCl (Curve25519/Ed25519)`, `noble curves (ECC/EdDSA)`, with brackets inside the list or an open one too: which
of them is used was not read), a row that lacks its primitive (one with no letter and no digit, white space alone
included),
category or status, a row whose status is not one a report gives (`SAFE`, `112-BIT`, `WEAK-RNG`, `PQ-PENDING`,
`REVIEW`, `VULNERABLE`, `BROKEN`, spelled so), a row whose line is not a line number (text, `null`, or below zero), a row
whose class is not one of
the seventeen above, and a row whose cited line was not read are REVIEW. A denial comes first, and an allowance
that has run out is one: a row whose class or status the policy denies, or whose class was allowed until a date
now past, is FAIL whatever it lacks (a row graded with no `--root` too, on the class its own words give it). A row whose status in the report is `REVIEW`, or is not one a report gives,
is never PASS, whatever its class: it is FAIL where the policy denies its class or an allowance has run out, and
REVIEW otherwise, so a block or a list member the report did not read does not pass on a name its label or detail
quotes. Each file
the report lists in `files_not_read` or `files_not_parsed` is a REVIEW row of its own (`file not read`, `file not
parsed`; one name or one object where a report writes a list is a list of one, and only an `unparsed` row whose
own status is `REVIEW` stands in for its file's), and a report whose verdict is `NOT-ANALYSED` gives a REVIEW row too, so the check never comes out all PASS
over a report that lists a file as not read or not parsed. What a report leaves out by its rule is not a row: the
folders it skips (`not_scanned`) and the links it does not follow are named in the result (`out_of_scope`, and a
line of the markdown; a link count is a whole number up to 10^12, and anything else in its place is not counted),
and nothing in them is graded. `--skip-tests` leaves out the rows of files in a folder named `test`,
`tests`, `testing`, `fixture` or `fixtures`, of files whose name starts with `test_` or ends with `_test.py`,
`_test.go` or `_test.rs`, and of `conftest.py`, in any case; a file the report did not read or parse is a REVIEW
row with it too, and the result records `skip_tests`. The command refuses a file that is not a report, a
`--policy` given an empty name, and a
report or policy file nested deeper than 900 levels (exit 2); called from
Python, `build` gives an input that is not a report one REVIEW row, `not a report`, sets no limit on depth, and
takes as its policy what `load_policy` returned. The fields this tool writes (`report`, `triage`, `hint`,
`incomplete`, `policy_verdict`, `policy_reason`) are its own: one that a report's row carries is dropped, never
shown as a result. The command prints in UTF-8; `main` called from Python prints in the encoding of the
stream it is given, a character it cannot hold escaped. An output file that cannot be written is an error,
exit 2. REVIEW does not change the exit code: read
`policy_counts`. `--policy FILE` takes your own in the same JSON
shape: `deny`, `kem` and `signature` are lists of classes, `deny_quantum` a list of statuses, `allow_until` an object
of class to a date written YYYY-MM-DD, and `name` its name. A field of another name (a misspelled `deny` would
deny nothing) or one given twice, an unknown class or status, a value of another type and a date in another
form are refused, exit 2.

On set 54, on a pre-release build, a stratified read of 109 rows outside `OTHER` found 104 graded right. The rules
of this release were then written with those rows in view (the class `CURVE-OTHER`, the weakest-level rule, the
primitive's family over a stray RSA token, and the rules above), so those figures are tuning data: this build's
precision on code it was not tuned on is not measured.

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

# Changelog

Every report carries the version that produced it (`tool_version`). From 1.1.0 on, the version changes whenever a
report on some tree can change, so two reports of one version came from the same detection rules; reports labelled
1.0.0 came from several revisions of the code and can differ. Each entry says what can make a report differ from the
version before.

## 1.1.7

Every command now refuses, with exit 2 and before anything is written, an output that is another name of a file the
run writes or reads or of the signing key (a hard link, or a name that differs only in case, in Unicode form or in
the dots and spaces at its end), a stream of a file on Windows, and a document of the scanned tree that is headed
with this tool's name and is not one of its reports. A command whose output does not reach standard output (its
reader has closed the pipe) ends with exit 2 and one line on standard error. A markdown report shows a character that
reorders the text around it as its escape, in text as in a code span.

No existing tool finds anything differently: on every tree, `no_egress_auditor`, `key_provenance`, `cbom` and `sbom`
give the findings, components and verdicts 1.1.6 gives. Every report's `findings_digest` differs from 1.1.6's,
because the digest covers `tool_version`. Three commands are new:

- `pq_discover`: cryptography discovery in Rust, Go, Java, Kotlin, Scala, JavaScript, TypeScript, C and C++ source,
  TLS and SSH configuration, `Cargo.toml` and `package.json`, in `cbom`'s component shape
  ([docs/TOOLS.md](docs/TOOLS.md), which lists the file names in scope; a file of another name is not read and not
  listed). Every line is read, whatever its length, in time that grows with the length and no faster; UTF-16 and
  UTF-32 source is decoded by its byte-order mark. It parses certificates, certificate
  requests and public keys (PEM or DER, every certificate of a file that holds several, the cA flag of each
  certificate, the RSA modulus as its bit length), names
  every PEM block it does not read, and reads PKCS #12, JKS and JCEKS keystores without a password: clear
  certificates and the algorithms that protect the rest. It reads OpenSSH public keys in `*.pub`, `authorized_keys`,
  `administrators_authorized_keys` and `known_hosts`, line by line or in RFC 4716 blocks, in UTF-8 or UTF-16. A
  key line is a type and a blob that is exactly a key of that type, with no field or byte after the key, and every
  key on a line is a row, one written inside quotes or brackets, after a name and `=`, or in a header line of
  an RFC 4716 block too (the quoted value of an authorized_keys option apart), and a line that holds a control
  character is named, in a comment too; an OpenSSH
  certificate is its certified key and a `REVIEW` row for the key that signed it and its signature, which are not
  read. A classical group named beside a hybrid group on one line is a row of its own, and so is a curve below 256 bits or
  a binary curve. RSA, ECDSA, ECDH, Ed25519, Ed448, EdDSA, X25519 and X448 are matched as a whole part of an
  identifier too (`Ed25519KeyPair`, `KEY_ALGORITHM_RSA`). In a configuration file a TLS group list is accounted for
  member by member, in every spacing and quoting of its directive, with the directive's words on one line or a
  line end apart, with comments taken out, up to its `;` or the next directive, and onto the lines it goes on to: a
  member no rule names whole is a `REVIEW` row, and so are `DEFAULT` and `auto`. Every row parsed from a key carries a `key` field,
  a dependency row carries a `dependency` field (it names a library and is graded from its primitive alone), and a
  row that stands for a thing held in a file carries `evidence: "file"` and is graded without the line it cites. A
  PEM block that holds no element or whose body holds a byte that is neither base64 nor white space, and a certificate, a certificate request, a public key or a keystore that holds
  an element or bytes beside the structure its format holds, are `unparsed` rows; so are bytes after a trusted
  certificate that are not OpenSSL's trust data, and bytes that are not text outside the PEM blocks of a key file.
  What it does not read in a certificate, a request, a public key, trust data, a keystore's attributes, MAC values
  and aliases, or a key file in UTF-16 or UTF-32, is swept for the object identifiers of the key algorithms it
  names: one found there is an `unparsed` row, and a certificate that names a key algorithm outside its key and its
  signature keeps its rows and gains an `unparsed part of a certificate` row. An RSA key is read as two integers
  and nothing else, under an identifier whose parameters are NULL or absent. A certificate's version and validity,
  a request's version, a signature algorithm's parameters and the parameters of an RSASSA-PSS or RSAES-OAEP
  identifier are held to the shapes their standards give them, and an object identifier, a BOOLEAN and a NULL among
  a keystore's unread values to theirs. A PKCS #12 container of any type is its type and content and
  an encrypted one a version and three elements, a JKS or JCEKS private key entry holds one protected key, and a JKS file holds private key entries
  and trusted certificates and no other kind of entry; a JCEKS secret key entry is a `REVIEW` row, and it and the
  entries after it are not read. Lengths and object identifiers are read in DER only; a certificate's extensions are read in the
  shape RFC 5280 gives them, and one in another shape gains an `unparsed extensions of a certificate` row; an EC
  key's parameter is a curve or is named by its identifier, and its key is a point of that curve's size; an RSA
  modulus is a positive number; a certificate names one signature algorithm in both places; a key of a fixed
  size (ML-KEM, ML-DSA, SLH-DSA, Ed25519, Ed448, X25519, X448) is that size and its identifier has no
  parameters; a keystore's attributes, MAC values and aliases, and OpenSSL's trust data, are held to labels and
  identifiers of a bounded size; an OpenSSH ECDSA key is read when its blob holds the
  curve of its type, in a `.pub` file and beside a PEM block. A certificate request in a DER file is read, and
  so are Cargo's `dev_dependencies` and `build_dependencies` tables.
  A PKCS #12 CRL bag is a `REVIEW` row. Links, junctions and mount points are not followed and are counted, by `cbom`'s rule; a named pipe or
  device is never opened. A file it cannot parse, such as a keystore nested too deep, a manifest that does not parse
  or a key file with a line it cannot read, and a folder it cannot list, are listed in `files_not_parsed` and the
  scan goes on. The clean verdict needs every file in scope read and accounted for: a file not read or not parsed
  gives `REVIEW-NEEDED`. With no file in scope read, the verdict is `NOT-ANALYSED`, exit 2.
- `pq_triage`: a class per component for the post-quantum asks of late 2026, and a policy check that can fail a CI
  run; two draft policies built in ([docs/TOOLS.md](docs/TOOLS.md)). A row's class comes from its own primitive, and a
  row parsed from a key is graded from that key alone; for other rows the cited line refines only that primitive (its
  parameter set, its curve, its RSA modulus, or the hybrid group it is half of). An RSA row's size is the smallest
  size stated for it, a whole-number literal from 512 to 16384 in the generating call included; a number near it that belongs to
  another name can lower the size and never raise it, and a number that starts with `0` or that an arithmetic
  operator and its operand follow states none. Text never makes an RSA row `CLASSICAL-ROOT-SIZE`: a size below 3072 that a line states is
  `RSA-LT-3072`, a size of 3072 or more that a line states is `RSA-SIZE-STATED`, which neither built-in policy
  passes, and `CLASSICAL-ROOT-SIZE` is a parsed key's modulus of 3072 bits or more. A parsed key of any length is
  graded by the length of its modulus. A token a row quotes that stands on its line only inside a hybrid group's
  name states no level for a name beside the group, and a hash-based name inside a classical row's detail gives
  the row nothing. A size of 3072 or more is
  stated only where the number is seen to end (the end of the
  line, a closing bracket, a comma, a semicolon, a quote, a comment; on a command line an option too), so a form
  the rule does not name states none. Of several classes a row could take, the weakest is taken by an order of
  its own (denied, not established, allowed to a date, allowed). A row whose status is not one a report gives is
  never PASS: REVIEW, and FAIL where the policy denies its class or an allowance has run out. An allowance that
  has run out fails a row whatever it lacks, and an allowance passes key establishment and signature rows only. A
  row that may be key establishment or a signature passes on a class allowed for both. A row that names a library
  and the algorithms it holds is no half of a hybrid group and is never PASS: which algorithm is used was not read. A cited line is read at most 100 times whatever the report holds. Round-3 names (Kyber,
  Dilithium, SPHINCS+ and the draft Kyber hybrids) have their own class, `PQ-PRE-STANDARD`, which neither built-in
  policy passes, and a CA certificate with a P-256 key has `CURVE-256-CA`, which `top-level-2026-12` fails and
  `transitional-ir8547` passes until 2027-03-14, the day before the date in the Chrome Root Program's notice of
  2026-12-03. ML-KEM, ML-DSA or SLH-DSA named with no parameter set is `PQ-LEVEL-UNSTATED`. The policy check fails
  closed: a row whose kind or contents were not read (a private key, an encrypted keystore part, a library of
  more than one algorithm) is REVIEW, and so is a row that lacks a field. `--skip-tests` leaves out the rows of
  test folders and test files and never a file the report did not read. The folders a report skips and the links
  it does not follow are named in the result (`out_of_scope`) and are not rows. A report or policy file nested deeper
  than 900 levels is refused. A row whose status in the report is `REVIEW` is never PASS, whatever
  its class. The cited lines are read from `--root` as `pq_discover` read them; a
  row whose line cannot be read says so and is REVIEW, as is every row that cites a line when no `--root` is given.
  One line is read for at most 100 of the rows that cite it and a file is read once, under any spelling of its
  name, so a report takes time in proportion to its size.
  Each file a report lists as not read or not parsed is a REVIEW row in the check, in whatever shape the report
  writes the list. An empty `--policy` is refused. A result field that a
  report's row carries (`policy_verdict`, `hint`) is dropped, and a curve's name in the token of an RSA row states
  no curve, nor a Diffie-Hellman word a family. An output file that cannot be written is an error, exit 2.
- `lms_report`: a detached RFC 8554 LMS signature over any report file, checked against a pinned public key
  ([docs/SIGNING.md](docs/SIGNING.md)). Reports are still signed by the existing signer, unchanged.

`timestamp check` takes `--tsa-cert`: with it, the TSA's signature on the token is verified against the certificate
you pin, offline and with no new dependency; no chain is built ([docs/ADAPTERS.md](docs/ADAPTERS.md)). Without it,
`timestamp check` prints what 1.1.6 printed, with one line naming the new option.

Precision of the two new tools: PRECISION_CORPUS.md, set 54 (one AI reader, pre-release build).

The signed example, `examples/signed/egress.json`, is still the one version 1.1.6 signed. Its findings, verdict,
target and subject digest are 1.1.7's; it was not signed again, so its `tool_version` is 1.1.6.

## 1.1.6

Every report's `findings_digest` differs from 1.1.5's on every tree, because the digest covers `tool_version`.
Against 1.1.5, `cbom`'s statuses, its CycloneDX output, the VEX and CSAF documents, `sbom`'s package URLs and
what some `key_provenance` and `cbom` findings say can differ, in the ways below. `cbom` also inventories hashes
1.1.5 did not, so a tree can have components 1.1.5 did not report. A `cbom` component is one primitive with one
status on one line, so where a status changes the number of components can change in either direction, and so can
the verdict: `x = hashlib.sha256(b"a", usedforsecurity=False).hexdigest() + hashlib.sha256(b"b").hexdigest()` is one
`SAFE` component and `NOTHING-VULNERABLE-FOUND` (1.1.5: `REVIEW` and `GROVER-REDUCED`, two components,
`REVIEW-NEEDED`); with `opts = {"usedforsecurity": False}`,
`x = hashlib.md5(b"a", **opts).hexdigest() + hashlib.md5(b"b").hexdigest()` is two components, `BROKEN` and
`REVIEW` (1.1.5: one, `BROKEN`). Every `key_provenance` finding carries a new field, `cryptographic_key`.
The auditor and `sbom` read package files in more spellings than 1.1.5 did, so a tree whose package files name an
index, a registry, a proxy or a repository in one of them has findings 1.1.5 did not give, and `unlisted_imports`
can hold names starting with an underscore; both are described below. The auditor also reads templates as the files
they render, Python star imports and spelled-out reflection, more argv forms, loads written without a web scheme and
more script forms, the actions, includes and shared libraries a CI pipeline fetches, and leaves out what a Dockerfile
`RUN --network=none` runs; `key_provenance` reads key names in every spelling, reads a key body under armour, files of
interface text and provider credentials by the rules below, and gives `REVIEW` for an archive it did not read to the
end; `cbom` reads algorithm names joined into one word and does not count a message as a use. So a tree
can have findings, components and verdicts 1.1.5 did not give, and lose some 1.1.5 gave; each is described below.

**Package files are read as the program that uses them reads them.** In 1.1.5 each reader matched the plain
spelling of a line. A source written another way its program accepts was not reported, so a tree could be `CLEAN`
while its installer would use an index the report did not name. In 1.1.6 every remote source 1.1.5 reported in these
files is reported again, of its kind, on its line and in its words, except where an entry below moves a line number,
shows a finding's text past 120 characters to show a host whole, or lists a repeated finding once, and except in seven
cases where 1.1.5's reading was not the file's: a file named by `-c` on a requirements line that also names a `-r` is not read, since pip follows the
`-r` alone, so what 1.1.5 reported in it is not reported, nor a URL so named as a requirements file fetched; a Pipfile source at `pypi.org` with the host in capitals is
the default index and is not reported; a
conda package 1.1.5 read inside a `- pip:` list that had ended is reported as a conda package; a conda channel is
named without the comment after it; a conda item that goes on over the next lines is named whole; a source in a
`pyproject.toml` tool table is reported on the line of its own string (1.1.5 took the first line holding its text,
which could be a longer address on an earlier line); and in a conda flow list over lines that holds a `]` or a quote
1.1.5 paired wrongly (`['a]', ...`), which ended its reading of the list early, the items after it are named as YAML
reads the list, on the list's first line, not as 1.1.5 read the lines one by one. Each file is also read as its own
reader reads it, which adds findings:

- **Requirements files**, as pip's parser reads a line: every option on it (`--pre -i URL`, `--no-index -f URL`,
  `--hash=... -i URL`), `-e` attached to its value, abbreviated or quoted (`-egit+https://...`, `--edit ...`,
  `-e "git+..."`), an include after another option or in quotes (`--pre -r more.txt`, `-r "https://..."`), and
  `--pypi-url`. On a line with several options, 1.1.5's finding for the line is kept and each option pip also takes
  from it is a finding of its own (`-i URL -r URL` is an index and a fetched requirements file). A continued line is
  joined as pip joins it. A file whose first two lines name an encoding (`# coding: utf-7`, PEP 263) is decoded in
  it, as pip decodes it. A finding names the option's own value when the first 120 characters of the line do not show
  it. An include whose path is written with a backslash is read as pip reads it, the backslash an escape character
  (`-r a\b\r.txt` names `abr.txt`); when that file is not in the tree, the note names the path as written, what pip
  reads, and the file the backslashes would separate if the tree holds it, which pip does not read from that line. An
  option of pip's requirements-file parser that takes no value (`--pre`, `--require-hashes`, `--prefer-binary`) does
  not take the include after it, and one that takes a value takes the next word whatever it starts with (`--index-url
  -r x.txt` includes no file, as pip reads it). An option that parser does not know (`--no-deps` or `--upgrade`, which
  pip refuses in a requirements file) takes the next word only when it does not start with `-`. An include in a
  comment is not read.
- **`pip.conf` and `pip.ini`**, as configparser reads them for pip: `:` for `=`, `_` for `-` and a leading `--` in
  the key, the key in any case, a value that goes on over indented lines, and every word of a value that can name a
  place: its first word, and each later word with a `/` or `\` in it, as an address or a path has (configparser keeps
  a comment after the value as part of the value, and its words, `#`, `default` or `e.g.`, name no index). `proxy` is
  reported.
- **`.npmrc`**, as npm's ini reader reads it: the key in quotes or with `[]` after it, a byte-order mark or other
  white space JavaScript trims around it, and any `<scope>:registry`, the scope written with `${NAME}` included.
  `proxy` and `https-proxy` are reported.
- **`.gitmodules`**, as git's configuration parser reads it: `url` in any case, on the section header's own line,
  continued with a backslash, with its quotes and escapes taken away. A `url` continued on the next line is reported
  once, joined as git reads it (1.1.5 also reported the broken first half).
- **conda environment files**: a quoted item is read as YAML reads it (`''` is a quote, `\x20` a space), a quote
  inside a plain item is part of it (`[a'b, https://...]` and `[a:'b, https://...]` are two items), a plain item may
  go on over the next lines (an indented `---` among them), a comment inside a flow list or on an item's first line
  (`- # mirror` with the item below it) is not part of the item, the top-level keys may be indented or quoted, a
  package or a channel given as a URL is reported (`https://host/channel::numpy`), and `- -r more.txt` in the pip
  list is followed beside the file. YAML this line reader does not follow in the two lists (a flow mapping, a mapping in the channel
  or dependency list, an anchor or an alias, a tag, a block scalar, a complex key, a second document, text on the
  `---` line) is an `unparseable-source` finding saying the file was not fully read, and every address written in
  such a file outside a comment line is reported, from the file's own lines; 1.1.5 passed over those lines. So is
  an address in the channel or dependency list that the reader reads as no source and that is not in a comment
  (a form of item it does not know, such as `numpy[url=https://...]`, or YAML it reads in a way of its own), whether
  it is written out or spelled by a quoted item's escapes (`https:\x2f/`), so the reader never passes an address
  there over in silence; a `file:` address with no host (`file:///`, `file://localhost/`) names a place on this
  machine, as it does in a requirements file, and is not one of these, while `file://host/share/...` is; a channel,
  or a package given as a URL, is still reported whatever its address, as `-f file:///...` is in a requirements
  file (`- file:///opt/ch` under `channels:` gives `conda channel file:///opt/ch`). A line break in
  double quotes after a backslash joins the two lines with nothing between them, as YAML joins them, a pip item that
  holds a line break is not followed, and an item longer than its finding's text has each further address in it
  named on its own row. The file is fully read only when every line of it is written the plain way: in the channel
  and dependency lists, one item to a line, plain or in quotes that close on the line (in double quotes, with no
  escape), at one indentation, a `- pip:` list one level in, a flow list on one line, each item read where it stands,
  and no pip item ending in a backslash (pip joins it to the next item); under any other key, a line that leaves no
  quote and no flow list open and starts no value with an anchor, alias or tag; and the line reader reaches every
  item the plain form reads, on its line, a flow list's included, and nothing more. Any other line (an item over
  lines, a list inside the list, a mapping, `--no-binary :all:`, which YAML reads as a mapping, a quote or flow list
  left open under any key, text the line reader takes for the start of one) makes it not fully read, and every address in it is shown in some finding's text (a comment line is left out only where no
  other line of the file holds a quote or a block scalar, either of which can hold a line that starts with `#`): as
  written, as double-quote escapes spell it wherever they stand, across lines an escaped line break joins, and as
  pip joins an item that ends in a backslash to the next item (blank and comment lines between them are not in
  what conda hands pip; inside a flow list, over lines or on the line after `pip:`, in `{pip: [...]}` and under a
  quoted `"pip":` key; a quoted item over lines as YAML joins it; a line break YAML puts inside an item, or a
  literal block scalar, giving pip a line of its own), an include so joined or so made followed. A finding's text runs past its 120 characters where
  that is needed to show a host whole. A network share, asked of the location as pip reads it (a `file:` URL's escapes such
  as `%5C` decoded, `\` read as `/`, an option's value as pip's shell-style split leaves it, so an editable however
  its option is spelled, `-efile://`, `--pre -e`, `--edit`): `//host/...`, `//?/UNC/host/...`, `//./UNC/host/...`,
  `file://host/...`, `file:////host/...`, `file://localhost//host/...`; given as a requirement, as a requirement's location or as a conda package or channel is a source, as is a location pip takes
  from the environment (`pkg @ ${URL}`, `http${S}://...`, `git+${REPO}`, `-e${X}`; not a version, `numpy==${V}`), in
  a requirements file and in a conda pip list. Every tox configuration (tox.ini, setup.cfg's `[testenv...]`,
  pyproject's `[tool.tox]`, tox.toml) is read as tox reads it for these sources too: its `deps` (of each
  `[testenv...]` and `[pkgenv]` section, and of tox.toml's `env_run_base`, `env_pkg_base` and `env.<name>`; a
  tox.toml `deps` or `requires` that is not a list of strings is reported as not read; factor conditions
  with braces taken off, a value's comments taken off, `{[section]key}` substitutions read where they stand: a whole
  line is the value's lines; inside a line, a one-line value is put in place and a value of several lines is read as
  its own lines, reported on the line holding the substitution; a substitution that names its own value is left as
  written, as tox refuses it, and substitutions nested ten levels deep or more or making more than 200,000 lines or eight
  million characters, each copy charged before it is made, make the file not fully read (what lies within the
  limits is read); `{env:NAME:default}` read as the variable and as its default,
  a default holding another `{env:...}` included), its `requires`, an index or find-links set for pip, or for uv
  through tox-uv, through `setenv` (`PIP_INDEX_URL`, `PIP_EXTRA_INDEX_URL`, `PIP_FIND_LINKS`, `UV_INDEX_URL`,
  `UV_EXTRA_INDEX_URL`, `UV_DEFAULT_INDEX`, `UV_INDEX`, `UV_FIND_LINKS`, each word of the value, uv's `name=URL`
  form and a default included; a constraints or requirements file through `PIP_CONSTRAINT`, `PIP_REQUIREMENT`,
  `PIP_BUILD_CONSTRAINT`, `UV_CONSTRAINT`, `UV_BUILD_CONSTRAINT` or `UV_OVERRIDE` as a requirements file, and a proxy through `PIP_PROXY`,
  `HTTPS_PROXY`, `HTTP_PROXY` or `ALL_PROXY`, as a network location; a share in tox.ini and setup.cfg; a URL or a share in `set_env` in tox.toml and
  pyproject's native `[tool.tox]`, TOML's `{replace = "env", default = ...}` included), every address written in
  `install_command` (each URL with a network scheme, `localhost` included, a variable, a token or an IPv6 host inside
  it, the `bzr+lp:` and `git+user@host:path` forms pip clones from, and each share, wherever it stands in a word:
  after an option or a group of option letters, glued to one, after an `=`, `@`, a quote, a bracket or a comma, in a
  variable set before the program, in an `{env:NAME:default}` default or a shell default `${NAME:-...}`; which option or variable takes it is not told apart, so an address pip
  never fetches, such as a `-t` target, is named too, as an address the command names; a local folder, a local
  `file:` URL and a variable with no default name nothing; each distinct command is read once and reported on the
  line of each section that holds it), `[DEFAULT]`'s values read once, when an environment takes them, rather than
  once per section, and its `-r` and `-c` includes, followed
  in the tree with tox's `{toxinidir}`, `{tox_root}` and `{/}` put in place, and named as not read otherwise, the
  note saying when the include is under a folder tox makes when it runs, is filled in from an environment variable,
  or holds a substitution this reader does not resolve. An include written with a backslash (`-r{toxinidir}\ci\r.txt`,
  written straight after `deps=`, after a factor condition and its space, or after another option) is named as
  written, on its line, with what pip reads it as, and not followed. A chain of requirements includes of any length is
  followed, and a tox.toml that cannot be opened is reported as a file that could not be read. So are a share as a
  Pipfile `path` or `file`, a uv source's `path` (in list form too) and `[tool.uv.pip]`'s index and find-links, an npm
  `file:////host/...` (the only npm spelling npm opens on another host), the NT-namespace names for a share that
  Windows opens and this reader knows
  (`//?/GLOBALROOT/Device/Mup/host`, `//?/GLOBALROOT/Device/LanmanRedirector/host`, `//?/GLOBALROOT/??/UNC/host`,
  `//?/Global/UNC/host`, `\??\UNC\host`; a name reaching a share through another object is not read), the bare VCS schemes pip clones from (`-e git://`,
  `svn://`) and a VCS scheme with a `-` in it (`hg+static-http://`).
- **`package.json`**: a URL or a repository with its scheme in any case, the form `git@host:org/x.git`, `gist:`,
  and a hosted shortcut in any case (`GitHub:org/x`).
- **Pipfile**: the default index is told by its host, in any case (`https://pypi.org.other.example/` is another
  index; `https://PyPI.org/simple` is the default index, which 1.1.5 reported as a source; 1.1.5 looked for the
  text `pypi.org` anywhere in the address), and every table of packages is read, not only `[packages]` and
  `[dev-packages]`.
- **`pyproject.toml`**: every address written in a string under `[tool.uv]`, `[tool.poetry]`, `[tool.pdm]`,
  `[tool.pixi]` or `[tool.hatch]` is reported, once, on the line that holds it: a string that is one address (a list
  of sources, `[tool.uv.pip]`, an override or a constraint, a Pixi `channel`, an index in an environment variable)
  and an address inside a command (Hatch and PDM scripts, Pixi tasks) alike, except under the keys that hold an
  address for people (`homepage`, `repository`, `urls`) at the top of a tool's own table and of Pixi's project
  tables (in a table of packages such a word is a package's name), the keys uv uploads to (`publish-url` and
  `check-url` in `[tool.uv]`, an index's `publish-url`), `[tool.hatch.publish]` and Hatch's metadata hooks
  (`[tool.hatch.metadata]`, which fill in `urls` and the readme). Not reported either: the `help` and `description` of
  a PDM script or a Pixi task written as a table, the `description` of a Hatch environment, a comment inside a
  `pattern` or `regex` value, and an address on this machine inside a command (`localhost`, an IPv4 address in
  127.0.0.0/8 in the forms `inet_aton` reads such as `127.1` and `0x7f.1`, the same mapped into IPv6, `[::1]`,
  `0.0.0.0`, `[::]`). A requirement written in a multi-line string is reported on the line its text starts on. A
  `build-system.requires`, dependency group or extra that is not a list is named as what it is, on its key's line
  (1.1.5 named each "an extra"), and `optional-dependencies` or `dependency-groups` that is not a table is reported as
  not read.
- **`setup.cfg`**: a one-line list is split at `;`, as setuptools splits it, so `wheel; x @ https://host/x.whl` is
  two requirements.

A value of another TOML type where a table, a list or a text is expected (`source = 5`, `url = 5`, a date as a
Pipfile package's version, `[tool.hatch] metadata = 5`) is passed over, or written as its text; 1.1.5 stopped every
tool with exit 2 on several of these. A Pipfile that is not TOML is reported on the line the parser names, on every
Python; at the end of the document (a string or a list left open) that is the line after the file's last line feed,
as the parser counts lines; 1.1.5 named line 1 on Python 3.11 to 3.13, where the error carries the line only in its
message.

`sbom` lists the packages these readings add: a Pipfile category's, the second of `a; b`, an editable in any
spelling. The spec of an editable after other options is the editable as pip reads it (`--pre -e git+https://...`
is `-e git+https://...`), and it gets no registry package URL. An editable continued on the next line is named as
pip names it (1.1.5 kept the white space after the name, `r.git  `), and `-e=X`, which pip refuses, names no
package.

**A file the run can name and not read is reported.** On Linux and macOS a folder can be listed and not entered
(mode `r--`): its file names are seen and nothing in it can be opened. 1.1.5 passed such files over without a word,
so every tool was clean over them. In 1.1.6 each is a file that could not be read: an `unparseable-source` finding
in the auditor, listed among the files not parsed by `cbom` and `key_provenance`, and `INCOMPLETE` in `sbom` when it
is a manifest. A named pipe, a socket or a device with a name the tool reads is never opened and is reported the
same way; 1.1.5 left it out uncounted.

**`unlisted_imports` names a third-party module whose name starts with an underscore** (`_pytest`,
`_cffi_backend`). 1.1.5 left every such name out. The private modules of the standard library (`_ssl`, `_socket`)
are told apart by a list written out for Python 3.11 to 3.15 and are not listed, nor are three private names that
are no package anyone installs: Python 2's `_winreg`, the `_dummy_thread` of Python 3.0 to 3.8, and `_typeshed`,
which exists only in type stubs.

**No line break from the tree reaches a report's text.** In the markdown report and on the console a file name
holding U+0085, U+2028, U+2029 or another C1 control is shown with the character written out (`\x85`, ` `);
1.1.5 wrote out the C0 controls and the characters that reorder text, and let these through.

**`no_egress_auditor` and `key_provenance` list a finding once.** Two matches that give the same file, line, kind
and detail (and, for `key_provenance`, the same `cryptographic_key`) are one finding, so the number of findings on a
tree can fall against 1.1.5 and never rises for this reason. 1.1.5 listed each match: `index_url = ''` and
`find_links = ''` under `[easy_install]` in one `setup.cfg` were four identical findings, each `key` field of a
minified JSON file holding many records on one line was one more identical finding on that line, and several
addresses in one notebook cell's saved HTML output were one identical finding each.

**`key_provenance`: a credential shape inside a string that spans lines is reported on its own line.** 1.1.5
reported it on the string's first line, so a shape on line 76 of a module docstring was reported at line 1. 1.1.6
finds the shape in the string's source text and reports the line it is written on. A shape spelled with escapes is
not in that text as written: when no shape of its kind is written as it stands there and is not a mask there, it
keeps the first line of its string, or of its part inside an f-string (text with no field between it, a plain string
joined to the f-string included, is one part). Inside an f-string on Python 3.11, which gives every part of an
f-string the f-string's own position, the line can be another line of that f-string.

**`key_provenance`: a mask elsewhere in a string does not hide a credential shape.** A Python string literal holding a
provider credential's shape and, elsewhere in it, a run of eight or more `x`, `X` or `*` (a masked example on another
line, a rule of asterisks in a docstring, `password=******** token=ghp_...`) is reported; 1.1.5 read the whole literal
as masked and reported nothing. A shape is read as masked when the run of characters without a space that holds it
in the literal's value has such a run (`AKIAXXXXXXXX...`), and a shape that is a mask in the literal's source
text never takes the line of a finding.

**`key_provenance`: a file named like key material holding no private key says so.** 1.1.5 worded it "contents not
recognised as PEM", which a PEM certificate or certificate request under such a name contradicts. 1.1.6 words it
"no private key was recognised in its contents", which is what was checked.

**`key_provenance`: a key name is read in every spelling.** 1.1.5 matched a key word only between underscores, so
`apiKey`, `clientSecret`, `x-api-key` and `spring.datasource.password` were not reported in any file it reads. 1.1.6
reads camelCase, PascalCase, hyphenated and dotted names when a key word is the name's last word and the value (in a
configuration or `.env` file, its text before a comment) holds no space (in a `.env` file, camelCase only), so
`adminPassword: Zq8vRt2LmN4pXw7K  # set before deploy` is reported. A name for where keys are kept or what one is called there (`keyStore`,
`key-alias`), a set of characters (`_chars`) and a keyboard key (`KeyPress`, `key_code`) are not key material in any
spelling (1.1.5 reported `key_code = 'K12'`). `- password: X` in a YAML list (with a digit in the value) and each
string in a JSON array under a key-named member (`"api_keys": ["..."]`) are reported; an entry of dashed words is a
name except in a list of passwords or passphrases, and in a list named for a use of tokens (`refresh_tokens`) an entry
is reported when it holds a digit. A public key (`PUBLIC_KEY = "MFkw..."`, `"public_key"` in JSON) and a password hint
(`password_hint: Wonderland1`) are not (1.1.5 reported both). A quoted YAML reference (`"{env:DB_PASSWORD}"`) is not a
literal (1.1.5 reported it).

**`key_provenance`: an archive not read to the end is not clean.** An archive not opened (a `.7z`), one holding an
archive it cannot open or an archive nested past the fourth level, or one over 16 MiB under an archive's name makes
the verdict `REVIEW` (exit 1) beside any other file, or alone when part of it was read, and the markdown says why;
1.1.5 gave `NOTHING-FOUND` there. A tree holding only such an archive, with nothing in it read, is `NOT-ANALYSED` as
before.

**`key_provenance`: a JSON file the parser refuses is not clean.** A `.json`, `.jwk` or `.jwks` file whose text the
parser refuses (a comment, a trailing comma, a cut-off file, an integer of more than 4,300 digits), as
`tsconfig.json`, `.vscode/settings.json` and `devcontainer.json` are often written, is listed in `files_not_parsed`
and makes the verdict `REVIEW` (exit 1); it is searched for private-key armour only. 1.1.5 counted it as read and did
not list it, so a tree holding only such a file, with no armour in it, gave `NOTHING-FOUND`, a secret assigned in it
unread.

**`key_provenance`: a literal through `binascii`'s decoders is read.** `SECRET_KEY = binascii.unhexlify("...")`,
`binascii.a2b_hex("...")` and `binascii.a2b_base64("...")` are read as a literal bound to the name, as
`bytes.fromhex` and `base64.b64decode` are; 1.1.5 gave `NOTHING-FOUND`.

**`key_provenance` and `cbom`: what is a key body under armour.** 1.1.5 took a run of 40 or more base64 characters
within reach of private-key armour, or one that starts as a DER key starts, as a key body, so a long name, a hex
digest or an upper-case word (`MIME = ...`) written after the armour in a docstring or in a detector's own code was a
hard-coded cryptographic key (`CWE-321` in VEX and CSAF). 1.1.6 still looks for the body anywhere in the text after
the armour up to the next `-----END` or armour line, whatever stands in front of each line and however its lines are
broken, so a key in a patch that removes it, in a log, in markup, in a string joined on one line, after a web address
or glued to one, or commented out is found, and under a legacy encrypted key's `DEK-Info:` header the first run that
mixes upper case, lower case and digits is the body whatever it decodes to. A name in code, an upper-case word or
heading that does not decode as DER, a hex digest, a long name followed by `.`, `,` or a backtick and a path from a
root folder (each unless it is as long as a whole body line, and the path unless a key's first line starts after one
of its `/`), a word, path or placeholder under a `DEK-Info:` header that does not mix upper case, lower case and
digits, a public key (a DSA, Diffie-Hellman, explicit-curve, RSA-PSS or RSA-OAEP one included) and a certificate, each
under 64 KB, an SSH public key and a picture or archive written in base64 are a key body in neither tool, and a key
written in DER under 64 KB, or a PKCS#12 file, after one of these is found, except, after a public key, a certificate
or such a file, a key whose first line is joined to the letters or digits before it, and a key in base64url joined by
`/` or `+` whose first part, up to its first `-` or `_`, is shorter than 40 characters and does not start `MI`, `MH`
or `MC`. A PKCS#12 file written in base64 is a key in both tools, whatever it holds and whether its own length and its
ContentInfo's are written in DER or in BER (left open, or in the long form of up to 15 length bytes). A web address is
read as any other text, so a run in one of 40 or more letters, digits, `+` and `/` that mixes upper case, lower case
and digits, an object written in its path included, is read as a body.

**`key_provenance`: files of interface text.** A `.properties` file named as a bundle (`messages`, `LocalStrings`,
`Bundle`, `ValidationMessages`, `ApplicationResources`, `MessageResources`, `Language`, `plugin`, then a locale) or
holding mostly interface text under dotted keys is read as a bundle: interface text under a dotted key there
(`login.password=Passwort`, `prompt.password=Password`) is not reported, nor is one capitalised word, an upper-case
letter followed only by lower-case letters, under any key in a file named `messages` (1.1.5 reported
`password=Passwort` in `messages_de.properties`); every other value is read as in any configuration file, so
`SMTP_PASSWORD=Welcome1` and `SMTP_PASSWORD=Summer 2024!` in such a file are reported. A word with digits after it
under a dotted key (`login.password=Passwort1`) is interface text only in a file named as a bundle, so
`mail.smtp.password=Spring2024` in an `application.properties` of interface text is reported. In a translation folder or a
framework's file of interface text, a value with a credential's or a key's shape is reported. A message with a
placeholder (`Unbekanntes Element: %s`) is not a key in a configuration or `.env` file (1.1.5 reported it); a
placeholder in a comment after a value does not make the value a message.

**`key_provenance`: a provider credential under any key-word name.** `aws_access_key_id=AKIA...` in a configuration or
`.env` file is reported (1.1.5 did not report it), as is a provider credential under a hint, a file or a path name
(`stripe_key_hint`, `api_key_file`); a masked one is not (in a JSON file a masked value without a space under a key
name is reported, among the known false findings in the README). A configuration value is read as masked by its text
before a comment, so a mask in a comment after it (`password: Zq8vRt2LmN4pXw7K  # ********`, `# format:
AKIAXXXXXXXX...`) does not hide it and a shape in the comment does not make a masked value real; a `#` or `;`
inside quotes is text of the value, and in a double-quoted string in a `.env`, YAML or TOML file so is a quote escaped
with a backslash (`PASSWORD="see \"vault\" #********"` is masked). Outside a `.env` file, a value in quotes with a
comment after it (`password = "Zq8vRt2LmN4pXw7K"  # rotated`) is read as it is without the comment; 1.1.5 read
neither. A value whose text before its comment is empty assigns nothing and is not reported (`password:  # set me`,
`PASSWORD=""  # required`; 1.1.5 reported both). A `;` that starts a value without quotes, and outside YAML a `#`, is
read as the value when text follows it directly or after white space as one run of eight or more characters holding a
digit and no `://` (`password = #Zq8vRt2LmN4pXw7K`, `password = # Zq8vRt2LmN4pXw7K`), as 1.1.5 read them.

**`key_provenance`: names that hold a secret are not printed.** A finding's detail names what it reports; a name that
itself holds text shaped like a secret (a JSON member named `token_ghp_...`) is replaced by "a name not shown here (long,
or shaped like a secret)", where 1.1.5 printed it, and so is a provider's credential shape joined to the
rest of a name by `_` (`AKIA..._PASSWORD`). Findings are listed by file, line, kind and detail. A file
with many MAC calls keyed by a local name is read in time in proportion to it.

**`cbom`: `usedforsecurity=False` is read inside a `**` dictionary.** `hashlib.new('md5', **cast(Dict[str, Any],
{"usedforsecurity": False}))` was `BROKEN` in 1.1.5 and is `REVIEW` in 1.1.6, as the same flag written as a keyword
is. A dictionary is read when the file settles every key in it: written out on the line, or under a name the file
binds once and uses only as `**name` (see [docs/TOOLS.md](docs/TOOLS.md)); otherwise the hash keeps its status.

**`cbom`'s post-quantum statuses follow NIST IR 8547** (final, October 2026). AES at every key size, SHA-256,
SHA3-256, SHAKE128 and BLAKE2s, ChaCha20, ChaCha20-Poly1305, Salsa20, Camellia and libsodium's secret-key and
hashing modules are `SAFE`. SHA-224 and SHA3-224 are `112-BIT`, a new status: NIST disallows the 112-bit level in
2030. Falcon (FN-DSA) and HQC are `PQ-PENDING`, a new status: their NIST standards are not final. The status names
are listed, with their sources, in [docs/TOOLS.md](docs/TOOLS.md). Neither new status changes a verdict. DSA,
which IR 8547 Table 2 does not list, stays `VULNERABLE`. RIPEMD-160, Blowfish and RC2 are `REVIEW`, not NIST
algorithms and not classed by strength (1.1.5: `BROKEN`); scrypt and PBKDF2 through PyCryptodome are `REVIEW`, as
through hashlib (1.1.5 also gave each a `SAFE` component); the round-3 names Kyber, Dilithium and SPHINCS+ are
`REVIEW` and named as the round-3 schemes (1.1.5: ML-KEM, ML-DSA and SLH-DSA, `SAFE`); Lamport and an unnamed Merkle
signature (`MerkleSigner`) are `REVIEW` (1.1.5: `SAFE`), a Merkle tree is no component, and `xmss` is
`XMSS (hash-based)`. So `cbom` on this package gives `REVIEW` for its own signer's class name. A
`usedforsecurity=False` declaration makes a hash `REVIEW` only when it is `BROKEN` or `112-BIT`, so
`hashlib.sha256(..., usedforsecurity=False)` is `SAFE`, and a tree whose only `REVIEW` component was such a call is
`NOTHING-VULNERABLE-FOUND`. Components are sorted with `112-BIT` and `PQ-PENDING` between `REVIEW` and `SAFE`, and
the scope statement names the source of the statuses.

**CycloneDX `nistQuantumSecurityLevel` is written only where it is settled**: 0 for `VULNERABLE`, `BROKEN`,
`WEAK-RNG` and `112-BIT`, and for a `SAFE` component the category IR 8547 Tables 6 and 8 give its named primitive
(AES-128 1, AES-256 5, SHA-256 2, SHA-384 4, SHA-512 5, SHA-512/256 2, SHA3-256 2, SHA3-384 4, SHA3-512 5,
SHAKE128 2, SHAKE256 5). Where neither settles it the field is left out.

**`cbom` inventories SHA3-384, SHA-512/224 and SHA-512/256.** `hashlib.sha3_384`, and `hashlib.new` or `hmac.new`
with `"sha3_384"`, `"sha512_224"` or `"sha512_256"` in any spelling hashlib accepts (`"SHA512-224"`), gave no
component in 1.1.5; with them every name in `hashlib.algorithms_guaranteed` is read. SHA3-384 and SHA-512/256 are
`SAFE` and SHA-512/224 is `112-BIT` (IR 8547 Table 8). pyca's `hashes.SHA3_224`, `SHA3_384`, `SHA512_224`,
`SHA512_256`, `SHAKE128` and `SHAKE256`, and PyCryptodome's `Crypto.Hash.SHA3_224`, `SHA3_384`, `SHAKE128` and
`SHAKE256`, are reported as the primitive they name. 1.1.5 reported nothing for those pyca calls beyond the
library's import, and for those PyCryptodome imports only the library, as `REVIEW`, which the named primitive now
replaces as it already did for `Crypto.Hash.SHA256`; a tree whose only `REVIEW` was such an import can be
`NOTHING-VULNERABLE-FOUND`.

**`cbom` reads algorithm names joined into one word.** An IANA cipher suite name is read part by part
(`TLS_RSA_WITH_RC4_128_SHA` is RSA and RC4; `TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256` is ECDH, RSA and AES-128), as are
signature names that join a hash and a scheme (`sha1WithRSAEncryption` is SHA-1 and RSA), the JWA name `RSA1_5`,
`x448`, `ed448`, `ECDHE` and `DHE` in OpenSSL suite strings, and the curve names `P-224`, `P-256`, `P-384` and
`P-521`; 1.1.5 did not read them this way (`TLS_RSA_WITH_RC4_128_SHA` gave it no component). MD5 and SHA-1 named in a
string are read where the string is a value: an assignment, a default, an argument, a dictionary's value, a return, a
`yield`, a comparison that does not refuse it, and a list or table of algorithm names (`HASH = 'md5'`, `if alg !=
'md5': raise`, `CHOICES = ['md5', 'sha256']`, `{'MD5': b'...', 'SHA-1': b'...'}`). They are `BROKEN`, and `REVIEW`
when the string is passed with `usedforsecurity=False` or is the hash of an HMAC (below). These are not read: a
dictionary key, except in a table keyed only by algorithm names whose values are neither words for people nor
placeholders, a value being one when it is empty, holds white space, or holds an ASCII letter and is neither an
algorithm's name nor hex with a digit in it (`{'md5': 16}`, `{'md5': True}`, `{'md5': '3020300c...', 'sha1':
'3021...'}`, `{'md5': '0a', 'sha1': '1f'}` and `{'md5': 'ГОСТ', 'sha1': 'ГОСТ'}` are read; `{'md5': 'MD5 (legacy)'}`,
`{'md5': 'checksum'}`, `{'md5': 'bad', 'sha1': 'bad'}`, `{'md5': 'F', 'sha1': 'E'}`, `{'md5': '', 'sha1': ''}`,
`{'md5': False}` and `{'md5': 0}` are not); a subscript; the name a lookup takes (`obj.get('sha1')`); a field, column,
widget or header name, given by position or by any keyword other than `default`, `server_default`, `onupdate`,
`value`, `algorithm` and `digest` (`Column('md5', ...)`, `Column(String, name='md5')`, `Field(alias='MD5')`,
`namedtuple('H', ['md5'])`, `df.drop(labels=['md5'])`, `add_header('X-Checksum-Sha1', v)`); label text (`text='MD5'`);
the left side of `in`; a file suffix; an address, other than an algorithm identifier in a W3C XML signature or
encryption namespace on `w3.org` (`http://www.w3.org/2000/09/xmldsig#sha1` is read;
`https://www.w3.org/TR/xmldsig-core1/#sec-SHA-1` and `https://example.org/w3.org/2000/09/xmldsig#sha1` are not); what
a test expects to be absent (`assertNotIn(alg, ['md5'])`); `md5`, `sha1` or `sha-1` standing in a string as a word of
its own, alone or set off from the rest by a hyphen (`'md5'`, `'SHA-1'`, `'rsa-sha1'`, `'dsa-sha1'`, `'RSA-MD5'`,
`'sha1-rsa'`, `'hmac-sha1'`, `'DIGEST-MD5'`, `'SCRAM-SHA-1'`), where the string is given straight to a call a test
expects to fail: an argument of a method named `assertRaises`, `assertRaisesRegex` or `assertRaisesRegexp` on any
object (unittest's, or one of a class in the scanned code) or of pytest's `raises`, under any name an import gives
pytest or its `raises`, an argument of the call a `lambda` given to one of them makes, and, in the body of a `with` or
`async with` over one of them, an argument of every statement of the body that is only a call, whichever of them the
test expects to fail (`self.assertRaises(ValueError, hashlib.new, 'md5')`, `pytest.raises(ValueError, make,
alg='md5')`, `with pytest.raises(ValueError, match='md5')`, `with pytest.raises(ValueError): hashlib.new('md5')`, and
a `with pytest.raises(ValueError)` body of `hashlib.new('md5', data)` then `check(x)`, where the `'md5'` is not read);
a hash a check refuses (an `if` that ends in `raise`, `return False` or `assert False`, `assert alg not in (...)`, and
a list, tuple or set bound once to a name, written as it is or made by `frozenset`, `set`, `tuple` or `list` from one,
that only such checks read: `LEGACY = frozenset({'md5', 'sha1'})`, then `if a in LEGACY: raise`); and a list, tuple or
set, in either of those forms, assigned to a name that says it holds what is refused, wherever the code reads it, and
a list, tuple or set checked with `in` inside a function so named (`WEAK_HASHES = ['md5', 'sha1']`; `WEAK =
frozenset({'md5'})`, then `hashlib.new(sorted(WEAK)[0])`; `def is_weak(alg): return alg in ('md5', 'sha1')`). Such a
name holds, as a word of its own, one of `weak`, `insecure`, `unsafe`, `broken`, `bad`, `deprecated`, `unsupported`,
`banned`, `blocked`, `blocklist`, `blacklist`, `deny`, `denied`, `denylist`, `disallow`, `disallowed`, `forbid`,
`forbidden`, `prohibited`, `reject`, `rejected`, `refuse`, `refused`, `exclude` or `excluded`, or `not`, `no` or `non`
before an allow word, and no other allow word (`allow`, `allowed`, `allows`, `enable`, `enabled`, `permit`,
`permitted`, `accept`, `accepted`, `support`, `supported`, `use`, `used`, `uses`, `default`, `defaults`):
`NOT_ALLOWED` is such a name, `ALLOW_WEAK_HASHES` and `BLOCKCHAIN_HASHES` are not, and their hashes are read. Where a
test expects a call to fail, a signature algorithm's name that joins the hash and the scheme with `with` is read, as
it is anywhere (`'sha1WithRSAEncryption'`, `'MD5withRSA'`, `'SHA1withECDSA'`, `'ecdsa-with-SHA1'`, `'dsa-with-sha1'`),
and so is what the test computes or passes in another form: a hash made in an argument or given as hashlib's
constructor or pyca's hash (`self.assertRaises(ValueError, check, hashlib.md5(pw).hexdigest())`, `with
pytest.raises(ValueError): hashlib.md5(b'x')`), a string given to a call inside the expected call or inside a lambda's
call (`use(load(x, 'md5'))`, `lambda: use(load(x, 'md5'))`), a lambda whose body is not a call (`lambda:
hashlib.new('md5').digest`), any other statement of the body, an `await` among them (`tok =
hashlib.sha1(secret).hexdigest()`, `await client.digest('md5')`), the body of a `with` over any other call named
`raises` (`with self.raises(ValueError)`), a call to a function, not a method, named `assertRaises`, and every other
algorithm, at the expected call too (`hmac.new(b'k', 'md5', 'sha256')` there keeps SHA-256). A list that holds
`default`, `plain`, `login` or a SASL mechanism name (`ntlm`, `gssapi`, `anonymous`, `external`, `xoauth2`,
`oauthbearer`) beside a single bare hash name (`('default', 'md5')`, `('PLAIN', 'md5')`) is taken for a list of field
names and its hash is not read; a list that holds `none`, `auto`, `off`, `disabled` or `null` beside the hash is a
list of choices and is read, also when it holds one of those field-name words (`['off', 'md5']`, `['default', 'off',
'md5']`), and a list whose hashes are all mechanism names is a list of mechanisms and is read (`['PLAIN',
'DIGEST-MD5']` is `BROKEN`, `['NTLM', 'CRAM-MD5']` is `REVIEW`). An `if` that ends in a bare `return`, `return None`,
`sys.exit()` or `continue` may be the branch that accepts, so what it compares is read. A variable or function named
`md5` is not a finding. More forms of a call are read: `from ssl import PROTOCOL_TLSv1`, pyca's `hashes` and
`algorithms` under another name or imported by class, `subprocess.run(args=[...])`, an openssl or ssh-keygen command
given as one string to `subprocess` or `os.system`, `getattr(hashlib, 'md5')`, `hashlib.new(f'md5')` and `from hashlib
import *`.

**`cbom`: the hash of an HMAC is `REVIEW`.** MD5 or SHA-1 given as the hash of an HMAC, a one-time password or an
HMAC-based KDF, at the positions named here, is `REVIEW` ("the hash of an HMAC"), where 1.1.5 gave `BROKEN`, or no
component for a form it did not read (the hash passed as `from hashlib import sha1`, by `getattr` or through
`functools.partial`, pyotp's `digest='sha1'`, and Django's `salted_hmac`). The positions are each library's documented
signature: the third argument or `digestmod=` of `hmac.new`, `hmac.HMAC` and PyCryptodome's `HMAC.new`; the third
argument or `digest=` of `hmac.digest`; the second argument or `algorithm=` of pyca's `hmac.HMAC`; the first argument
or `algorithm=` of pyca's `PBKDF2HMAC`, `HKDF`, `HKDFExpand`, `ConcatKDFHMAC` and `KBKDFHMAC`; the third argument or
`algorithm=` of pyca's `TOTP` and `HOTP`; the fourth argument or `hashmod=` of PyCryptodome's `HKDF`, and the sixth
argument or `hmac_hash_module=` of its `PBKDF2`; the first argument or `hash_name=` of `hashlib.pbkdf2_hmac`; the
third argument or `digest=` of pyotp's `TOTP` and `HOTP`; and `algorithm=` of Django's `salted_hmac`. Each is read
under any name an import gives it (`import hmac as h`, `from hmac import new`, `from
cryptography.hazmat.primitives.hmac import *`, `from cryptography.hazmat.primitives.twofactor import totp`), through
`functools.partial` (under any name an import gives it, one inside another included), and with the hash given as a
string, as hashlib's constructor (`hashlib.sha1`, `from hashlib import sha1`), as pyca's hash (`hashes.SHA1()`), by
`getattr` or in a lambda. `TOTP` and `HOTP` are pyotp's unless an import says pyca's, and a position after a starred
argument is not read (`hmac.new(*a, k, 'md5')` is `BROKEN`). A PyCryptodome hash module imported by name (`from
Crypto.Hash import SHA1`) is `REVIEW` where every use of it in the file is such a hash; one imported by its dotted
name (`import Crypto.Hash.SHA1`) keeps its status. The names `hmac-sha1`, CRAM-MD5 and SCRAM-SHA-1, alone or in a list
of mechanisms (`['NTLM', 'CRAM-MD5']`), and an XML signature identifier `...xmldsig#hmac-sha1` are `REVIEW` too. The
same hash anywhere else is `BROKEN`: another argument of these calls (`hmac.new(hashlib.md5(k), m, 'sha256')`,
`HKDF(..., salt=hashlib.md5(x))`), `hmac.compare_digest`, a hash that reaches an HMAC or a KDF through a variable (`D
= hashlib.sha1`, then `hmac.new(k, m, D)`), a library that computes an HMAC under another name (itsdangerous's
`Signer(digest_method=hashlib.sha1)`), a KDF built on a hash and not on an HMAC (pyca's `ConcatKDFHash`), and a
function or method of the code's own (`make_hmac(key, msg, 'sha1')`, `hmac_cache.put(k, hashlib.md5(d))`). A function,
class or method of the code's own that has one of the names above (`HMAC`, `HKDF`, `HKDFExpand`, `PBKDF2`,
`PBKDF2HMAC`, `ConcatKDFHMAC`, `KBKDFHMAC`, `pbkdf2_hmac`, `salted_hmac`, `TOTP`, `HOTP`, or `new` called on a name or
attribute named `hmac` in any case, such as `self.hmac.new`) is read as that library's, so a hash at its position is
`REVIEW`.

**`cbom`: the text of a message is not a use.** A string given by
position to a printing, logging, warning or test-failing call (`print`, `log.info`, `warnings.warn`, `pytest.fail`;
the names are in [docs/TOOLS.md](docs/TOOLS.md)), or to a call whose name ends in `Error`, `Exception` or
`Warning`, or given as an `assert`'s message, is not read (`log.info('RSA failed')` gives no component; in a file that imports a cryptography
library 1.1.5 gave it RSA
`VULNERABLE`),
nor is a name assigned a phrase that names no algorithm (`PS256 = 'bus line'`). As in 1.1.5, a string that reads as
a phrase is not read, wherever it stands and whatever it names (`'falling back to RSA'`, `'SHA1 with RSA'`); the rule
is in [docs/TOOLS.md](docs/TOOLS.md). An OpenSSL cipher list longer than 64 characters, written with `:` and no white
space, is read item by item, as a shorter one is
(`ctx.set_ciphers('ECDHE-RSA-AES128-GCM-SHA256:ECDHE-RSA-AES256-GCM-SHA384:DES-CBC3-SHA:RC4-SHA:AES128-SHA')` gives
3DES and RC4 `BROKEN`; 1.1.5 gave no component for it). A name that only holds a number or a
loop's item and is named after a vulnerable or broken algorithm is `REVIEW` where nothing else in its file shows that
algorithm (`es256 = 1`: `REVIEW-NEEDED`, where 1.1.5 gave `VULNERABLE` and `MIGRATION-NEEDED`). A name the code calls,
calls through, passes on, gives as a default, uses to key a table of functions or compares before making a call keeps
its status (`rsa.sign(m)`, `sign(rsa)`, `def f(k=rsa)`, `{Kind.RSA: sign}`), as does a function or class whose name
is read as an algorithm's name (`def rsa(m)`, `class Ed25519Signer`; `class RSASigner` and `def rsa_sign(m)` give no
component). A name bound to a number and
passed on through another variable (`chosen = Alg.RS256`, then `sign(algorithm=chosen)`) is `REVIEW`.

**`cbom`'s self-scan line names both checks it leaves out.** For a file whose bytes are the running `cbom.py`, line
endings aside, the token sweep and the armour (PEM) check are not run and the syntax-tree pass is, as in 1.1.5; the
Markdown report's line now says so: "Self-scan: token sweep and armour (PEM) check suppressed for this tool's own
source", where 1.1.5 named the token sweep only.

**No source text in a `cbom` report.** A component found by name shows the matched token (`token "aes256" in a
string literal`), never the rest of the string, in the JSON, the markdown, the console and the CycloneDX
`entrovouch:detail`; 1.1.5 showed the whole literal.

**`cbom` takes time in proportion to the file** where a module imports `random`, `hmac` or `secrets` in many
functions; the components are the same.

**A hard-coded cryptographic key is `CWE-321`.** With `--key-provenance`, the VEX and CSAF documents make one
`CWE-321` statement (Use of Hard-coded Cryptographic Key) for the findings marked `cryptographic_key`: a private key
recognised in a file, in armour or in a JSON Web Key, a literal a key class is built with, and a key the source
holds reaching the key of a MAC, signer or cipher. They make one `CWE-798` statement (Use of Hard-coded
Credentials) for the other findings: literals that may be passwords or tokens, files named like key material in
which no private key was recognised (a certificate, a public key), the password of a key-derivation call, and keys
derived from a function parameter. The class is read from the finding's fields, not its wording; a finding without
`cryptographic_key` is `CWE-798`.

**A PyPI package URL writes each run of `-`, `_` and `.` in the name as one `-`**, as the purl type definition
for PyPI says: `zope.interface` is `pkg:pypi/zope-interface`, where 1.1.5 wrote `pkg:pypi/zope.interface`, and
`a__b` is `pkg:pypi/a-b`. Only names holding a `.` or a run of separators change. `sbom` is run against the purl
project's published test data for the cases it can produce (see CONFORMANCE.md).

**Signing and log appends wait for the lock on Windows.** 1.1.5 asked Windows for the state lock in a way that gives
up after about ten seconds, so when more than about ten processes signed with one key, or appended to one log, at the
same moment, some of them stopped with `Resource deadlock avoided` and their signatures or entries were never made.
No leaf was reused and no log was damaged. 1.1.6 waits until the lock is free, as it already did elsewhere, and
waits only for a lock another writer holds: any other failure to lock is raised at once.

**Verifiers give their documented answer on malformed input.** A report body nested too deep to serialise, and a
statement whose predicate cannot be put in canonical form, are `TAMPERED` (1.1.5 let the error out of the library
calls; the command line was not affected). The log verifiers raise `TlogError` for text holding a lone surrogate,
which JSON allows and UTF-8 does not. `lms_verify` and `hss_verify` take a public key, a message and a signature as
bytes, bytearray or memoryview, and return `False` for an argument of any other type. `verify_report`,
`verify_cbom`, `verify_sbom` and `verify_statement` raise `ValueError` when the root they are given is not a str of
64 hex digits, whatever the report holds; `verify_signature` and `verify_any` raise it for a root that is not a str
(1.1.5 raised nothing for a bytes root), and return `False` for a str that is not a root. The adapters refuse, by
name, a document whose `findings` is not a list of findings, where 1.1.5 stopped with
the general message. None of this changes a report.

**A folder the run cannot list is reported as not read.** 1.1.5 left a folder it was refused permission to list out
of the walk without a word, so a tree whose only network call sat in such a folder was `CLEAN`, and every tool
described the smaller tree. In 1.1.6 the auditor reports the folder as an `unparseable-source` finding and keeps it
in the subject digest as unread, `cbom` and `key_provenance` list it among the files not parsed (`REVIEW-NEEDED`,
`REVIEW`), and `sbom` is `INCOMPLETE` and names it. A skipped folder (`.git/`, `node_modules/`) that cannot be listed
is still named among the skipped folders. When the target folder itself cannot be listed, the auditor, `cbom` and
`key_provenance` are `NOT-ANALYSED` as before, and `sbom` is `INCOMPLETE` where 1.1.5 said `EMPTY`.

**The nesting check before reading JSON and TOML takes time in proportion to the file.** In 1.1.5 a run of `\"`
outside any string took time growing with the square of its length (an 80 KB `package.json` held the audit for about
45 seconds). A string that never closes now takes the rest of the text, or for a one-line TOML string the rest of the
line, as the format's own reader does. Every file both formats accept gives the same answer as before.

**`key_provenance` reads a run of spaces or tabs in time in proportion to it.** In 1.1.5 a run that no line break
follows took time growing with the square of its length in every text file it reads (a 64,000-space run took tens
of seconds), and with its cube in a configuration line whose value holds a quote after such a run
(`k:`, the run, then `x'y`) and in a file that also holds `-----BEGIN` encoded in base64 (each over a minute at 8,000
spaces). Each is now read in time in proportion to its length, with the same findings.

**`key_provenance` reads a long JSON string and a long name in time in proportion to them.** In 1.1.5, in a JSON file
with a finding, a string holding many escaped quotes (a JSON document written as a string) took time growing with the
square of its length (a 75 KB file took over ten seconds), and so did a name that holds a word saying what is keyed
(`config`, `meta`) many times and does not end in `_key` (an 80,000-character name took seconds). Each is now read in
time in proportion to its length, with the same findings.

**Timestamps: the imprint's hash algorithm and the response's status are checked.** `timestamp check` takes a
token's imprint as this report's only when it is over SHA-256, the algorithm `request` asks for, and only from a
response whose status is granted (0 or 1); RFC 3161 section 2.4.2 requires both, and `openssl ts -verify` refuses
both. 1.1.5 compared the digest bytes alone. `request --no-cert` leaves `certReq` out, its DER default, where 1.1.5
wrote it as `FALSE`.

**The issuance log serves no file past its signed checkpoint.** An append that raises before it signs takes away the
tiles and bundles it wrote; files left by a process stopped before signing are refused by `verify_log_dir` and taken
away by the next append. 1.1.5 left them, so a client that falls back to a full tile, as tlog-tiles allows, could
read hashes from a tree never signed. The checkpoint file is read as stored, so one with CR LF line ends fails, as
signed-note requires, and a note with two signature lines of one key name and key ID, or a signature line shorter
than a key ID, is refused. `verify_log_dir` also checks the partial tiles and bundles kept for clients of earlier
checkpoints against the entries, so every one that is kept holds what the entries give for its positions (it cannot
know which earlier sizes were signed, so it does not notice one that is missing), and it refuses a file under a
partial tile's folder whose name is not a width of 1 to 255. An append looks for leftovers in the folders on the
path to its checkpoint's tile, at that index and after it, with a gap before them or without, and at each index after
that tile in turn while one is there, so a run of leftovers that goes on into an index with more digit groups
(`x999/999`, then `x001/x000/000`) is found; its cost no longer grows with the log. A file put anywhere else past
the checkpoint is refused by `verify_log_dir` and is not looked for by an append.

**Package URLs percent-encode every name.** An npm or conda name holding `#`, `?`, `%` or a space was written as it
is in 1.1.5, so `pkg:npm/a#b@1.0.0` named the package `a`. **conda environment files:** an item in quotes is read
without them (and with its YAML escapes read), a comment after the closing quote included, and the list under `- pip:` ends where the indentation returns to that line's, at any indentation
width; 1.1.5 assumed two spaces, so with four, conda packages after it were listed as PyPI packages. The `pip:`
key is read with a comment after it (`- pip:  # mirror`) and in quotes (`- "pip":`); 1.1.5 read such a list as
conda packages, so an `--index-url` or a `name @ URL` in it was not reported.

**CycloneDX: the primitive follows the algorithm, and protocols are protocol assets.** RC4, ChaCha20 and Salsa20 are
`stream-cipher`, ChaCha20-Poly1305 is `ae`, RSA-OAEP and RSA PKCS#1 v1.5 encryption are `pke`, X25519, X448, ECDH and
Diffie-Hellman are `key-agree`, libsodium's secret-key box is `ae`, and the key-derivation functions are `kdf`
(1.1.5: `block-cipher`, `kem` and `other`). TLS versions and TLS certificate verification turned off are
`assetType: protocol` with `protocolProperties` type `tls` (and the version for TLS 1.0 and 1.1); SSL 2.0 and 3.0
are type `other`, since CycloneDX 1.6 has no SSL type, and `verify=False` on a call not shown to be TLS is type
`unknown`. No component carries an empty `oid`. Every bom-ref is unique: where one primitive has two statuses on
one line, each ref ends in `~` and its status (`crypto/MD5/m.py#3~BROKEN`, `crypto/MD5/m.py#3~REVIEW`), where in 1.1.5
two components could share one ref; other refs are unchanged. `executionEnvironment` and `implementationPlatform` are
`unknown`
(1.1.5: `software-plain-ram` and `generic`), a notebook finding names its code cell in `additionalContext` and has no
`line` (1.1.5 wrote the cell number as the line), and a `\` in a file name is kept.

**Line numbers are the lines an editor shows.** A U+2028, U+2029 or U+0085 inside a JSON or TOML manifest's string
moved every later dependency one line down in 1.1.5; and a spec quoted inside an earlier string
(`description = "use \"requests==2\""`, a literal or a multi-line string) took that string's line. Files read line by line keep their own reader's
breaks: a form feed or NEL ends a requirement in a requirements file, as it does for pip, and a NEL ends a line of a
conda file, as it does for YAML 1.1; each is reported on the editor line where it starts. `.npmrc`, `pip.conf` and `pip.ini`
break only at LF, CR LF and CR, as npm and pip read them, and `.gitmodules` at LF and CR LF, as git reads it: 1.1.5
also broke them at a form feed or a vertical tab, so `registry=` followed by one and an address hid the registry.
A requirement written with a TOML escape (`"requests>=2"`) is found on its own line, and a list element is
taken before a key or a single value holding the same text in another table. SARIF results name their base, `SRCROOT`, which carries no path of the machine that ran
the audit. The adapters refuse, by name, a report whose line numbers are negative, whose components are not
components, or whose `scanned_at_utc` has no UTC offset, which would be read in each converting machine's own zone.

**A star import binds what a named import binds.** `from os import *` then `system(...)`, and `from ctypes import *`
then `CDLL(...)`, were not read in 1.1.5, so such a file could be `CLEAN`. Every name a call rule reads off a module
is read through `from M import *` as through `from M import name`: the process starters of `os`, `subprocess`,
`asyncio` and `pty`, the connection and lookup calls of `asyncio` and `socket`, the native-library loaders of
`ctypes` and `_ctypes`, the code loaders of `pickle`, `marshal`, `runpy`, `zipimport` and `code`,
`ssl.get_server_certificate`, `logging.config.listen` and the SAX parsers. A name a module exports on some systems
only is taken as bound on every system. `getaddrinfo` and `getnameinfo` imported by name from `socket` are read as
`socket.getaddrinfo` is. A name the file imports by name from such a module (`from os import system`), or from a
module whose name for it is that callable or a callable the rule reads the same way (`from nt import system` and `from
posix import system` are `os.system`, `from _pickle import loads` is `pickle.loads`, `from _socket import getaddrinfo`
is the lookup `socket.getaddrinfo` makes), is read as that import wherever it is called, whatever a star import, a
parameter or a later binding of the same name does. Such a name called as an attribute of that module (`import nt`
then `nt.system(...)`, `_pickle.loads(...)`) is read as the rule's callable, as `os.system(...)` is, and a name bound
once to a process function written so (`runner = nt.system`, `runner = posix.execv`) is read as a name bound once to
`os.system` is. Where the file imports the name by name both from such a module and from another module, a relative
one included (`try: from subprocess import run` / `except ImportError: from mylib import run`, an `if` body, a
function's own import), a call of it that the import from the rule's module would report is `unresolved-call`. Every
other name a star import binds is bound in source order, as Python binds it, by the statements of the module's body:
an import of it, a `def`, `class`, assignment or `with` target, a star import that binds it. A call in the module's
body, a default value of a function or `lambda` defined there included, is read against the last of those before it:
`system('curl ...')` then `system = print` is still `os.system`, and after a `def`, `class`, assignment, import or
`with` target of the name, the name is the file's own. A call inside a function is read against the binding at the end
of the module's body, or against an import's binding (an import inside an `if` or `try` body included) while a call in
the module's body between that import and the next binding may run the function. A decorator is such a call. Two kinds
of binding may not run, and neither makes a call `CLEAN` that the binding before it reads as a rule's callable. A star
import inside an `if`, `try`, `for`, `while`, `with` or `match` body binds the rule names it binds as if it ran, and
after it a call of a name it binds to something else is `unresolved-call` where the binding before it is a rule's
callable (`from pickle import *`, then `if FLAG:` / `from json import *`, then `loads(b'x')`). After a `for` loop
whose target is the name, a call is read against the binding before the loop, or as the loop's own where none comes
before it, and is `unresolved-call` where that binding or the last one in the loop's body is a rule's callable, unless
both are the same star import's with no other star import between them, which is that callable's finding. A `def`,
`class`, assignment or `with` target inside such a body is not taken to run, nor an import there of a name that is not
a rule's callable. A later star import of a standard-library module binds only the rule names that module exports on
CPython 3.14, for the modules this tool lists (`from json import *` binds `load`, `from math import *` none). A later
star import of a third-party, relative or tree module, of a module the tree holds under a standard-library name (other
than one a rule reads), or of a standard-library module not listed may bind any name, so it does not end an earlier
star import's reading of a rule name: a call of that name after it is `unresolved-call`. A star import of such a
module that no rule reading comes before is not read (`from mylib import *` then `system(...)` is not reported).

**A call reached by a spelled-out reflection is read.** `getattr(os, "system")(...)`, `f = getattr(os, "system")`
then `f(...)`, `vars(os)["system"](...)`, `os.__dict__["system"](...)`, `os.system.__call__(...)` and
`lib = getattr(ctypes, "WinDLL")` are read as `os.system(...)` and `ctypes.WinDLL` are; 1.1.5 left each `CLEAN`. A
process starter, native-library loader or connection call handed to another call as a value
(`functools.partial(subprocess.run, ...)`, `map(subprocess.run, ...)`, `Thread(target=subprocess.run)`) is an
`unresolved-call`. Such a name is read against the binding in force where it is handed on, by the same source order: a
parameter or local of the enclosing function, or a binding of the file's own in the module's body before it, is not
the callable. A name bound to such a reflection is read so for a process starter or a native-library loader; one bound
to a code loader is not (`r = getattr(pickle, "loads")` then `r(data)`, see
[docs/WHAT_IS_READ.md](docs/WHAT_IS_READ.md)).

**A Python file the auditor does not parse gives the same finding on every machine.** 1.1.5's `unparseable-source`
finding named the exception that refused the file (`RecursionError`, `NestingTooDeep`, `SyntaxError`,
`UnicodeDecodeError`), which depends on the stack, the Python version and, for a file declaring `# coding: utf-16`,
its line endings, and the line that exception named. The finding is at line 0 with one of four reasons the tool
decides from the file (it holds a NUL byte, it does not decode, it is longer than 4,194,304 characters, or it is not
valid Python, as the parser reads it, or nests deeper than 1,000 levels), so such a file's findings digest does not
depend on them.

**More argv forms are read.** `asyncio.create_subprocess_exec(*['curl', url])` and other starred list literals,
`loop.subprocess_exec(Protocol, 'curl', url)` and `loop.subprocess_shell(...)`, a list repeated a number of times
(`['nice'] * 3`, `2 * 3 * [...]`, up to 16 words), a `+` chain of any length, a starred chain (`*(['curl'] + [url])`),
`pip3.12` as `pip3`, and `taskset`, `unshare` and `nsenter` as wrappers (1.1.5: `external-url`, with the wrapper in
`unlisted_programs`). `python -m pip ...` and `['pip', ...]` are judged alike. A pip command that asks the package
index (`install`, `download` or `wheel` without `--no-index`, `search`, `lock`, `list --outdated` or `--uptodate` in
any abbreviation pip accepts), that names a share or an address on another machine in any word (a requirement, a
requirements, constraints or editable path, an option's value, pip's own `--cert`, `--cache-dir`, `--log` or
`--proxy`), or that is an install, download or wheel with `--no-index` and a word the line does not spell out, is
`subprocess-net-binary`. Not reported: an install, download or wheel with `--no-index` whose every word is spelled out
and names this machine only; `uninstall`, `hash`, `debug`, `inspect`, `list` and `freeze` naming this machine only;
and `show`, `config`, `help`, `completion`, `cache` and `check`, whose words are names or settings (an address given
to `hash` is not one pip fetches). More than 32 wrappers in a row before a network program are an `unresolved-call`.
`import http` then `http.server.HTTPServer(...)` is an `inbound-listener`. A notebook cell with no `cell_type`, or one
the format does not have (`"Code"`), is `unparseable-source` at its cell number (1.1.5 skipped it without a note), and
the other cells are read as before.

**Templates are read as the file they render.** `deploy.sh.j2`, `Dockerfile.j2`, `Makefile.jinja`, `x.py.j2`,
`x.js.ejs` and every other file named with a template extension (`.j2`, `.jinja`, `.jinja2`, `.njk`, `.hbs`, `.ejs`,
`.twig`, `.erb`) after another type's name is read as that type, and one of a type the auditor has no reader for
(`nginx.conf.j2`) is counted under that type's extension as not read. 1.1.5 read every such file as a page, so the
text outside its tags was taken as displayed text, and a tree of such templates could be `CLEAN` with nothing listed
as not read.

**A load with no web scheme from another machine is reported.** `<script src="//10.0.0.5/app.js">`,
`//intranet/x.js`, `//[2001:db8::1]/x.js`, a later `srcset` candidate, a stylesheet's `url(//10.0.0.5/x.png)`,
`file://host/share/x.png` and `\\host\share\x.png` are `html-external`; 1.1.5 reported a protocol-relative load only
when its host ended in a dotted name, and no `file:` share. A load whose host is a variable (`<script
src="//${CDN_HOST}/app.js">`, `\\%FILESERVER%\share\x.png`) is `html-external` too (1.1.5: no finding); in a `file:`
address `$HOME`, `$PWD`, `$TMPDIR`, `$USERPROFILE` and `%USERPROFILE%` are this machine. Hosts on this machine are
read as before. A comment holding a `<script>` or `<style>` element loads nothing: a commented-out tag manager
snippet, or `{# <script src=...></script> #}`, is not reported (1.1.5 reported a load, and an import in such a
script). A `{# ... #}` inside a block the engine prints as it stands (`{% raw %}`, `{%+ raw %}`, `{% endraw +%}`,
Twig's and Nunjucks' `{% verbatim %}`) is text, and a load in it is reported, as in 1.1.5; in a `.html` page that
holds a `{% ... %}` statement, a `{# ... #}` spanning lines is read as text (Django prints it). `//` in a Vue, Svelte
or Astro template is text, so `<p>Docs // API</p><img src="https://...">` reports the load (1.1.5 blanked the rest of
the line and gave `CLEAN`). In a
JavaScript or TypeScript file, `fetch` with its `(` on a later line and a name spelled with a Unicode escape
(`fetch(u)`) are calls, reported at the name's line (1.1.5: `external-url`).

**Commands in scripts are read where the shell runs them.** A tree can have findings 1.1.5 did not give: a database
client after `env` and settings for its own command (`env PGHOST=db psql`); each `$(...)` and backquoted command in a
here-document body whose delimiter is not quoted (`cat <<EOF` then `$(git pull)`); `timeout` with a decimal duration
(`timeout 2.5 curl ...`, 1.1.5: `script-network-word`); `eval "git pull"` (1.1.5: `script-network-word`); text
`echo` or `printf` pipes into a shell or into `xargs PROGRAM` (`printf 'git pull\n' | sh`, `echo pull | xargs git`);
the command of a batch `for /f ... in ('command')`; a PowerShell parameter written as a prefix
(`Invoke-Command -Comp srv01`) and a program named by `Set-Alias`; and a Bitrise `script` step's `content:` block
(1.1.5: `script-network-word`). Each command inside a quoted command, command substitution or process substitution is
judged on its own, down to eight levels inside one another: in `sh -c "curl -sf http://localhost:8080/health && npm
install"`, `sh -c 'STATUS=$(curl -s http://localhost:8080/health) && kubectl apply -f k.yaml'` and `cat <(curl -sf
http://localhost/ && git ls-remote origin)` the later command is `script-network-command` (1.1.5: `loopback-call`
only; a second substitution of the same command after a loopback call in the first is not read), and a compose health
check written as one command in a list (`test: ["CMD-SHELL", "curl -x proxy:3128 -f http://localhost/health"]`) is
read for its proxy and targets. A PowerShell remote parameter written with a colon (`-ComputerName:srv01`) or after a
script block closed on a later line (`Write-Output (Invoke-Command -ScriptBlock {` ... `} -ComputerName srv01)`
included), a built-in alias (`icm`, `gwmi`, `gsv`), and an install with the index off that names a share on another
machine (`pip install --no-index --find-links //fs01/wheels`) are `script-network-command` (1.1.5: no finding);
`Invoke-Command` given its computer by position, and a cmdlet handed a splat of a hashtable that sets a remote
parameter (`$p = @{ ComputerName = 'srv01' }`, then `Get-Service @p`), are `unresolved-call` (1.1.5: no finding). An
alias set in a function the script dot-sources, or for a parent scope, stays in force. In a Jenkinsfile, Groovy that
reaches the network written on a line with a step (`checkout scm; sh 'make'`, `httpRequest url: '...'; sh 'make'`) is
`script-network-command` (1.1.5: no finding), and so are a step in triple quotes on one line (`sh """wget
https://..."""`, 1.1.5: `script-network-word`), a double-quoted step whose `${ }` holds a quote (`steps { sh "cd
${env.D ?: "/tmp"} && wget https://..." }`, 1.1.5: no finding) and a step after one whose string ends in an escaped
backslash (`steps { bat 'copy a C:\\out\\'; bat 'curl -o C:/t/f https://...' }`, 1.1.5: no finding). An image pulled or
an address written in the Groovy beside a step on its line (`docker.image('node:20').inside { sh 'make' }`, `def u =
'https://...'; sh 'make'; sh 'ls'`) is `declared-remote-source` or `external-url` (1.1.5: no finding). A call named on
a line inside a `'''` or `"""` string that goes on over several lines gives no finding (1.1.5:
`script-network-command`); one inside a `${ }` there that goes on over lines (`def v = """${`, then `new URL(u).text`,
then `}"""`) is `script-network-command`, as in 1.1.5. `curl`, `wget` and `nc` are `loopback-call` only when nothing
can send them elsewhere: `--resolve` or `--connect-to`, a wget `-e` proxy setting,
nc's `-x` or `-X`, or a file of options or addresses (`curl -K`) makes the line `script-network-command` (1.1.5:
`loopback-call`), and `curl file://host/share` is a network command (1.1.5: no finding). A Jenkinsfile's Groovy
comments hold no step: `// sh '...'` and a step inside `/* */` give no finding, after a pattern such as
`/release-.*$/` or a division such as `{ it / 1024 }` too (1.1.5: `script-network-command`); a `/*` inside a quoted,
dollar-slashy or slashy string (`def r = /a\/*b/`, `yield /a\/*b/`) opens none, and a string inside a `${ }` of a
GString, a slashy or a dollar-slashy string (`"${params.U ?: "https://u.example.com"}"`, `$/${m['/$']}/$`) is part of
the string around it. A Makefile whose variable grows past the reading limits is
reported as not fully read (`unparseable-source`) in bounded time, and a long tox `deps` line, or a requirements line
holding a long run of white space or a long list of comparisons, on one line or continued with a backslash, is read in
time in proportion to it, with the same findings. Long lines of defaults (`${X:-docker}` repeated), of commands that
each reach only this machine or only name a program (`foo curl x ; ` repeated), of database clients after closers or
strings or inside one quoted command (`) psql ` and `sh -c "psql ; psql ; ..."`), PowerShell lines opening many blocks
closed on later lines, Makefiles with many empty `+=` lines in conditionals, Makefile lines holding a long run of
spaces (an assignment, a target or a recipe line, with the same reading), and Jenkinsfile lines with long runs of
spaces around a step's name, quotes or parentheses, or with many steps in double or triple quotes, are read in time in
proportion to their length. So are these long runs of one character or a short group of characters on one line, with the same findings: white
space after `new Image` or in an `X +=` line, a stylesheet `@import` or an attribute selector (`[a=` repeated), a
template expression with no closer, a PowerShell alias value or a `Set-Alias` line of many options, a program path of
`+` before an option, a script name of `$a` before `=`, a cmd `if a==b` comparison, an offline install's long argument,
and a key followed by spaces in front of a command. A script that binds many names to created elements or to
`child_process`, one a line, is read in time in proportion to its length, with the same findings.

**What a CI service fetches and runs is a declared source.** A GitHub Actions step's or job's `uses: owner/repo@ref`
in a workflow or an `action.yml` (`uses: actions/checkout@v4`, a reusable workflow `uses:
org/repo/.github/workflows/release.yml@v2`) is `declared-remote-source`, with the reference as written (1.1.5: no
finding); `uses: ./path` names the repository's own files and gives none, and `uses: docker://` is reported as in
1.1.5. A GitLab `include:` of another project (`project:`, with its `ref:` and `file:`), a component, a template or an
address (`remote:`, or `include: 'https://...'`) is `declared-remote-source` (1.1.5: no finding, and `external-url`
for an address, which is now reported once, as the include); `local:` and an include by path give none. A
Jenkinsfile's shared library (`@Library('lib@1.0') _`, `library 'lib'`, `library identifier: 'lib@main', retriever:
...`) is `declared-remote-source` (1.1.5: no finding). So a tree whose pipelines use actions, includes or shared
libraries has findings 1.1.5 did not give, and a pipeline 1.1.5 reported `CLEAN` can give `FINDINGS`. A Dockerfile
`RUN` whose last `--network=` flag is `--network=none` runs with no network: nothing its commands, or the
here-documents it runs, do is reported as reaching the network (1.1.5: `script-network-command` and the other
network kinds); an image it mounts is still `declared-remote-source`, and a here-document it writes to a file is read
as before. The key may be quoted (`"uses":`, `'include':`), a reference or an include entry's value may stand alone on the next
line, and a step whose first key is `- with:` or `- env:` has its `uses:` read as any other step's. A CI variable
named `include` (`variables: include: 'https://...'`) is a variable, not an include: its address is `external-url`,
as in 1.1.5. A `with:`, `env:`, `variables:`, `include:`, `image:` or `services:` key that carries a YAML anchor, a
tag, or both, and nothing else (`with: &w`, `with: !!map`, `variables: &v !!map`, `include: !!seq`, `image: &i`,
`services: !!seq &s`) is read as the same key without them: an input named `uses` or `image` under `with:` and a CI
variable named `include` or `image` under `variables:` are values, not sources (one named `image`, 1.1.5:
`declared-remote-source`), the entries under `include:` are includes (1.1.5: `external-url` for an entry's address),
and the `name:` under `image:` and the entries under `services:` are images (1.1.5: no finding, and
`declared-remote-source` for a tag read as the image). An anchor or a tag ends at white space: a `#` written straight
after it is part of it (`image: !!map#x` carries the tag `!!map#x`), and a `#` after white space starts a comment.
An `include:` whose properties a comment follows after any white space (`include: !!seq`, a no-break space, `#x`)
has its entries read as includes (1.1.5: `external-url` for an entry's address). An `image:`, `container:` or
`services:` key may be quoted (`'image':`), the image may stand alone on the line after `image:` or `container:`
(with an anchor, a tag or a comment on the key's line or not), a flow mapping on the key's line names the image by its
`name:` or `image:` (`image: {name: alpine:3.19}`, `container: {image: node:20}`), and services may be a flow list
(`services: [postgres:16, redis:7]`, one finding naming each image) or entries written as flow mappings (`- {name:
postgres:16}`, `db: {image: postgres:16}`): each is `declared-remote-source` (1.1.5: no finding, and for a tag on the
key with the image on the next line, the tag reported as the image). A flow mapping after a tag names its image the
same way (`image: !!map {name: alpine:3.19}`; 1.1.5 named the whole mapping). A `#` after the key's colon starts a
comment, not an image (`image: # TODO`, 1.1.5: `declared-remote-source` naming the comment). An `image:` under a
quoted `'with':` or `'variables':` key is a value handed on, as under the unquoted key (1.1.5:
`declared-remote-source`), and so are the `name:` below an `image:` and the services entries under such a key
(1.1.5: `declared-remote-source`). At the top of a GitLab file such a key other than `variables:` and `include:` is a
job, and its `image:` and services entries are its own (`env:` then `image: node:20`; 1.1.5: no finding), except a
job named `with:`, whose `image:` is read as an action's input. After a block scalar's indicator (`image: >-`, `image: |`) the image is read on
the next line (1.1.5: no finding for `|` or `>` alone, and the indicator reported as the image when it carries more,
as in `>-`, `|-`, `>2` or `> # note`). A services entry that names a registry with a port or a variable
(`localhost:5000/pg:16`, `$CI_REGISTRY/pg:16`, `postgres:$PG_VERSION`) is an image (1.1.5: no finding), a comment
after a flow list of services may hold brackets, and a flow mapping that names both a service and its image
(`{name: db, image: mysql:8}`) names the image. On the line after `image:` or `container:`, a mapping key of any
spelling (`my image: alpine`, `<< : *defaults`, `a[0]: v`, `a [0]: v`, `"it's": v`, `? key`) and an Azure
container resource's name are not an image, and a job's
`container: py` that refers to a resource whose name stands on the line after `- container:` is a reference, not an
image (1.1.5: `declared-remote-source` naming `py`).
An include entry's `remote:`, `project:`, `template:` or
`component:` that carries an anchor, a tag, or both, with its value on the next line, is `declared-remote-source`
with what it carries read as that value (`include: remote &r`, `include: template !!str`), and the next line is not
read as the entry's value: an unquoted address there is `external-url`, as in 1.1.5 (1.1.5: no
`declared-remote-source` for these). A `library` step may name arguments such as `changelog: false` before
`identifier:`, or write its
arguments on the lines after `library(`, and a `@Library([` list over several lines is reported with its names. A
`RUN --network=none` here-document with no terminator line holds no later instruction: a later `RUN curl ...` is
reported, as in 1.1.5. A pipeline value holding a long run of spaces (`image:`, `include:` and its entries, a command
key or list item, `run:`, `shell:`, an Azure `template:`) and a notebook line that assigns a shell escape (`x = !cmd`)
are read in time linear in the line, with the same reading.

**Package files: a JSON integer longer than Python converts is a file that could not be parsed.** A `package.json`,
a notebook or any other JSON file the tools read that holds an integer of more than 4,300 digits is reported as not
parsed, as any other JSON the parser refuses is (`unparseable-source`, `INCOMPLETE` in the SBOM), and the rest of the
tree is read.

**SARIF and SBOM paths and versions.** A `\` in a file name is part of the name: SARIF writes it as `%5C` and the
SBOM's CycloneDX bom-ref keeps it, where 1.1.5 turned it into a folder separator naming another file. A conda item
pinned to a version and a build string (`python==3.11.5=h123_0`) has that version and the package URL's `build`
qualifier (1.1.5: no version). A PyPI component's `version` is the PEP 440 normal form its package URL carries
(`01.02` is `1.2`; 1.1.5 wrote `01.02` beside `@1.2`). A version is read in ASCII digits, in every package file and on
every Python version: one written in other digits (`a==1.0.1١`, `"a": "1.0.1١"` in `package.json`) is `unknown`, with
the version as declared in `spec`, and a digit run longer than 4,300 digits is kept as written. A component's version
is the same on every Python version and integer-string setting.

**Signing state is read strictly.** A key file or LMS state file with a member given twice, NaN, or nesting past the
shared limit is refused as malformed, as is an LMS type code that is not an integer or an `I` or seed that is not
lower-case hex of its exact length, and a `MerkleSigner` made in memory is held to the seed, height and index rules a
key file is (1.1.5 signed with a key file that gave a member twice). The lock file beside a key stays empty (1.1.5
wrote one byte into it). Key files written by earlier versions load as before. `verify`, `timestamp check` and
`--advance-key` name a folder given as a report, a token or a key as a folder, and `timestamp check` names a token
that does not exist; the exit code is 2 as before. None of this changes a report.

**What a signature covers is stated as it is.** A signature covers a canonical form of the report, not the file's
bytes, so re-indenting, key order, escapes and line endings do not change the result; [docs/SIGNING.md](docs/SIGNING.md)
lists what does not matter and what does, and gives the exact encoding of the signed bytes.

## 1.1.5

Every report's `findings_digest` differs from 1.1.4's on every tree, because the digest covers `tool_version`; the
findings themselves differ only on argv lines that start with a wrapper (`sudo`, `env`, `nohup`, `timeout` and the
others in `ARGV_WRAPPERS`), in four ways.

**A bare number where the program goes is the program.** 1.1.4 read a number such as `4` after a wrapper as one of
the wrapper's own words, for every wrapper, and took the next word as the program: `sudo 4 curl URL`,
`stdbuf 7 wget URL` and `nohup 8 bash -c ...` were reported as running `curl`, `wget` and a shell. Only a wrapper
with an argument of its own reads a number that way (`timeout 5 cmd`); `env 4`, `nohup 4`, `nice 4` and
`stdbuf -o0 4` each run a program named `4` (GNU coreutils 8.32), and sudo stops at its first operand the same way.
A number that is an option's value (`sudo -u 4 cmd`, `nice -n 5 cmd`) is still skipped.

**`sudo -h` is read as sudo's parser reads it.** 1.1.4 read a bare `-h` both as taking the next word and as taking
none, so `sudo -h -g bash -c ls` was reported as running a shell and `sudo -h curl URL` as possibly running curl. In
sudo's `parse_args.c` a bare `-h` takes the next word as the host when that word does not start with `-` and is not
a `NAME=value` setting, and is help otherwise; help with a command is a usage error. 1.1.5 reads the host case as
before (`sudo -h myhost curl URL` runs curl) and the help case as running nothing, and a cluster ending in `-h`
(`-nh`) as help.

**An option with which a wrapper runs nothing counts wherever it stands.** 1.1.4 excused such an option (`sudo -e`,
`sudo -l`) after any word on the line whose meaning was not settled, so `sudo x -g strace -e curl` was reported as
running curl. 1.1.5 excuses it only right after that word, where it may be the word's value (`sudo x -l curl` is
still reported).

**Other readings are read when the first one runs nothing.** When the reading that follows each wrapper's syntax
ran no program, 1.1.4 stopped there. A word the line does not spell out may be an option, and read that way the line
may run a program: `chroot x timeout xargs x x curl URL` runs nothing if x is the new root (timeout's duration would
be `xargs`), and runs curl if x is `--skip-chdir`. 1.1.5 reports such a line as `unresolved-call`, as it reports the
other lines whose program depends on how the options are read.

## 1.1.4

Every report's `findings_digest` differs from 1.1.3's on every tree, because the digest covers `tool_version`; the
findings themselves differ only where this entry says.

A report changes on a tree that imports `profiling`, the standard-library module Python 3.15 added (PEP 799):
1.1.3 listed it among the unlisted imports, and 1.1.4 knows it as standard library on every Python.

Two more changes follow Python 3.15's start-up rules. A `.pth` line that begins with `import` after leading spaces
or tabs is reported as `startup-exec` and analysed, because 3.15 strips each line before deciding to run it; 1.1.3
reported only lines that begin with `import` as written. `.start` files (PEP 829) are read: each `pkg.mod:callable`
line, which 3.15 calls at interpreter start, is reported as `startup-exec`, and the SARIF form's description of
`startup-exec` says so. They are read as `site` reads them: only a name ending in `.start` in that case, as UTF-8
(a file that does not decode has no entry points), with entry names that may begin with any letter; a `.start`
file holding a NUL byte is `unanalysed-artifact`, as a `.pth` file is.

### Programs started from Python

Programs started from Python are resolved alike whichever call starts them.

**Bound names.** 1.1.3 read the program from an argv list whose first word is a literal, inline or bound
(`ARGS = ["curl", url]`), for `os.execv*`, `os.spawnv*` and `pty.spawn` as for `subprocess`. It gave no finding when
the program was a bound name that no literal argv spells out (`os.execv(PROG, [PROG, url])`,
`os.execlp(PROG, PROG, url)`, `os.spawnlp(...)`, `asyncio.create_subprocess_exec(PROG, url)`), nor for
`asyncio.create_subprocess_exec(*ARGS)` with a bound list. 1.1.4 reads a program name bound once to a literal
(`PROG = "curl"`) in place in all of these. A name bound once to a process function (`runner = subprocess.run`,
`sh = os.system`) is that function.

**`executable=`.** The `executable=` keyword of `subprocess` names the program that runs, and is judged in place of
the argv's first word. With `shell=True` it is the shell, and the shell string is reported as before.
- `sys.executable` is Python however it is reached: `from sys import executable`, an alias of sys, `os.sys`,
  `sys._base_executable`, `getattr(sys, "executable")`, `str(...)`, `os.fsencode(...)` or `pathlib.Path(...)` of
  one, or a name bound once to one (a from-imported name the file binds again is not).
- `shutil.which("x")` is x, and the argv's own first word is read too, since it runs when x is absent.
- The third positional argument of `Popen`, and of the calls that pass their arguments to it, is the executable as
  the keyword is, and a name bound to `None` there leaves the argv's own program.
- Any other value not spelled out is a program the line does not spell out. Read as the argv's own first word, a
  line that reaches the network gets one `unresolved-call` naming that word; otherwise an address on another machine
  handed to it is `external-url`.

**Names written as they are.** A literal string is read as written even when it holds U+0000 to U+0003, and a
program name holding one is named with its control picture (U+2400 to U+2403).

**`unlisted_programs`.** A new report field, covered by the findings digest, names each program the tree's Python
starts that is not on the auditor's started-program lists (`PY_NET_BINARIES`, `git`, the shells, Python, the
browser openers and the wrappers). A program those lists do not name but the command rules for script and CI lines
judge (`cargo build`, `mvn package`, `rclone copy`) is named there too, beside the finding those rules give. The field
is written only when it names something, so a report on a tree that starts no such program is unchanged.

### Wrappers

After wrappers (`sudo`, `env`, `timeout`, `nice`, `chroot`, `xargs`, `strace`, `time` and the others, up to 32 in a
row; a line still a wrapper after that is an unknown program) the program is found as their manuals read the line.

- **Options.** An option documented as taking a value skips it, with option clusters read as getopt reads them
  (`sudo -iu root`, `sudo -uroot`). A documented flag takes none, nor does a cluster that reaches an option whose
  optional value is attached only (`xargs -ia`) (`watch -d`, `timeout -f`, `env --block-signal`, and `nice -5`, the
  older `-ADJUSTMENT` form). A long option is read by its unambiguous abbreviation as getopt_long reads it
  (`timeout --kill 1`, `sudo --us root`). An option with its value attached (`-n5`) is followed by no value.
- **A wrapper's own argument** (`chroot NEWROOT`, `timeout DURATION`) is skipped and the program follows it. An
  option whose arity is not documented may also take the word in that place.
- **`timeout DURATION`.** A DURATION timeout's number reader refuses runs nothing: `5 `, `git`, and a negative
  number in DURATION's place (`timeout -- -5 cmd`; before `--`, `-5` is read as an option). Leading whitespace, a
  sign, hexadecimal and `inf` are numbers to it, a number too large for a float is infinite, `-0` is zero, and the
  unit is lower case. A `--` after DURATION is the command, which fails, so nothing runs, unless the word in
  DURATION's place is one the line does not spell out, which may be an option that `--` ends: `timeout x -- 5 curl`
  runs curl when x is `--foreground`.
- **`--`.** After `--` every word is an operand and options are not read again, unless `--` may be the value of an
  option before it whose arity is not documented (`env x -- -v cmd`).
- **`env -S`** splits its string as GNU env 8.32 does: on spaces and tabs only (a newline stays inside a word);
  quotes, and inside single quotes a backslash before a letter env does not know is refused; `\_` between words, the
  escapes env knows, and a word beginning with `#` ending the string. `-Sstring`, `-iS`, `-iSstring` and the
  abbreviations of `--split-string` are read too. A string env refuses, such as one with an unknown escape, an
  unterminated quote or `$` other than `${NAME}`, runs nothing, unless the refusal depends on a value the line does
  not spell out. An `-S` whose string the line does not spell out leaves the program unknown. The string's words and
  the words after it are read again as env's options until env's first operand: a word holding `=` that is not an
  option (a setting), or the command (`env A=1 -u X cmd` runs `-u`, as GNU env does). An f-string is split the same
  way: a word whose written start is an option or a setting is that option or setting, any other word holding a value
  the line does not spell out (or `${NAME}`) may be the program itself, and under `env` a `NAME=value` after `--` is
  still a setting.
- **Options after which nothing runs** (`sudo -l`, `sudo -e`, `sudo -v`, `command -v`, `ionice -p`, `doas -C`,
  `time -V`, the GNU wrappers' `--help` and `--version`, and `env -0`, after which env refuses a command), also
  inside an option cluster (`sudo -lu root`, `command -pv`) or abbreviated (`sudo --li`): no program is read, unless
  a word whose meaning is not settled comes before it.
- **f-string option words.** While a wrapper's options are read, an f-string with a placeholder whose literal start
  is an option or a `NAME=` setting is that option or setting. When the start settles how many words it takes (a
  setting, an option with `=`, or a short-option cluster in which a letter documented as taking a value comes before
  the placeholder: `f"-n{level}"`, `f"-iu{u}"`, `f"--user={u}"`, `f"PATH={p}"`) its value is attached. Any other
  option start (`f"--{o}"`, `f"-i{o}"`) is an option whose arity is not documented, never the program, except under a
  wrapper none of whose options takes a separate value (`setsid`, `nohup`, `command`) or for an option whose optional
  value is attached only (`xargs -i`, `watch -d`), where it takes no word after it. Every other rule sees it, as
  before, as a word the line does not spell out, and an f-string with no placeholder is a literal.
- **Words the line does not spell out.** Such a word, followed by one of its wrapper's own options, a setting, a
  number or `--`, is read as an option (under `env`, followed by a program name, as a setting). Anywhere else after a
  wrapper it is read as the program, and an address handed to that unknown program is `external-url`. That reading's
  findings are the line's.
- **Two readings are not made.** An option whose arity is not documented is not read as taking a following word that
  begins with `-` (`env f"--{o}" -u ssh` reads `-u` as an option), and a value the line does not spell out is not read
  as possibly empty (`f"-u{x}"`, `env -S f"{x}git fetch"`).
- The wrappers after the path given to `os.execv` are read as for the other calls.

### Readings that are not settled, and child interpreters

Where the reading above finds nothing but an address, and another reading makes a network program run (an option
whose arity is not documented, or `sudo -h`, read the other way, or a word the line does not spell out read as an
option), the line gets one `unresolved-call` that says so and names that program, in place of the address finding.

Code handed to a child interpreter that way (`python -c`) is read, once for each distinct code string in each file
(what it yields depends on the file it is in), so it is never left unread. What it does is reported as found when the
program after the wrappers is a word the line does not spell out, and otherwise named in that `unresolved-call`.

- The interpreter's own options are read as CPython reads them: clusters, attached values, `-W` and `-X` values
  (which take the next word, `-c` included) and an unlisted long option's value, ending at `--`, `-h`, `-V` or a
  `--help` option, after which no code runs. The `py` launcher's `-V:TAG` and `-3.14` select a version and are
  passed over. In an `env -S` string holding `${NAME}`, a `-c` after `-W` may also follow a value env drops, and is
  read that way when the reading that keeps every word finds no code.
- Interpreters include free-threaded and debug builds (`python3.14t`, `python3-dbg`, `python_d`), versioned PyPy and
  GraalPy.
- Code written as an f-string is read by its written parts when they parse. A `-c` after `-m mod` or a script name is
  that program's argument, and a module run with `-m` that executes its own `-c` is not read.
- The search is bounded: at most 64 such parses a line, and bounded in steps and in depth. When it stops before it is
  done, up to 64 literal words that could start a command are read as the program in turn, other than the value of an
  option of the wrapper they follow (read where the word before stands, a word the line does not spell out
  included). Only words that can start the program under some reading are taken (a word after the program has
  started, or an address, never is), each child interpreter's code is read once, and the line is flagged when one of
  them reaches the network or, past those 64, when the rest name a program this tool has a rule for: a network
  program, `git`, a shell, an interpreter or a browser opener.

### What is recorded

A program is recorded only as the wrappers' syntax reads it, and only when the line names it: never a word the line
does not spell out in the program's place, an empty name, an option word, a setting, a number or an address, and not
on a line that gets that `unresolved-call` or whose wrappers leave more than one place the program could start. A
program started with no arguments (`subprocess.run("pandoc")`) is recorded and gets no finding. An address on another
machine handed to such a program is reported as `external-url`, unless a rule names what the program does
(`rclone copy`).

### Containers the file builds

A method called on a container the file builds itself (a dict, list or set literal or comprehension, or a `queue` or
`collections` object bound once, named through an import the file does not rebind) is no longer reported as
`unresolved-call`, but only in a file that cannot change what that container or its module is. That is a file that:
- does not reach the module system at all: no `sys`, `importlib`, `builtins`, `__builtins__`, `__import__`, `imp` or
  `runpy`, as a name, an import or an attribute such as `os.sys`;
- cannot rebind any of its names (`globals()[...] = ...`, `from x import *`);
- uses no reflection a reading cannot follow (`setattr`, `delattr`, `vars`, `globals`, `locals`, `exec`, `eval`,
  `compile`, `__dict__`, `__class__`, `__mro__`, `__bases__`, `__code__`, a frame's globals, `mock.patch` or
  `monkeypatch`, `import_module`, `attrgetter`, `getattr` with a name the line does not spell out);
- stores no attribute named like a method it calls on one of its containers or like the class it builds one from
  (`q.get = ...`, `type(q).get = ...`, `m.Queue = ...`);
- does not rebind the module's name (by assignment, another import under that name, `for`, `with ... as`, a
  parameter, `except ... as`, a `def`, a `class`, a `match` capture, a type parameter or `del`) or patch it in place
  (`queue.Queue = ...`, `vars(queue)[...] = ...`);
- and sits in a tree that holds no module named `queue`, `collections`, `_queue` or `_collections` outside `.git` and
  `node_modules`, in folders the audit skips by name (such as `.venv` and `build`) included.

The rule reads one file: another module that patches `queue` is not seen.

### Other changes

A Python file holding an expression nested too deeply to follow is reported as `unparseable-source` (not analysed),
and the rest of the tree is audited.

An in-toto Statement's predicate keeps the signer the report names (`signature_algorithm`, `public_root`), which are
inside the signed body, so a Statement whose signature block is removed verifies `TAMPERED`, not `UNSIGNED`, and one
whose predicate names a signer other than its signature block is `TAMPERED`. A Statement with those two predicate
fields removed as well reads `UNSIGNED`, as a 1.1.3 Statement does; neither verifies. A Statement written by 1.1.3, whose
predicate names no signer, verifies as before. `signer.verify_signature` reads an `expected_root` written in capitals
or with surrounding space as the same root, as `verify_report` and the command line already did, and
`attestation.verify_statement` refuses a root that is not 64 hex digits with `ValueError`, as `verify_report` does,
for a Statement that is otherwise well formed and signed (a malformed or unsigned one is still `TAMPERED` or
`UNSIGNED`, as before). In `key_provenance`, a zip member compressed
with a method other than stored, deflate, bzip2 or lzma (zstd, method 93, which Python 3.14 can open and 3.13
cannot) is not opened on any Python, and its archive is listed as not fully read, so one tree gives one report. No
other detection rule, scope statement or report field differs from 1.1.3.

- `entrovouch.tlog` keeps an issuance log: one line for each report the issuer enters, `entrovouch/issuance/v1
  <findings_digest> <content_hash>`, in a Merkle tree hashed as RFC 9162 defines and laid out as C2SP tlog-tiles
  describes, with checkpoints signed by a separate log key. It enters only a report that verifies `ATTESTED` under the
  root you pin; a report signed and never entered leaves no trace in it. It never rewrites or removes a file a
  checkpoint covers, reads the new tree back before it signs, and never signs a checkpoint smaller than, or
  inconsistent with, the last one; nothing stops someone with write access from replacing the directory.
  `verify_bundle(bundle, vkey, report=report)` checks offline that a checkpoint the log key signed includes an entry
  naming that report (the report's own signature is checked by `verify_report`), and `verify_log_dir` checks the
  whole directory; both return the log's origin without comparing it with an expected one. The log has no witnesses:
  an issuer can show different buyers different histories, and only buyers who compare checkpoints or ask for
  consistency proofs between them can detect it. `detect_fork` gives `True` for two checkpoints of one size and one
  key with different roots, `False` for consistent ones (a checkpoint of size 0 is consistent with every one), and
  `None` for different sizes with no consistency proof or one that does not verify. `IssuanceLog.create` makes a new log key and refuses a key file that already exists unless
  given `reuse_key=True`. A log key of height h signs at most 2^h checkpoints, the first of them the empty one. The
  checkpoints use this package's signer: a signed-note client that does not implement its signature type rejects them
  (this follows from the signed-note rules; no such client was run).
- `entrovouch.lms` also verifies the RFC 9858 parameter sets (SHA-256/192, SHAKE256/256 and SHAKE256/192). It signs
  with the RFC 8554 SHA-256 sets at heights 5 and 10 only. Its verifier refuses a public key whose tree and one-time
  key types use different hashes. It gives the published answer on the 8 LMS sigVer vectors NIST publishes in its
  ACVP-Server repository, and verifies the 4 test cases of RFC 9858 Appendix A (SHA-256/192, SHAKE256/192 and
  SHAKE256/256); that is not CAVP validation.
- `verify_report` raises `ValueError` when `expected_root` is given and is not 64 hex digits. 1.1.3 answered
  `TAMPERED`, the same answer a root that did not sign the report gets; the command line already refused it.

## 1.1.3

- A Python import of a radio or peripheral-link library is reported as `peripheral-link`: Bluetooth (`bleak`,
  `bluetooth`, `bluepy`, `pygatt`, `simplepyble`), mesh and Zigbee radios (`meshtastic`, `zigpy`, `zigpy_*`), a CAN
  bus (`can`), a serial line (`serial`) and USB (`usb`). Data can leave the device over such a link, so a tree whose
  only outbound channel is one of them is no longer `CLEAN`; the finding is not network egress and means review.
  These names are no longer listed in `unlisted_imports`. The scope statement names the kind, so every report's
  findings digest changes.
- `entrovouch.lms` verifies RFC 8554 LMS and HSS signatures, makes LMS signatures, verifies both test cases of
  the RFC's Appendix F and reproduces the second byte for byte. No CAVP or CMVP validation against NIST SP 800-208 has been run, it does not sign reports, and the report signer and the
  report format are unchanged.
- `key_provenance` lists a JSON file nested deeper than 900 levels in `files_not_parsed`, so its verdict is `REVIEW`,
  not `NOTHING-FOUND`: the file's values were not read. Its scope statement says so.

## 1.1.2

Not released on its own; these changes ship in 1.1.3.

- On Windows, a folder whose name ends in a dot or a space is read like any other folder, as it is on Linux and
  macOS, through its extended-length path; a link or junction with such a name is counted and not followed.
- A TOML manifest (`pyproject.toml`, `Pipfile`) nested deeper than 100 levels is reported as not parsed, on every
  Python version and from every caller.
- A conda package URL keeps the name as conda writes it (`pkg:conda/ruamel.yaml`), the channel named in
  `channel::name` as the `channel` qualifier, and nothing of a `[...]` selector (`scipy[version=">=1.2"]` is
  `pkg:conda/scipy`).
- A `<` inside an HTML tag's attribute value (`<img alt="x < y" src=...>`, `<img src=https://h/a.png?a<b>`) is read
  as part of the value, and the load is reported; markup with unclosed tags is read in linear time.
- `sbom` names a manifest of an ecosystem it does not read (`go.mod`, `Cargo.toml`, `pom.xml`, ...) and says
  `INCOMPLETE`.
- Python that Python cannot decode is listed as not parsed by `cbom` and `key_provenance`, as the auditor does.
- Python source longer than 4,194,304 characters once decoded is reported as not parsed.
- An adapter refuses a folder given as its output before doing any work, with the message the scanners give.
- `timestamp check` reads the imprint and the nonce from the TSTInfo the token's signature covers, in a response or
  a bare timestamp token; any other structure is reported as holding the digest, not as an imprint match.
- Every command answers `--version`.
- The markdown report says "1 more was not read" for one file.

## 1.1.1

- The audited folder's own name is read from its parent folder's listing, so macOS gives one report however the
  path was typed.
- One nesting limit on every Python version and stack: an expression nested deeper than 1,000 levels, or JSON
  deeper than 900, is reported as not parsed.

## 1.1.0

- One tree gives one report on every system: directories skipped by their path inside the tree, files ordered by
  the bytes of their normalised path, line endings folded in the subject digest, links and junctions counted and
  not followed.
- A tree in which nothing was read is `NOT-ANALYSED` (exit 2), never `CLEAN`; every report lists what it did not
  read.
- More file types and forms read; the full list is in [docs/WHAT_IS_READ.md](docs/WHAT_IS_READ.md).
- CSAF 2.0 VEX output, and `verify`, which checks a signed report against a pinned root.

## 1.0.0

- The no-egress auditor, the CBOM generator, the key-provenance check and the SBOM, with reports signed by a
  hash-based Lamport-Merkle signer; SARIF, in-toto, CycloneDX, VEX and RFC 3161 timestamp adapters.

# Accuracy and limits

The detail behind the README's `## What a result means`: what a result covers, how often each tool is wrong and how
often it misses, measured. Every set is in [PRECISION_CORPUS.md](../PRECISION_CORPUS.md); what each version changed
is in [CHANGELOG.md](../CHANGELOG.md).

## What a result covers

Detection is list-based. An ordinary import of a network library that is not on the list produces no finding. The
list is `FORBIDDEN_IMPORT_MODULES` in [`entrovouch/no_egress_auditor.py`](../entrovouch/no_egress_auditor.py); check it
against your own dependencies. Every report carries `unlisted_imports` and `unlisted_js_imports`: the third-party
Python modules and JavaScript packages the tree imports that are on none of the tool's lists (a private module of
the standard library, such as `_ssl`, is not third-party and is not listed). The tool says nothing
about what they do. Both lists are covered by the findings digest. In the same way, `unlisted_programs` names each
program the tree's Python starts that is not on the auditor's started-program lists: `PY_NET_BINARIES` (`curl`,
`ssh`, `pip`, `npm`, `docker` and the others), `git`, the shells, Python, the browser openers and the wrappers. A
program those lists do not name but the command rules for script and CI lines judge (`cargo build`, `mvn package`,
`rclone copy`) is named there too, beside the finding those rules give. The field is written only when it names
something. An address on another machine handed to a program no rule covers is reported as `external-url`.

Every report also lists what the tool did not read: skipped directories, file types it has no reader for, and
links. A file that will not parse is a finding, and so is a compiled module, executable or archive in the tree. A
tree in which nothing was read is `NOT-ANALYSED`, exit 2, unless what could not be read is itself a finding (a file
that will not parse, a folder that cannot be listed): then `no_egress_auditor` gives `FINDINGS`, exit 1 (over a
tree holding only a folder that cannot be listed, `cbom` gives `NOT-ANALYSED`, exit 2). Neither is `CLEAN`.

- The analysis is static. It does not watch the code run, and it does not see egress from a dependency you did not
  point it at, from dynamic loading or from a compiled extension.
- A declared dependency is not a call site: `stripe` in `pyproject.toml` is reported as
  `declared-network-dependency`.
- A server started through `http.server`, `socketserver` or `asyncio.start_server` is `inbound-listener`, never
  egress. A raw socket's `bind` and a web framework's `run()` are not reported at their line; the import of their
  package is.
- A Python import of a radio or peripheral-link library in `PERIPHERAL_LINK_MODULES` (Bluetooth, a serial line, USB,
  a CAN bus, a Zigbee or mesh radio) is `peripheral-link`: data can leave the device over that link, so it is a
  finding, and it is not network egress. A person should review what reaches the device at the other end.
- A report describes the tree at one commit.
- `REVIEW` means review: a person reads the finding before anything passes.

## What kind of assurance this is

Under ISAE 3000 and the AICPA attestation standards (SSAE No. 18 as amended: examinations under AT-C sections 205
and 206 as revised by SSAE No. 21, reviews under AT-C section 210 as revised by SSAE No. 22), reasonable assurance
is a positive opinion (*in our opinion, X is the case*) and limited assurance is a negative one (*nothing came to
our attention to suggest otherwise*). Everything these tools
produce has the form of limited assurance: `CLEAN`, `NOTHING-VULNERABLE-FOUND` and `NOTHING-FOUND` mean nothing came to our
attention in the files the tool read. Because the analyser underapproximates, no amount of effort lets it give a
positive opinion. EntroVerse is not a licensed audit firm, and running these tools is not an engagement under either
standard.

## How often is it wrong?

Each tool was run on public repositories, each pinned to a commit. Sets 41 to 46 and 50 were drawn from public
search results for Python repositories; sets 51 to 53, which hold most of each tool's findings, were not drawn: 51
was chosen by hand for variety of language, 53 for configuration, script and package-file content, and how 52 was
picked is not recorded. Findings
that say the same thing about the same kind of line form one claim. At least one site of each claim was read to
answer one question (is what it says about that line true?), and that verdict applies to all its findings. A finding
defensible either way is counted both ways. The figures are the rate across every set no fix was made from for that
tool. Set 53 was measured on 1.1.6 as released, on ten repositories no earlier set held. Set 52 was measured on a
pre-release build of 1.1.6 that did not yet read package files in their other spellings (below), and set 51 on 1.1.5. In set 52 a finding is counted once, as 1.1.6 lists it: as
each match was listed it held 2,839 `no_egress_auditor` and 624 `key_provenance` findings, and counted once 2,836 and
522 (`PRECISION_CORPUS.md` gives both). The rule that lists a finding once took set 52's repeated lines as its examples, so set 52 is not held out from that rule; counted as listed, `key_provenance` on its four sets is 29.67% (16.79%), lower bound 27.8% (15.3%), on 2,299 findings. The earlier sets were measured on earlier builds of this line; their
`no_egress_auditor` and `cbom` sets, and `key_provenance` on set 50, were re-run on 1.1.1, 1.1.3 and 1.1.5 with the
same findings (on 1.1.5, three repositories of sets 44 and 46 did not check out on Windows and were not re-run), and `key_provenance` on set 45 stands as measured on 2026-10-08. The rules added in 1.1.4 and 1.1.5 report nothing new on those sets, so their precision on public repositories is not measured. 1.1.6 gives `cbom` the statuses of NIST IR 8547, inventories hashes 1.1.5 did not (SHA3-384, SHA-512/224, SHA-512/256, and more of pyca's and PyCryptodome's hash classes), and changes some `key_provenance` lines and wordings, the CWE class of some VEX and CSAF statements and some package URLs; [CHANGELOG.md](../CHANGELOG.md) lists each. A `cbom` component is one primitive with one status on one line, so the number of components on a tree can change in either direction, and so can the verdict: a line holding `hashlib.sha256(b"a", usedforsecurity=False)` and `hashlib.sha256(b"b")` gives one component (`SAFE`; `NOTHING-VULNERABLE-FOUND`) where 1.1.5 gave two (`REVIEW` and `GROVER-REDUCED`; `REVIEW-NEEDED`), and a line holding `hashlib.md5(b"a", **opts)`, with `opts = {"usedforsecurity": False}`, and `hashlib.md5(b"b")` gives two (`BROKEN` and `REVIEW`) where 1.1.5 gave one. 1.1.6 also reads package files (requirements files, `pip.conf`, `.npmrc`, `.gitmodules`, conda environment files, `package.json`, Pipfile, `pyproject.toml` tool tables, `setup.cfg`) in more of the spellings the programs that use them accept, reads every tox configuration (`tox.ini`, `tox.toml`, `setup.cfg`'s `[testenv]` sections, `pyproject.toml`'s `[tool.tox]`) for the sources tox hands to pip, and reports a network share or a location taken from the environment as a source, so on a repository whose package files use one of them `no_egress_auditor` gives findings the sets before set 53 do not count. Nor do those sets count 1.1.6's findings for a file or folder the run can name and not read, nor what 1.1.6 reads in templates, Python star imports and spelled-out reflection, more argv forms, loads written without a web scheme and more script forms, nor the actions, includes and shared libraries a CI pipeline fetches, nor `key_provenance`'s key names in camelCase, hyphenated and dotted spellings, nor `cbom`'s algorithm names joined into one word; and 1.1.6 leaves out some findings the sets did count (a message naming an algorithm, a commented-out script tag). The earlier sets were not re-run on it; set 53 counts all of it on its ten
repositories. Every set is in
[PRECISION_CORPUS.md](../PRECISION_CORPUS.md).

| Tool | Sets | Findings | False | Either way | Precision | 95% lower bound (Wilson) |
|---|---|---|---|---|---|---|
| `no_egress_auditor` | 42, 43, 45, 51, 52, 53 | 7,300 | 55 | 61 | 99.25% (98.41%) | 99.02% (98.10%) |
| `cbom` | 41 to 46, 52, 53 | 3,947 | 57 | 27 | 98.56% (97.87%) | 98.13% (97.37%) |
| `key_provenance` | 45, 50, 52, 53 | 2,197 | 1,515 | 296 | 31.0% (17.6%) | 29.1% (16.0%) |

The first figure counts either-way findings as right; the figure in brackets counts them as wrong. A precision of
100% on a sample is not a precision of 100%: the lower bound is the least the counts support at 95% confidence,
computed from the counts in the table. As of November 2026 we know of no published benchmark for an inventory of the
network egress of a source tree, so the `no_egress_auditor` figure is measured on the sets named here and nowhere
else. The unit that was read is the claim, not the finding: at least one site of each
claim was read and its verdict applied to every finding in it, so the findings of one claim are not independent readings,
and a bound computed on findings is tighter than the readings support. The number of claims is recorded for sets 45,
51, 52 and 53 (1,037 claims for `no_egress_auditor`'s 6,670 findings there, 19 false and 21 either way; on claims
alone the precision is 98.17% (96.14%) and the lower bound 97.16% (94.79%)). The verdicts were read by AI models under the maintainers' direction, at least one site per claim; no
person has re-read a set. The `cbom` sets 41 to 46 were read under the post-quantum statuses of 1.1.5; the statuses of this release follow NIST IR
8547 (see [CHANGELOG.md](../CHANGELOG.md)), and those sets have not been re-read under them; set 52 was read under them. `sbom` reads
declared dependencies and has no precision figure. Of the 7,300, 3 are `peripheral-link` findings (set 52, imports of
pyserial), all true; on sets 30 and 31, which shaped that category, its 7 findings were all true.

`key_provenance` is the weakest of the three measured, and on configuration and recorded API data most of what it
reports is not a secret. Its figure rests on 2,197 findings in the four sets no fix was made from, so the 95% interval
(Wilson) runs from 29.1% to 33.0%. Set 53 decides it: 1,560 of its 1,624 findings are in one repository
(cloud-custodian) whose recorded cloud API responses and policies hold identifiers in fields named like secrets
(`ClientToken`, `LockToken`, `"key": "<a rule name>"`, an endpoint map's `"Token"` address), and 11.2% (1.6%) of set
53's findings were right; its other nine repositories gave 64 findings, 57.8% (3.1%) right. Without that one
repository the four sets give 637 findings and 84.5% (56.8%), lower bound 81.4% (53.0%). 16 of set 50's 21 findings,
all counted either way, were placeholder values in tests, and 47 of the 57 false findings in set 52 were a `key` field holding a label or a label
in a variable named like a key. Its precision varies a lot between trees and is lowest on repositories heavy with
configuration. Read every finding.

Known false findings in this release:

- `key_provenance` reports a constant whose value names the setting it stands for (`CONF_CLIENT_SECRET =
  "client_secret"`), an API's field names written as constants, a dictionary key (`NESTED_DOC_KEY =
  "_childDocuments_"`), a pagination key passed to a call, and a variable named like a key holding an identifier
  (`api_key = "requestId"`).
- `no_egress_auditor` reports a conda channel or package written as a `file:` address with no host
  (`file:///opt/ch`) as a `declared-remote-source`, as a requirements file's `-f file:///...` is, though it names
  this machine.
- `no_egress_auditor` reports `external-url` when an address is handed to a program on none of its lists that only
  prints or edits text (`["echo", "see https://..."]`, `["sed", "s|http://a|https://b|", "f"]`): it does not know
  what such a program does with the address, so it says so.
- `no_egress_auditor` reports `unresolved-call` for a `fetch` method on an object the JavaScript file builds itself
  (`const handlers = { fetch: () => 1 }; handlers.fetch()`): it does not follow whether the method is still the
  file's own at the call.
- `no_egress_auditor` reports `unresolved-call` for a Python argv after wrappers whose program depends on how an
  option with no documented arity is read (`["nice", "--frob", "out", "git", "push"]`): it names the program one
  reading runs, and says the reading is not settled.
- `no_egress_auditor` reports a `git clone` whose local source follows an option or is a bare name
  (`git clone --depth 1 /srv/repo.git out`, `git clone repo out`), a `git fetch` from a local folder and an `rsync`
  between folders named by variables (`rsync -av $SRC $DST`) as reaching the network; an address in a Makefile recipe line the shell
  reads as a comment (`@# https://...`), or in text a script prints or writes into a file, as used; `[easy_install]`
  inside a configuration here-document as running easy_install; an empty package index (`index_url = ''`) as a remote
  source; the user name before `@` in an address (`https://x-access-token:...@github.com/`) as its host; `fetch`
  named but not called in TypeScript (`async #fetch()`); a request through a Unix-socket adapter; a program name
  inside a shell `[[ =~ ]]` pattern; and `eval` inside a string literal.
- `no_egress_auditor` reports an `image:` line written inside another key's block scalar in a CI file
  (`description: |` or `script: |` then `image: alpine:3.19`) as an image the job pulls: it does not follow where
  such a block ends.
- `cbom` reports an algorithm named in a message held in a variable before it is printed or logged
  (`MSG = "Unsupported ECDSA curve"`), a host name holding
  an algorithm's name (`ecdsa.net`), an abbreviation spelled like an algorithm (`".rsa"` for relative solvent
  accessibility, a method named `bcrypt` that shows a dialog), and a documentation link map entry naming a library.
- `key_provenance` reports a `key` field holding a label (`{"count": 1, "key": "Chapter12"}`), a label, setting value or
  domain string in a variable named like a key (`'seed_variant': 'electrum'`), a message (`_INVALID_PASSWORD_MESSAGE
  = 'Invalid user credentials'`), a file path (`"ssh_key": "path/to/key"`) and a masked value (`"********"`); an
  identifier in a field named like a token (`"ClientToken"`, `"LockToken"`, a pagination or sequence token), a
  reference or address standing in for the value (an endpoint map's `"Token"` URL, an ARM template expression
  `[parameters('...')]`, a Key Vault URI), a value public by design (an Application Insights instrumentation key, a
  `Sec-WebSocket-Key` nonce) and a zeroed placeholder GUID.
- `no_egress_auditor` also reports a cloud CLI's local subcommands (`az account show`, `gh auth token`) as reaching
  the network, a shell colour variable `${NC}` as the program `nc`, a workflow named `tox` under `workflow_run:` as
  running tox, an import of only pure names (`from urllib.request import url2pathname`) as a network import, and a
  `$schema` address inside a here-document a script writes into a file.
- `cbom` also reports an algorithm word inside a test resource's name (a bucket named `...-aes256`) and a module or a
  dictionary named `secrets` that is not the standard library's (`from .secrets import ...`, `secrets.update(...)`)
  as the secrets CSPRNG.

Expect new false findings on code these tools have not seen, more of them from `key_provenance`. One or two
repositories make most of the findings in most sets. The findings were read by AI models under the maintainers'
direction, set 50 twice and independently; no person has re-read a set. Of the 7,300
`no_egress_auditor` findings, 3,397 are in folders named `test(s)`, `example(s)` or `doc(s)`; they are accurate and
often not what a buyer is asking about.

## How often does it miss?

| Tier | What it represents | Recall |
|---|---|---|
| **A: plain, module on the list** | `import requests`, a lazy import in a function, `from http import client`, `import subprocess as sp` then `sp.run(["curl", ...])` | **4/4** import forms, each pinned by a test (three in the tier A test, `from http import client` in `tests/test_coverage_and_paths.py`); the spawn forms are pinned by tests |
| **A′: plain, module not on the list** | the same developer using a library the list does not name | **0/59** as findings, measured 2026-08-31 against 59 network libraries chosen without reference to the list (10 of them are pinned in `tests/test_detection_scope.py`; the other 49 are not in this repository, and the lists have grown since, so 0/59 is that day's figure); each is named in `unlisted_imports` |
| **B: light obfuscation** | aliases, `try/except` imports, `importlib` (a module name split into strings included), `curl` via `subprocess` and `wget` in a shell string | **6/6**, pinned by the suite |
| **C: deliberate evasion** | ten programs written by someone who read this source: assembled names, a module written to disk and imported, the interpreter started through `Popen` | **7/10** trees not `CLEAN` |

Recall on libraries the list does not name is 0% by construction; `unlisted_imports` names them in every report
instead. The tier C programs are in `tests/test_detection_scope.py`, which fails if the three misses change, and
`tests/test_runtime_oracle.py` compares the auditor with a Python audit hook (PEP 578) on 23 programs.

`key_provenance` reported 29 of 40 planted credentials: 29 of 33 in files it reads, none of the 7 in files it does
not read for literal keys (JavaScript, a Dockerfile, shell, Java, Terraform, archives). `tests/test_key_recall.py`
names every miss. One of the 29, a dotted name in a `.properties` file, is reported by a rule added after the set was
written, so for that form the set is tuning data, not code the rule has not seen.

We wrote all of these programs and forms, so code written by someone else may do worse.

## The tools on their own source

`no_egress_auditor` reports the shipped package, `entrovouch/`, as `CLEAN`. The demo tree, the test programs and the
test workflow produce findings on purpose, and `cbom` and `key_provenance` report the package's own search strings
(`cbom` gives `BROKEN-CRYPTO` on `entrovouch/`, from strings such as `TripleDES`). `cbom` leaves its token sweep and
its armour (PEM) check out of one file only, its own source, recognised by matching the running `cbom.py` apart from
line endings (the syntax-tree pass still runs on it), and says so in the report (`self_scan_suppressed`, and a
Self-scan line naming both checks). The auditor has no rule that skips this repository's folders.

# ENTROVOUCH

Audit a codebase's network access, cryptography, keys and dependencies, and sign the result.

Four tools in pure Python, with no dependencies. None of them opens a network connection.

| Tool | Question it answers |
|---|---|
| `no_egress_auditor` | Does this code talk to the outside world, and where? |
| `cbom` | What cryptography does its Python use, and is any of it quantum-vulnerable? |
| `key_provenance` | Does a key or credential come from secret storage, or is it written into the tree? |
| `sbom` | What dependencies does the tree declare? |

Anyone can check a report without trusting us: run the same version of the tool on the same tree and compare one
value, the findings digest. With the publisher's public root pinned, you can also confirm who issued a signed report.

A `CLEAN` result means nothing came to our attention in the files the tool read. It does not mean nothing is there;
[What a result means](#what-a-result-means) explains why.

[Verify our output yourself](examples/README.md): a fixture tree, the reports generated from it, and the command
that regenerates them. It needs no account and no upload, and after the clone no network call.

## Try it

```bash
git clone https://github.com/EntroLabs/EntroVouch
cd EntroVouch
python -m entrovouch.no_egress_auditor examples/sample_service --label entrovouch/examples/sample_service
```

Compare the `findings_digest` it prints with the table in [examples/README.md](examples/README.md). To install
the tools instead, without the examples: `python -m pip install "entrovouch @ git+https://github.com/EntroLabs/EntroVouch@v1.1.7"`.

The label names what was audited and is covered by the digest: pass ours to reproduce our value, and your own
(`org/repo@commit`) for your own code.

The tools need Python 3.11 or later and nothing else. The test suite needs `pytest`:

```bash
python -m pytest -q      # 11808 tests, pytest only, exit 0
```

Some tests skip where the machine lacks something, such as `jsonschema`. 32 more need the optional extras:
run `pip install -e ".[test]"`, then re-run for 11840. A test asserts both counts.

## Use

```bash
python -m entrovouch.no_egress_auditor /path/to/project
python -m entrovouch.cbom /path/to/project
python -m entrovouch.key_provenance /path/to/project
python -m entrovouch.sbom /path/to/project --cdx bom.cdx.json
python -m entrovouch.verify report.json --root <the issuer's public root>
```

Each scanner takes a directory, prints a markdown report, writes JSON with `--json` and markdown with `--md`, and
takes `--label`. `no_egress_auditor`, `cbom` and `sbom` sign their report with `--key PATH`
([Signing](#signing)).

- `no_egress_auditor` reports imports, calls, commands and declared dependencies that can reach the network, in
  Python, JavaScript, scripts, Dockerfiles, Makefiles, CI pipelines, web pages and package manifests, including the
  images, actions and shared libraries a CI service fetches and runs, in the written forms
  [docs/WHAT_IS_READ.md](docs/WHAT_IS_READ.md) lists.
- `cbom` lists the cryptography the Python code uses, by library, call and algorithm name, and marks what a quantum
  computer would break. `REVIEW-NEEDED` means something it found needs a person to classify it.
- `key_provenance` looks for key material and credentials written into the tree. It reads the files as they stand,
  not git history. Any finding makes the verdict `REVIEW`: whether a key in the tree is a defect depends on who
  receives the artifact.
- `sbom` inventories the top-level dependencies the tree declares, before any build, and writes them as CycloneDX
  1.6 with `--cdx`.

### Post-quantum migration

```bash
python -m entrovouch.pq_discover /path/to/project --json pq.json            # Rust, Go, Java, JS/TS, C/C++, configs, certificates
python -m entrovouch.pq_triage cbom.json pq.json --root /path/to/project --policy top-level-2026-12
```

`pq_discover` lists the cryptography `cbom` does not read: source in Rust, Go, Java, Kotlin, Scala, JavaScript,
TypeScript, C and C++, TLS and SSH configuration, `Cargo.toml` and `package.json`, certificates, certificate requests
and public keys, OpenSSH public keys, and PKCS #12 and Java keystores (read without a password), in `cbom`'s
component shape. Its scope is a list of file names ([docs/TOOLS.md](docs/TOOLS.md)); a file of any other name (YAML,
a Dockerfile, `pom.xml`) is not read and not listed. A row says a line names an algorithm, not that the code calls
it, and the rules do not name every API: a clean result is not proof of absence. It does not follow links or junctions and counts them, as `cbom` does.
A file it could not read or parse, a folder it could not list and a block it does not read are listed, and none of
them leaves a clean result; it reports `NOT-ANALYSED` (exit 2) when it read no file in scope. `pq_triage` gives each
component of either report a class from that row's own primitive, and a row parsed from a key from that key alone (a
P-256 CA key, a 256-bit curve, RSA below 3072, an RSA size that only text states, a classical root size, a
pre-standard name such as Kyber, a hybrid, a
post-quantum level below or at the top, and so on), and checks the result against a policy, exiting 1 on any FAIL so
it can gate a CI run. The check fails closed: a row whose kind or contents were not read, a row whose cited line was
not read (so every such row without `--root`), and each file the report lists as not read or not parsed is REVIEW,
not PASS. Its two
built-in policies are drafts written from the NSA's and the Cryptography Incident Review Group's statements of late
2026, not any
authority's policy. Their precision was measured once, by one AI reader, on a pre-release build (set 54 in
[PRECISION_CORPUS.md](PRECISION_CORPUS.md)); the rules of both tools changed after that read, and this build has
no measurement on code it was not tuned on. A person reads every row before a report states a finding.

What each tool reads and reports: [docs/TOOLS.md](docs/TOOLS.md). How `no_egress_auditor` reads each kind of file,
and what it lists as not read: [docs/WHAT_IS_READ.md](docs/WHAT_IS_READ.md).

### Adapters

The same findings in other formats. What each format name claims: [CONFORMANCE.md](CONFORMANCE.md); what each
adapter refuses: [docs/ADAPTERS.md](docs/ADAPTERS.md).

```bash
python -m entrovouch.sarif report.json --out results.sarif          # SARIF 2.1.0
python -m entrovouch.attestation report.json --out statement.json   # in-toto Statement, not DSSE
python -m entrovouch.cyclonedx cbom.json --out cbom.cdx.json        # CycloneDX 1.6 CBOM
python -m entrovouch.vex cbom.json --out vex.cdx.json               # in_triage, CWE-, never CVE-
python -m entrovouch.csaf cbom.json --publisher-name "Example Ltd" \
    --publisher-namespace https://example.com --out vex.csaf.json   # CSAF 2.0 VEX, under_investigation
python -m entrovouch.timestamp request report.json --out req.tsq    # RFC 3161; you send this, we never open a socket
python -m entrovouch.timestamp check report.json --token resp.tsr --nonce N --tsa-cert tsa.crt   # imprint, nonce, TSA signature; no chain
```

### Reproducing a report

```python
from pathlib import Path
from entrovouch.no_egress_auditor import audit
audit(Path("/path/to/project"), label="org/repo@commit").findings_digest
```

| Field | Reproduces? | What it answers |
|---|---|---|
| `findings_digest` | yes, across runs, processes and machines, under one Python version (another can read newer syntax differently) | *Does this tool, on this tree, still say this?* |
| `subject_digest` | yes, per tree and tool | *Which tree was audited?* |
| `content_hash` | no for egress, CBOM and SBOM; yes for `key_provenance` with the same label, tree and Python version and the same number of files in each skipped folder | *Is this the exact artifact I was handed?* |

Compare `findings_digest`. On the egress, CBOM and SBOM reports `content_hash` covers the time of issue, so it
differs between runs issued at different times (on Windows before Python 3.13 the clock moves about every 15.6 ms).
`key_provenance` has no findings digest: re-run it and read the findings. Details:
[docs/REPRODUCING.md](docs/REPRODUCING.md).

### Exit codes

```
0  clean          no findings   (SBOM: DECLARED or EMPTY; which one is a field)
1  findings       the scan ran and found something, or a file it could not parse
                  (SBOM: INCOMPLETE; verify: any status but ATTESTED)
2  could not run  bad arguments, unreadable target, missing key, an internal error,
                  or NOTHING WAS SCANNED (`NOT-ANALYSED`, from no_egress_auditor, cbom and
                  key_provenance): never a clean result. sbom has no NOT-ANALYSED: a tree
                  with no manifest it reads is EMPTY, exit 0
```

## What a result means

`no_egress_auditor` underapproximates. A sound analyser overapproximates: it may report egress that cannot happen,
but it never misses egress that can. This one reports the network surface it knows and is silent about the rest, so
a `CLEAN` result is evidence of absence, not proof.

- Detection is list-based: an import of a network library that is not on the list produces no finding. Every report
  names the third-party imports the lists do not cover (`unlisted_imports`, `unlisted_js_imports`), and, when there
  are any, the programs the tree's Python starts that they do not cover (`unlisted_programs`), so you can check them
  yourself.
- Every report lists what the tool did not read. A tree in which nothing was read is never `CLEAN`.
- The analysis is static. It does not watch the code run, and it does not see egress from a dependency you did not
  point it at, from dynamic loading or from a compiled extension.
- A report describes the tree at one commit.
- `REVIEW` means review: a person reads the finding before anything passes.

The full list, with every finding kind: [docs/ACCURACY.md](docs/ACCURACY.md).

### What kind of assurance this is

Everything these tools produce has the form of limited assurance, as ISAE 3000 and the AICPA attestation standards
define it:
`CLEAN`, `NOTHING-VULNERABLE-FOUND` and `NOTHING-FOUND` mean nothing came to our attention in the files the tool
read. Because the analyser underapproximates, no amount of effort lets it give a positive opinion. EntroVerse is not
a licensed audit firm, and running these tools is not an engagement under either standard.

### How often is it wrong?

Each tool was run on public repositories pinned to a commit, and its findings were read to answer one question: is
what it says about that line true? The figures cover every set no fix was made from. Sets 41 to 46 and 50 were
drawn from public search results for Python repositories; sets 51 to 53, which hold most of each tool's findings,
were not drawn: 51 was chosen by hand for variety of language, 53 for configuration, script and package-file
content, and how 52 was picked is not recorded. The newest, set 53, was
measured on 1.1.6 as released, on ten repositories no earlier set held. The earlier sets were measured on earlier
builds and do not count what 1.1.6 added, and the `cbom` sets 41 to 46 have not been re-read under 1.1.6's
statuses (NIST IR 8547).

| Tool | Sets | Findings | False | Either way | Precision | 95% lower bound (Wilson) |
|---|---|---|---|---|---|---|
| `no_egress_auditor` | 42, 43, 45, 51, 52, 53 | 7,300 | 55 | 61 | 99.25% (98.41%) | 99.02% (98.10%) |
| `cbom` | 41 to 46, 52, 53 | 3,947 | 57 | 27 | 98.56% (97.87%) | 98.13% (97.37%) |
| `key_provenance` | 45, 50, 52, 53 | 2,197 | 1,515 | 296 | 31.0% (17.6%) | 29.1% (16.0%) |

The first figure counts findings defensible either way as right; the figure in brackets counts them as wrong. The
findings were read by AI models under the maintainers' direction; no person has re-read a set. The lower bound is
computed on findings, but the unit read was the claim (findings that say the same thing about the same kind of
line), so the readings are fewer than the findings. Counted on claims, on the four sets where claims were recorded (45, 51,
52 and 53: 1,037 claims), `no_egress_auditor`'s lower bound is 97.16% (94.79%).

Set 52 is counted with each repeated finding listed once, a 1.1.6 rule whose examples came from set 52's own lines.
Counted as each match was listed, `key_provenance` on its four sets is 29.67% (16.79%), lower bound 27.8% (15.3%),
on 2,299 findings.

`key_provenance` is the weakest: on configuration files and recorded API data, most of what it reports is not a
secret. Read every finding.

Which build measured which set, the known false findings in this release, and the method:
[docs/ACCURACY.md](docs/ACCURACY.md). Every set: [PRECISION_CORPUS.md](PRECISION_CORPUS.md).

### How often does it miss?

| Tier | What it represents | Recall |
|---|---|---|
| **A: plain, module on the list** | `import requests`, a lazy import in a function, `from http import client`, `import subprocess as sp` then `sp.run(["curl", ...])` | **4/4** import forms, each pinned by a test; the spawn forms are pinned by tests |
| **A′: plain, module not on the list** | the same developer using a library the list does not name | **0/59** as findings; each is named in `unlisted_imports` |
| **B: light obfuscation** | aliases, `try/except` imports, `importlib`, `curl` via `subprocess` and `wget` in a shell string | **6/6**, pinned by the suite |
| **C: deliberate evasion** | ten programs written by someone who read this source | **7/10** trees not `CLEAN` |

`key_provenance` reported 29 of 40 planted credentials; the 7 in files it does not read for literal keys account for
most of the misses. We wrote all of these programs and forms, so code written by someone else may do worse. Each
miss is named in [docs/ACCURACY.md](docs/ACCURACY.md).

## Signing

Reports are signed with Lamport-Merkle over SHA3-256: one-time hash-based signatures committed into a Merkle tree, so the key is stateful. It claims conformance to no
published standard, and its key is a file, not a hardware module. `python -m entrovouch.no_egress_auditor --init-key PATH`
makes a key and prints the public root to publish. Each leaf signs once, so keep one copy of the key that signs, and
run `python -m entrovouch.no_egress_auditor --key PATH --advance-key N` before a restored copy signs again.

With the root pinned, a signature shows who issued a report and that its content is unchanged. It says nothing
about whether the verdict is correct.

The package also verifies RFC 8554 LMS and HSS signatures and the RFC 9858 parameter sets, and keeps an issuance
log in C2SP tlog-tiles form that a buyer checks offline with this tool. The log has no witnesses.
`python -m entrovouch.lms_report sign REPORT --key KEY.json --label LABEL` adds a detached RFC 8554 LMS signature
beside any report, checked against a pinned public key; the report and its own signature are unchanged. Both, with what they do not do: [docs/SIGNING.md](docs/SIGNING.md) and
[CONFORMANCE.md](CONFORMANCE.md).

### The publisher's public root

```
eb309717634b3a9bd952aac903538bd9b3350d1b006f5176d1c87763ba87a96b
```

A customer's engagement letter carries the root to pin. This copy is a convenience, and anyone who can alter the
repository can alter it. One example report is signed with this key:
`python -m entrovouch.verify examples/signed/egress.json --root <the root above>` prints `ATTESTED`.

```python
from entrovouch.no_egress_auditor import verify_report    # cbom.verify_cbom, sbom.verify_sbom for those
ok, status = verify_report(report, expected_root="<the root above>")
# ok is True only for ATTESTED
```

`verify` prints `ATTESTED`, `UNVERIFIED`, `UNSIGNED` or `TAMPERED`. A report you did not pin a root for is not
evidence of origin.

## Independently issued audits

The tools, the module lists and the signing capability on this page are free and identical for everyone, and nothing in them is held back for a paid report.
Independence cannot be self-served: nobody else can rely on an audit you ran on your own code. Third-party
issuance, classification of findings and scheduled re-issuance: [entroverse.com](https://entroverse.com).

## License

See `LICENSE`.

---

*Prevention over detection. For the People.*

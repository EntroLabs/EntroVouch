# Signing

One signer signs reports: Lamport-Merkle over SHA3-256. Its security rests on the preimage and collision resistance of SHA3-256, and on SHA3-256 as a
pseudorandom function for deriving the one-time secrets from the seed.
Each leaf is one-time, and the leaf index is saved before any secret is revealed. A signature is about 16.7 KB, or about 36 KB as
hex inside a JSON report.

It claims conformance to no published standard. In particular it does not meet NIST SP 800-208, which requires
stateful hash-based keys to live in a hardware module and never be exported; this key is a file.

A signature has one accepted encoding: integer index and height, 64 lower-case hex digits per value, and no extra
fields. Anything else is `TAMPERED`.

## Making a key, signing and checking

`python -m entrovouch.no_egress_auditor --init-key PATH` makes a new key at PATH and prints its public root. It
refuses a file that already exists. Keep PATH secret and publish only the root. `no_egress_auditor`, `cbom` and
`sbom` sign with `--key PATH`; `key_provenance` reports are not signed. From the repository's root, with a throwaway
key:

```bash
python -m entrovouch.no_egress_auditor --init-key my.key
#   public root (publish this): <64 hex digits>, exit 0
python -m entrovouch.no_egress_auditor examples/sample_service --key my.key --json egress.json   # exit 1: findings
python -m entrovouch.verify egress.json --root <that root>          # ATTESTED, exit 0
python -m entrovouch.verify egress.json                             # UNVERIFIED (no root pinned), exit 1
python -m entrovouch.cbom examples/sample_service --key my.key --json cbom.json   # exit 1
python -m entrovouch.verify cbom.json --root <that root>            # ATTESTED, exit 0
python -m entrovouch.sbom examples/sample_service --key my.key --json sbom.json   # exit 0
python -m entrovouch.verify sbom.json --root <that root>            # ATTESTED, exit 0
python -m entrovouch.attestation egress.json --out statement.json
python -m entrovouch.verify statement.json --root <that root>       # in-toto Statement, ATTESTED, exit 0
```

The folder then holds `my.key` and an empty `my.key.lock`, and the Statement verifies under the root of the report
it carries.

## The key is stateful

Each leaf signs once. A copy of the key file that falls behind (a restored backup, a second machine, a CI runner with
its own copy) will sign with leaves another copy already used, and nothing in a signature reveals that. Keep one copy
that signs.

- A key file with a second name (a hard link) is refused, because two names could sign with one leaf.
- Signing leaves an empty file beside the key, named as the key file with `.lock` after it. It is what two signers
  wait on, so that one leaf is never used twice; it holds nothing secret and may stay where it is.
- A key file is read strictly: a member given twice, a NaN, or a seed, height or next index outside what `--init-key`
  writes is refused (exit 2) and nothing is signed.
- Temporary copies of the key left by a signer that was killed mid-write are removed the next time the key signs.
- Before a restored or copied key signs again, run
  `python -m entrovouch.no_egress_auditor --key PATH --advance-key N`, with `N` at least the number of signatures the
  other copy could have made. It marks those leaves spent and saves that before anything else happens.

## What a signature shows

`integrity_tag` is always empty and sits outside the signed body: removing or emptying it changes nothing, and
any other value gives `TAMPERED`.

With the root pinned, a signature shows that the report came from the holder of that key and that its content is
unchanged. The signature covers a canonical form of the report (defined below), not the
file's bytes: re-indenting the JSON, reordering its keys, writing a character as a `\u` escape, changing line
endings, or adding an empty `unlisted_programs` list to a report that had none leaves it `ATTESTED`. Any change to a
value gives `TAMPERED`. It says nothing about whether the verdict is correct. The algorithm name and the public root are inside
the signed bytes, so editing either gives `TAMPERED`.

The signed bytes are the report as a JSON object without its `signature`, `content_hash` and `integrity_tag`
members, and without `unlisted_programs` when that list is empty, written with no whitespace between tokens and the
members of every object in order of their names compared by Unicode code point. Every character of a string outside
the range from space to `~` is written as a `\u` escape of four lower-case hex digits, a character above U+FFFF as its
UTF-16 surrogate pair (U+1F600 as `\ud83d\ude00`), except that backspace, form feed, line feed, carriage return and tab are
written `\b`, `\f`, `\n`, `\r` and `\t`; `"` and `\` are written `\"` and `\\`, and `/` is not escaped. An integer is
written in decimal. A number with a fraction or an exponent is written as Python's `repr` writes that double: the
shortest digits that read back to it, with an exponent such as `e+16` or `e-07` outside the range Python prints in
plain form, and `1.0` and `-0.0` as written. The result is ASCII and is signed as its bytes. This is the output of
Python's `json.dumps(report, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False)`. It is not
RFC 8785 (the JSON Canonicalization Scheme), and no conformance to it is claimed.

The root is 64 hex digits, in either case, with surrounding whitespace ignored; anything else is refused with exit 2.
In Python, `verify_report`, `verify_cbom`, `verify_sbom` and `verify_statement` raise `ValueError` for such a root,
whatever the report holds; `verify_signature` and `verify_any` raise it for a root that is not a str, and return
`False` for a str that is not a root.

`verify_report` returns `ok` as `True` for `ATTESTED` only; `UNSIGNED` and `UNVERIFIED` are `False`. `TAMPERED` covers:

- a body changed after signing;
- a signature from a key other than the root you pinned;
- a body naming a different signer than its signature;
- a removed signature whose report still claims one (a report with its signature fields removed and its hash
  recomputed is `UNSIGNED`, also never `ok`);
- an `integrity_tag` that is not empty;
- a report of another kind, such as a CBOM handed to the no-egress verifier.

A report you did not pin a root for, and an unsigned report, are not evidence of origin. To check one, re-run the tool
on the same tree and compare the findings digest.

## RFC 8554 and RFC 9858 (LMS and HSS)

`entrovouch.lms` is a separate module. It verifies LMS and HSS signatures for the SHA-256 parameter sets RFC 8554
defines and for the SHA-256/192, SHAKE256/256 and SHAKE256/192 sets RFC 9858 adds, and signs with an LMS key derived
from a seed as RFC 8554 Appendix A describes, using the RFC 8554 SHA-256 sets at heights 5 and 10 only. It verifies
both test cases of RFC 8554 Appendix F and reproduces test case 2 byte for byte; it verifies the 4 test cases of
RFC 9858 Appendix A (SHA-256/192, SHAKE256/192 and SHAKE256/256) without reproducing them, since it does not sign
with those sets; and it gives the published answer on all 16 LMS sigVer vectors NIST publishes in its ACVP-Server
repository (8 in each of the revisions `1.0` and `SP800-208`), which cover two SHA-256/192 sets. That is the
whole of its conformance claim, and running NIST's vectors is not CAVP validation. It is not validated under NIST
SP 800-208, which allows LMS signing only inside a hardware module. Its key is a file with the same one-time rule as
the report signer: the next unused leaf is written before a signature is computed, a used leaf is refused, and a
state file that moved backwards while the key is loaded is refused; a copied or restored file can still bring a used leaf back, so call
`advance` past every leaf the copy may have missed. The report format does not use it: a report is signed by the
Lamport-Merkle signer above, as before.

## A detached LMS signature over any report (`lms_report`, 1.1.7)

`python -m entrovouch.lms_report` adds a second signature beside a report without changing the report: an RFC 8554
LMS signature (SHA-256, n = m = 32, heights 5 or 10) made with `entrovouch.lms` over a short statement,
`entrovouch/lms-detached/v1` and a newline followed by canonical JSON of the format, a one-line label, the LMS public
key and the report's SHA-256. The envelope written beside the report (`REPORT.lms.json`) holds those four fields and
the signature. Any RFC 8554 verifier can check it from the statement; the tests check every envelope with
`lms_verify`, so this adds no signature algorithm of its own.

    python -m entrovouch.lms_report init-key KEY.json [--height 5|10]     # prints the public key to pin
    python -m entrovouch.lms_report sign REPORT --key KEY.json --label "PQ Readiness Snapshot, <system>, <date>"
    python -m entrovouch.lms_report verify REPORT REPORT.lms.json --public-key <hex>

Verification takes the expected public key from the reader, never from the envelope. `init-key` refuses to overwrite
a key file. Exit code: 0 done or valid, 1 the signature, the report or the key does not match, 2 the run did not
complete. The key has the one-time rule above, with the same limit: a copied or restored key file can bring a used
leaf back. It is not validated under SP 800-208.

## Issuance log

`entrovouch.tlog` records each report an issuer enters in it as one line,
`entrovouch/issuance/v1 <findings_digest> <content_hash>`, in a Merkle tree hashed as RFC 9162 Section 2.1 defines.
A report signed and never entered leaves no trace in the log.
The directory is laid out as C2SP tlog-tiles describes: `checkpoint`, hash tiles of height 8 under `tile/<L>/<N>`,
partial tiles under `tile/<L>/<N>.p/<W>` and entry bundles under `tile/entries/<N>`. The checkpoint is a C2SP signed
note: origin, tree size and root, then a signature line.

- **The log key is not the report key.** The checkpoint is signed with this package's Lamport-Merkle signer under a
  key kept in its own file, outside the log directory. A report signed by the log key is refused. `append_all` enters
  several reports under one checkpoint.
- **How many checkpoints the log key signs.** Each checkpoint uses one leaf of the log key, so a key of height h
  signs at most 2^h checkpoints. `IssuanceLog.create` makes a key of height 10 unless given `key_height` (at most 16)
  and signs the empty checkpoint with the first leaf, so a new key leaves 2^h - 1 appends. When no leaf is left,
  `append` raises `TlogError` and the signed checkpoint is not changed. A log keeps its key: a new key has a new
  verifier key and starts a new log, nothing signed links that log to the old one, and buyers pin the new verifier
  key.
- **The log key is stateful, like the report key.** It is a one-time-signature key in a file, and the same rule
  applies: keep one copy of it. A copied or restored copy signs with leaves another copy already used. A second
  signature under one leaf reveals about half of that leaf's secret values not yet revealed and weakens it toward
  forgery; each further signature under it reveals more, and a few make forging a checkpoint under it practical.
  Before a restored or copied log key signs again, run
  `python -m entrovouch.no_egress_auditor --key PATH --advance-key N` on it, with `N` at least the number of
  checkpoints the other copy could have signed. Do not roll the log directory back either: a copy of it older than
  a checkpoint already handed out, appended to, signs trees that do not extend that checkpoint, which is a fork.
  The outside reference for both rules, the state updated before a signature is released (RFC 10033 Section 4) and
  no roll back to a state in which used one-time keys are available again (Section 2.3), is RFC 10033,
  "Hash-Based Signatures: State and Backup Management" (Informational, September 2026). Every key this package signs
  with from a file (the report key, the log key and an `entrovouch.lms` key) writes its next unused leaf to that
  file, fsynced,
  before the signature is computed, and refuses a state file that moved backwards while the key is loaded
  (`MerkleSigner.sign` in `entrovouch/signer.py`, `LmsKey.sign` in `entrovouch/lms.py`). It does not keep a hardware
  or rollback-resistant counter, reserve intervals of leaves, warn before a key runs out, or back a key up through
  extra seeds or extra trees, all of which RFC 10033 discusses; `CONFORMANCE.md` lists these.
- **One key, one log.** `IssuanceLog.create` makes a new key and refuses a key file that already exists at
  `key_path`, which may be another log's key or the report key, unless given `reuse_key=True`; then it loads that key
  and ignores `key_height`. One key file used for two logs makes them a fork when they share an origin.
- **What is entered.** `IssuanceLog.append(report, report_root)` enters a report only if it verifies `ATTESTED` under
  the report root you pin. It writes the entry bundles, then the tiles, then the checkpoint, and it does not sign a
  tree smaller than, or inconsistent with, the last checkpoint. Before it signs, it reads the new tree back and
  refuses unless every file it wrote holds exactly the bytes written, the stored entries past the last checkpoint are
  the ones being appended, the entries carried from below it hash to the last checkpoint's tile, and the root of the
  stored tiles equals the root computed from the last checkpoint's tree and those entries. If an append raises, read
  the log's state before retrying: where a platform reports an error after the new checkpoint is in place, the
  append has happened. It never rewrites or removes a
  file a checkpoint covers, and it leaves older partial tiles in place, as C2SP tlog-tiles requires. An append that
  raises before signing (the key has no leaf left, a refused check) takes away the tiles and bundles it wrote, so the
  directory is the last checkpoint's again. A process stopped outright before signing can leave files that hold a
  position past the signed checkpoint, a full tile among them. tlog-tiles names are immutable and its clients may read
  a full tile in place of a partial one, so such files must not be served: `verify_log_dir` refuses a directory that
  holds them, and the next append takes them away before it writes. An append looks for them in the folders on the
  path to the checkpoint's own tile, at that index and after it, and at each index after that tile in turn while one
  is there, so a run of them into an index with more digit groups (`x001/x000/000` after `x999/999`) is found; it does
  not walk the whole log, so a file put anywhere else past the checkpoint by other means is refused by
  `verify_log_dir` and has to be removed by hand.
  `verify_log_dir` also refuses a file under a partial tile's folder whose name is not a width of 1 to 255. Publish
  the directory only after `verify_log_dir` passes on it. The directory also holds `checkpoint.lock`, an empty file
  that appending locks so that two appends never interleave. It is not part of the log: publishing it or leaving it
  out changes nothing a verifier reads.
- **What a buyer checks, offline.** Pin the log's origin and verifier key through a channel you trust, as you pin the
  report root. Check the report itself with `python -m entrovouch.verify` (or `verify_report`): it is intact and signed
  under the report root you pin. `proof_bundle(index)` gives the signed checkpoint, the entry and an inclusion proof.
  `verify_bundle(bundle, vkey, report=report)` checks the checkpoint's signature against the verifier key, the
  inclusion proof against its root, and that the entry's findings digest and content hash are the report's; without
  `report` it does not check which report the entry names, and a `report` that is not a dict raises `TlogError`. It
  does not check the report's signature. `verify_log_dir(directory, vkey)` recomputes every tile the checkpoint's tree
  uses from the entries. Both return the origin and do not compare it with an expected one: compare it with the one
  you pinned.
- **Forks.** `detect_fork(cp_a, cp_b, vkey, proof)` compares two checkpoints of one origin, and raises `TlogError`
  for two with different origins. Equal sizes with different roots give `True`: the key signed two trees that cannot both be true,
  which happens when the issuer keeps two logs, when the log key leaked or was copied, and when the log directory was
  restored from a copy older than a checkpoint already handed out and then appended to. Equal sizes with the
  same root give `False`. Different sizes give `False` when the consistency proof given verifies, and `None` when no
  proof is given or it does not verify, since a failing proof does not show that no proof exists. A checkpoint of size
  0 is consistent with every checkpoint and gives `False`, with or without a proof.
- **The verifier key.** `<key name>+<key ID>+<base64 key>`, where the key is the byte 0xff, a 32-byte algorithm
  identifier (SHA-256 of `entrovouch/lamport-merkle-sha3-256/v1`) and the signer's root. signed-note reserves 0xff for
  signature types it assigns no identifier and recommends following it with a longer identifier unlikely to collide,
  which is what this key does. It defines key encodings only for its own types, verifiers must ignore signatures from
  unknown keys, and a client must reject a note on which no signature from a known key verifies. So a signed-note
  client that does not implement this signature type cannot be given this key, ignores the signature, and rejects the
  checkpoint. This follows from the signed-note rules; no such client was run. Checking these checkpoints needs this
  tool.
- **What it does not do.** The log is files in a directory and has no witnesses: nothing here stops someone with
  write access from replacing it, and an issuer can show different buyers different histories. Only buyers who
  compare checkpoints, or keep the checkpoints they have seen and ask for consistency proofs between them, can detect
  it: no consistency proof verifies once the log has been replaced with a different history.

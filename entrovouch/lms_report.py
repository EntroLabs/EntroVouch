"""
ENTROVOUCH lms_report: a detached LMS (RFC 8554) signature over any report file, such as a PQ Readiness Snapshot.

Reports are signed by `entrovouch.signer` (Lamport-Merkle over SHA3-256), which claims conformance to no standard.
This module adds a second, standards-based signature a reader can check with any RFC 8554 verifier: an LMS signature
(SHA-256, n = m = 32) over a short statement that names the report by its SHA-256. The report itself is not changed,
so a report signed both ways still verifies under `entrovouch.verify` exactly as before.

THE SIGNED STATEMENT
--------------------
    b"entrovouch/lms-detached/v1\\n" + canonical JSON of
        {"format": "entrovouch/lms-detached/v1", "label": LABEL, "lms_public_key": HEX, "report_sha256": HEX}
Canonical JSON is `json.dumps(..., sort_keys=True, separators=(",", ":"), ensure_ascii=True)`. The envelope written
beside the report holds those four fields and `signature` (hex). Binding the public key into the statement means a
signature cannot be presented under another key, and the label says what the report is (a Snapshot of which system,
on which date), so one signature cannot be moved to another report with the same bytes under a different name.

WHAT IT CLAIMS, AND WHAT IT DOES NOT
------------------------------------
- The LMS signature itself is `entrovouch.lms`: its conformance is that module's (RFC 8554 Appendix F, RFC 9858
  Appendix A and NIST ACVP LMS sigVer vectors; see CONFORMANCE.md). A test checks every envelope with `lms_verify` on
  the statement, so this module adds no signature algorithm of its own.
- Verification needs the expected public key from the reader (a pin), never from the envelope alone: an envelope is
  only ever checked against a key the reader already trusts.
- It is NOT validated under NIST SP 800-208. LMS keys are one-time per leaf; the key's state is kept in a file, and a
  copy or a restore of that file can bring a used leaf back. `entrovouch.lms` records each leaf before signing and
  refuses a state that moved backwards while loaded; it cannot see a restore from backup.

    python -m entrovouch.lms_report init-key KEY.json [--height 5|10]
    python -m entrovouch.lms_report public-key KEY.json
    python -m entrovouch.lms_report sign REPORT --key KEY.json --label LABEL [--out REPORT.lms.json]
    python -m entrovouch.lms_report verify REPORT ENVELOPE --public-key HEX

Exit code: 0 done (or verified), 1 the signature does not verify, 2 the run did not complete.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
from pathlib import Path

from ._cli import missing_folder, run, write_text
from ._version import __version__
from .lms import LMOTS_SHA256_N32_W8, LMS_SHA256_M32_H5, LMS_SHA256_M32_H10, LmsKey, lms_verify
from .signer import SignerError

FORMAT = "entrovouch/lms-detached/v1"
_FIELDS = ("format", "label", "lms_public_key", "report_sha256")
_HEX = re.compile(r"[0-9a-f]+")
MAX_LABEL = 512


class LmsReportError(Exception):
    pass


def statement(label: str, public_key: bytes, report_sha256: str) -> bytes:
    """The exact bytes the LMS signature covers."""
    if not isinstance(label, str) or not label or len(label) > MAX_LABEL or "\n" in label:
        raise LmsReportError(f"a label is one line of 1 to {MAX_LABEL} characters")
    body = {"format": FORMAT, "label": label, "lms_public_key": public_key.hex(), "report_sha256": report_sha256}
    return (FORMAT + "\n").encode("ascii") + json.dumps(body, sort_keys=True, separators=(",", ":"),
                                                        ensure_ascii=True).encode("ascii")


def sign_report(report: bytes, key: LmsKey, label: str) -> dict:
    """The envelope for `report`, signed under the key's next unused leaf (which is recorded before signing)."""
    if not isinstance(report, (bytes, bytearray)):
        raise TypeError("report must be bytes")
    digest = hashlib.sha256(report).hexdigest()
    public_key = key.public_key
    message = statement(label, public_key, digest)
    signature = key.sign(message)
    if not lms_verify(public_key, message, signature):          # never hand out a signature that does not verify
        raise LmsReportError("the signature just made does not verify; nothing was written")
    return {"format": FORMAT, "label": label, "lms_public_key": public_key.hex(), "report_sha256": digest,
            "signature": signature.hex()}


def verify_report(report: bytes, envelope: dict, expected_public_key: bytes) -> bool:
    """True iff `envelope` is a valid signature over `report` by `expected_public_key`. Malformed input is False."""
    if not isinstance(envelope, dict) or set(envelope) != set(_FIELDS) | {"signature"}:
        return False
    if envelope["format"] != FORMAT or not isinstance(expected_public_key, (bytes, bytearray)):
        return False
    for k in ("lms_public_key", "report_sha256", "signature"):
        if not isinstance(envelope[k], str) or not _HEX.fullmatch(envelope[k]) or len(envelope[k]) % 2:
            return False
    if envelope["lms_public_key"] != bytes(expected_public_key).hex():
        return False
    if envelope["report_sha256"] != hashlib.sha256(report).hexdigest():
        return False
    try:
        message = statement(envelope["label"], bytes(expected_public_key), envelope["report_sha256"])
    except LmsReportError:
        return False
    return lms_verify(bytes(expected_public_key), message, bytes.fromhex(envelope["signature"]))


def _read(path: Path) -> bytes:
    with open(path, "rb") as fh:
        return fh.read()


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="python -m entrovouch.lms_report",
                                 description="ENTROVOUCH lms_report: a detached RFC 8554 LMS signature over a report")
    ap.add_argument("--version", action="version", version=f"entrovouch {__version__}")
    sub = ap.add_subparsers(dest="command", required=True)
    p = sub.add_parser("init-key", help="create an LMS key file (refuses to overwrite)")
    p.add_argument("key", type=Path)
    p.add_argument("--height", type=int, choices=(5, 10), default=10, help="2^height signatures (default 10: 1,024)")
    p = sub.add_parser("public-key", help="print the key's public key, hex, to pin")
    p.add_argument("key", type=Path)
    p = sub.add_parser("sign", help="sign a report file")
    p.add_argument("report", type=Path)
    p.add_argument("--key", type=Path, required=True)
    p.add_argument("--label", required=True, help="what the report is, e.g. 'PQ Readiness Snapshot, <system>, <date>'")
    p.add_argument("--out", type=Path, default=None, help="default: REPORT.lms.json beside the report")
    p = sub.add_parser("verify", help="verify an envelope against a pinned public key")
    p.add_argument("report", type=Path)
    p.add_argument("envelope", type=Path)
    p.add_argument("--public-key", required=True, help="the expected LMS public key, hex")
    args = ap.parse_args(argv)
    try:
        if args.command == "init-key":
            lms_type = LMS_SHA256_M32_H10 if args.height == 10 else LMS_SHA256_M32_H5
            key = LmsKey.create(args.key, lms_type, LMOTS_SHA256_N32_W8)
            print(key.public_key.hex())
            return 0
        if args.command == "public-key":
            print(LmsKey.load(args.key).public_key.hex())
            return 0
        if args.command == "sign":
            out = args.out or args.report.with_name(args.report.name + ".lms.json")
            problem = missing_folder(out, key=args.key, inputs=[args.report])
            if problem:
                print(problem, file=sys.stderr)
                return 2
            envelope = sign_report(_read(args.report), LmsKey.load(args.key), args.label)
            write_text(out, json.dumps(envelope, indent=2) + "\n")
            print(f"signed {args.report.name} ({envelope['report_sha256']}) -> {out}")
            return 0
        pin = args.public_key.strip().lower()
        if not _HEX.fullmatch(pin) or len(pin) % 2:
            print("error: --public-key is hex", file=sys.stderr)
            return 2
        envelope = json.loads(_read(args.envelope).decode("utf-8"))
        ok = verify_report(_read(args.report), envelope, bytes.fromhex(pin))
        print("VALID" if ok else "INVALID: the signature, the report or the key does not match")
        return 0 if ok else 1
    except (SignerError, LmsReportError, OSError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(run(main))

"""CONFORMANCE.md must describe the tests that actually exist.

CONFORMANCE.md is the document a hostile reader checks first, so each status it
states must agree with the tests beside it: a standard validated by a test is
listed as validated and names that test, and a standard that is not claimed
says so. This file pins those statements.
"""
from __future__ import annotations

from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
DOC = (REPO / "CONFORMANCE.md").read_text(encoding="utf-8")


def _section(heading: str) -> str:
    """Text from `### heading` up to the next `###` or `## `."""
    marker = f"### {heading}"
    start = DOC.find(marker)
    assert start != -1, f"CONFORMANCE.md has no section {heading!r}"
    rest = DOC[start + len(marker):]
    nxt = len(rest)
    for needle in ("\n### ", "\n## "):
        i = rest.find(needle)
        if i != -1:
            nxt = min(nxt, i)
    return rest[:nxt]


def test_sarif_is_listed_as_schema_validated():
    """SARIF output is schema-validated by a test, and the document names it."""
    assert "SCHEMA NOT VALIDATED" not in DOC
    sarif = _section("SARIF 2.1.0")
    assert "VALIDATED" in sarif
    assert "test_sarif_schema.py" in sarif


def test_cyclonedx_still_validated_and_1_7_not_claimed():
    cdx = _section("CycloneDX 1.6")
    assert "VALIDATED" in cdx
    assert "1.7 is NOT claimed" in cdx or "NOT claimed" in cdx


def test_rfc3161_and_vex_and_lamport_are_named_with_disclaimers():
    assert "### RFC 3161" in DOC
    ts = _section("RFC 3161 (trusted timestamps)")
    assert "CHAIN NOT VALIDATED" in ts and "NO CHAIN" in ts          # the signature is verified (1.1.7); a chain is not
    vex = _section("VEX (CycloneDX-native)")
    assert "in_triage" in vex
    assert "CWE-" in vex
    assert "CVE-" in vex
    lamport = _section("Lamport-Merkle SHA3-256 (this package's signer)")
    assert "NOT A PUBLISHED STANDARD" in lamport
    assert "FIPS 205" in lamport


def test_fips_names_are_detector_tokens_not_our_signer():
    fips = _section("FIPS 203 / 204 / 205 (ML-KEM, ML-DSA, SLH-DSA)")
    assert "DETECTOR TOKENS ONLY" in fips


def test_cisa_2026_sbom_elements_are_not_claimed():
    """We emit a source-manifest SBOM. We do not claim CISA 2026 completeness."""
    assert "### CISA 2026 Minimum Elements for an SBOM" in DOC
    sec = _section("CISA 2026 Minimum Elements for an SBOM")
    assert "NOT CLAIMED" in sec
    assert "entrovouch.sbom" in sec or "sbom.py" in sec


def test_eo14412_cbom_elements_still_unpublished_and_not_claimed():
    sec = _section("CISA / NIST CBOM minimum elements (EO 14412 §5(d))")
    assert "NOT CLAIMED" in sec
    assert "unpublished" in sec.lower()


def test_last_verified_is_a_real_date_no_older_than_the_sarif_paragraph():
    """The date at the top must be a date, and not older than the SARIF paragraph it sits above."""
    import datetime
    import re
    m = re.search(r"Last verified (\d{4}-\d{2}-\d{2})", DOC)
    assert m, "CONFORMANCE.md must carry a 'Last verified YYYY-MM-DD' line"
    assert datetime.date.fromisoformat(m.group(1)) >= datetime.date(2026, 9, 1)


def test_source_says_a_mac_keyed_by_public_text_proves_nothing():
    """No signing key is derived from public text, and the source says what such a MAC is worth:
    a comment above the live signer is the first thing a sceptical reader will believe."""
    src = (REPO / "entrovouch" / "no_egress_auditor.py").read_text(encoding="utf-8")
    assert "proves nothing about origin" in src      # the source says what a MAC keyed by published text is worth


def test_csaf_is_listed_as_schema_validated_and_scoped():
    """CSAF output is schema-validated by a test; the document names it and says what is not run."""
    sec = _section("CSAF 2.0 (VEX profile)")
    assert "SCHEMA VALIDATED" in sec
    assert "test_csaf.py" in sec
    assert "NO CONFORMANCE CHECKER RUN" in sec
    assert "under_investigation" in sec
    assert (REPO / "tests" / "test_csaf.py").is_file()


# The term each section names, and every file its "Named in" line points to must contain it.
_NAMED_TERMS = {
    "CycloneDX 1.6": "CycloneDX", "SARIF 2.1.0": "SARIF", "in-toto Statement": "in-toto",
    "RFC 3161 (trusted timestamps)": "RFC 3161", "VEX (CycloneDX-native)": "VEX", "CSAF 2.0 (VEX profile)": "CSAF",
    "Lamport-Merkle SHA3-256 (this package's signer)": "Lamport", "FIPS 203 / 204 / 205 (ML-KEM, ML-DSA, SLH-DSA)": "FIPS",
    "CISA 2026 Minimum Elements for an SBOM": "CISA", "CISA / NIST CBOM minimum elements (EO 14412 §5(d))": "EO 14412",
    "C2SP tlog-tiles, tlog-checkpoint and signed-note; RFC 9162 Merkle trees": "C2SP",
    "RFC 8554 and RFC 9858 (LMS and HSS hash-based signatures)": ("RFC 8554", "RFC 9858"),
    "NIST IR 8547 (the post-quantum statuses `cbom` assigns)": "IR 8547",
}


def test_every_named_in_file_names_the_standard():
    import re
    for heading, term in _NAMED_TERMS.items():
        m = re.search(r"<sub>Named in: (.*?)</sub>", _section(heading))
        assert m, heading
        for f in re.findall(r"`([^`]+)`", m.group(1)):
            text = (REPO / f).read_text(encoding="utf-8")
            for t in (term,) if isinstance(term, str) else term:
                assert t in text, f"{heading}: {f} does not name {t}"


def test_the_closing_paragraph_counts_the_sections_this_file_checks():
    # The paragraph said twelve after a thirteenth section was added; the number is now held to the list.
    import re
    words = {"ten": 10, "eleven": 11, "twelve": 12, "thirteen": 13, "fourteen": 14, "fifteen": 15, "sixteen": 16}
    text = " ".join(DOC.split())
    m = re.search(r"Checked by `tests/test_conformance_claims\.py` for the (\w+) sections it names", text)
    assert m, "the closing paragraph no longer says how many sections this file checks"
    assert words[m.group(1)] == len(_NAMED_TERMS)
    m = re.search(r"for (\w+) of them \(all but in-toto Statement\)", text)
    assert m and words[m.group(1)] == len(_NAMED_TERMS) - 1


def test_lms_acvp_vectors_are_named_and_not_called_validation():
    sec = _section("RFC 8554 and RFC 9858 (LMS and HSS hash-based signatures)")
    assert "test_lms_acvp.py" in sec and "ACVP-Server" in sec
    assert "NOT CAVP-VALIDATED" in sec and "is not CAVP validation" in sec
    assert "SHA-256/192 ONLY" in sec and "DOES NOT SIGN REPORTS" in sec


def test_lms_rfc9858_vectors_are_named_with_their_scope():
    sec = _section("RFC 8554 and RFC 9858 (LMS and HSS hash-based signatures)")
    assert "test_lms_rfc9858.py" in sec and "tests/vectors/rfc9858_test_cases.json" in sec
    assert "All 4 test cases of RFC 9858 Appendix A verify" in sec
    assert "this module does not sign with the RFC 9858 sets" in sec
    assert "other than these four and the two ACVP sets below" in sec
    assert (REPO / "tests" / "test_lms_rfc9858.py").is_file()


def test_the_issuance_log_section_states_its_scope():
    sec = _section("C2SP tlog-tiles, tlog-checkpoint and signed-note; RFC 9162 Merkle trees")
    flat = " ".join(sec.split())
    assert "test_tlog.py" in flat and "No conformance suite" in flat
    assert "PROOF VERIFIERS RUN AGAINST PUBLISHED PROOF VECTORS. NO CONFORMANCE SUITE RUN" in flat
    assert "77f1b57d7aa25fcd2e51273166b6b2b0e74923b1" in flat
    # the published proof vectors: pinned commit, the counts, the one difference and the untested one, both named
    assert "c39fbf350a405f68571bf4c42a6a518eb0a46a4b" in flat and "test_tlog_published_vectors.py" in flat
    assert "98 of 98" in flat and "97 of 98" in flat and "equal 12-byte roots" in flat and "tree of size 0" in flat
    # the claim about other clients follows from the signed-note rules, and is labelled as untested
    assert "REJECTS THE CHECKPOINTS (FROM THE SPECIFICATION, NOT TESTED)" in flat
    assert "no such client was run" in flat


def test_the_package_url_section_states_what_of_the_purl_test_data_is_run():
    sec = " ".join(_section("Package URL (purl)").split())
    assert "26671718c3da7225c582a94da319c0c6c3a60cf7" in sec and "test_purl_spec_vectors.py" in sec
    assert "CONFORMANCE NOT CLAIMED" in sec and "All 18 pass" in sec and "conda's 2 `build` cases" in sec
    assert "(4 pypi, 3 npm)" in sec and "(6 pypi, 3 npm)" in sec


def test_the_package_imports_nothing_outside_the_standard_library():
    """README and pyproject say the package takes no dependencies. Its own audit lists every import it could not place
    in the standard library or in the tree; that list must stay empty."""
    from entrovouch.no_egress_auditor import audit
    rep = audit(REPO / "entrovouch", label="entrovouch")
    assert rep.unlisted_imports == [], rep.unlisted_imports


def test_the_nist_ir_8547_section_names_its_tests_and_claims_no_conformance():
    sec = " ".join(_section("NIST IR 8547 (the post-quantum statuses `cbom` assigns)").split())
    assert "NO NIST CONFORMANCE CLAIMED" in sec and "final, October 2026" in sec
    assert "test_the_status_is_the_one_nist_ir_8547_gives" in sec
    assert "is this tool's reading and not NIST's" in sec


def test_bsi_tr_03183_2_is_cited_as_not_met_with_what_is_and_is_not():
    cited = " ".join(DOC[DOC.find("## Cited, not followed"):].split())
    assert "BSI TR-03183-2, Software Bill of Materials, version 2.1.0" in cited
    entry = cited[cited.find("BSI TR-03183-2"):]
    assert "NOT MET by `sbom`" in entry and "Met:" in entry and "Not met:" in entry
    assert "recursive dependency resolution" in entry and "SHA-512" in entry


def test_the_rfc_3161_section_names_the_openssl_files_and_does_not_call_them_a_suite():
    sec = " ".join(_section("RFC 3161 (trusted timestamps)").split())
    assert "TSA SIGNATURE AGAINST A PINNED CERTIFICATE; NO CHAIN" in sec
    assert "tests/test_timestamp_openssl_vectors.py" in sec and "tests/vectors/openssl_rfc3161/" in sec
    assert "tests/test_tsa_verify.py" in sec and "tests/vectors/openssl_rfc3161_tsa/" in sec
    assert "not against Wycheproof's or NIST's signature vectors" in sec and "RSASSA-PSS is refused" in sec
    assert (REPO / "tests" / "test_tsa_verify.py").is_file()
    assert "not a conformance suite" in sec
    assert (REPO / "tests" / "test_timestamp_openssl_vectors.py").is_file()


def test_the_transcribed_rfc_vectors_are_the_files_this_document_pins():
    import hashlib
    import re
    flat = " ".join(DOC.split())
    for name in ("rfc8554_appendix_f.json", "rfc9858_test_cases.json"):
        m = re.search(name.replace(".", r"\.") + r"`.{0,220}?SHA-256 `([0-9a-f]{64})`", flat)
        assert m, name
        assert hashlib.sha256((REPO / "tests" / "vectors" / name).read_bytes()).hexdigest() == m.group(1), name


def test_every_schema_file_is_the_one_its_readme_pins():
    import hashlib
    import re
    folder = REPO / "tests" / "schemas"
    text = (folder / "README.md").read_text(encoding="utf-8")
    pinned = dict(re.findall(r"\| `([\w./-]+\.json)` \| \d{4}-\d{2}-\d{2} \| `([0-9a-f]{64})` \|", text))
    present = {p.relative_to(folder).as_posix() for p in folder.rglob("*.json")}
    assert set(pinned) == present
    for name, digest in pinned.items():
        assert hashlib.sha256((folder / name).read_bytes()).hexdigest() == digest, name


def test_what_the_documents_cite_is_listed_as_cited():
    cited = " ".join(DOC[DOC.find("## Cited, not followed"):].split())
    for term in ("PEP 263", "PEP 799 and PEP 829", "YAML 1.1 and 1.2", "nbformat 3 and 4", "RFC 6979",
                 "pip, npm, git, setuptools and configparser"):
        assert f"**{term}" in cited, term
    assert "not a YAML parser" in cited and "Not standards" in cited

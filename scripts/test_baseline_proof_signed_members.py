#!/usr/bin/env python3
"""Regression tests for the signed content of the baseline trust proof.

trust-proof-baseline.json expects ACCEPT, and carries one Ed25519 signature.
A verifier that checked that signature over fewer members than it covers
would still pass every shipped fixture. The tests here leave the signature
exactly as shipped and alter one member it was made over, in a copy that
still expects ACCEPT.

docs/how-it-works.md ("Canonicalization: 7 signed fields for trust proofs")
says what the signature covers, and canonicalProofPayload() in the Go
verifier and canonical_proof_payload() in the Python verifier build the same
seven: did, trustLevel, trustScore, verdict, issuedAt, expiresAt, issuerDid.
Each has one test named for it. The altered value keeps the member's wire
type, and is one every other check lets through:

- did: another agent of the same form;
- trustLevel: another level in the range 0 to 4;
- trustScore: a score in the range 0 to 1 that differs only in the last of
  the six decimals the signed form writes;
- verdict: another verdict of the list both verifiers read;
- issuedAt, expiresAt: a second later. The verifier's clock stays inside the
  window, and the window stays below 24 hours.

So only the signature can refuse those copies, and the category is
SIGNATURE_INVALID.

issuerDid is the exception. Both verifiers check that the issuer is trusted
before they check the signature, and any other issuer is not in the shipped
trusted set, so that copy is UNTRUSTED_ISSUER. That verdict does not show
that the signature covers the member. One more test therefore alters
issuerDid in the same way and also names the altered issuer in the verifier's
own trusted set, which is configuration and not part of the proof. Every
other check then passes, and the category is SIGNATURE_INVALID.

The same scope note leaves `signatures` and `transparencyLogIndex` outside
the signature. No refusal is asserted for them. One test holds the shipped
proof to these nine members, so a member added later has to be placed here.

No other test under scripts/ pins one of the seven. The cases that
test_verifier_structure_rules.py makes from this fixture change how
trustLevel or trustScore is written, and are PARSE_ERROR before any signature
is checked. The altered signature itself is held by
trust-proof-tampered-signature.json and test_single_defect_trust_proof.py.

Each verifier must accept the copy without a change, and for an altered copy
must report no PASS, a FAIL and a nonzero exit. Both must give the same
reject category, which is read from their output.

Each verifier runs as test_verifier_exit.py runs it, in its own directory,
with the one copy as its argument. Each copy is in a temporary directory;
the repository's own files are only read.

Run from any directory:
    python3 scripts/test_baseline_proof_signed_members.py -v
"""

from __future__ import annotations

import json
import pathlib
import subprocess
import tempfile
import unittest

import test_single_defect
import test_verifier_arguments
import test_verifier_exit

BASELINE = "trust-proof-baseline.json"

# The members the signature covers, in the order of the signed form, each
# with its shipped value and the altered one.
SIGNED = {
    "did": (
        "did:opena2a:mcp_server:agent_conformance_test_001",
        "did:opena2a:mcp_server:agent_conformance_test_002",
    ),
    "trustLevel": (3, 4),
    "trustScore": (0.825, 0.825001),
    "verdict": ("passed", "verified"),
    "issuedAt": ("2026-05-23T12:00:00Z", "2026-05-23T12:00:01Z"),
    "expiresAt": ("2026-05-24T06:00:00Z", "2026-05-24T06:00:01Z"),
    "issuerDid": (
        "did:opena2a:authority:opena2a.org",
        "did:opena2a:authority:example.org",
    ),
}

# The members the scope note leaves outside the signature. No copy changes
# one of them: see the text above.
NOT_SIGNED = ("signatures", "transparencyLogIndex")

shipped = test_single_defect.shipped


class BaselineProofSignedMembersTest(unittest.TestCase):
    # The helper is taken on its own: a subclass would run the cases of
    # test_single_defect.py here again.
    replace_once = test_single_defect.SingleDefectTests.replace_once

    def with_member_altered(self, member: str) -> str:
        """The shipped text with the named member of the proof set to its
        altered value. Nothing else differs, the signature included."""
        text = shipped(BASELINE)
        wanted = json.loads(text)
        original, altered = SIGNED[member]
        self.assertEqual(wanted["trustProof"][member], original)
        self.assertNotEqual(altered, original)
        self.assertIs(type(altered), type(original))
        wanted["trustProof"][member] = altered
        text = self.replace_once(
            text,
            f'"{member}": {json.dumps(original)}',
            f'"{member}": {json.dumps(altered)}',
        )
        self.assertEqual(json.loads(text), wanted)
        return text

    def with_altered_issuer_trusted(self, text: str) -> str:
        """The text with the altered issuer as the one trusted issuer. Only
        verifierState.trustedIssuers differs."""
        original, altered = SIGNED["issuerDid"]
        wanted = json.loads(text)
        self.assertEqual(wanted["verifierState"]["trustedIssuers"], [original])
        wanted["verifierState"]["trustedIssuers"] = [altered]
        text = self.replace_once(text, json.dumps(original), json.dumps(altered))
        self.assertEqual(json.loads(text), wanted)
        return text

    def run_on(self, label: str, text: str) -> subprocess.CompletedProcess:
        """One run of the named verifier with a single file of the given
        text."""
        verifier = test_verifier_arguments.VERIFIERS[label]
        with tempfile.TemporaryDirectory() as tmp:
            copy = pathlib.Path(tmp) / BASELINE
            copy.write_text(text, encoding="utf-8")
            return verifier.run_verifier(verifier, copy)

    def refused_category(self, label: str, text: str) -> str:
        """The verifier rejects the altered copy, which still expects ACCEPT,
        reports FAIL and no PASS, and exits nonzero. Returns the reject
        category it reports."""
        result = self.run_on(label, text)
        output = result.stdout + result.stderr
        self.assertNotEqual(result.returncode, 0, output)
        self.assertNotRegex(result.stdout, r"(?m)^PASS\b")
        test_verifier_exit.VerifierExitTests.assert_report(self, result, [BASELINE], [BASELINE])
        [verdict] = test_verifier_arguments.verdicts(result)
        category = verdict[-1]
        self.assertEqual(verdict, (BASELINE, "FAIL", "ACCEPT", "REJECT", category), output)
        return category

    def assert_both_refuse(self, text: str, category: str) -> None:
        """Both verifiers refuse the copy, each with the given category."""
        self.assertEqual(json.loads(text)["expected"], {"verifyResult": "ACCEPT"})
        self.assertEqual(
            {label: self.refused_category(label, text) for label in ("go", "python")},
            {"go": category, "python": category},
        )

    def test_shipped_proof_has_the_members_placed_above(self):
        fixture = json.loads(shipped(BASELINE))
        proof = fixture["trustProof"]
        self.assertEqual(sorted(proof), sorted([*SIGNED, *NOT_SIGNED]))
        [signature] = proof["signatures"]
        self.assertEqual(signature["algorithm"], "Ed25519")

    def test_unaltered_copy_is_accepted(self):
        for label in ("go", "python"):
            with self.subTest(verifier=label):
                result = self.run_on(label, shipped(BASELINE))
                output = result.stdout + result.stderr
                self.assertEqual(result.returncode, 0, output)
                test_verifier_exit.VerifierExitTests.assert_report(self, result, [BASELINE], [])
                self.assertEqual(
                    test_verifier_arguments.verdicts(result),
                    [(BASELINE, "PASS", "ACCEPT", "ACCEPT", "")],
                    output,
                )

    def test_altered_did_is_refused(self):
        self.assert_both_refuse(self.with_member_altered("did"), "SIGNATURE_INVALID")

    def test_altered_trust_level_is_refused(self):
        self.assert_both_refuse(self.with_member_altered("trustLevel"), "SIGNATURE_INVALID")

    def test_altered_trust_score_is_refused(self):
        self.assert_both_refuse(self.with_member_altered("trustScore"), "SIGNATURE_INVALID")

    def test_altered_verdict_is_refused(self):
        self.assert_both_refuse(self.with_member_altered("verdict"), "SIGNATURE_INVALID")

    def test_altered_issued_at_is_refused(self):
        self.assert_both_refuse(self.with_member_altered("issuedAt"), "SIGNATURE_INVALID")

    def test_altered_expires_at_is_refused(self):
        self.assert_both_refuse(self.with_member_altered("expiresAt"), "SIGNATURE_INVALID")

    def test_altered_issuer_did_is_refused(self):
        self.assert_both_refuse(self.with_member_altered("issuerDid"), "UNTRUSTED_ISSUER")

    def test_altered_issuer_did_is_refused_by_the_signature_when_trusted(self):
        text = self.with_altered_issuer_trusted(self.with_member_altered("issuerDid"))
        self.assert_both_refuse(text, "SIGNATURE_INVALID")


if __name__ == "__main__":
    unittest.main()

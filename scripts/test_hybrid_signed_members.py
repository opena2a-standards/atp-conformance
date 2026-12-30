#!/usr/bin/env python3
"""Regression tests for the signed content of the hybrid trust proof.

trust-proof-hybrid.json expects ACCEPT, and carries two signatures over one
payload, Ed25519 and ML-DSA-65. test_hybrid_ed25519_half.py and
test_hybrid_mldsa_tamper.py alter one signature and leave the content as
shipped. The tests here do the reverse: both signatures stay exactly as
shipped, and one member they were made over is altered, in a copy that still
expects ACCEPT.

docs/how-it-works.md ("Canonicalization: 7 signed fields for trust proofs")
says what a signature covers, and canonicalProofPayload() in the Go verifier
and canonical_proof_payload() in the Python verifier build the same seven:
did, trustLevel, trustScore, verdict, issuedAt, expiresAt, issuerDid. Each
has one test named for it. The altered value keeps the member's wire type,
and is one every other check lets through:

- did: another agent of the same form;
- trustLevel: another level in the range 0 to 4;
- trustScore: a score in the range 0 to 1 that differs only in the last of
  the six decimals the signed form writes;
- verdict: another verdict of the list both verifiers read;
- issuedAt, expiresAt: a second later. The verifier's clock stays inside the
  window, and the window stays below 24 hours.

So only the signatures can refuse those copies, and the category is
SIGNATURE_INVALID.

issuerDid is the exception. Both verifiers check that the issuer is trusted
before they check a signature, and any other issuer is not in the shipped
trusted set, so that copy is UNTRUSTED_ISSUER. That verdict does not show
that the signatures cover the member. One more test therefore alters
issuerDid in the same way and also names the altered issuer in the verifier's
own trusted set, which is configuration and not part of the proof. Every
other check then passes, and the category is SIGNATURE_INVALID.

The Python verifier checks the Ed25519 half only. The Go verifier checks both
halves, in the order the proof lists them, and stops at the first that does
not verify. That is the Ed25519 one here, so these refusals do not show what
the Go verifier makes of the ML-DSA-65 half of an altered copy.

The same section of the docs leaves `signatures` and `transparencyLogIndex`
outside the signature. No refusal is asserted for them. One test holds the
shipped proof to these nine members, so a member added later has to be placed
here.

Each verifier must accept the copy without a change, and for an altered copy
must report no PASS, a FAIL and a nonzero exit. Both must give the same
reject category, which is read from their output.

test_baseline_proof_signed_members.py does the same for the baseline proof.
Each verifier runs as test_verifier_exit.py runs it, in its own directory,
with a temporary directory that holds the one copy as its argument. The
repository's own files are only read.

Run from any directory:
    python3 scripts/test_hybrid_signed_members.py -v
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

HYBRID = "trust-proof-hybrid.json"

# The members the signatures cover, in the order of the signed form, each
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

# The members the docs leave outside the signature. No copy changes one of
# them: see the text above.
NOT_SIGNED = ("signatures", "transparencyLogIndex")

shipped = test_single_defect.shipped


class HybridSignedMembersTest(unittest.TestCase):
    # The helper is taken on its own: a subclass would run the cases of
    # test_single_defect.py here again.
    replace_once = test_single_defect.SingleDefectTests.replace_once

    def with_member_altered(self, member: str) -> str:
        """The shipped text with the named member of the proof set to its
        altered value. Nothing else differs, both signatures included."""
        text = shipped(HYBRID)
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
        """One run of the named verifier on a directory that holds a single
        file of the given text."""
        verifier = test_verifier_arguments.VERIFIERS[label]
        with tempfile.TemporaryDirectory() as tmp:
            folder = pathlib.Path(tmp)
            (folder / HYBRID).write_text(text, encoding="utf-8")
            return verifier.run_verifier(verifier, folder)

    def refused_category(self, label: str, text: str) -> str:
        """The verifier rejects the altered copy, which still expects ACCEPT,
        reports FAIL and no PASS, and exits nonzero. Returns the reject
        category it reports."""
        result = self.run_on(label, text)
        output = result.stdout + result.stderr
        self.assertNotEqual(result.returncode, 0, output)
        self.assertNotRegex(result.stdout, r"(?m)^PASS\b")
        test_verifier_exit.VerifierExitTests.assert_report(self, result, [HYBRID], [HYBRID])
        [verdict] = test_verifier_arguments.verdicts(result)
        category = verdict[-1]
        self.assertEqual(verdict, (HYBRID, "FAIL", "ACCEPT", "REJECT", category), output)
        return category

    def assert_both_refuse(self, text: str, category: str) -> None:
        """Both verifiers refuse the copy, each with the given category."""
        self.assertEqual(json.loads(text)["expected"], {"verifyResult": "ACCEPT"})
        self.assertEqual(
            {label: self.refused_category(label, text) for label in ("go", "python")},
            {"go": category, "python": category},
        )

    def test_shipped_proof_has_the_members_placed_above(self):
        proof = json.loads(shipped(HYBRID))["trustProof"]
        self.assertEqual(sorted(proof), sorted([*SIGNED, *NOT_SIGNED]))
        self.assertEqual(
            [signature["algorithm"] for signature in proof["signatures"]],
            ["Ed25519", "ML-DSA-65"],
        )

    def test_unaltered_copy_is_accepted(self):
        for label in ("go", "python"):
            with self.subTest(verifier=label):
                result = self.run_on(label, shipped(HYBRID))
                output = result.stdout + result.stderr
                self.assertEqual(result.returncode, 0, output)
                test_verifier_exit.VerifierExitTests.assert_report(self, result, [HYBRID], [])
                self.assertEqual(
                    test_verifier_arguments.verdicts(result),
                    [(HYBRID, "PASS", "ACCEPT", "ACCEPT", "")],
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

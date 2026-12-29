#!/usr/bin/env python3
"""Regression tests that the untrusted-issuer fixture has a single defect.

The README says that each negative fixture "is valid in every respect except
the one defect it pins, so a verifier that skips that verification step (and
only that step) wrongly ACCEPTs it". The defect of
fixtures/trust-proof-untrusted-issuer.json is that the issuer that signed
the proof is not in the verifier's trusted set. That set is one member of the
fixture's verifier configuration: `verifierState.trustedIssuers`. The proof
itself, its signature, the key and the clock are not part of the defect.

The tests here hold three things, for each verifier:

- the shipped fixture, verified alone, is PASS with exit code 0: it expects
  REJECT with category UNTRUSTED_ISSUER and that is what is observed;
- a copy whose `trustedIssuers` is the proof's own issuerDid, and which
  expects ACCEPT and declares no reject category, is PASS with exit code 0:
  nothing else in the fixture stands in the way;
- the same trusted copy with its expected block as shipped is FAIL with a
  nonzero exit code, and the result observed is ACCEPT: the PASS of the
  second case is not a verifier agreeing with whatever a fixture expects.

A second defect in the fixture, or a verifier that rejects it for another
reason than issuer trust, fails the second case.

test_single_defect.py repairs the same member, beside the clock of the
expired fixture, and holds the copy that expects ACCEPT against the trusted
set as shipped. The first and third cases here are not held there.

Each change is made in the fixture's text, so everything else in the copy,
also what a JSON parser would drop, is as shipped. The text of the
`trustProof` member, which holds the signed payload and its signature, is
compared with the shipped text byte for byte in every copy. `reasonContains`
stays in the expected block: both verifiers read it only for an expected
REJECT.

Each verifier runs as the README runs it, in its own directory, with the one
fixture file as its argument: the shipped file by the relative path the
README's commands use, a copy by its path in a temporary directory that is
removed when the test ends. The repository's own files are only read.

Run from any directory:
    python3 scripts/test_single_defect_untrusted_issuer.py -v
"""

from __future__ import annotations

import json
import os
import pathlib
import subprocess
import tempfile
import unittest

import test_verifier_arguments
import test_verifier_exit

NAME = "trust-proof-untrusted-issuer.json"
CATEGORY = "UNTRUSTED_ISSUER"

SHIPPED = test_verifier_exit.ROOT / "fixtures" / NAME

# Where the member that holds the proof starts in the fixture's text. It is
# the last member, so the text from here on is the proof and nothing else.
PROOF_MEMBER = '\n  "trustProof": {'


def shipped_text() -> str:
    return SHIPPED.read_bytes().decode("utf-8")


def proof_text(text: str) -> str:
    """The text of the fixture from its trustProof member to its end."""
    start = text.index(PROOF_MEMBER)
    if text.count(PROOF_MEMBER) != 1:
        raise AssertionError("more than one trustProof member")
    return text[start:]


class UntrustedIssuerSingleDefectTests:
    """The cases, run once for each verifier by the classes below."""

    label: str

    def replace_once(self, text: str, old: str, new: str) -> str:
        self.assertEqual(text.count(old), 1, old)
        return text.replace(old, new)

    def assert_proof_as_shipped(self, text: str) -> None:
        """The copy's proof is the shipped proof, byte for byte, and it is
        the last member of the copy as it is of the shipped fixture."""
        original = shipped_text()
        self.assertEqual(
            proof_text(text).encode("utf-8"), proof_text(original).encode("utf-8")
        )
        self.assertEqual(list(json.loads(text))[-1], "trustProof")
        self.assertEqual(json.loads(text)["trustProof"], json.loads(original)["trustProof"])

    def with_issuer_trusted(self, text: str) -> str:
        """The text with the one trusted issuer replaced by the issuer that
        signed the proof. Only verifierState.trustedIssuers differs."""
        wanted = json.loads(text)
        [trusted] = wanted["verifierState"]["trustedIssuers"]
        issuer = wanted["trustProof"]["issuerDid"]
        self.assertNotEqual(trusted, issuer)
        wanted["verifierState"]["trustedIssuers"] = [issuer]
        text = self.replace_once(text, json.dumps(trusted), json.dumps(issuer))
        self.assertEqual(json.loads(text), wanted)
        self.assert_proof_as_shipped(text)
        return text

    def expecting_accept(self, text: str) -> str:
        """The text changed to expect ACCEPT and to declare no reject
        category. Only the expected block differs."""
        wanted = json.loads(text)
        self.assertEqual(wanted["expected"]["verifyResult"], "REJECT")
        self.assertEqual(wanted["expected"].pop("rejectCategory"), CATEGORY)
        wanted["expected"]["verifyResult"] = "ACCEPT"
        text = self.replace_once(text, '"verifyResult": "REJECT"', '"verifyResult": "ACCEPT"')
        text = self.replace_once(text, f'    "rejectCategory": {json.dumps(CATEGORY)},\n', "")
        self.assertEqual(json.loads(text), wanted)
        self.assertNotIn("rejectCategory", text)
        self.assert_proof_as_shipped(text)
        return text

    def run_verifier(self, target: str | pathlib.Path) -> subprocess.CompletedProcess:
        verifier = test_verifier_arguments.VERIFIERS[self.label]
        return verifier.run_verifier(verifier, target)

    def run_on_copy(self, text: str) -> subprocess.CompletedProcess:
        """One run of the verifier with a single file of the given text."""
        with tempfile.TemporaryDirectory() as tmp:
            copy = pathlib.Path(tmp) / NAME
            copy.write_bytes(text.encode("utf-8"))
            return self.run_verifier(copy)

    def assert_block(
        self,
        result: subprocess.CompletedProcess,
        status: str,
        expected: str,
        observed: str,
        category: str,
    ) -> None:
        """The run reports the one fixture, once, with the given status, and
        exits 0 for a PASS and nonzero for a FAIL."""
        output = result.stdout + result.stderr
        if status == "PASS":
            self.assertEqual(result.returncode, 0, output)
        else:
            self.assertNotEqual(result.returncode, 0, output)
        test_verifier_exit.VerifierExitTests.assert_report(
            self, result, [NAME], [] if status == "PASS" else [NAME]
        )
        self.assertEqual(
            test_verifier_arguments.verdicts(result),
            [(NAME, status, expected, observed, category)],
            output,
        )

    def test_shipped_fixture_alone_is_rejected_as_it_expects(self):
        fixture = json.loads(shipped_text())
        self.assertEqual(fixture["expected"]["verifyResult"], "REJECT")
        self.assertEqual(fixture["expected"]["rejectCategory"], CATEGORY)
        self.assertNotIn(
            fixture["trustProof"]["issuerDid"], fixture["verifierState"]["trustedIssuers"]
        )
        # The path the README's commands use, from the verifier's directory.
        result = self.run_verifier(os.path.join("..", "..", "fixtures", NAME))
        self.assert_block(result, "PASS", f"REJECT [{CATEGORY}]", "REJECT", CATEGORY)

    def test_copy_with_its_issuer_trusted_is_accepted(self):
        text = self.expecting_accept(self.with_issuer_trusted(shipped_text()))
        result = self.run_on_copy(text)
        self.assert_block(result, "PASS", "ACCEPT", "ACCEPT", "")

    def test_trusted_copy_that_still_expects_reject_fails(self):
        text = self.with_issuer_trusted(shipped_text())
        self.assertEqual(json.loads(text)["expected"], json.loads(shipped_text())["expected"])
        result = self.run_on_copy(text)
        self.assert_block(result, "FAIL", f"REJECT [{CATEGORY}]", "ACCEPT", "")


class GoVerifierUntrustedIssuerSingleDefect(UntrustedIssuerSingleDefectTests, unittest.TestCase):
    label = "go"


class PythonVerifierUntrustedIssuerSingleDefect(
    UntrustedIssuerSingleDefectTests, unittest.TestCase
):
    label = "python"


if __name__ == "__main__":
    unittest.main()

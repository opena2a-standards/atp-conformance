#!/usr/bin/env python3
"""Regression tests that a negative trust-proof fixture has a single defect.

The README says that each negative fixture "is valid in every respect except
the one defect it pins, so a verifier that skips that verification step (and
only that step) wrongly ACCEPTs it". A fixture with a second defect would
still be rejected as it expects, so the shipped expectations do not show it.

Where one member of the fixture's verifier configuration (`verifierState`)
decides the defect, the tests here repair that member alone, in a copy, and
expect ACCEPT. Both verifiers must then report PASS and exit 0: nothing else
in the fixture stands in the way. The same copy with the member left as
shipped must be FAIL with a nonzero exit code, and the result observed must
still be the shipped rejection, so the repair alone makes the difference.

- trust-proof-expired.json: `clockRfc3339` is set to the middle of the
  proof's own issuedAt to expiresAt window.
- trust-proof-untrusted-issuer.json: `trustedIssuers` is set to the proof's
  own issuerDid.

trust-proof-window-exceeds-max.json is left out. Its defect is the distance
between the proof's own issuedAt and expiresAt. The 24-hour maximum it is
measured against is fixed by ATP §10.2 and is a constant in both verifiers,
not a member of `verifierState`. A repair would have to change the signed
proof, which needs a new signature, or a verifier.

Each change is made in the fixture's text, so everything else in the copy,
also what a JSON parser would drop, is as shipped. `reasonContains` stays in
the expected block: both verifiers read it only for an expected REJECT.

Each verifier runs as test_verifier_exit.py runs it, in its own directory,
with the one copy as its argument. The copy is in a temporary directory; the
repository's own files are only read.

Run from any directory:
    python3 scripts/test_single_defect.py -v
"""

from __future__ import annotations

import datetime
import json
import pathlib
import subprocess
import tempfile
import unittest

import test_verifier_arguments
import test_verifier_exit

FIXTURES = test_verifier_exit.ROOT / "fixtures"

EXPIRED = "trust-proof-expired.json"
UNTRUSTED_ISSUER = "trust-proof-untrusted-issuer.json"

TIME_FORMAT = "%Y-%m-%dT%H:%M:%SZ"


def shipped(name: str) -> str:
    return (FIXTURES / name).read_text(encoding="utf-8")


def inside_window(proof: dict) -> str:
    """The instant in the middle of the proof's validity window."""
    issued, expires = (
        datetime.datetime.strptime(proof[member], TIME_FORMAT)
        for member in ("issuedAt", "expiresAt")
    )
    middle = (issued + (expires - issued) / 2).strftime(TIME_FORMAT)
    # Timestamps of this one format sort as the instants they name.
    if not proof["issuedAt"] < middle < proof["expiresAt"]:
        raise AssertionError(f"{middle} is not inside {issued} to {expires}")
    return middle


class SingleDefectTests:
    """The cases, run once for each verifier by the classes below."""

    label: str

    def replace_once(self, text: str, old: str, new: str) -> str:
        self.assertEqual(text.count(old), 1, old)
        return text.replace(old, new)

    def expecting_accept(self, name: str) -> str:
        """The text of a shipped fixture that expects REJECT, changed to
        expect ACCEPT and to declare no reject category."""
        text = shipped(name)
        wanted = json.loads(text)
        category = wanted["expected"].pop("rejectCategory")
        self.assertEqual(wanted["expected"]["verifyResult"], "REJECT")
        wanted["expected"]["verifyResult"] = "ACCEPT"
        text = self.replace_once(text, '"verifyResult": "REJECT"', '"verifyResult": "ACCEPT"')
        text = self.replace_once(text, f'    "rejectCategory": {json.dumps(category)},\n', "")
        self.assertEqual(json.loads(text), wanted)
        return text

    def repaired(self, text: str, member: str, old: str, new: str, value: object) -> str:
        """The text with old replaced by new, which must set the named member
        of the verifier configuration to value and change nothing else."""
        wanted = json.loads(text)
        self.assertNotEqual(wanted["verifierState"][member], value)
        wanted["verifierState"][member] = value
        text = self.replace_once(text, old, new)
        self.assertEqual(json.loads(text), wanted)
        return text

    def with_clock_inside_window(self, text: str) -> str:
        fixture = json.loads(text)
        clock = fixture["verifierState"]["clockRfc3339"]
        middle = inside_window(fixture["trustProof"])
        return self.repaired(
            text,
            "clockRfc3339",
            f'"clockRfc3339": {json.dumps(clock)}',
            f'"clockRfc3339": {json.dumps(middle)}',
            middle,
        )

    def with_issuer_trusted(self, text: str) -> str:
        fixture = json.loads(text)
        [trusted] = fixture["verifierState"]["trustedIssuers"]
        issuer = fixture["trustProof"]["issuerDid"]
        return self.repaired(
            text, "trustedIssuers", json.dumps(trusted), json.dumps(issuer), [issuer]
        )

    def run_on(self, name: str, text: str) -> subprocess.CompletedProcess:
        """One run of the verifier with a single file of the given text."""
        verifier = test_verifier_arguments.VERIFIERS[self.label]
        with tempfile.TemporaryDirectory() as tmp:
            copy = pathlib.Path(tmp) / name
            copy.write_text(text, encoding="utf-8")
            return verifier.run_verifier(verifier, copy)

    def assert_passes(self, name: str, text: str) -> None:
        """The verifier accepts the copy, reports PASS and exits 0."""
        result = self.run_on(name, text)
        output = result.stdout + result.stderr
        self.assertEqual(result.returncode, 0, output)
        test_verifier_exit.VerifierExitTests.assert_report(self, result, [name], [])
        self.assertEqual(
            test_verifier_arguments.verdicts(result),
            [(name, "PASS", "ACCEPT", "ACCEPT", "")],
            output,
        )

    def assert_fails(self, name: str, text: str) -> None:
        """The verifier still rejects the copy with the category the shipped
        fixture declares, reports FAIL and exits nonzero."""
        category = json.loads(shipped(name))["expected"]["rejectCategory"]
        result = self.run_on(name, text)
        output = result.stdout + result.stderr
        self.assertNotEqual(result.returncode, 0, output)
        test_verifier_exit.VerifierExitTests.assert_report(self, result, [name], [name])
        self.assertEqual(
            test_verifier_arguments.verdicts(result),
            [(name, "FAIL", "ACCEPT", "REJECT", category)],
            output,
        )

    def test_expired_proof_is_accepted_with_the_clock_inside_its_window(self):
        text = self.with_clock_inside_window(self.expecting_accept(EXPIRED))
        self.assert_passes(EXPIRED, text)

    def test_expired_proof_is_rejected_with_the_clock_as_shipped(self):
        self.assert_fails(EXPIRED, self.expecting_accept(EXPIRED))

    def test_untrusted_issuer_proof_is_accepted_with_its_issuer_trusted(self):
        text = self.with_issuer_trusted(self.expecting_accept(UNTRUSTED_ISSUER))
        self.assert_passes(UNTRUSTED_ISSUER, text)

    def test_untrusted_issuer_proof_is_rejected_with_the_trusted_set_as_shipped(self):
        self.assert_fails(UNTRUSTED_ISSUER, self.expecting_accept(UNTRUSTED_ISSUER))


class GoVerifierSingleDefect(SingleDefectTests, unittest.TestCase):
    label = "go"


class PythonVerifierSingleDefect(SingleDefectTests, unittest.TestCase):
    label = "python"


if __name__ == "__main__":
    unittest.main()

#!/usr/bin/env python3
"""Regression tests for the ML-DSA-65 half of the hybrid trust proof.

trust-proof-hybrid.json carries two signatures over one payload, Ed25519 and
ML-DSA-65. The README says that the Go verifier does full hybrid
verification and that the Python verifier leaves ML-DSA-65 out of scope. The
shipped fixture expects ACCEPT, so it would still pass if the Go verifier
stopped checking ML-DSA-65. The tests here change that signature alone:

- the first byte of the ML-DSA-65 signature is XORed with 0xFF, the change
  trust-proof-tampered-signature.json makes to its Ed25519 signature. The
  value stays valid base64 of the same length. The byte belongs to the
  commitment hash that opens the signature (FIPS 204, sigEncode), where every
  byte value is well formed, so the signature still decodes and only its
  verification can fail;
- the Ed25519 signature and all other text of the fixture stay as shipped,
  apart from the expected block where a test says so.

The Go verifier must accept the copy without the change and reject the copy
with it, naming the ML-DSA-65 signature. The Python verifier is held to what
the docs say of it today: it accepts the changed copy on the Ed25519 path and
says that it did not verify ML-DSA-65.

The helpers are those of test_single_defect.py. Each copy is in a temporary
directory; the repository's own files are only read.

Run from any directory:
    python3 scripts/test_hybrid_mldsa_tamper.py -v
"""

from __future__ import annotations

import base64
import json
import re
import subprocess
import unittest

import test_single_defect
import test_verifier_arguments
import test_verifier_exit

HYBRID = "trust-proof-hybrid.json"

# The category verifyTrustProof in verifiers/go/verify.go returns for a
# signature no configured key verifies. docs/how-it-works.md gives the same
# one, under "Hex values: both verifiers read hex digits only" and under
# "Verifier configuration: `verifierState` decodes to zero values".
BAD_SIGNATURE = "SIGNATURE_INVALID"

shipped = test_single_defect.shipped


class HybridTamperTests:
    """The changed copies and the runs, for the classes below."""

    label: str

    # The helpers are taken one by one: a subclass would run the cases of
    # test_single_defect.py here again.
    replace_once = test_single_defect.SingleDefectTests.replace_once
    run_on = test_single_defect.SingleDefectTests.run_on
    assert_passes = test_single_defect.SingleDefectTests.assert_passes

    def with_mldsa_signature_changed(self) -> str:
        """The shipped text with the first byte of the ML-DSA-65 signature
        XORed with 0xFF. Nothing else differs."""
        text = shipped(HYBRID)
        wanted = json.loads(text)
        ed25519, mldsa = wanted["trustProof"]["signatures"]
        self.assertEqual((ed25519["algorithm"], mldsa["algorithm"]), ("Ed25519", "ML-DSA-65"))
        original = mldsa["value"]
        raw = bytearray(base64.b64decode(original, validate=True))
        raw[0] ^= 0xFF
        mldsa["value"] = base64.b64encode(raw).decode("ascii")
        self.assertNotEqual(mldsa["value"], original)
        self.assertEqual(len(mldsa["value"]), len(original))
        text = self.replace_once(text, json.dumps(original), json.dumps(mldsa["value"]))
        self.assertEqual(json.loads(text), wanted)
        return text

    def expecting_reject(self, text: str) -> str:
        """The text with its expectation changed from ACCEPT to REJECT for a
        bad signature."""
        wanted = json.loads(text)
        self.assertEqual(wanted["expected"], {"verifyResult": "ACCEPT"})
        wanted["expected"] = {"verifyResult": "REJECT", "rejectCategory": BAD_SIGNATURE}
        text = self.replace_once(
            text,
            '"verifyResult": "ACCEPT"',
            f'"verifyResult": "REJECT",\n    "rejectCategory": {json.dumps(BAD_SIGNATURE)}',
        )
        self.assertEqual(json.loads(text), wanted)
        return text

    def assert_verdict(
        self,
        result: subprocess.CompletedProcess,
        status: str,
        expected: str,
        observed: str,
        category: str,
    ) -> None:
        """The run reports the one copy with this status and verdict, and
        exits 0 for PASS and nonzero for FAIL."""
        output = result.stdout + result.stderr
        if status == "PASS":
            self.assertEqual(result.returncode, 0, output)
        else:
            self.assertNotEqual(result.returncode, 0, output)
        failed = [HYBRID] if status == "FAIL" else []
        test_verifier_exit.VerifierExitTests.assert_report(self, result, [HYBRID], failed)
        self.assertEqual(
            test_verifier_arguments.verdicts(result),
            [(HYBRID, status, expected, observed, category)],
            output,
        )


class GoVerifierHybridTamper(HybridTamperTests, unittest.TestCase):
    label = "go"

    def assert_mldsa_signature_refused(self, result: subprocess.CompletedProcess) -> None:
        """The reason is that the ML-DSA-65 signature did not verify. A value
        that is not base64 has the same category, but another reason."""
        key_id = json.loads(shipped(HYBRID))["trustProof"]["signatures"][1]["keyId"]
        self.assertRegex(
            result.stdout,
            rf"(?m)^ +observed: REJECT\[{BAD_SIGNATURE}: "
            rf"ML-DSA-65 signature {re.escape(key_id)} did not verify\b",
        )

    def test_unaltered_copy_is_accepted(self):
        self.assert_passes(HYBRID, shipped(HYBRID))

    def test_changed_mldsa_signature_fails_a_copy_that_expects_accept(self):
        result = self.run_on(HYBRID, self.with_mldsa_signature_changed())
        self.assert_verdict(result, "FAIL", "ACCEPT", "REJECT", BAD_SIGNATURE)
        self.assert_mldsa_signature_refused(result)

    def test_changed_mldsa_signature_passes_a_copy_that_expects_reject(self):
        text = self.expecting_reject(self.with_mldsa_signature_changed())
        result = self.run_on(HYBRID, text)
        self.assert_verdict(result, "PASS", f"REJECT [{BAD_SIGNATURE}]", "REJECT", BAD_SIGNATURE)
        self.assert_mldsa_signature_refused(result)


class PythonVerifierHybridTamper(HybridTamperTests, unittest.TestCase):
    """Both assertions rest on this sentence of docs/how-it-works.md, under
    "Hybrid signing: production status": "The hybrid fixture is annotated to
    ACCEPT on the Ed25519 path alone in Python, with a banner."

    scripts/parity/parity.py describes the same asymmetry: "the Python
    verifier records them as present and validates Ed25519 only". The status
    asserted here is what the parity gate calls the gate status, PASS or FAIL
    against the expected block. The gate runs on the shipped fixtures, where
    the two verifiers agree; on the changed copy they differ.
    """

    label = "python"

    def assert_banner(self, result: subprocess.CompletedProcess) -> None:
        """One of the two signatures is counted as valid, the Ed25519 one,
        and the line says that ML-DSA-65 was not verified."""
        self.assertRegex(
            result.stdout,
            r"(?m)^ +signatures: 1/2 valid \(ed25519=True\) "
            r"\(ML-DSA-65 present, verification out of scope\b",
        )

    def test_changed_mldsa_signature_passes_a_copy_that_expects_accept(self):
        result = self.run_on(HYBRID, self.with_mldsa_signature_changed())
        self.assert_verdict(result, "PASS", "ACCEPT", "ACCEPT", "")
        self.assert_banner(result)

    def test_changed_mldsa_signature_fails_a_copy_that_expects_reject(self):
        text = self.expecting_reject(self.with_mldsa_signature_changed())
        result = self.run_on(HYBRID, text)
        self.assert_verdict(result, "FAIL", f"REJECT [{BAD_SIGNATURE}]", "ACCEPT", "")
        self.assert_banner(result)


if __name__ == "__main__":
    unittest.main()

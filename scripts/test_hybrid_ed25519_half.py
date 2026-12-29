#!/usr/bin/env python3
"""Regression tests for the Ed25519 half of the hybrid trust proof.

trust-proof-hybrid.json carries two signatures over one payload, Ed25519 and
ML-DSA-65. The README says that the Go verifier checks both and that the
Python verifier checks Ed25519 and leaves ML-DSA-65 out of scope. The shipped
fixture expects ACCEPT, so it would still pass if a verifier stopped checking
the Ed25519 signature of a hybrid proof. The tests here change that signature
alone, in a copy that still expects ACCEPT:

- the first byte of S, the second half of the Ed25519 signature, is XORed
  with 0xFF. The value stays valid base64 of the same length, R is as
  shipped, and S stays below the group order (RFC 8032, section 5.1.7), so
  the signature is well formed and only its verification can fail;
- the ML-DSA-65 signature and all other text of the fixture stay as shipped.

Each verifier must accept the copy without the change, and must report FAIL
and exit nonzero for the copy with it, naming the Ed25519 signature. Both
must give the same reject category, which is read from their output.

test_hybrid_mldsa_tamper.py holds the ML-DSA-65 half. The helpers are those
of test_single_defect.py and the modules it uses. Each copy is in a temporary
directory; the repository's own files are only read.

Run from any directory:
    python3 scripts/test_hybrid_ed25519_half.py -v
"""

from __future__ import annotations

import base64
import json
import pathlib
import re
import subprocess
import tempfile
import unittest

import test_single_defect
import test_verifier_arguments
import test_verifier_exit

HYBRID = "trust-proof-hybrid.json"

# The order of the Ed25519 group (RFC 8032, section 5.1). A verifier refuses
# an S that is not below it without checking the signature equation.
GROUP_ORDER = 2**252 + 27742317777372353535851937790883648493

shipped = test_single_defect.shipped


class HybridEd25519HalfTest(unittest.TestCase):
    # The helper is taken on its own: a subclass would run the cases of
    # test_single_defect.py here again.
    replace_once = test_single_defect.SingleDefectTests.replace_once

    def with_ed25519_signature_changed(self) -> str:
        """The shipped text with the first byte of S in the Ed25519 signature
        XORed with 0xFF. Nothing else differs."""
        text = shipped(HYBRID)
        wanted = json.loads(text)
        self.assertEqual(wanted["expected"], {"verifyResult": "ACCEPT"})
        ed25519, mldsa = wanted["trustProof"]["signatures"]
        self.assertEqual((ed25519["algorithm"], mldsa["algorithm"]), ("Ed25519", "ML-DSA-65"))
        original = ed25519["value"]
        raw = bytearray(base64.b64decode(original, validate=True))
        self.assertEqual(len(raw), 64)
        raw[32] ^= 0xFF
        self.assertLess(int.from_bytes(raw[32:], "little"), GROUP_ORDER)
        ed25519["value"] = base64.b64encode(raw).decode("ascii")
        self.assertNotEqual(ed25519["value"], original)
        self.assertEqual(len(ed25519["value"]), len(original))
        text = self.replace_once(text, json.dumps(original), json.dumps(ed25519["value"]))
        self.assertEqual(json.loads(text), wanted)
        return text

    def run_on(self, label: str, text: str) -> subprocess.CompletedProcess:
        """One run of the named verifier with a single file of the given
        text."""
        verifier = test_verifier_arguments.VERIFIERS[label]
        with tempfile.TemporaryDirectory() as tmp:
            copy = pathlib.Path(tmp) / HYBRID
            copy.write_text(text, encoding="utf-8")
            return verifier.run_verifier(verifier, copy)

    def assert_accepted(self, label: str) -> None:
        """The verifier accepts the unaltered copy, reports PASS and exits
        0."""
        result = self.run_on(label, shipped(HYBRID))
        output = result.stdout + result.stderr
        self.assertEqual(result.returncode, 0, output)
        test_verifier_exit.VerifierExitTests.assert_report(self, result, [HYBRID], [])
        self.assertEqual(
            test_verifier_arguments.verdicts(result),
            [(HYBRID, "PASS", "ACCEPT", "ACCEPT", "")],
            output,
        )

    def refused_category(self, label: str) -> str:
        """The verifier rejects the altered copy because its Ed25519
        signature did not verify, reports FAIL and exits nonzero. Returns the
        reject category it reports."""
        result = self.run_on(label, self.with_ed25519_signature_changed())
        output = result.stdout + result.stderr
        self.assertNotEqual(result.returncode, 0, output)
        test_verifier_exit.VerifierExitTests.assert_report(self, result, [HYBRID], [HYBRID])
        [verdict] = test_verifier_arguments.verdicts(result)
        category = verdict[-1]
        self.assertEqual(verdict, (HYBRID, "FAIL", "ACCEPT", "REJECT", category), output)
        self.assertIn(category, test_verifier_exit.CATEGORIES, output)
        key_id = json.loads(shipped(HYBRID))["trustProof"]["signatures"][0]["keyId"]
        self.assertRegex(
            result.stdout,
            rf"(?m)^ +observed: REJECT\[{category}: "
            rf"Ed25519 signature {re.escape(key_id)} did not verify\b",
        )
        return category

    def test_go_accepts_unaltered_copy(self):
        self.assert_accepted("go")

    def test_python_accepts_unaltered_copy(self):
        self.assert_accepted("python")

    def test_go_refuses_altered_ed25519(self):
        self.refused_category("go")

    def test_python_refuses_altered_ed25519(self):
        self.refused_category("python")

    def test_both_verifiers_give_the_same_reject_category(self):
        self.assertEqual(self.refused_category("go"), self.refused_category("python"))


if __name__ == "__main__":
    unittest.main()

#!/usr/bin/env python3
"""Regression tests for the signature of the Signed Tree Head fixture.

transparency-log-sth.json expects ACCEPT and no shipped fixture is its
negative counterpart, so the shipped expectations would still hold if a
verifier stopped checking a tree head's signature. docs/how-it-works.md
("Signed Tree Head: literal reading of §5.6") says what that signature is:
an Ed25519 signature over the 32 raw bytes of `rootHash`, and over nothing
else. The tests here make one change in a copy that still expects ACCEPT:

- one hex digit of the signature is changed. The fixture carries the
  signature as base64, so the digit is one of the 128 hex digits of its 64
  bytes, and the value stays valid base64 of the same length. Once the digit
  is in R, the first half, and once in S, the second half, where the
  changed S stays below the group order (RFC 8032, section 5.1.7): the
  signature is well formed and only its verification can fail;
- one hex digit of `rootHash`, the one signed member, is changed and the
  signature is left as shipped. The value keeps its `SHA256:` prefix and
  its 64 hex digits, so it is a well-formed root hash that was not signed.

All other text of the fixture stays as shipped. Each verifier must accept
the copy without a change, and for a copy with one must report no PASS, a
FAIL that names the signature, and a nonzero exit. Both must give the same
reject category, which is read from their output.

`treeSize` and `timestamp` are left alone: the same scope note says the
signature does not cover them, and the forms of a timestamp are not this
file's matter.

The helpers are those of test_single_defect.py and the modules it uses.
Each copy is in a temporary directory; the repository's own files are only
read.

Run from any directory:
    python3 scripts/test_sth_signature.py -v
"""

from __future__ import annotations

import base64
import json
import pathlib
import subprocess
import tempfile
import unittest

import test_single_defect
import test_verifier_arguments
import test_verifier_exit

STH = "transparency-log-sth.json"

PREFIX = "SHA256:"

# The order of the Ed25519 group (RFC 8032, section 5.1). A verifier refuses
# an S that is not below it without checking the signature equation.
GROUP_ORDER = 2**252 + 27742317777372353535851937790883648493

# What both verifiers say when no configured key verifies the signature.
NOT_VERIFIED = "STH Ed25519 signature did not verify against any configured public key"

# The hex digit of the signature that is changed: the first of R and the
# first of S, which is in the lowest byte of S (S is little-endian).
SIGNATURE_DIGITS = {"R": 0, "S": 64}

shipped = test_single_defect.shipped


def other_digit(digit: str) -> str:
    """A hex digit of the same case that is not the given one."""
    return format(int(digit, 16) ^ 1, "x")


class SignedTreeHeadSignatureTest(unittest.TestCase):
    # The helper is taken on its own: a subclass would run the cases of
    # test_single_defect.py here again.
    replace_once = test_single_defect.SingleDefectTests.replace_once

    def head(self) -> dict:
        """The shipped tree head, which is as the scope note describes it."""
        fixture = json.loads(shipped(STH))
        self.assertEqual(fixture["fixtureType"], "sth")
        self.assertEqual(fixture["expected"], {"verifyResult": "ACCEPT"})
        return fixture["signedTreeHead"]

    def with_member_changed(self, member: str, value: str) -> str:
        """The shipped text with the named member of the tree head set to
        value, of the same length as the shipped one. Nothing else differs."""
        text = shipped(STH)
        wanted = json.loads(text)
        original = wanted["signedTreeHead"][member]
        self.assertNotEqual(value, original)
        self.assertEqual(len(value), len(original))
        wanted["signedTreeHead"][member] = value
        text = self.replace_once(text, json.dumps(original), json.dumps(value))
        self.assertEqual(json.loads(text), wanted)
        return text

    def with_signature_changed(self, half: str) -> str:
        """The shipped text with one hex digit of the signature changed, in
        the named half."""
        original = self.head()["signature"]
        digits = base64.b64decode(original, validate=True).hex()
        self.assertEqual(len(digits), 128)
        at = SIGNATURE_DIGITS[half]
        digits = digits[:at] + other_digit(digits[at]) + digits[at + 1 :]
        raw = bytes.fromhex(digits)
        self.assertLess(int.from_bytes(raw[32:], "little"), GROUP_ORDER)
        return self.with_member_changed("signature", base64.b64encode(raw).decode("ascii"))

    def with_root_hash_changed(self) -> str:
        """The shipped text with the last hex digit of rootHash changed."""
        original = self.head()["rootHash"]
        self.assertRegex(original, rf"\A{PREFIX}[0-9a-f]{{64}}\Z")
        return self.with_member_changed("rootHash", original[:-1] + other_digit(original[-1]))

    def run_on(self, label: str, text: str) -> subprocess.CompletedProcess:
        """One run of the named verifier with a single file of the given
        text."""
        verifier = test_verifier_arguments.VERIFIERS[label]
        with tempfile.TemporaryDirectory() as tmp:
            copy = pathlib.Path(tmp) / STH
            copy.write_text(text, encoding="utf-8")
            return verifier.run_verifier(verifier, copy)

    def assert_accepted(self, label: str) -> None:
        """The verifier accepts the unaltered copy, reports PASS and exits
        0."""
        result = self.run_on(label, shipped(STH))
        output = result.stdout + result.stderr
        self.assertEqual(result.returncode, 0, output)
        test_verifier_exit.VerifierExitTests.assert_report(self, result, [STH], [])
        self.assertEqual(
            test_verifier_arguments.verdicts(result),
            [(STH, "PASS", "ACCEPT", "ACCEPT", "")],
            output,
        )

    def refused_category(self, label: str, text: str) -> str:
        """The verifier rejects the altered copy because its signature did
        not verify, reports FAIL and no PASS, and exits nonzero. Returns the
        reject category it reports."""
        result = self.run_on(label, text)
        output = result.stdout + result.stderr
        self.assertNotEqual(result.returncode, 0, output)
        self.assertNotRegex(result.stdout, r"(?m)^PASS\b")
        test_verifier_exit.VerifierExitTests.assert_report(self, result, [STH], [STH])
        [verdict] = test_verifier_arguments.verdicts(result)
        category = verdict[-1]
        self.assertEqual(verdict, (STH, "FAIL", "ACCEPT", "REJECT", category), output)
        self.assertIn(category, test_verifier_exit.CATEGORIES, output)
        self.assertRegex(
            result.stdout,
            rf"(?m)^ +observed: REJECT\[{category}: {NOT_VERIFIED}\]$",
        )
        return category

    def altered(self) -> dict[str, str]:
        """Each altered copy by the name of its one change."""
        copies = {
            f"signature, a digit of {half}": self.with_signature_changed(half)
            for half in SIGNATURE_DIGITS
        }
        copies["rootHash"] = self.with_root_hash_changed()
        self.assertEqual(len(set(copies.values())), len(copies))
        return copies

    def test_shipped_head_has_a_64_byte_signature_and_a_32_byte_root_hash(self):
        # The premise of the cases below, checked on the shipped text: one
        # Ed25519 signature of 64 bytes, and a root hash of 32.
        head = self.head()
        self.assertEqual(len(base64.b64decode(head["signature"], validate=True)), 64)
        self.assertEqual(len(bytes.fromhex(head["rootHash"].removeprefix(PREFIX))), 32)

    def test_go_accepts_unaltered_copy(self):
        self.assert_accepted("go")

    def test_python_accepts_unaltered_copy(self):
        self.assert_accepted("python")

    def test_go_refuses_altered_signature(self):
        for half in SIGNATURE_DIGITS:
            with self.subTest(half=half):
                self.refused_category("go", self.with_signature_changed(half))

    def test_python_refuses_altered_signature(self):
        for half in SIGNATURE_DIGITS:
            with self.subTest(half=half):
                self.refused_category("python", self.with_signature_changed(half))

    def test_go_refuses_altered_root_hash(self):
        self.refused_category("go", self.with_root_hash_changed())

    def test_python_refuses_altered_root_hash(self):
        self.refused_category("python", self.with_root_hash_changed())

    def test_both_verifiers_give_the_same_reject_category(self):
        for change, text in self.altered().items():
            with self.subTest(change=change):
                self.assertEqual(
                    self.refused_category("go", text),
                    self.refused_category("python", text),
                )


if __name__ == "__main__":
    unittest.main()

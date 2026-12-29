#!/usr/bin/env python3
"""Regression tests for three rules both reference verifiers follow on input
the shipped fixtures do not carry.

docs/how-it-works.md states them:

- wire types: a payload member whose JSON type or range is not the one the
  vendored schema gives it is REJECT[PARSE_ERROR] naming the member;
- repeated member names: a JSON object that repeats a member name is
  REJECT[PARSE_ERROR] inside a payload member and a load error elsewhere in
  the fixture;
- hex values: a hex value is an even number of hex digits, and anything else
  is refused at the step that reads it, with that step's category.

Each case copies one shipped fixture that expects ACCEPT into a temporary
directory, changes it in one respect, and runs both verifiers on that
directory as test_verifier_exit.py runs them. The change is made in the JSON
text, since a JSON library does not write a repeated name. The expected block
stays as shipped, so a refused copy is a FAIL with a nonzero exit, and the
"observed:" line shows the verdict.

Where the rule allows it, the changed value is one a looser reader would take
for the shipped one ("8" for 8, a name repeated with the same value, a hex
value with characters added at its end). A verifier that stops following the
rule then accepts the copy or gives it another category.

That the unchanged fixtures pass is pinned by test_verifier_exit.py.

Run from the repository root:
    python3 scripts/test_verifier_structure_rules.py -v
"""

from __future__ import annotations

import pathlib
import re
import subprocess
import tempfile
import unittest
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor

import test_verifier_exit

ROOT = test_verifier_exit.ROOT

# The classes that hold each verifier's folder and command. They are reached
# through their module, so their own tests are not collected here again.
VERIFIERS = {
    "go": test_verifier_exit.GoVerifierExit,
    "python": test_verifier_exit.PythonVerifierExit,
}

STH = "transparency-log-sth.json"
INCLUSION = "transparency-inclusion-proof-valid.json"
CONSISTENCY = "transparency-consistency-proof-valid.json"
PROOF = "trust-proof-baseline.json"
REVOCATIONS = "revocation-list-valid.json"
DISCOVERY = "discovery-valid.json"

# Fixture, text to replace, its replacement, the payload member and the name
# of the member inside it that the reason gives.
WIRE_TYPES = (
    # A string where the schema gives an integer.
    (STH, '"treeSize": 1847294', '"treeSize": "1847294"', "signedTreeHead", "treeSize"),
    (DISCOVERY, '"conformanceLevel": 2', '"conformanceLevel": "2"', "discoveryResponse", "conformanceLevel"),
    # A number with a fraction, and one with an exponent, for an integer.
    (CONSISTENCY, '"toSize": 8', '"toSize": 8.0', "consistencyProof", "toSize"),
    (PROOF, '"trustLevel": 3', '"trustLevel": 3e0', "trustProof", "trustLevel"),
    # An integer one past the signed 64-bit range.
    (
        REVOCATIONS,
        '"transparencyLogIndex": 1847300',
        '"transparencyLogIndex": 9223372036854775808',
        "revocationList",
        "transparencyLogIndex",
    ),
    # A string where the schema gives a number.
    (PROOF, '"trustScore": 0.825', '"trustScore": "0.825"', "trustProof", "trustScore"),
    # A number where the schema gives a string.
    (REVOCATIONS, '"reason": "security_incident"', '"reason": 1', "revocationList", "reason"),
    # null, which is a value of no schema type.
    (INCLUSION, '"logIndex": 3', '"logIndex": null', "inclusionProof", "logIndex"),
)

# Fixture, text to replace, its replacement, and the path of the repeated
# member, which both verifiers name in the same words.
REPEATED_IN_PAYLOAD = (
    (STH, '"treeSize": 1847294,', '"treeSize": 1847294, "treeSize": 1847294,', "signedTreeHead.treeSize"),
    # The last value is the shipped one, then the first.
    (PROOF, '"trustLevel": 3,', '"trustLevel": 4, "trustLevel": 3,', "trustProof.trustLevel"),
    (PROOF, '"trustLevel": 3,', '"trustLevel": 3, "trustLevel": 4,', "trustProof.trustLevel"),
    # In an object inside an array, and in one inside the payload member.
    (
        REVOCATIONS,
        '"reason": "security_incident",',
        '"reason": "security_incident", "reason": "security_incident",',
        "revocationList.revocations[0].reason",
    ),
    (INCLUSION, '"treeSize": 8,', '"treeSize": 8, "treeSize": 8,', "inclusionProof.signedTreeHead.treeSize"),
    # In a member neither verifier reads.
    (STH, '"treeSize": 1847294,', '"note": {"a": 1, "a": 1}, "treeSize": 1847294,', "signedTreeHead.note.a"),
)

REPEATED_ELSEWHERE = (
    (
        STH,
        '"clockRfc3339": "2026-05-24T00:00:00Z",',
        '"clockRfc3339": "2026-05-24T00:00:00Z", "clockRfc3339": "2026-05-24T00:00:00Z",',
        "verifierState.clockRfc3339",
    ),
    (
        STH,
        '"verifyResult": "ACCEPT"',
        '"verifyResult": "ACCEPT", "verifyResult": "ACCEPT"',
        "expected.verifyResult",
    ),
    (STH, '"fixtureType": "sth",', '"fixtureType": "sth", "fixtureType": "sth",', "fixtureType"),
    # A payload member written twice at the top level.
    (STH, '"signedTreeHead": {', '"signedTreeHead": {}, "signedTreeHead": {', "signedTreeHead"),
)

# Where a hex value is read: fixture, the text that leads to the value, and
# the category of the step that reads it. The hex value right after that text
# is the one a case changes.
HEX_VALUES = {
    "tree head rootHash": (STH, '"rootHash": "SHA256:', "STH_INVALID"),
    "leafHash": (INCLUSION, '"leafHash": "SHA256:', "PARSE_ERROR"),
    "inclusion path hash": (INCLUSION, '"auditPath": [\n      "SHA256:', "PARSE_ERROR"),
    "consistency path hash": (CONSISTENCY, '"consistencyPath": [\n      "SHA256:', "PARSE_ERROR"),
    "discovery publicKeyHex": (
        DISCOVERY,
        '"keyId": "did:opena2a:authority:opena2a.org#key-1",\n'
        '        "algorithm": "Ed25519",\n        "publicKeyHex": "',
        "DISCOVERY_INVALID",
    ),
    # A configured key that is not hex is skipped, so the signature that only
    # that key verifies is refused.
    "configured publicKeyHex": (
        STH,
        '"publicKeys": [\n      {\n        "role": "issuer-primary",\n'
        '        "path": "vectors/issuer-primary.json",\n'
        '        "algorithm": "Ed25519",\n        "publicKeyHex": "',
        "SIGNATURE_INVALID",
    ),
}

HEX_DIGITS = re.compile(r"[0-9a-f]{64}(?=\")")


class StructureRuleTest(unittest.TestCase):
    def changed(self, name: str, old: str, new: str) -> str:
        """The text of a shipped fixture with old, which it holds once,
        replaced by new."""
        text = (ROOT / "fixtures" / name).read_text(encoding="utf-8")
        self.assertEqual(text.count(old), 1, f"{name}: {old}")
        return text.replace(old, new)

    def assert_both(
        self,
        name: str,
        text: str,
        check: Callable[[subprocess.CompletedProcess], None],
    ) -> None:
        """Write text as the only fixture of a temporary directory and run
        both verifiers on that directory, at the same time. Each run must
        exit 1 with one FAIL for the one fixture, and must pass check."""
        with tempfile.TemporaryDirectory() as tmp:
            folder = pathlib.Path(tmp)
            (folder / name).write_text(text, encoding="utf-8")
            with ThreadPoolExecutor(len(VERIFIERS)) as pool:
                runs = {
                    label: pool.submit(verifier.run_verifier, verifier, folder)
                    for label, verifier in VERIFIERS.items()
                }
        for label, run in runs.items():
            with self.subTest(verifier=label):
                result = run.result()
                output = result.stdout + result.stderr
                self.assertEqual(result.returncode, 1, output)
                reported = test_verifier_exit.STATUS_LINE.findall(result.stdout)
                self.assertEqual(
                    [(status, pathlib.PurePath(path).name) for status, path in reported],
                    [("FAIL", name)],
                    output,
                )
                self.assertEqual(
                    result.stdout.splitlines()[-1],
                    "summary: 0 pass, 1 fail (1 fixtures)",
                    output,
                )
                check(result)

    def reject(self, result: subprocess.CompletedProcess) -> tuple[str, str]:
        """The category and the reason of the one verdict in the output."""
        found = re.findall(r"(?m)^ +observed: REJECT\[([A-Z0-9_]+): (.*)\]$", result.stdout)
        self.assertEqual(len(found), 1, result.stdout + result.stderr)
        return found[0]


class WireTypeTest(StructureRuleTest):
    def test_member_of_the_wrong_type_or_range_is_a_parse_error(self):
        for name, old, new, payload, member in WIRE_TYPES:

            def check(result: subprocess.CompletedProcess) -> None:
                category, reason = self.reject(result)
                self.assertEqual(category, "PARSE_ERROR", reason)
                # The path between the two is written differently for an
                # array element: only one verifier gives its index.
                self.assertRegex(reason, rf"^{payload}\.(\S+\.)?{member}: ")

            with self.subTest(fixture=name, new=new):
                self.assert_both(name, self.changed(name, old, new), check)


class RepeatedNameTest(StructureRuleTest):
    def test_repeat_inside_a_payload_member_is_a_parse_error(self):
        for name, old, new, path in REPEATED_IN_PAYLOAD:

            def check(result: subprocess.CompletedProcess) -> None:
                self.assertEqual(
                    self.reject(result),
                    ("PARSE_ERROR", f"{path}: duplicate member name"),
                )

            with self.subTest(fixture=name, new=new):
                self.assert_both(name, self.changed(name, old, new), check)

    def test_repeat_elsewhere_is_a_load_error(self):
        for name, old, new, path in REPEATED_ELSEWHERE:

            def check(result: subprocess.CompletedProcess) -> None:
                self.assertIn(
                    f"  (load error: {path}: duplicate member name)\n", result.stdout
                )
                # The file is not loaded, so there is no verdict on it.
                self.assertNotIn("observed:", result.stdout)

            with self.subTest(fixture=name, new=new):
                self.assert_both(name, self.changed(name, old, new), check)


class HexValueTest(StructureRuleTest):
    def assert_refused(self, change: Callable[[str], str]) -> None:
        """Both verifiers refuse each hex value of HEX_VALUES once change is
        applied to it, with the category of the step that reads it."""
        for place, (name, lead, category) in HEX_VALUES.items():

            def check(result: subprocess.CompletedProcess) -> None:
                observed, reason = self.reject(result)
                self.assertEqual(observed, category, reason)

            with self.subTest(place=place):
                text = self.changed(name, lead, lead)
                start = text.index(lead) + len(lead)
                digits = HEX_DIGITS.match(text, start)
                self.assertIsNotNone(digits, f"{name}: no 64 hex digits after {lead}")
                text = text[:start] + change(digits.group()) + text[digits.end():]
                self.assert_both(name, text, check)

    def test_odd_number_of_digits_is_refused(self):
        self.assert_refused(lambda digits: digits + "0")

    def test_non_hex_character_is_refused(self):
        # In place of a digit, so that the length is the right one, and then
        # after the digits, so that every shipped digit is still there.
        for case, change in (
            ("in place of the last digit", lambda digits: digits[:-1] + "g"),
            ("after the last digit", lambda digits: digits + "zz"),
        ):
            with self.subTest(case=case):
                self.assert_refused(change)


if __name__ == "__main__":
    unittest.main()

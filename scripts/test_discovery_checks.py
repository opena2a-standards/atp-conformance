#!/usr/bin/env python3
"""Regression tests for the checks both verifiers make on a discovery response.

discovery-valid.json is the fixture for the ATP §7.1 discovery response, and
it expects ACCEPT. It would still pass if a verifier stopped checking the
response. The tests here break one documented check at a time, in a copy that
still expects ACCEPT, and require that neither verifier passes the copy.

docs/fixtures.md and conformance.json say what the fixture exercises:
required fields, conformanceLevel in [1,3] and structurally valid publicKeys.
The vendored schema (discovery-v1.schema.json) gives the detail:

- authorityDid, version, endpoints and publicKeys are required, version is
  "1.0", and neither endpoints nor publicKeys is empty;
- conformanceLevel is 1, 2 or 3;
- a published key has a known algorithm and a known status. Its Ed25519
  public key is 32 bytes long (RFC 8032, section 5.1.5).

docs/how-it-works.md adds that a discovery response is UNTRUSTED_ISSUER to a
verifier with no trusted issuer. The case here names an authority outside the
trusted set instead, which is a change to the response itself.

A nonzero exit code alone would also come from a verifier that did not start.
Each case therefore also requires the FAIL line for the copy and a reason that
names what was changed. Both verifiers must give the same reject category,
which is read from their output.

Left out:

- wire types, repeated member names and hex digits, which
  test_verifier_structure_rules.py holds;
- timestamp forms;
- the length of an ML-DSA-65 public key: the README puts ML-DSA-65 out of
  scope for the Python verifier, and only the Go verifier checks that length;
- keyId and validFrom of a published key: the schema requires them, but it
  names only the four members above as the verifiers' required set.

Each verifier runs as test_verifier_exit.py runs it, in its own directory,
with the one copy as its argument. The copy is in a temporary directory; the
repository's own files are only read.

Run from any directory:
    python3 scripts/test_discovery_checks.py -v
"""

from __future__ import annotations

import copy
import json
import pathlib
import subprocess
import tempfile
import unittest
from collections.abc import Callable

import test_single_defect
import test_verifier_arguments
import test_verifier_exit

DISCOVERY = "discovery-valid.json"
VERIFIERS = test_verifier_arguments.VERIFIERS

# An authority the fixture's verifier configuration does not trust.
OTHER_AUTHORITY = "did:opena2a:authority:partner.example"

REQUIRED = ("authorityDid", "version", "endpoints", "publicKeys")

shipped = test_single_defect.shipped


class DiscoveryChecksTest(unittest.TestCase):
    def changed(self, change: Callable[[dict], None]) -> str:
        """The text of the shipped fixture with change applied to its
        discovery response. Nothing else differs."""
        text = shipped(DISCOVERY)
        fixture = json.loads(text)
        self.assertEqual(fixture["expected"], {"verifyResult": "ACCEPT"})
        # Written back unchanged, the fixture is the shipped text, so writing
        # it adds no second difference.
        self.assertEqual(self.written(fixture), text)
        response = copy.deepcopy(fixture["discoveryResponse"])
        change(fixture["discoveryResponse"])
        self.assertNotEqual(fixture["discoveryResponse"], response)
        return self.written(fixture)

    def written(self, fixture: dict) -> str:
        return json.dumps(fixture, indent=2, ensure_ascii=False) + "\n"

    def run_on(self, label: str, text: str) -> subprocess.CompletedProcess:
        """One run of the named verifier with a single file of the given
        text."""
        verifier = VERIFIERS[label]
        with tempfile.TemporaryDirectory() as tmp:
            path = pathlib.Path(tmp) / DISCOVERY
            path.write_text(text, encoding="utf-8")
            return verifier.run_verifier(verifier, path)

    def refused_category(self, label: str, text: str, reason: str) -> str:
        """The verifier rejects the copy with a reason that contains the given
        words, prints no PASS line and exits nonzero. Returns the reject
        category it reports."""
        result = self.run_on(label, text)
        output = result.stdout + result.stderr
        self.assertNotEqual(result.returncode, 0, output)
        self.assertNotRegex(output, r"(?m)^\s*PASS\b")
        test_verifier_exit.VerifierExitTests.assert_report(self, result, [DISCOVERY], [DISCOVERY])
        [verdict] = test_verifier_arguments.verdicts(result)
        category = verdict[-1]
        self.assertTrue(category, output)
        self.assertEqual(verdict, (DISCOVERY, "FAIL", "ACCEPT", "REJECT", category), output)
        [observed] = [line for line in result.stdout.splitlines() if "observed: " in line]
        self.assertIn(reason, observed)
        return category

    def assert_refused(self, change: Callable[[dict], None], reason: str) -> None:
        """Both verifiers refuse the copy with this one change, for the given
        reason and with the same category."""
        text = self.changed(change)
        categories = {}
        for label in VERIFIERS:
            with self.subTest(verifier=label):
                categories[label] = self.refused_category(label, text, reason)
        if len(categories) == len(VERIFIERS):
            self.assertEqual(categories["go"], categories["python"])

    def published_keys(self) -> list[dict]:
        """The published keys of the shipped fixture: one for each algorithm."""
        keys = json.loads(shipped(DISCOVERY))["discoveryResponse"]["publicKeys"]
        self.assertEqual([key["algorithm"] for key in keys], ["Ed25519", "ML-DSA-65"])
        return keys

    def test_unaltered_copy_passes(self):
        for label in VERIFIERS:
            with self.subTest(verifier=label):
                result = self.run_on(label, shipped(DISCOVERY))
                output = result.stdout + result.stderr
                self.assertEqual(result.returncode, 0, output)
                test_verifier_exit.VerifierExitTests.assert_report(self, result, [DISCOVERY], [])
                self.assertEqual(
                    test_verifier_arguments.verdicts(result),
                    [(DISCOVERY, "PASS", "ACCEPT", "ACCEPT", "")],
                    output,
                )

    def test_required_member_removed_is_refused(self):
        for member in REQUIRED:
            with self.subTest(member=member):
                self.assert_refused(lambda response: response.pop(member), f"{member} missing")

    def test_empty_endpoints_or_public_keys_is_refused(self):
        for member, empty in (("endpoints", {}), ("publicKeys", [])):
            with self.subTest(member=member):
                self.assert_refused(
                    lambda response: response.update({member: empty}), f"{member} missing"
                )

    def test_other_version_is_refused(self):
        self.assert_refused(
            lambda response: response.update(version="2.0"), "unsupported atp version"
        )

    def test_conformance_level_outside_1_to_3_is_refused(self):
        # The nearest integer on each side of the range.
        for level in (0, 4):
            with self.subTest(level=level):
                self.assert_refused(
                    lambda response: response.update(conformanceLevel=level),
                    f"conformanceLevel {level} out of range",
                )

    def test_untrusted_authority_is_refused(self):
        self.assert_refused(
            lambda response: response.update(authorityDid=OTHER_AUTHORITY),
            f"authority DID {OTHER_AUTHORITY} is not in the verifier's trusted set",
        )

    def test_published_key_with_an_unknown_algorithm_is_refused(self):
        for index, key in enumerate(self.published_keys()):
            with self.subTest(key=key["algorithm"]):
                self.assert_refused(
                    lambda response: response["publicKeys"][index].update(algorithm="Ed448"),
                    f"publicKeys[{index}] unsupported algorithm",
                )

    def test_published_key_with_an_unknown_status_is_refused(self):
        for index, key in enumerate(self.published_keys()):
            with self.subTest(key=key["algorithm"]):
                self.assert_refused(
                    lambda response: response["publicKeys"][index].update(status="unknown"),
                    f"publicKeys[{index}] status",
                )

    def test_ed25519_key_of_31_bytes_is_refused(self):
        # One whole byte less, so the value is still an even number of hex
        # digits and only its length is wrong.
        short = self.published_keys()[0]["publicKeyHex"][:-2]
        self.assertEqual(len(bytes.fromhex(short)), 31)
        self.assert_refused(
            lambda response: response["publicKeys"][0].update(publicKeyHex=short),
            "publicKeys[0] Ed25519 publicKeyHex invalid",
        )


if __name__ == "__main__":
    unittest.main()

#!/usr/bin/env python3
"""Regression tests that the two tampered-path transparency fixtures have a
single defect.

The README says that each negative fixture "is valid in every respect except
the one defect it pins, so a verifier that skips that verification step (and
only that step) wrongly ACCEPTs it". test_single_defect.py and
test_single_defect_trust_proof.py hold that for the trust-proof fixtures.
The two here are the transparency proofs whose path is tampered:

- transparency-inclusion-proof-tampered-path.json: the first byte of
  `inclusionProof.auditPath[0]` is XORed with 0xFF.
- transparency-consistency-proof-tampered-path.json: the first byte of
  `consistencyProof.consistencyPath[0]` is XORed with 0xFF.

The fixture generator (scripts/generate-fixtures/main.go) makes each of them
from the proof of the matching valid fixture and changes that one hash with
flipFirstHashByte. The repair XORs the same byte again, which needs no key
and no tree. The hash it gives is then held to the one at the same place in
the matching valid fixture, and the whole proof and verifier configuration of
the repaired copy to those of the valid fixture.

For each fixture and each verifier, a copy with the repair that expects
ACCEPT and declares no reject category must be PASS with exit code 0. The
same copy without the repair must be FAIL with a nonzero exit code, and the
result observed must still be a REJECT with the category the shipped fixture
declares, so the tampered path alone makes the difference.

The helpers are those of test_single_defect.py. Each change is made in the
fixture's text, so everything else in the copy is as shipped, and each copy
is in a temporary directory; the repository's own files are only read. Each
verifier runs as the README runs it from a clone, in its own directory, with
the one copy as its argument.

Run from any directory:
    python3 scripts/test_single_defect_transparency.py -v
"""

from __future__ import annotations

import json
import unittest

import test_single_defect

INCLUSION = "transparency-inclusion-proof-tampered-path.json"
CONSISTENCY = "transparency-consistency-proof-tampered-path.json"

# For each fixture: the valid fixture it was made from, the member that holds
# its proof, and the member of the proof that holds the path.
TAMPERED = {
    INCLUSION: ("transparency-inclusion-proof-valid.json", "inclusionProof", "auditPath"),
    CONSISTENCY: (
        "transparency-consistency-proof-valid.json",
        "consistencyProof",
        "consistencyPath",
    ),
}

# The form of a hash in these fixtures: this prefix, then the digest in hex.
HASH_PREFIX = "SHA256:"

shipped = test_single_defect.shipped


def first_byte_flipped(wire: str) -> str:
    """The hash with the first byte of its digest XORed with 0xFF, as the
    generator's flipFirstHashByte gives it. Applied twice it gives the hash
    it was given."""
    if not wire.startswith(HASH_PREFIX):
        raise AssertionError(f"{wire} does not start with {HASH_PREFIX}")
    raw = bytearray(bytes.fromhex(wire[len(HASH_PREFIX) :]))
    raw[0] ^= 0xFF
    return HASH_PREFIX + raw.hex()


class TransparencySingleDefectTests:
    """The cases, run once for each verifier by the classes below."""

    label: str

    # The helpers are taken one by one: a subclass would run the cases of
    # test_single_defect.py here again.
    replace_once = test_single_defect.SingleDefectTests.replace_once
    expecting_accept = test_single_defect.SingleDefectTests.expecting_accept
    run_on = test_single_defect.SingleDefectTests.run_on
    assert_passes = test_single_defect.SingleDefectTests.assert_passes
    assert_fails = test_single_defect.SingleDefectTests.assert_fails

    def with_path_restored(self, name: str, text: str) -> str:
        """The text with the first hash of the proof's path as it was before
        the generator tampered with it. Nothing else differs.

        The repaired hash comes from the generator's own computation run
        backwards: flipFirstHashByte XORs the first byte of the digest with
        0xFF, and the same XORed once more undoes it. It is not copied from
        the valid fixture. The valid fixture is read afterwards, to show that
        the repair gives the valid proof and that the verifier configuration
        was the valid one all along."""
        valid_name, proof_member, path_member = TAMPERED[name]
        wanted = json.loads(text)
        path = wanted[proof_member][path_member]
        tampered = path[0]
        path[0] = first_byte_flipped(tampered)
        self.assertNotEqual(path[0], tampered)
        self.assertEqual(first_byte_flipped(path[0]), tampered)
        text = self.replace_once(text, json.dumps(tampered), json.dumps(path[0]))
        self.assertEqual(json.loads(text), wanted)

        valid = json.loads(shipped(valid_name))
        self.assertEqual(path[0], valid[proof_member][path_member][0])
        self.assertEqual(wanted[proof_member], valid[proof_member])
        self.assertEqual(wanted["verifierState"], valid["verifierState"])
        return text

    def assert_only_the_expected_block_differs(self, name: str, text: str) -> None:
        """The copy is the shipped fixture but for what it expects."""
        copy, original = json.loads(text), json.loads(shipped(name))
        self.assertNotEqual(copy.pop("expected"), original.pop("expected"))
        self.assertEqual(copy, original)

    def test_tampered_inclusion_proof_is_accepted_with_its_path_restored(self):
        text = self.with_path_restored(INCLUSION, self.expecting_accept(INCLUSION))
        self.assert_passes(INCLUSION, text)

    def test_tampered_inclusion_proof_is_rejected_with_the_path_as_shipped(self):
        text = self.expecting_accept(INCLUSION)
        self.assert_only_the_expected_block_differs(INCLUSION, text)
        self.assert_fails(INCLUSION, text)

    def test_tampered_consistency_proof_is_accepted_with_its_path_restored(self):
        text = self.with_path_restored(CONSISTENCY, self.expecting_accept(CONSISTENCY))
        self.assert_passes(CONSISTENCY, text)

    def test_tampered_consistency_proof_is_rejected_with_the_path_as_shipped(self):
        text = self.expecting_accept(CONSISTENCY)
        self.assert_only_the_expected_block_differs(CONSISTENCY, text)
        self.assert_fails(CONSISTENCY, text)


class GoVerifierTransparencySingleDefect(TransparencySingleDefectTests, unittest.TestCase):
    label = "go"


class PythonVerifierTransparencySingleDefect(TransparencySingleDefectTests, unittest.TestCase):
    label = "python"


if __name__ == "__main__":
    unittest.main()

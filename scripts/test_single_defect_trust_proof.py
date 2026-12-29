#!/usr/bin/env python3
"""Regression tests that the two trust-proof fixtures whose defect is in the
proof itself have a single defect.

The README says that each negative fixture "is valid in every respect except
the one defect it pins, so a verifier that skips that verification step (and
only that step) wrongly ACCEPTs it". test_single_defect.py holds that for the
fixtures one member of the verifier configuration repairs. The two here need
a change to the proof:

- trust-proof-tampered-signature.json: the first byte of the Ed25519
  signature is XORed with 0xFF. The repair XORs that byte again, and needs no
  key.
- trust-proof-window-exceeds-max.json: expiresAt is 25 hours after issuedAt,
  above the 24-hour maximum of ATP §10.2. The repair sets expiresAt to the
  one of trust-proof-baseline.json, the proof the fixture was made from. The
  signature covers expiresAt, so the copy is signed again, with the test key
  in vectors/issuer-primary.json.

For each fixture and each verifier, a copy with the repair that expects
ACCEPT and declares no reject category must be PASS with exit code 0. The
same copy without the repair must be FAIL with a nonzero exit code, and the
result observed must still be a REJECT with the category the shipped fixture
declares, so the repair alone makes the difference.

A new signature would hide a shipped one that is not valid, and both
verifiers check the window before the signature. So the shipped signature of
the window fixture is held to the test key as well: Ed25519 is deterministic,
and signing the shipped proof must give the shipped signature.

The helpers are those of test_single_defect.py. Each change is made in the
fixture's text, and each copy is in a temporary directory; the repository's
own files are only read.

Run from any directory:
    python3 scripts/test_single_defect_trust_proof.py -v
"""

from __future__ import annotations

import base64
import json
import unittest

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

import test_single_defect
import test_verifier_exit

TAMPERED_SIGNATURE = "trust-proof-tampered-signature.json"
WINDOW_EXCEEDS_MAX = "trust-proof-window-exceeds-max.json"
BASELINE = "trust-proof-baseline.json"

ISSUER_KEY = test_verifier_exit.ROOT / "vectors" / "issuer-primary.json"

shipped = test_single_defect.shipped


def signed_payload(proof: dict) -> bytes:
    """The seven fields ATP §4.3 signs, joined by pipes. The timestamps of
    these fixtures are already in the form the payload takes."""
    return "|".join(
        (
            proof["did"],
            str(proof["trustLevel"]),
            f"{proof['trustScore']:.6f}",
            proof["verdict"],
            proof["issuedAt"],
            proof["expiresAt"],
            proof["issuerDid"],
        )
    ).encode("utf-8")


def signature_of(proof: dict) -> str:
    """The proof's Ed25519 signature by the test key, in base64."""
    vector = json.loads(ISSUER_KEY.read_text(encoding="utf-8"))
    key = Ed25519PrivateKey.from_private_bytes(bytes.fromhex(vector["seedHex"]))
    public = key.public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw
    )
    if public.hex() != vector["publicKeyHex"]:
        raise AssertionError(f"{ISSUER_KEY.name}: the seed is not that of the public key")
    return base64.b64encode(key.sign(signed_payload(proof))).decode("ascii")


class ShippedSignatureTest(unittest.TestCase):
    def test_window_fixture_is_signed_by_the_test_key_as_shipped(self):
        proof = json.loads(shipped(WINDOW_EXCEEDS_MAX))["trustProof"]
        [signature] = proof["signatures"]
        self.assertEqual(signature["value"], signature_of(proof))


class TrustProofSingleDefectTests:
    """The cases, run once for each verifier by the classes below."""

    label: str

    # The helpers are taken one by one: a subclass would run the cases of
    # test_single_defect.py here again.
    replace_once = test_single_defect.SingleDefectTests.replace_once
    expecting_accept = test_single_defect.SingleDefectTests.expecting_accept
    run_on = test_single_defect.SingleDefectTests.run_on
    assert_passes = test_single_defect.SingleDefectTests.assert_passes
    assert_fails = test_single_defect.SingleDefectTests.assert_fails

    def with_signature_restored(self, text: str) -> str:
        """The text with the first byte of the proof's one signature XORed
        with 0xFF once more. Nothing else differs."""
        wanted = json.loads(text)
        [signature] = wanted["trustProof"]["signatures"]
        tampered = signature["value"]
        raw = bytearray(base64.b64decode(tampered, validate=True))
        raw[0] ^= 0xFF
        signature["value"] = base64.b64encode(raw).decode("ascii")
        text = self.replace_once(text, json.dumps(tampered), json.dumps(signature["value"]))
        self.assertEqual(json.loads(text), wanted)
        return text

    def with_window_inside_maximum(self, text: str) -> str:
        """The text with the baseline proof's expiresAt, signed again. Only
        expiresAt and the value of the proof's one signature differ."""
        wanted = json.loads(text)
        proof = wanted["trustProof"]
        [signature] = proof["signatures"]
        too_late, replaced = proof["expiresAt"], signature["value"]
        proof["expiresAt"] = json.loads(shipped(BASELINE))["trustProof"]["expiresAt"]
        self.assertNotEqual(proof["expiresAt"], too_late)
        signature["value"] = signature_of(proof)
        text = self.replace_once(
            text,
            f'"expiresAt": {json.dumps(too_late)}',
            f'"expiresAt": {json.dumps(proof["expiresAt"])}',
        )
        text = self.replace_once(text, json.dumps(replaced), json.dumps(signature["value"]))
        self.assertEqual(json.loads(text), wanted)
        return text

    def test_tampered_signature_proof_is_accepted_with_its_signature_restored(self):
        text = self.with_signature_restored(self.expecting_accept(TAMPERED_SIGNATURE))
        self.assert_passes(TAMPERED_SIGNATURE, text)

    def test_tampered_signature_proof_is_rejected_with_the_signature_as_shipped(self):
        self.assert_fails(TAMPERED_SIGNATURE, self.expecting_accept(TAMPERED_SIGNATURE))

    def test_window_exceeds_max_proof_is_accepted_with_its_window_inside_the_maximum(self):
        text = self.with_window_inside_maximum(self.expecting_accept(WINDOW_EXCEEDS_MAX))
        self.assert_passes(WINDOW_EXCEEDS_MAX, text)

    def test_window_exceeds_max_proof_is_rejected_with_the_window_as_shipped(self):
        self.assert_fails(WINDOW_EXCEEDS_MAX, self.expecting_accept(WINDOW_EXCEEDS_MAX))


class GoVerifierTrustProofSingleDefect(TrustProofSingleDefectTests, unittest.TestCase):
    label = "go"


class PythonVerifierTrustProofSingleDefect(TrustProofSingleDefectTests, unittest.TestCase):
    label = "python"


if __name__ == "__main__":
    unittest.main()

#!/usr/bin/env python3
"""Regression tests for a trust proof fixture with a fault in its text encoding.

test_fixture_json_text.py holds what the two reference verifiers do with a
signed tree head fixture that is not valid UTF-8. It compares whether each
prints PASS and exits zero. The tests here use the trust proof baseline, whose
string members are signed, and also compare the verdict and the reject
category. Each copy has one insertion at the start of one string value:

1. the byte 0xFF, in no UTF-8 sequence, outside the payload member;
2. the same byte inside the payload member, trustProof;
3. a lone surrogate escape, \\ud800 with no low surrogate after it, outside
   the payload member;
4. the same escape inside the payload member.

A file with the byte is not JSON text (RFC 8259 §8.1), so neither verifier may
print a PASS line for it. The escape is within the JSON grammar, but readers
differ on it (RFC 8259 §8.2), so there agreement is enough. Agreement is the
same status (PASS, FAIL or a load error), the same verdict and reject category,
and both exit codes zero or both nonzero.

Cases 2 and 4 have a test for each of several strings, because the verifiers
use the strings of a proof in different ways. A test that does not hold today
is marked as an expected failure, with a line that says what each verifier
did. Once the verifier is mended the test is an unexpected success, which
fails the run until the mark is removed.

An expected failure would also hide a copy that was not made or a verifier
that did not start. The copies are therefore made and run in setUpClass,
where such a fault is an error, and the tests only compare the results.

Each verifier runs as test_verifier_exit.py runs it, in its own directory, on
a temporary directory that holds one copy. The repository's own files are only
read.

Run from any directory:
    python3 scripts/test_fixture_text_encoding.py -v
"""

from __future__ import annotations

import json
import pathlib
import re
import subprocess
import tempfile
import unittest
from concurrent.futures import ThreadPoolExecutor

import test_verifier_arguments
import test_verifier_exit

VERIFIERS = test_verifier_arguments.VERIFIERS

NAME = "trust-proof-baseline.json"
SHIPPED = (test_verifier_arguments.FIXTURES / NAME).read_bytes()
PAYLOAD = b'"trustProof": {'

INVALID_BYTE = b"\xff"
LONE_SURROGATE = b"\\ud800"

# The strings the copies change, by their place in the fixture.
OUTSIDE = ("name",)
DID = ("trustProof", "did")
ISSUER_DID = ("trustProof", "issuerDid")
KEY_ID = ("trustProof", "signatures", 0, "keyId")
PLACES = (OUTSIDE, DID, ISSUER_DID, KEY_ID)

PASS_LINE = re.compile(r"(?m)^\s*PASS\b")
LOAD_ERROR = re.compile(r"(?m)^FAIL  .+  \(load error: ")


def altered(place: tuple, inserted: bytes) -> bytes:
    """The shipped bytes with inserted at the start of the string at place."""
    before, mark, payload = SHIPPED.partition(PAYLOAD)
    opening = f'"{place[-1]}": "'.encode()
    part = payload if place[0] == "trustProof" else before
    if not mark or part.count(opening) != 1:
        raise ValueError(f"the fixture does not hold {opening!r} once at {place}")
    part = part.replace(opening, opening + inserted)
    return before + mark + part if place[0] == "trustProof" else part + mark + payload


def value_at(fixture: dict, place: tuple) -> str:
    for step in place:
        fixture = fixture[step]
    return fixture


def outcome(result: subprocess.CompletedProcess) -> dict[str, object]:
    """What a run reported for its one file. A verifier that stopped before it
    printed the observed result has no verdict and no category."""
    [(status, _)] = test_verifier_exit.STATUS_LINE.findall(result.stdout)
    if LOAD_ERROR.search(result.stdout):
        status = "load error"
    block = test_verifier_arguments.BLOCK.search(result.stdout)
    verdict, category = block.group(4, 5) if block else (None, None)
    return {
        "status": status,
        "verdict": verdict,
        "category": category or None,
        "exits zero": result.returncode == 0,
    }


class FixtureTextEncodingTest(unittest.TestCase):
    runs: dict[tuple, dict[str, subprocess.CompletedProcess]]

    @classmethod
    def setUpClass(cls):
        """Run both verifiers on the shipped bytes and on every copy. Each run
        must report the one file in its directory."""
        copies = {"shipped": SHIPPED}
        for place in PLACES:
            for inserted in (INVALID_BYTE, LONE_SURROGATE):
                copies[place, inserted] = altered(place, inserted)
        with tempfile.TemporaryDirectory() as tmp, ThreadPoolExecutor() as pool:
            started = {}
            for number, (key, content) in enumerate(copies.items()):
                folder = pathlib.Path(tmp) / str(number)
                folder.mkdir()
                (folder / NAME).write_bytes(content)
                started[key] = {
                    label: pool.submit(verifier.run_verifier, verifier, folder)
                    for label, verifier in VERIFIERS.items()
                }
            cls.runs = {
                key: {label: run.result() for label, run in both.items()}
                for key, both in started.items()
            }
        for key, both in cls.runs.items():
            for label, result in both.items():
                reported = [
                    pathlib.PurePath(path).name
                    for _, path in test_verifier_exit.STATUS_LINE.findall(result.stdout)
                ]
                if reported != [NAME]:
                    raise RuntimeError(
                        f"{label} did not report the copy {key}:\n{result.stdout}{result.stderr}"
                    )

    def output(self, key) -> str:
        return "\n".join(
            f"{label}: exit {result.returncode}\n{result.stdout}{result.stderr}"
            for label, result in self.runs[key].items()
        )

    def assert_agree(self, key) -> None:
        found = {label: outcome(result) for label, result in self.runs[key].items()}
        self.assertEqual(found["go"], found["python"], self.output(key))

    def assert_invalid_byte_refused(self, place: tuple) -> None:
        """The verifiers agree, and neither prints a PASS line."""
        key = (place, INVALID_BYTE)
        for result in self.runs[key].values():
            self.assertNotRegex(result.stdout + result.stderr, PASS_LINE)
        self.assert_agree(key)

    def assert_surrogate_agreed(self, place: tuple) -> None:
        self.assert_agree((place, LONE_SURROGATE))

    def test_shipped_bytes_pass(self):
        # The control: a copy is refused for its one change alone.
        passed = {"status": "PASS", "verdict": "ACCEPT", "category": None, "exits zero": True}
        for label, result in self.runs["shipped"].items():
            with self.subTest(verifier=label):
                self.assertEqual(outcome(result), passed, self.output("shipped"))

    def test_copies_hold_the_one_fault(self):
        # The control for the tests below that are expected failures.
        shipped = json.loads(SHIPPED)
        for place in PLACES:
            with self.subTest(place=place):
                original = value_at(shipped, place)

                invalid = altered(place, INVALID_BYTE)
                with self.assertRaises(UnicodeDecodeError):
                    invalid.decode("utf-8")
                read = json.loads(invalid.decode("utf-8", errors="replace"))
                self.assertEqual(value_at(read, place), "\ufffd" + original)

                # The file itself is valid UTF-8 and within the JSON grammar.
                read = json.loads(altered(place, LONE_SURROGATE).decode("utf-8"))
                self.assertEqual(value_at(read, place), "\ud800" + original)

    # Case 1: an invalid byte outside the payload member.

    # Go: PASS, ACCEPT, exit 0. Python: load error (not UTF-8), exit 1.
    @unittest.expectedFailure
    def test_invalid_byte_outside_payload(self):
        self.assert_invalid_byte_refused(OUTSIDE)

    # Case 2: an invalid byte inside the payload member.

    # Go: FAIL, REJECT SIGNATURE_INVALID, exit 1. Python: load error, exit 1.
    @unittest.expectedFailure
    def test_invalid_byte_in_payload_did(self):
        self.assert_invalid_byte_refused(DID)

    # Go: FAIL, REJECT UNTRUSTED_ISSUER, exit 1. Python: load error, exit 1.
    @unittest.expectedFailure
    def test_invalid_byte_in_payload_issuer_did(self):
        self.assert_invalid_byte_refused(ISSUER_DID)

    # Go: PASS, ACCEPT, exit 0. Python: load error (not UTF-8), exit 1.
    @unittest.expectedFailure
    def test_invalid_byte_in_payload_key_id(self):
        self.assert_invalid_byte_refused(KEY_ID)

    # Case 3: a lone surrogate escape outside the payload member.

    def test_lone_surrogate_outside_payload(self):
        self.assert_surrogate_agreed(OUTSIDE)

    # Case 4: a lone surrogate escape inside the payload member.

    # Go: FAIL, REJECT SIGNATURE_INVALID, exit 1. Python: FAIL, REJECT PARSE_ERROR, exit 1.
    @unittest.expectedFailure
    def test_lone_surrogate_in_payload_did(self):
        self.assert_surrogate_agreed(DID)

    # Go: FAIL, REJECT UNTRUSTED_ISSUER, exit 1. Python: FAIL, traceback, no verdict, exit 1.
    @unittest.expectedFailure
    def test_lone_surrogate_in_payload_issuer_did(self):
        self.assert_surrogate_agreed(ISSUER_DID)

    def test_lone_surrogate_in_payload_key_id(self):
        self.assert_surrogate_agreed(KEY_ID)


if __name__ == "__main__":
    unittest.main()

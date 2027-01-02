#!/usr/bin/env python3
"""Regression tests for a fixture file that is not strict JSON text.

test_verifier_structure_rules.py holds the rules both reference verifiers
apply to a fixture's members. The tests here hold what they do when the file
itself departs from the JSON grammar or from UTF-8 (RFC 8259 §§2, 6, 8.1).
The JSON readers the two are built on differ by default in these places, so
that one verifier could pass a file the other refuses.

Each copy is a shipped fixture that expects ACCEPT, changed in one way:

- a UTF-8 byte-order mark before the top-level value;
- NaN, Infinity or -Infinity in place of a number, or as the value of an
  added member that neither verifier reads;
- a second JSON value, or a stray character, after the top-level value;
- a string that holds a byte sequence that is not valid UTF-8.

For every copy the two verifiers must agree: both print a PASS line or
neither does, and both exit zero or both exit nonzero. A file of the last
three kinds is not JSON text, so there neither may print a PASS line and both
must exit nonzero. RFC 8259 §8.1 lets a reader ignore a byte-order mark or
refuse it, so for the first kind agreement is enough.

A case that does not hold today is marked as an expected failure, with a line
that says what each verifier did. Once the verifier is mended the case is
reported as an unexpected success, which fails the run until the mark is
removed.

An expected failure would also hide a copy that was not made or a verifier
that did not start. The copies are therefore made and run in setUpClass,
where such a fault is an error, and the tests only compare the results.

Each verifier runs as test_verifier_exit.py runs it, in its own directory,
with one copy as its argument. The copies are in a temporary directory; the
repository's own files are only read.

Run from any directory:
    python3 scripts/test_fixture_json_text.py -v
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

SHIPPED = (test_verifier_arguments.FIXTURES / "transparency-log-sth.json").read_bytes()

# Text the fixture holds once, at the places the copies change.
NUMBER = b'"treeSize": 1847294'
TOP_LEVEL = b'"fixtureType": "sth",'
DESCRIPTION = b'"description": "'
ROOT_HASH = b'"rootHash": "SHA256:'
SIGNED_BY = b'"signedBy": "did:opena2a:authority:opena2a.org#key-1'

PASS_LINE = re.compile(r"(?m)^\s*PASS\b")


def changed(old: bytes, new: bytes) -> bytes:
    """The shipped bytes with old, which they hold once, replaced by new."""
    if SHIPPED.count(old) != 1:
        raise ValueError(f"the fixture does not hold {old!r} once")
    return SHIPPED.replace(old, new)


def byte_order_mark() -> dict[str, bytes]:
    return {"bom": b"\xef\xbb\xbf" + SHIPPED}


def non_finite_numbers() -> dict[str, bytes]:
    copies = {}
    for literal in (b"NaN", b"Infinity", b"-Infinity"):
        name = literal.decode()
        copies[f"number-{name}"] = changed(NUMBER, b'"treeSize": ' + literal)
        # Members neither verifier reads, so only the JSON reader can refuse
        # the value: one at the top level, one in the payload member.
        added = b'"note": ' + literal + b", "
        copies[f"added-{name}"] = changed(TOP_LEVEL, added + TOP_LEVEL)
        copies[f"added-in-payload-{name}"] = changed(NUMBER, added + NUMBER)
    return copies


def trailing_content() -> dict[str, bytes]:
    return {
        "second-object": SHIPPED + b"{}\n",
        "second-copy-of-the-fixture": SHIPPED + SHIPPED,
        "second-value-null": SHIPPED + b"null\n",
        "stray-letter": SHIPPED + b"x\n",
        "stray-closing-brace": SHIPPED + b"}\n",
        "stray-comma": SHIPPED + b",\n",
    }


def invalid_utf8() -> dict[str, bytes]:
    return {
        # A byte that is in no UTF-8 sequence, in different strings.
        "byte-in-description": changed(DESCRIPTION, DESCRIPTION + b"\xff"),
        "byte-in-added-member": changed(TOP_LEVEL, b'"note": "\xff", ' + TOP_LEVEL),
        "byte-in-member-name": changed(TOP_LEVEL, b'"\xff": "note", ' + TOP_LEVEL),
        "byte-in-signed-by": changed(SIGNED_BY, SIGNED_BY + b"\xff"),
        "byte-in-root-hash": changed(ROOT_HASH, ROOT_HASH + b"\xff"),
        # Sequences that start as UTF-8 does: a three-byte one cut after two,
        # "/" in two bytes, and a surrogate code point.
        "cut-sequence": changed(DESCRIPTION, DESCRIPTION + b"\xe2\x82"),
        "overlong-sequence": changed(DESCRIPTION, DESCRIPTION + b"\xc0\xaf"),
        "surrogate": changed(DESCRIPTION, DESCRIPTION + b"\xed\xa0\x80"),
    }


class FixtureJsonTextTest(unittest.TestCase):
    runs: dict[str, dict[str, subprocess.CompletedProcess]]

    @classmethod
    def setUpClass(cls):
        """Run both verifiers on the shipped bytes and on every copy. Each run
        must report the one file it was given and count it."""
        copies = {
            "shipped": SHIPPED,
            **byte_order_mark(),
            **non_finite_numbers(),
            **trailing_content(),
            **invalid_utf8(),
        }
        with tempfile.TemporaryDirectory() as tmp:
            folder = pathlib.Path(tmp)
            for name, content in copies.items():
                (folder / f"{name}.json").write_bytes(content)
            with ThreadPoolExecutor() as pool:
                started = {
                    name: {
                        label: pool.submit(
                            verifier.run_verifier, verifier, folder / f"{name}.json"
                        )
                        for label, verifier in VERIFIERS.items()
                    }
                    for name in copies
                }
        cls.runs = {
            name: {label: run.result() for label, run in both.items()}
            for name, both in started.items()
        }
        for name, both in cls.runs.items():
            for label, result in both.items():
                reported = [
                    pathlib.PurePath(path).name
                    for _, path in test_verifier_exit.STATUS_LINE.findall(result.stdout)
                ]
                if reported != [f"{name}.json"] or "(1 fixtures)" not in result.stdout:
                    raise RuntimeError(
                        f"{label} did not report {name}.json:\n{result.stdout}{result.stderr}"
                    )

    def outcomes(self, name: str) -> dict[str, tuple[bool, bool]]:
        """For each verifier, whether it printed a PASS line for the copy and
        whether it exited zero."""
        return {
            label: (bool(PASS_LINE.search(result.stdout)), result.returncode == 0)
            for label, result in self.runs[name].items()
        }

    def output(self, name: str) -> str:
        return "\n".join(
            f"{label}: exit {result.returncode}\n{result.stdout}{result.stderr}"
            for label, result in self.runs[name].items()
        )

    def assert_agree(self, name: str) -> None:
        found = self.outcomes(name)
        self.assertEqual(found["go"], found["python"], self.output(name))

    def assert_both_refuse(self, name: str) -> None:
        self.assert_agree(name)
        refused = {label: (False, False) for label in VERIFIERS}
        self.assertEqual(self.outcomes(name), refused, self.output(name))

    def test_shipped_bytes_pass(self):
        # The control: a copy is refused for its one change alone.
        self.assertEqual(json.loads(SHIPPED)["expected"], {"verifyResult": "ACCEPT"})
        passed = {label: (True, True) for label in VERIFIERS}
        self.assertEqual(self.outcomes("shipped"), passed, self.output("shipped"))

    def test_invalid_utf8_copies_are_not_utf8(self):
        # The control for the cases below that are expected failures.
        for name, content in invalid_utf8().items():
            with self.subTest(copy=name), self.assertRaises(UnicodeDecodeError):
                content.decode("utf-8")

    def test_byte_order_mark_gets_the_same_result(self):
        for name in byte_order_mark():
            with self.subTest(copy=name):
                self.assert_agree(name)

    def test_non_finite_number_is_refused(self):
        for name in non_finite_numbers():
            with self.subTest(copy=name):
                self.assert_both_refuse(name)

    def test_content_after_the_value_is_refused(self):
        for name in trailing_content():
            with self.subTest(copy=name):
                self.assert_both_refuse(name)

    # Invalid UTF-8 has one test for each copy, so that each expected failure
    # is marked, and later unmarked, on its own.

    def test_invalid_utf8_in_root_hash_is_refused(self):
        self.assert_both_refuse("byte-in-root-hash")

    # Go: PASS, exit 0. Python: FAIL (load error, not UTF-8), exit 1.
    @unittest.expectedFailure
    def test_invalid_utf8_in_description_is_refused(self):
        self.assert_both_refuse("byte-in-description")

    # Go: PASS, exit 0. Python: FAIL (load error, not UTF-8), exit 1.
    @unittest.expectedFailure
    def test_invalid_utf8_in_added_member_is_refused(self):
        self.assert_both_refuse("byte-in-added-member")

    # Go: PASS, exit 0. Python: FAIL (load error, not UTF-8), exit 1.
    @unittest.expectedFailure
    def test_invalid_utf8_in_member_name_is_refused(self):
        self.assert_both_refuse("byte-in-member-name")

    # Go: PASS, exit 0. Python: FAIL (load error, not UTF-8), exit 1.
    @unittest.expectedFailure
    def test_invalid_utf8_in_signed_by_is_refused(self):
        self.assert_both_refuse("byte-in-signed-by")

    # Go: PASS, exit 0. Python: FAIL (load error, not UTF-8), exit 1.
    @unittest.expectedFailure
    def test_cut_utf8_sequence_is_refused(self):
        self.assert_both_refuse("cut-sequence")

    # Go: PASS, exit 0. Python: FAIL (load error, not UTF-8), exit 1.
    @unittest.expectedFailure
    def test_overlong_utf8_sequence_is_refused(self):
        self.assert_both_refuse("overlong-sequence")

    # Go: PASS, exit 0. Python: FAIL (load error, not UTF-8), exit 1.
    @unittest.expectedFailure
    def test_surrogate_in_utf8_is_refused(self):
        self.assert_both_refuse("surrogate")


if __name__ == "__main__":
    unittest.main()

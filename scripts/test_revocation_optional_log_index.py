#!/usr/bin/env python3
"""Regression tests that `transparencyLogIndex` is optional in a revocation entry.

ATP §8.1 makes the member OPTIONAL: a client applies an entry without it as
it applies one with it, and rejects neither the entry nor the response for
its absence. revocation-list-valid.json expects ACCEPT and its entries carry
the member. test_revocation_list_valid_copies.py holds the refusing side of
that fixture: a copy that breaks one structural rule is refused by both
verifiers. It leaves out a copy whose entry has no `transparencyLogIndex`,
because both verifiers accept it. The tests here hold that accepting side.

The copy is the valid list with the member taken out of its entries and
nothing else changed, so it still expects ACCEPT. Both verifiers must print a
PASS line for it and exit 0: a verifier that came to require the member
would refuse the copy and fail here. Where the list holds more than one
entry, there is also one copy for each entry, with the member taken out of
that entry alone, so that an entry without the member next to one with it is
covered too.

The shipped fixture revocation-list-entry-without-log-index.json pins the
same rule as a fixture written by the generator. The copy here is made from
the valid list each time the tests run, so it follows that fixture when its
entries change.

A control case requires that every entry of the shipped fixture carries the
member. If the fixture changes so that one does not, taking the member out
would change nothing, and the case says so.

Each verifier runs as test_verifier_exit.py runs it, in its own directory,
with the one copy as its argument. Each copy is in a temporary directory; the
repository's own files are only read.

Run from any directory:
    python3 scripts/test_revocation_optional_log_index.py -v
"""

from __future__ import annotations

import json
import subprocess
import unittest

import test_revocation_list_valid_copies as valid_copies
import test_single_defect
import test_verifier_arguments
import test_verifier_exit

VALID = valid_copies.VALID

VERIFIERS = valid_copies.VERIFIERS

MEMBER = "transparencyLogIndex"

# What a verifier reports for the copy: PASS, with ACCEPT expected and
# ACCEPT observed, and no reject category.
PASSED = (VALID, "PASS", "ACCEPT", "ACCEPT", "")


def shipped_fixture() -> dict:
    return json.loads(test_single_defect.shipped(VALID))


def shipped_entries() -> list[dict]:
    return shipped_fixture()["revocationList"]["revocations"]


def removals(count: int) -> dict[str, tuple[int, ...]]:
    """The copies made of a list of count entries: each is named by the
    entries that lose the member, and holds their places in the list. Where
    there is one entry, the copy of every entry is also the copy of that
    entry alone."""
    found = {"every entry": tuple(range(count))}
    if count > 1:
        found.update({f"entry {i} alone": (i,) for i in range(count)})
    return found


def without_member(places: tuple[int, ...]) -> str:
    """The shipped text with the member taken out of the entries at places."""

    def remove(holder: dict, key: str) -> None:
        for place in places:
            del holder[key][place][MEMBER]

    return valid_copies.edited(valid_copies.REVOCATIONS, remove)


class RevocationOptionalLogIndexTest(unittest.TestCase):
    def assert_passed(self, result: subprocess.CompletedProcess) -> tuple:
        """The run prints a PASS line for the copy and no FAIL line, counts
        one fixture passed, and exits 0. Returns the verdict it reports."""
        output = result.stdout + result.stderr
        self.assertEqual(result.returncode, 0, output)
        self.assertRegex(result.stdout, r"(?m)^PASS\b", output)
        self.assertNotRegex(output, r"(?m)^\s*FAIL\b")
        test_verifier_exit.VerifierExitTests.assert_report(self, result, [VALID], [])
        [verdict] = test_verifier_arguments.verdicts(result)
        self.assertEqual(verdict, PASSED, output)
        return verdict

    def test_shipped_entries_carry_the_member(self):
        # The control: taking the member out changes the fixture only if
        # every entry has it.
        entries = shipped_entries()
        self.assertTrue(entries, f"{VALID} holds no revocation entry")
        for place, entry in enumerate(entries):
            with self.subTest(entry=place):
                self.assertIn(
                    MEMBER,
                    entry,
                    f"{VALID}: revocations[{place}] carries no {MEMBER}, so a"
                    " copy without it is the shipped fixture",
                )
                index = entry[MEMBER]
                self.assertIs(type(index), int, repr(index))
                self.assertGreaterEqual(index, 0)

    def test_shipped_fixture_expects_accept(self):
        self.assertEqual(shipped_fixture()["expected"], {"verifyResult": "ACCEPT"})

    def test_one_copy_for_each_entry_of_a_longer_list(self):
        self.assertEqual(removals(1), {"every entry": (0,)})
        self.assertEqual(
            removals(3),
            {
                "every entry": (0, 1, 2),
                "entry 0 alone": (0,),
                "entry 1 alone": (1,),
                "entry 2 alone": (2,),
            },
        )

    def test_copy_with_no_entry_changed_is_the_shipped_text(self):
        # So that a copy differs from the shipped fixture by its edit alone.
        self.assertEqual(without_member(()), test_single_defect.shipped(VALID))

    def test_copy_differs_in_the_member_alone(self):
        shipped = shipped_fixture()
        for which, places in removals(len(shipped_entries())).items():
            with self.subTest(copy=which):
                text = without_member(places)
                self.assertNotEqual(text, test_single_defect.shipped(VALID))
                copy = json.loads(text)
                entries = copy["revocationList"]["revocations"]
                self.assertEqual(len(entries), len(shipped_entries()))
                for place, entry in enumerate(entries):
                    # Absent, not null and not 0, in the chosen entries; as
                    # shipped in the others.
                    self.assertEqual(MEMBER in entry, place not in places, place)
                self.assertEqual(copy["expected"], shipped["expected"])
                # With the member put back the copy is the shipped fixture.
                for place in places:
                    entries[place][MEMBER] = shipped_entries()[place][MEMBER]
                self.assertEqual(copy, shipped)

    def test_both_verifiers_pass_a_copy_without_the_member(self):
        for which, places in removals(len(shipped_entries())).items():
            text = without_member(places)
            with self.subTest(copy=which):
                verdicts = {}
                for label in VERIFIERS:
                    with self.subTest(verifier=label):
                        verdicts[label] = self.assert_passed(valid_copies.run_on(label, text))
                if len(verdicts) == len(VERIFIERS):
                    self.assertEqual(verdicts["go"], verdicts["python"])


if __name__ == "__main__":
    unittest.main()

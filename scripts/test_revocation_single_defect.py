#!/usr/bin/env python3
"""Regression tests that the malformed-timestamp revocation list has a single
defect.

The README says that each negative fixture "is valid in every respect except
the one defect it pins, so a verifier that skips that verification step (and
only that step) wrongly ACCEPTs it". The test_single_defect*.py files hold
that for the trust proofs and the transparency proofs. The fixture here is
revocation-list-malformed-timestamp.json: the `revokedAt` of its one entry
has a space where RFC 3339 has a `T`.

The name of the malformed member is read from the fixture, whose
`reasonContains` states it, and docs/fixtures.md must name the same member
for the fixture. The repair gives that member the value it has in
revocation-list-valid.json. A revocation list is not signed (ATP §8.1), so
nothing else has to change with it.

For each verifier:

- the fixture as shipped must be PASS with exit code 0: it is rejected with
  the category it declares;
- a copy with the repair that expects ACCEPT and declares no reject category
  must be PASS with exit code 0;
- the same copy without the repair must be FAIL with a nonzero exit code, and
  the result observed must still be a REJECT with the declared category, so
  the malformed timestamp alone makes the difference.

Two more classes hold that the repaired copy's revocation list differs from
the shipped one in that member only, and that both verifiers report the same
for each of the three copies.

The helpers are those of test_single_defect.py. Each change is made in the
fixture's text, so everything else in the copy is as shipped, and each copy
is in a temporary directory; the repository's own files are only read. Each
verifier runs as the README runs it from a clone, in its own directory, with
the one copy as its argument.

Run from any directory:
    python3 scripts/test_revocation_single_defect.py -v
"""

from __future__ import annotations

import datetime
import json
import unittest

import test_single_defect
import test_verifier_arguments
import test_verifier_exit

MALFORMED = "revocation-list-malformed-timestamp.json"
VALID = "revocation-list-valid.json"

FIXTURE_DOC = test_verifier_exit.ROOT / "docs" / "fixtures.md"

shipped = test_single_defect.shipped


def malformed_member() -> str:
    """The name of the member the fixture pins as malformed, as the fixture
    itself states it."""
    return json.loads(shipped(MALFORMED))["expected"]["reasonContains"]


def is_date_time(value: str) -> bool:
    """Whether the value is an RFC 3339 date-time in the one form these
    fixtures use."""
    try:
        datetime.datetime.strptime(value, test_single_defect.TIME_FORMAT)
    except ValueError:
        return False
    return True


def differences(old: object, new: object, path: tuple = ()) -> list[tuple]:
    """The path of each place where two JSON values differ."""
    if isinstance(old, dict) and isinstance(new, dict) and old.keys() == new.keys():
        return [found for key in old for found in differences(old[key], new[key], (*path, key))]
    if isinstance(old, list) and isinstance(new, list) and len(old) == len(new):
        return [
            found
            for index, pair in enumerate(zip(old, new))
            for found in differences(*pair, (*path, index))
        ]
    return [] if type(old) is type(new) and old == new else [path]


class RevocationCopies:
    """The copies the cases below run on, and the helpers they share."""

    # The helpers are taken one by one: a subclass would run the cases of
    # test_single_defect.py here again.
    replace_once = test_single_defect.SingleDefectTests.replace_once
    expecting_accept = test_single_defect.SingleDefectTests.expecting_accept
    run_on = test_single_defect.SingleDefectTests.run_on
    assert_passes = test_single_defect.SingleDefectTests.assert_passes
    assert_fails = test_single_defect.SingleDefectTests.assert_fails

    def with_timestamp_mended(self, text: str) -> str:
        """The text with the malformed member as the valid fixture has it.
        Nothing else differs."""
        member = malformed_member()
        wanted = json.loads(text)
        [entry] = wanted["revocationList"]["revocations"]
        [valid] = json.loads(shipped(VALID))["revocationList"]["revocations"]
        malformed, entry[member] = entry[member], valid[member]
        self.assertFalse(is_date_time(malformed), malformed)
        self.assertTrue(is_date_time(entry[member]), entry[member])
        text = self.replace_once(
            text,
            f'"{member}": {json.dumps(malformed)}',
            f'"{member}": {json.dumps(entry[member])}',
        )
        self.assertEqual(json.loads(text), wanted)
        return text

    def mended(self) -> str:
        return self.with_timestamp_mended(self.expecting_accept(MALFORMED))


class RevocationSingleDefectTests(RevocationCopies):
    """The cases, run once for each verifier by the classes below."""

    label: str

    def test_malformed_timestamp_list_passes_as_shipped(self):
        """The control: the verifier rejects the list with the category the
        fixture declares, so it reports PASS and exits 0."""
        category = json.loads(shipped(MALFORMED))["expected"]["rejectCategory"]
        result = self.run_on(MALFORMED, shipped(MALFORMED))
        output = result.stdout + result.stderr
        self.assertEqual(result.returncode, 0, output)
        test_verifier_exit.VerifierExitTests.assert_report(self, result, [MALFORMED], [])
        self.assertEqual(
            test_verifier_arguments.verdicts(result),
            [(MALFORMED, "PASS", f"REJECT [{category}]", "REJECT", category)],
            output,
        )

    def test_malformed_timestamp_list_is_accepted_with_its_timestamp_mended(self):
        self.assert_passes(MALFORMED, self.mended())

    def test_malformed_timestamp_list_is_rejected_with_the_timestamp_as_shipped(self):
        self.assert_fails(MALFORMED, self.expecting_accept(MALFORMED))


class GoVerifierRevocationSingleDefect(RevocationSingleDefectTests, unittest.TestCase):
    label = "go"


class PythonVerifierRevocationSingleDefect(RevocationSingleDefectTests, unittest.TestCase):
    label = "python"


class MendedCopyTest(RevocationCopies, unittest.TestCase):
    def test_fixture_doc_names_the_same_malformed_member(self):
        rows = [
            line
            for line in FIXTURE_DOC.read_text(encoding="utf-8").splitlines()
            if f"`fixtures/{MALFORMED}`" in line
        ]
        self.assertTrue(rows, f"{FIXTURE_DOC.name} does not name {MALFORMED}")
        for row in rows:
            self.assertIn(f"`{malformed_member()}`", row)

    def test_mended_copy_differs_in_the_malformed_member_only(self):
        original, copy = json.loads(shipped(MALFORMED)), json.loads(self.mended())
        self.assertEqual(
            differences(original["revocationList"], copy["revocationList"]),
            [("revocations", 0, malformed_member())],
        )
        # Outside the list, only what the copy expects differs.
        for fixture in (original, copy):
            del fixture["revocationList"], fixture["expected"]
        self.assertEqual(differences(original, copy), [])


class RevocationVerdictAgreementTest(RevocationCopies, unittest.TestCase):
    def test_both_verifiers_give_the_same_verdict_for_each_copy(self):
        copies = {
            "as shipped": shipped(MALFORMED),
            "mended": self.mended(),
            "expecting ACCEPT, not mended": self.expecting_accept(MALFORMED),
        }
        for case, text in copies.items():
            with self.subTest(copy=case):
                found = {}
                for label in test_verifier_arguments.VERIFIERS:
                    self.label = label
                    result = self.run_on(MALFORMED, text)
                    verdicts = test_verifier_arguments.verdicts(result)
                    # One verdict each, so that two empty lists are not an
                    # agreement.
                    self.assertEqual(len(verdicts), 1, result.stdout + result.stderr)
                    found[label] = (result.returncode == 0, verdicts)
                self.assertEqual(found["go"], found["python"])


if __name__ == "__main__":
    unittest.main()

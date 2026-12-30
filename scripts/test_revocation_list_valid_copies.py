#!/usr/bin/env python3
"""Regression tests for the structural rules on a revocation list.

revocation-list-valid.json expects ACCEPT. A revocation list is not signed
(ATP §8.1), so docs/fixtures.md says that the fixtures cover its structural
rules only: a list that breaks one of them has nothing else to stop it. The
one shipped negative fixture, revocation-list-malformed-timestamp.json,
breaks one rule in one member. The tests here break one rule at a time, in a
copy of the valid list that still expects ACCEPT, and require that neither
verifier passes the copy.

The rules, each a case or more below, and where they are written:

- the list is there, and so are its required members (docs/fixtures.md; the
  vendored revocation-list-v1 schema names them): `nextSince`, and in an
  entry `agentDid`, `revokedAt`, `reason` and `revokedByKeyId`. An absent
  member is read as the empty value and then judged
  (docs/how-it-works.md, "Wire types"), so an empty string is refused too;
- a member is read by its exact name, so one written in another case is
  absent (the same section);
- each member has the JSON type and range the schema gives it, and null is a
  value of no type (the same section);
- a `transparencyLogIndex` that is present is at least 0 (the same section);
- `nextSince` and `revokedAt` are RFC 3339 date-times
  (docs/how-it-works.md, "Timestamps");
- no object repeats a member name (docs/how-it-works.md, "Repeated member
  names");
- `agentDid` is a DID, and `revokedByKeyId` names a key by a fragment (the
  patterns of the vendored schema).

Each case requires a reason that names the rule, and the same verdict and
category from both verifiers. Where the documentation names the category,
which is PARSE_ERROR, the case requires that one.

Left out, because both verifiers ACCEPT the copy: a list with no
`revocations` member, which the schema requires. An absent array is read as
an empty one, and no step refuses an empty list. A list whose `revocations`
is null or no array is refused, and is a case here. Also left out: an entry
with no `transparencyLogIndex`, or with null for it, since §8.1 makes the
member optional; and what the schema asks beyond the rules above, such as
the registered codes for `reason`, which test_revocation_fixtures.py and
schema_validation.py hold for the shipped fixtures.

Each verifier runs as test_verifier_exit.py runs it, in its own directory,
with the one copy as its argument. Each copy is in a temporary directory; the
repository's own files are only read.

Run from any directory:
    python3 scripts/test_revocation_list_valid_copies.py -v
"""

from __future__ import annotations

import json
import pathlib
import subprocess
import tempfile
import unittest
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor

import test_single_defect
import test_verifier_arguments
import test_verifier_exit

VALID = "revocation-list-valid.json"

VERIFIERS = test_verifier_arguments.VERIFIERS

# How many verifier runs go on at the same time.
RUNS_AT_ONCE = 4

PARSE_ERROR = "PARSE_ERROR"

# The members the cases change, by their path in the fixture.
LIST = ("revocationList",)
REVOCATIONS = (*LIST, "revocations")
NEXT_SINCE = (*LIST, "nextSince")
ENTRY = (*REVOCATIONS, 0)
AGENT_DID = (*ENTRY, "agentDid")
REVOKED_AT = (*ENTRY, "revokedAt")
REASON = (*ENTRY, "reason")
LOG_INDEX = (*ENTRY, "transparencyLogIndex")
KEY_ID = (*ENTRY, "revokedByKeyId")

# The required members with a string value, and what both verifiers say of
# one that is absent or empty.
REQUIRED = {
    NEXT_SINCE: r"nextSince missing",
    AGENT_DID: r"revocations\[0\]\.agentDid .* is not a DID",
    REVOKED_AT: r"revocations\[0\]\.revokedAt is not RFC 3339",
    REASON: r"revocations\[0\]\.reason missing",
    KEY_ID: r"revocations\[0\]\.revokedByKeyId .*is not fragment-qualified",
}

# Strings that are not an RFC 3339 date-time, and how each departs from one.
NOT_DATE_TIMES = {
    "a space for the T": "2026-03-22 15:00:00Z",
    "no zone": "2026-03-22T15:00:00",
    "a date alone": "2026-03-22",
    "a day that does not exist": "2026-02-29T15:00:00Z",
}

# One case: the rule its copy breaks, the text of the copy, and a pattern the
# reason for the refusal must match.
Case = tuple[str, str, str]


def dotted(path: tuple) -> str:
    return ".".join(map(str, path))


def path_pattern(path: tuple) -> str:
    """A pattern for the path as the verifiers write it: for a value of the
    wrong type, one writes an array index as .0 and the other as [0]."""
    pattern = path[0]
    for key in path[1:]:
        pattern += rf"(?:\.{key}|\[{key}\])" if isinstance(key, int) else rf"\.{key}"
    return pattern


def shipped_value(path: tuple) -> object:
    """The value of the member at path in the shipped fixture."""
    value = json.loads(test_single_defect.shipped(VALID))
    for key in path:
        value = value[key]
    return value


def edited(path: tuple, edit: Callable[[dict | list, str | int], None]) -> str:
    """The shipped text with edit applied to the member at path, which edit
    is given as the object or array that holds it and its key there."""
    fixture = json.loads(test_single_defect.shipped(VALID))
    holder = fixture
    for key in path[:-1]:
        holder = holder[key]
    edit(holder, path[-1])
    return json.dumps(fixture, indent=2, ensure_ascii=False) + "\n"


def without(path: tuple) -> str:
    return edited(path, lambda holder, key: holder.pop(key))


def with_value(path: tuple, value: object) -> str:
    return edited(path, lambda holder, key: holder.__setitem__(key, value))


def renamed(path: tuple, name: str) -> str:
    return edited(path, lambda holder, key: holder.__setitem__(name, holder.pop(key)))


def run_on(label: str, text: str) -> subprocess.CompletedProcess:
    """One run of the named verifier with a single file of the given text."""
    verifier = VERIFIERS[label]
    with tempfile.TemporaryDirectory() as tmp:
        path = pathlib.Path(tmp) / VALID
        path.write_text(text, encoding="utf-8")
        return verifier.run_verifier(verifier, path)


class RevocationListValidCopiesTest(unittest.TestCase):
    def refused_verdict(self, result: subprocess.CompletedProcess, reason: str) -> tuple:
        """The run rejects the copy for a reason that matches the pattern,
        prints a FAIL line and no PASS line, and exits nonzero. Returns the
        verdict it reports, whose last part is the reject category."""
        output = result.stdout + result.stderr
        self.assertNotEqual(result.returncode, 0, output)
        self.assertNotRegex(output, r"(?m)^\s*PASS\b")
        test_verifier_exit.VerifierExitTests.assert_report(self, result, [VALID], [VALID])
        [verdict] = test_verifier_arguments.verdicts(result)
        category = verdict[-1]
        self.assertEqual(verdict, (VALID, "FAIL", "ACCEPT", "REJECT", category), output)
        self.assertIn(category, test_verifier_exit.CATEGORIES, output)
        [observed] = [line for line in result.stdout.splitlines() if "observed: " in line]
        self.assertRegex(observed, rf"REJECT\[{category}: {reason}")
        return verdict

    def assert_refused(self, cases: list[Case], category: str = "") -> None:
        """Both verifiers refuse the copy of each case, for the reason the
        case gives and with the same verdict and category: the given one,
        where the documentation names it."""
        self.assertTrue(cases)
        shipped = test_single_defect.shipped(VALID)
        with ThreadPoolExecutor(RUNS_AT_ONCE) as pool:
            started = [
                {label: pool.submit(run_on, label, text) for label in VERIFIERS}
                for _, text, _ in cases
            ]
        for (rule, text, reason), runs in zip(cases, started):
            with self.subTest(rule=rule):
                self.assertNotEqual(text, shipped)
                verdicts = {}
                for label, run in runs.items():
                    with self.subTest(verifier=label):
                        verdicts[label] = self.refused_verdict(run.result(), reason)
                        if category:
                            self.assertEqual(verdicts[label][-1], category)
                if len(verdicts) == len(VERIFIERS):
                    self.assertEqual(verdicts["go"], verdicts["python"])

    def test_copy_with_no_edit_is_the_shipped_text(self):
        # So that a case differs from the shipped fixture by its edit alone.
        self.assertEqual(
            edited(LIST, lambda holder, key: None), test_single_defect.shipped(VALID)
        )

    def test_unmodified_copy_passes(self):
        for label in VERIFIERS:
            with self.subTest(verifier=label):
                result = run_on(label, test_single_defect.shipped(VALID))
                output = result.stdout + result.stderr
                self.assertEqual(result.returncode, 0, output)
                test_verifier_exit.VerifierExitTests.assert_report(self, result, [VALID], [])
                self.assertEqual(
                    test_verifier_arguments.verdicts(result),
                    [(VALID, "PASS", "ACCEPT", "ACCEPT", "")],
                    output,
                )

    def test_absent_list_is_refused(self):
        reason = "revocationList missing"
        self.assert_refused(
            [
                ("the revocation list is present", without(LIST), reason),
                ("a null revocation list is absent", with_value(LIST, None), reason),
            ],
            PARSE_ERROR,
        )

    def test_absent_required_member_is_refused(self):
        self.assert_refused(
            [
                (f"{dotted(path)} is required", without(path), reason)
                for path, reason in REQUIRED.items()
            ]
        )

    def test_empty_required_member_is_refused(self):
        self.assert_refused(
            [
                (f"{dotted(path)} is not empty", with_value(path, ""), reason)
                for path, reason in REQUIRED.items()
            ]
        )

    def test_required_member_named_in_another_case_is_refused(self):
        self.assert_refused(
            [
                (
                    f"{dotted(path)} is read by its exact name",
                    renamed(path, path[-1][0].upper() + path[-1][1:]),
                    reason,
                )
                for path, reason in REQUIRED.items()
            ]
        )

    def test_member_of_the_wrong_type_or_range_is_refused(self):
        # Each value, the JSON type the reason names for it, and the type the
        # schema gives the member.
        wrong = [
            (LIST, [], "array", "object"),
            (REVOCATIONS, {}, "object", "array"),
            (ENTRY, 7, "number", "object"),
            *((path, 1, "number", "string") for path in REQUIRED),
            (LOG_INDEX, "1847300", "string", "integer"),
            (LOG_INDEX, 1847300.0, "number", "integer"),
            (LOG_INDEX, 2**63, "number", "integer"),
        ]
        self.assert_refused(
            [
                (
                    f"{dotted(path)} is of type {wanted}, not {json.dumps(value)}",
                    with_value(path, value),
                    rf"{path_pattern(path)}: JSON {found}\b.* does not fit the {wanted}\b",
                )
                for path, value, found, wanted in wrong
            ],
            PARSE_ERROR,
        )

    def test_null_member_is_refused(self):
        self.assert_refused(
            [
                (
                    f"{dotted(path)} is not null",
                    with_value(path, None),
                    rf"{path_pattern(path)}: JSON null does not fit the ",
                )
                for path in (REVOCATIONS, ENTRY, *REQUIRED)
            ],
            PARSE_ERROR,
        )

    def test_negative_log_index_is_refused(self):
        self.assert_refused(
            [
                (
                    f"{dotted(LOG_INDEX)} is at least 0 where it is present",
                    with_value(LOG_INDEX, -1),
                    r"revocations\[0\]\.transparencyLogIndex .*must be >= 0",
                )
            ]
        )

    def test_timestamp_that_is_not_a_date_time_is_refused(self):
        self.assert_refused(
            [
                (
                    f"{dotted(path)} is an RFC 3339 date-time, not {how}",
                    with_value(path, value),
                    rf"(?:revocations\[0\]\.)?{path[-1]} is not RFC 3339: ",
                )
                for path in (NEXT_SINCE, REVOKED_AT)
                for how, value in NOT_DATE_TIMES.items()
            ],
            PARSE_ERROR,
        )

    def test_repeated_member_name_is_refused(self):
        # A dict holds a name once, so the repeat is written in the text. The
        # value is the shipped one both times.
        text = test_single_defect.shipped(VALID)
        cases = []
        for path in (NEXT_SINCE, REVOKED_AT):
            member = f"{json.dumps(path[-1])}: {json.dumps(shipped_value(path))}"
            self.assertEqual(text.count(member), 1, member)
            cases.append(
                (
                    f"{dotted(path)} is named once",
                    text.replace(member, f"{member}, {member}"),
                    rf"{path_pattern(path)}: duplicate member name",
                )
            )
        self.assert_refused(cases, PARSE_ERROR)

    def test_agent_did_that_is_not_a_did_is_refused(self):
        did = shipped_value(AGENT_DID)
        self.assertTrue(did.startswith("did:"), did)
        self.assert_refused(
            [
                (
                    f"{dotted(AGENT_DID)} is a DID",
                    with_value(AGENT_DID, did.removeprefix("did:")),
                    REQUIRED[AGENT_DID],
                )
            ]
        )

    def test_key_id_with_no_fragment_is_refused(self):
        key_id = shipped_value(KEY_ID)
        controller, separator, fragment = key_id.partition("#")
        self.assertTrue(controller and separator and fragment, key_id)
        self.assert_refused(
            [
                (
                    f"{dotted(KEY_ID)} names a key by a fragment",
                    with_value(KEY_ID, controller),
                    REQUIRED[KEY_ID],
                )
            ]
        )


if __name__ == "__main__":
    unittest.main()

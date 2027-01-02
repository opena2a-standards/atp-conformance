#!/usr/bin/env python3
"""Regression tests for a member name written in another letter case.

JSON member names are case-sensitive, so IssuedAt is not issuedAt. A JSON
decoder may still match a name to a known member without regard to case. A
verifier that did so would read a value that the writer of the document did
not give for that member, and two verifiers that differ in it would disagree
on the same bytes. docs/how-it-works.md, "Wire types", has the rule: a member
is read by its exact name, and any other name is a member no verifier reads.

The tests here change one member in a copy of a shipped fixture that expects
ACCEPT, and run both verifiers on the same copy. CASES lists the members,
each with a variant of its name and another value:

- rename: the member has the variant as its name. Neither verifier prints a
  PASS line, and each prints what it prints for a copy without the member;
- addition: the member stays as shipped, and the variant is added to the same
  object with the other value, once just before the member and once just
  after it. Each verifier prints what it prints for the same copy with the
  added member under a name that is a variant of no member.

Some variants differ from the name in a letter outside ASCII: U+017F (long s)
folds to s, and U+212A (the Kelvin sign) folds to k.

In every one of these copies, both verifiers also print the same status,
result and reject category as each other and end with the same exit code.

Two controls show that the cases can fail: the shipped fixture passes, and
with the other value under the member's own name it does not. So a verifier
that read the variant as the member would not print the same.

Each verifier runs as test_verifier_exit.py runs it, in its own directory,
with the one copy as its argument. The copies are in a temporary directory;
the repository's own files are only read.

Run from any directory:
    python3 scripts/test_member_name_case.py -v
"""

from __future__ import annotations

import functools
import json
import pathlib
import subprocess
import tempfile
import typing
import unittest

import test_single_defect
import test_verifier_arguments
import test_verifier_exit

VERIFIERS = test_verifier_arguments.VERIFIERS

LONG_S = "\N{LATIN SMALL LETTER LONG S}"
KELVIN = "\N{KELVIN SIGN}"

# A member name that is a variant of no member of any fixture.
UNRELATED = "unrelatedName"


class Case(typing.NamedTuple):
    fixture: str
    # The names and list indexes that lead to the member, its own name last.
    path: tuple
    variant: str
    # A value with which the member would make the fixture fail.
    other: str

    def __str__(self) -> str:
        return f"{self.fixture} {'.'.join(map(str, self.path))} as {ascii(self.variant)}"


PROOF = "trust-proof-baseline.json"
DISCOVERY = "discovery-valid.json"
REVOCATIONS = "revocation-list-valid.json"

KEY = ("verifierState", "publicKeys", 0, "publicKeyHex")

CASES = (
    # The payload, in letters of ASCII and then in one that folds to s.
    Case(PROOF, ("trustProof", "issuedAt"), "IssuedAt", "2026-05-23T13:00:00Z"),
    Case(PROOF, ("trustProof", "expiresAt"), "EXPIRESAT", "2026-05-23T18:00:00Z"),
    Case(PROOF, ("trustProof", "issuedAt"), f"is{LONG_S}uedAt", "2026-05-23T13:00:00Z"),
    # The verifier configuration, its clock and a member of a nested object.
    Case(PROOF, ("verifierState", "clockRfc3339"), "ClockRfc3339", "2026-05-25T00:00:00Z"),
    Case(PROOF, KEY, "publickeyhex", "00" * 32),
    Case(PROOF, KEY, f"public{KELVIN}eyHex", "00" * 32),
    # The fixture document itself.
    Case(PROOF, ("expected", "verifyResult"), "VerifyResult", "REJECT"),
    # Payloads of other kinds, the second in an object of a list.
    Case(DISCOVERY, ("discoveryResponse", "version"), "Version", "9.9"),
    Case(REVOCATIONS, ("revocationList", "revocations", 0, "revokedAt"), "RevokedAt", "yesterday"),
)


def copy_of(case: Case, change: typing.Callable[[str, object], list[tuple[str, object]]]) -> str:
    """The text of the case's fixture with its member replaced, in place, by
    the members that change returns for the member's name and value."""
    fixture = json.loads(test_single_defect.shipped(case.fixture))
    holder = fixture
    for step in case.path[:-1]:
        holder = holder[step]
    members = list(holder.items())
    holder.clear()
    for name, value in members:
        holder.update(change(name, value) if name == case.path[-1] else [(name, value)])
    return json.dumps(fixture, indent=2, ensure_ascii=False) + "\n"


def unchanged(case: Case) -> str:
    return copy_of(case, lambda name, value: [(name, value)])


def with_other_value(case: Case) -> str:
    return copy_of(case, lambda name, value: [(name, case.other)])


def without(case: Case) -> str:
    return copy_of(case, lambda name, value: [])


def renamed(case: Case) -> str:
    return copy_of(case, lambda name, value: [(case.variant, value)])


def added_before(case: Case, added: str) -> str:
    return copy_of(case, lambda name, value: [(added, case.other), (name, value)])


def added_after(case: Case, added: str) -> str:
    return copy_of(case, lambda name, value: [(name, value), (added, case.other)])


def member_names(value: object) -> set[str]:
    """Every member name in value, at any depth."""
    if isinstance(value, dict):
        return set(value).union(*map(member_names, value.values()))
    if isinstance(value, list):
        return set().union(*map(member_names, value))
    return set()


class MemberNameCaseTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        tmp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(tmp.cleanup)
        folder = pathlib.Path(tmp.name)

        # A run is kept, so the cases that read the same run start it once.
        # Every copy of a fixture has the same path, so that the output of
        # two runs differs only in what the verifier found.
        @functools.lru_cache(maxsize=None)
        def run(label: str, name: str, text: str) -> subprocess.CompletedProcess:
            path = folder / name
            path.write_text(text, encoding="utf-8")
            verifier = VERIFIERS[label]
            return verifier.run_verifier(verifier, path)

        cls.run_on = staticmethod(run)

    def results(self, case: Case, text: str) -> dict[str, tuple[int, str]]:
        """The exit code and output of each verifier for a copy of the
        case's fixture, which must be the same result from both."""
        runs = {label: self.run_on(label, case.fixture, text) for label in VERIFIERS}
        output = "\n".join(
            f"{label} (exit {run.returncode}):\n{run.stdout}{run.stderr}"
            for label, run in runs.items()
        )
        found = {}
        for label, run in runs.items():
            statuses = [status for status, _ in test_verifier_exit.STATUS_LINE.findall(run.stdout)]
            # One status line in each run, so that two verifiers that did not
            # start are not an agreement.
            self.assertEqual(len(statuses), 1, output)
            # A load error has a status line and no verdict.
            found[label] = (run.returncode, statuses, test_verifier_arguments.verdicts(run))
        self.assertEqual(found["go"], found["python"], output)
        return {label: (run.returncode, run.stdout) for label, run in runs.items()}

    def assert_passes(self, results: dict[str, tuple[int, str]]) -> None:
        for label, (code, output) in results.items():
            self.assertEqual(code, 0, f"{label}:\n{output}")
            self.assertRegex(output, r"(?m)^PASS  ", label)

    def assert_does_not_pass(self, results: dict[str, tuple[int, str]]) -> None:
        for label, (code, output) in results.items():
            self.assertNotEqual(code, 0, f"{label}:\n{output}")
            self.assertNotRegex(output, r"(?m)^PASS  ", label)

    def test_each_variant_differs_from_its_member_in_case_alone(self):
        for case in CASES:
            with self.subTest(case=str(case)):
                self.assertNotEqual(case.variant, case.path[-1])
                self.assertEqual(case.variant.casefold(), case.path[-1].casefold())
                names = member_names(json.loads(unchanged(case)))
                self.assertIn(case.path[-1], names)
                self.assertNotIn(case.variant, names)
                self.assertNotIn(UNRELATED.casefold(), {name.casefold() for name in names})

    def test_the_value_of_each_member_decides_the_result(self):
        for case in CASES:
            with self.subTest(case=str(case)):
                self.assert_passes(self.results(case, unchanged(case)))
                self.assert_does_not_pass(self.results(case, with_other_value(case)))

    def test_renamed_member_is_absent(self):
        for case in CASES:
            with self.subTest(case=str(case)):
                results = self.results(case, renamed(case))
                self.assert_does_not_pass(results)
                self.assertEqual(results, self.results(case, without(case)))

    def test_added_variant_is_not_read(self):
        for case in CASES:
            for place, added in (("before", added_before), ("after", added_after)):
                with self.subTest(case=str(case), place=place):
                    results = self.results(case, added(case, case.variant))
                    self.assertEqual(results, self.results(case, added(case, UNRELATED)))
                    self.assert_passes(results)


if __name__ == "__main__":
    unittest.main()

#!/usr/bin/env python3
"""Regression tests for a missing or mistyped verifier configuration member.

Each fixture bundles the configuration of the verifier that reads it
(`verifierState`: its clock, trusted issuers and public keys). Someone who
writes a fixture for their own implementation can leave a member out or give
it the wrong JSON type. The tests here run both verifiers on copies of
trust-proof-baseline.json and require the same result from both. For each
member of the configuration, those of its public key entry included, there
are three copies:

- the member removed;
- the member set to null;
- the member given a value of another JSON type: a number where the fixture
  has a string, a string where it has a list or an object.

The same result means that both verifiers print a PASS line or neither does,
that both exit zero or both exit nonzero, and that where both print a reject
category it is the same one. Which result that is, is not pinned here:
docs/how-it-works.md, "Verifier configuration", has the rule.

No case depends on the day the test runs. Neither verifier reads the
machine's clock when the configured clock is absent: the proof is then
REJECT[VERIFIER_CONFIG_ERROR] in both.

The members are read from the fixture, so one added there is covered too. A
string of the wrong form, such as a timestamp that is not RFC 3339, is not
tested here.

Each verifier runs as test_verifier_exit.py runs it, in its own directory,
with the one copy as its argument. Each copy is in a temporary directory; the
repository's own files are only read.

Run from any directory:
    python3 scripts/test_verifier_config_members.py -v
"""

from __future__ import annotations

import json
import pathlib
import subprocess
import tempfile
import unittest

import test_single_defect
import test_verifier_arguments
import test_verifier_exit

BASELINE = "trust-proof-baseline.json"

VERIFIERS = test_verifier_arguments.VERIFIERS


def baseline() -> dict:
    return json.loads(test_single_defect.shipped(BASELINE))


def member_paths(value: object, path: tuple = ()) -> list[tuple]:
    """The path of each object member in value, at any depth: the member
    names and list indexes that lead to it."""
    found = []
    if isinstance(value, dict):
        for name, item in value.items():
            found += [(*path, name), *member_paths(item, (*path, name))]
    elif isinstance(value, list):
        for index, item in enumerate(value):
            found += member_paths(item, (*path, index))
    return found


MEMBERS = member_paths(baseline()["verifierState"])


def holder(fixture: dict, path: tuple) -> dict:
    """The object of the fixture's configuration that has the member."""
    value = fixture["verifierState"]
    for step in path[:-1]:
        value = value[step]
    return value


def without(path: tuple) -> dict:
    """The baseline fixture with the member removed."""
    fixture = baseline()
    del holder(fixture, path)[path[-1]]
    return fixture


def with_null(path: tuple) -> dict:
    """The baseline fixture with the member set to null."""
    fixture = baseline()
    holder(fixture, path)[path[-1]] = None
    return fixture


def with_other_type(path: tuple) -> dict:
    """The baseline fixture with a value of another JSON type for the member."""
    fixture = baseline()
    members = holder(fixture, path)
    shipped = members[path[-1]]
    if isinstance(shipped, str):
        members[path[-1]] = 5
    elif isinstance(shipped, (list, dict)):
        # The proof's own issuer, so that a verifier that looks for it in
        # trustedIssuers without checking for a list would find it.
        members[path[-1]] = fixture["trustProof"]["issuerDid"]
    else:
        raise AssertionError(f"{path}: no value of another type for {shipped!r}")
    return fixture


def run_on(label: str, fixture: dict) -> subprocess.CompletedProcess:
    """One run of the named verifier with a single file, the given fixture."""
    verifier = VERIFIERS[label]
    with tempfile.TemporaryDirectory() as tmp:
        path = pathlib.Path(tmp) / BASELINE
        path.write_text(json.dumps(fixture, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
        return verifier.run_verifier(verifier, path)


class VerifierConfigMembersTest(unittest.TestCase):
    def assert_same_result(self, fixture: dict) -> None:
        """Both verifiers report the fixture, and with the same result."""
        runs = {label: run_on(label, fixture) for label in VERIFIERS}
        output = "\n".join(
            f"{label} (exit {run.returncode}):\n{run.stdout}{run.stderr}"
            for label, run in runs.items()
        )
        passed, exit_zero, categories = {}, {}, {}
        for label, run in runs.items():
            # One status line in each run, so that two verifiers that did not
            # start are not an agreement.
            statuses = [status for status, _ in test_verifier_exit.STATUS_LINE.findall(run.stdout)]
            self.assertEqual(len(statuses), 1, output)
            passed[label] = statuses == ["PASS"]
            exit_zero[label] = run.returncode == 0
            # A load error has no verdict, and an ACCEPT has no category.
            for *_, category in test_verifier_arguments.verdicts(run):
                if category:
                    categories[label] = category
        self.assertEqual(passed["go"], passed["python"], output)
        self.assertEqual(exit_zero["go"], exit_zero["python"], output)
        if len(categories) == len(VERIFIERS):
            self.assertEqual(categories["go"], categories["python"], output)

    def assert_same_result_for_each_member(self, changed) -> None:
        for path in MEMBERS:
            with self.subTest(member=".".join(map(str, path))):
                self.assert_same_result(changed(path))

    def test_unchanged_copy_passes(self):
        # So the change to the member decides the result of every other copy.
        for label in VERIFIERS:
            with self.subTest(verifier=label):
                result = run_on(label, baseline())
                self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
                test_verifier_exit.VerifierExitTests.assert_report(self, result, [BASELINE], [])

    def test_member_removed(self):
        self.assert_same_result_for_each_member(without)

    def test_member_null(self):
        self.assert_same_result_for_each_member(with_null)

    def test_member_of_another_type(self):
        self.assert_same_result_for_each_member(with_other_type)


if __name__ == "__main__":
    unittest.main()

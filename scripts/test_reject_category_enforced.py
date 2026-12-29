#!/usr/bin/env python3
"""Regression tests that both verifiers enforce the declared reject category.

The README says that expected outcomes pin the reject category, "so rejecting
for the wrong reason also fails", and that a verifier exits 0 only when "the
rejection category matches (when declared)". Every shipped fixture passes, so
the shipped fixtures alone do not show that a verifier compares the category.

The tests here show it for every fixture that expects REJECT. Each is copied
to a temporary directory with one change: the category it declares is replaced
by one that another shipped fixture declares. Both verifiers must then report
every copy as FAIL and exit nonzero, while the category they observe is still
the shipped one. As a control, unaltered copies of the same fixtures must all
be PASS with exit code 0, so the category alone makes the difference.

test_verifier_exit.py changes the category of one fixture among all the
others, and test_reject_category_declared.py holds that every fixture that
expects REJECT declares a category. Neither covers the comparison for every
such fixture.

Each verifier runs as test_verifier_exit.py runs it, in its own directory,
once for each temporary directory. The repository's own files are only read.
The names and categories are read from fixtures/; none is written here.

Run from any directory:
    python3 scripts/test_reject_category_enforced.py -v
"""

from __future__ import annotations

import json
import pathlib
import subprocess
import tempfile
import unittest

import test_verifier_arguments
import test_verifier_exit

FIXTURES = test_verifier_exit.ROOT / "fixtures"


def reject_fixtures() -> dict[str, tuple[str, str]]:
    """The text and the declared category of each shipped fixture that
    expects REJECT, by file name."""
    found = {}
    for path in sorted(FIXTURES.glob("*.json")):
        text = path.read_text(encoding="utf-8")
        expected = json.loads(text)["expected"]
        if expected["verifyResult"] == "REJECT":
            found[path.name] = (text, expected["rejectCategory"])
    return found


class RejectCategoryTests:
    """The cases, run once for each verifier by the classes below."""

    label: str

    def setUp(self):
        self.shipped = reject_fixtures()
        self.assertTrue(self.shipped, "no fixture expects REJECT")
        categories = sorted({category for _, category in self.shipped.values()})
        self.assertGreater(len(categories), 1, "no other category to declare")
        # Each category is replaced by the next one, the last by the first.
        self.replacement = dict(zip(categories, categories[1:] + categories[:1]))

    def altered(self, name: str) -> str:
        """The text of a shipped fixture with another category declared and
        nothing else changed."""
        text, category = self.shipped[name]
        other = self.replacement[category]
        self.assertNotEqual(other, category)
        member = f'"rejectCategory": {json.dumps(category)}'
        self.assertEqual(text.count(member), 1, f"{name}: {member}")
        changed = text.replace(member, f'"rejectCategory": {json.dumps(other)}')
        # The change is the one meant: the document is the shipped one but
        # for the category its expected block declares.
        wanted = json.loads(text)
        wanted["expected"]["rejectCategory"] = other
        self.assertEqual(json.loads(changed), wanted, name)
        return changed

    def run_over(self, copies: dict[str, str]) -> subprocess.CompletedProcess:
        """One run of the verifier over a temporary directory that holds the
        given texts and nothing else."""
        verifier = test_verifier_arguments.VERIFIERS[self.label]
        with tempfile.TemporaryDirectory() as tmp:
            folder = pathlib.Path(tmp)
            for name, text in copies.items():
                (folder / name).write_text(text, encoding="utf-8")
            return verifier.run_verifier(verifier, folder)

    def assert_reported(
        self,
        result: subprocess.CompletedProcess,
        status: str,
        declared: dict[str, str],
    ) -> None:
        """The run reports every copy once, with status, and counts them all
        under it. Each block shows the declared category as expected and the
        shipped one as observed."""
        names = sorted(self.shipped)
        failed = names if status == "FAIL" else []
        test_verifier_exit.VerifierExitTests.assert_report(self, result, names, failed)
        self.assertEqual(
            test_verifier_arguments.verdicts(result),
            [
                (name, status, f"REJECT [{declared[name]}]", "REJECT", self.shipped[name][1])
                for name in names
            ],
            result.stdout + result.stderr,
        )

    def test_every_copy_that_declares_another_category_fails(self):
        result = self.run_over({name: self.altered(name) for name in self.shipped})
        self.assertNotEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assert_reported(
            result,
            "FAIL",
            {name: self.replacement[category] for name, (_, category) in self.shipped.items()},
        )

    def test_every_unaltered_copy_passes(self):
        result = self.run_over({name: text for name, (text, _) in self.shipped.items()})
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assert_reported(
            result,
            "PASS",
            {name: category for name, (_, category) in self.shipped.items()},
        )


class GoVerifierRejectCategory(RejectCategoryTests, unittest.TestCase):
    label = "go"


class PythonVerifierRejectCategory(RejectCategoryTests, unittest.TestCase):
    label = "python"


if __name__ == "__main__":
    unittest.main()

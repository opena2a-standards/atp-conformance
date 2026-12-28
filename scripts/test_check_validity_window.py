#!/usr/bin/env python3
"""Regression tests for the ATP §10.2 validity window guard
check_validity_window.py.

Each test runs the script as a program and reads its exit code and output.
test_shipped_tree_passes runs it from the repository root on the shipped
fixtures. Every other test runs a copy of the script in a temporary
directory, on a fixtures/ folder written there: either a copy of the
shipped one with one fixture altered, or a few minimal fixtures. The
repository's own files are only read.

The rules held here are the ones the script states:

- a trustProof declares an expiresAt - issuedAt of at most 24 hours;
- both timestamps are present and written as YYYY-MM-DDTHH:MM:SSZ;
- only a fixture whose expected block is REJECT / SEMANTIC_INVALID /
  "validity window" may declare a longer window, and it is not counted;
- at least one trustProof is counted.

Run from the repository root:
    python3 scripts/test_check_validity_window.py -v
"""

from __future__ import annotations

import copy
import datetime
import json
import os
import pathlib
import shutil
import subprocess
import sys
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parent.parent
SCRIPT = pathlib.Path("scripts") / "check_validity_window.py"

ISSUED = "2026-05-23T12:00:00Z"
DAY = datetime.timedelta(hours=24)
SECOND = datetime.timedelta(seconds=1)

# The expected block of the one kind of fixture that may exceed the maximum.
WINDOW_REJECT = {
    "verifyResult": "REJECT",
    "rejectCategory": "SEMANTIC_INVALID",
    "reasonContains": "validity window",
}

SHIPPED = {
    path.name: json.loads(path.read_text(encoding="utf-8"))
    for path in sorted((ROOT / "fixtures").glob("*.json"))
}
# The shipped fixtures the 24-hour rule applies to.
BOUND = [
    name
    for name, fixture in SHIPPED.items()
    if isinstance(fixture.get("trustProof"), dict)
    and fixture.get("expected") != WINDOW_REJECT
]


def after(issued: str, period: datetime.timedelta) -> str:
    """The timestamp `period` after `issued`, in the fixtures' own form."""
    layout = "%Y-%m-%dT%H:%M:%SZ"
    return (datetime.datetime.strptime(issued, layout) + period).strftime(layout)


def proof(period: datetime.timedelta, expected: object = None) -> dict:
    """A minimal trust-proof fixture that declares a window of `period`."""
    return {
        "expected": {"verifyResult": "ACCEPT"} if expected is None else expected,
        "trustProof": {"issuedAt": ISSUED, "expiresAt": after(ISSUED, period)},
    }


def run_script(root: pathlib.Path) -> subprocess.CompletedProcess:
    """Run the script under `root` from `root`, as the check runs it."""
    return subprocess.run(
        [sys.executable, "-B", str(SCRIPT)],
        cwd=root,
        env={**os.environ, "PYTHONIOENCODING": "utf-8"},
        capture_output=True,
        encoding="utf-8",
        timeout=60,
    )


class ValidityWindowTest(unittest.TestCase):
    def run_on(self, fixtures: dict) -> subprocess.CompletedProcess:
        """Run a copy of the script on `fixtures`, a map of name to body."""
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            (root / SCRIPT.parent).mkdir()
            shutil.copyfile(ROOT / SCRIPT, root / SCRIPT)
            (root / "fixtures").mkdir()
            for name, fixture in fixtures.items():
                (root / "fixtures" / name).write_text(
                    json.dumps(fixture), encoding="utf-8"
                )
            return run_script(root)

    def assert_passes(self, result: subprocess.CompletedProcess) -> None:
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

    def assert_fails(self, result: subprocess.CompletedProcess, *says: str) -> None:
        """The script refused the input and said why. An uncaught exception
        also exits nonzero, so the error stream must be empty."""
        self.assertNotEqual(result.returncode, 0, result.stdout)
        self.assertEqual(result.stderr, "")
        for text in says:
            self.assertIn(text, result.stdout)

    # The shipped fixtures.

    def test_shipped_tree_passes(self):
        self.assert_passes(run_script(ROOT))

    def test_unaltered_copy_passes(self):
        """The control for the altered copies: the copying breaks nothing."""
        self.assert_passes(self.run_on(SHIPPED))

    def test_each_shipped_proof_is_held_to_the_maximum(self):
        """In a copy of the shipped fixtures, one proof at a time is given a
        window of exactly 24 hours, then one a second longer."""
        self.assertTrue(BOUND, "no shipped fixture is held to the maximum")
        for name in BOUND:
            with self.subTest(fixture=name):
                fixtures = copy.deepcopy(SHIPPED)
                body = fixtures[name]["trustProof"]
                body["expiresAt"] = after(body["issuedAt"], DAY)
                self.assert_passes(self.run_on(fixtures))
                body["expiresAt"] = after(body["issuedAt"], DAY + SECOND)
                self.assert_fails(self.run_on(fixtures), f"{name}: validity period")

    # The 24-hour maximum.

    def test_window_of_exactly_24_hours_passes(self):
        self.assert_passes(self.run_on({"a.json": proof(DAY)}))

    def test_window_one_second_over_24_hours_fails(self):
        self.assert_fails(
            self.run_on({"a.json": proof(DAY + SECOND)}), "a.json: validity period"
        )

    def test_window_of_whole_days_fails(self):
        """The whole period counts, not its part beyond full days."""
        self.assert_fails(self.run_on({"a.json": proof(2 * DAY)}), "a.json")

    def test_every_violation_is_named(self):
        """A good proof before, between or after does not hide a bad one."""
        result = self.run_on(
            {
                "a.json": proof(DAY),
                "b.json": proof(DAY + SECOND),
                "c.json": proof(DAY),
                "d.json": proof(2 * DAY),
                "e.json": proof(DAY),
            }
        )
        self.assert_fails(result, "b.json", "d.json")
        for name in ("a.json", "c.json", "e.json"):
            self.assertNotIn(name, result.stdout)

    # The timestamps.

    def test_missing_or_unparseable_timestamp_fails(self):
        for member in ("issuedAt", "expiresAt"):
            broken = {"missing": proof(DAY)}
            del broken["missing"]["trustProof"][member]
            for value in (
                None,
                1779537600,
                "",
                "2026-05-23",
                "2026-05-23T12:00:00",
                "2026-05-23T12:00:00+00:00",
                "2026-02-30T12:00:00Z",
            ):
                broken[repr(value)] = proof(DAY)
                broken[repr(value)]["trustProof"][member] = value
            for case, fixture in broken.items():
                with self.subTest(member=member, case=case):
                    self.assert_fails(
                        self.run_on({"a.json": proof(DAY), "b.json": fixture}),
                        "b.json: unparseable trustProof timestamp",
                    )

    # The exemption of the must-reject vector.

    def test_window_reject_vector_may_exceed_the_maximum(self):
        self.assert_passes(
            self.run_on(
                {"a.json": proof(DAY), "b.json": proof(DAY + SECOND, WINDOW_REJECT)}
            )
        )

    def test_any_other_expected_block_is_not_exempt(self):
        """The exemption needs all three members, each with its own value."""
        others = {
            "verifyResult": "ACCEPT",
            "rejectCategory": "EXPIRED",
            "reasonContains": "expired",
        }
        cases = {"empty": {}, "not an object": "REJECT"}
        for member, other in others.items():
            cases[f"other {member}"] = {**WINDOW_REJECT, member: other}
            cases[f"no {member}"] = {
                key: value for key, value in WINDOW_REJECT.items() if key != member
            }
        fixtures = {case: proof(DAY + SECOND, block) for case, block in cases.items()}
        fixtures["no expected block"] = proof(DAY + SECOND)
        del fixtures["no expected block"]["expected"]
        for case, fixture in fixtures.items():
            with self.subTest(case=case):
                self.assert_fails(
                    self.run_on({"a.json": proof(DAY), "b.json": fixture}),
                    "b.json: validity period",
                )

    # The refusal to pass on nothing.

    def test_no_counted_proof_fails(self):
        cases = {
            "no fixture": {},
            "no trustProof": {"a.json": {"expected": {"verifyResult": "ACCEPT"}}},
            "trustProof not an object": {"a.json": {"trustProof": "x"}},
            "exempt vector only": {"a.json": proof(DAY + SECOND, WINDOW_REJECT)},
        }
        for case, fixtures in cases.items():
            with self.subTest(case=case):
                self.assert_fails(self.run_on(fixtures), "refusing to pass vacuously")


if __name__ == "__main__":
    unittest.main()

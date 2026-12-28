#!/usr/bin/env python3
"""Regression tests for the drift check conformance_profile.py --check runs.

The first test runs the shipped script with --check on the shipped tree,
which only reads. Every other test runs a copy of the script in a temporary
directory, beside copies of fixtures/ and conformance.json. The script finds
both from its own location, so the copy reads and writes only the temporary
directory.

No test states how many fixtures or requirements there are; each reads them
from the tree.

A failed check and a crashed script both exit 1, so a test that expects a
failure also reads the message the check prints and requires an empty stderr.

Run from the repository root:
    python3 scripts/test_conformance_profile.py -v
"""

from __future__ import annotations

import json
import pathlib
import shutil
import subprocess
import sys
import tempfile
import unittest

REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent
SCRIPT = pathlib.Path("scripts") / "conformance_profile.py"
PROFILE = "conformance.json"
FIXTURES = "fixtures"


def run(root: pathlib.Path, *args: str) -> subprocess.CompletedProcess:
    """Run the profile script of the tree at root."""
    return subprocess.run(
        [sys.executable, str(root / SCRIPT), *args],
        cwd=root,
        capture_output=True,
        text=True,
    )


def write_json(path: pathlib.Path, value: dict) -> None:
    """Write value in the format the profile script writes."""
    text = json.dumps(value, indent=2, ensure_ascii=False) + "\n"
    path.write_bytes(text.encode("utf-8"))


class ShippedTree(unittest.TestCase):
    def test_check_passes(self):
        result = run(REPO_ROOT, "--check")
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("conformance.json is current", result.stdout)


class CopiedTree(unittest.TestCase):
    """A copy of the script, the fixtures and the profile, made for each test."""

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = pathlib.Path(tmp.name)
        (self.root / SCRIPT).parent.mkdir()
        shutil.copyfile(REPO_ROOT / SCRIPT, self.root / SCRIPT)
        shutil.copytree(REPO_ROOT / FIXTURES, self.root / FIXTURES)
        self.profile = self.root / PROFILE
        shutil.copyfile(REPO_ROOT / PROFILE, self.profile)

    def read_profile(self) -> dict:
        return json.loads(self.profile.read_text(encoding="utf-8"))

    def first_fixture(self) -> pathlib.Path:
        return min((self.root / FIXTURES).glob("*.json"))

    def assert_check_passes(self):
        result = run(self.root, "--check")
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

    def assert_check_fails(self, message: str):
        result = run(self.root, "--check")
        self.assertNotEqual(result.returncode, 0, result.stdout)
        self.assertIn(message, result.stdout)
        self.assertEqual(result.stderr, "")


class CheckFailsOnDrift(CopiedTree):
    def test_unaltered_copy_passes(self):
        """The failures below come from the change each test makes."""
        self.assert_check_passes()

    def test_rewritten_profile_passes(self):
        """write_json alone does not make the profile stale."""
        write_json(self.profile, self.read_profile())
        self.assert_check_passes()

    def test_each_removed_entry_fails(self):
        shipped = self.read_profile()
        self.assertTrue(shipped["requirements"])
        for index, entry in enumerate(shipped["requirements"]):
            with self.subTest(removed=entry["fixture"]):
                rest = [e for i, e in enumerate(shipped["requirements"]) if i != index]
                write_json(self.profile, {**shipped, "requirements": rest})
                self.assert_check_fails("conformance.json is stale")

    def test_each_altered_outcome_fails(self):
        shipped = self.read_profile()
        self.assertTrue(shipped["requirements"])
        for index, entry in enumerate(shipped["requirements"]):
            with self.subTest(altered=entry["fixture"]):
                entries = list(shipped["requirements"])
                entries[index] = {**entry, "expected": entry["expected"] + "-altered"}
                write_json(self.profile, {**shipped, "requirements": entries})
                self.assert_check_fails("conformance.json is stale")

    def test_each_removed_field_fails(self):
        """Every field of an entry is compared, and every top-level one."""
        shipped = self.read_profile()
        first, *others = shipped["requirements"]
        for field in first:
            with self.subTest(entry_field=field):
                entry = {k: v for k, v in first.items() if k != field}
                write_json(self.profile, {**shipped, "requirements": [entry, *others]})
                self.assert_check_fails("conformance.json is stale")
        for field in shipped:
            with self.subTest(profile_field=field):
                write_json(self.profile, {k: v for k, v in shipped.items() if k != field})
                self.assert_check_fails("conformance.json is stale")

    def test_missing_profile_fails(self):
        self.profile.unlink()
        self.assert_check_fails("conformance.json missing")
        self.assertFalse(self.profile.exists(), "--check wrote the profile")

    def test_changed_fixture_fails_until_regenerated(self):
        path = self.first_fixture()
        fixture = json.loads(path.read_text(encoding="utf-8"))
        fixture["description"] += " Altered."
        write_json(path, fixture)
        self.assert_check_fails("conformance.json is stale")
        self.assertEqual(run(self.root).returncode, 0)
        self.assert_check_passes()

    def test_added_fixture_fails_until_regenerated(self):
        path = self.first_fixture()
        shutil.copyfile(path, path.with_name(f"{path.stem}-added.json"))
        self.assert_check_fails("conformance.json is stale")
        self.assertEqual(run(self.root).returncode, 0)
        self.assert_check_passes()

    def test_failed_check_leaves_the_profile_as_it_was(self):
        """--check reports drift; it does not repair it."""
        shipped = self.read_profile()
        write_json(self.profile, {**shipped, "requirements": shipped["requirements"][1:]})
        drifted = self.profile.read_bytes()
        self.assert_check_fails("conformance.json is stale")
        self.assertEqual(self.profile.read_bytes(), drifted)


class GenerationIsDeterministic(CopiedTree):
    def generate(self) -> bytes:
        """Generate the profile where none exists, and return its bytes."""
        self.profile.unlink()
        result = run(self.root)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        return self.profile.read_bytes()

    def test_two_generations_give_the_same_bytes(self):
        first = self.generate()
        second = self.generate()
        self.assertTrue(first)
        self.assertEqual(first, second)

    def test_generation_gives_the_shipped_bytes(self):
        self.assertEqual(self.generate(), (REPO_ROOT / PROFILE).read_bytes())


if __name__ == "__main__":
    unittest.main()

#!/usr/bin/env python3
"""Regression tests for the schema step schema_validation.py runs.

The first test runs the shipped script on the shipped tree, which only
reads. Every other test runs a copy of the script in a temporary directory,
beside copies of fixtures/ and the vendored schemas. The script finds both
from its own location and takes no path argument, so the copy reads only the
temporary directory, and the shipped tree is never changed. The temporary
directory is removed when its test ends.

No test states how many fixtures there are; each reads them from the tree.
A test that breaks a payload picks its fixture by the payload member it
carries, not by its file name.

A failed validation and a crashed script both exit 1, so a test that expects
a failure also reads the lines the script prints and requires an empty
stderr. The tests read the script's own lines (PASS, FAIL, the JSON path of
an error, the summary) and not the wording of the validation library.

Run from the repository root:
    python3 scripts/test_schema_validation.py -v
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
SCRIPT = pathlib.Path("scripts") / "schema_validation.py"
FIXTURES = "fixtures"
VENDOR = pathlib.Path("schemas") / "vendor" / "agent-trust-protocol"
# The payload members the script reads, each with the schema it is held to.
PAYLOAD_MEMBERS = (
    "trustProof",
    "signedTreeHead",
    "discoveryResponse",
    "inclusionProof",
    "consistencyProof",
    "revocationList",
)


def run(root: pathlib.Path) -> subprocess.CompletedProcess:
    """Run the schema validation script of the tree at root."""
    return subprocess.run(
        [sys.executable, str(root / SCRIPT)],
        cwd=root,
        capture_output=True,
        text=True,
    )


def fixture_names(root: pathlib.Path) -> list[str]:
    return sorted(path.name for path in (root / FIXTURES).glob("*.json"))


def summary(passed: int, failed: int) -> str:
    """The script's closing line."""
    return f"summary: {passed} pass, {failed} fail ({passed + failed} fixtures)"


def inputs(root: pathlib.Path) -> dict[str, bytes]:
    """The bytes of every file the script reads in the tree at root."""
    files = [root / SCRIPT]
    files += (root / FIXTURES).glob("*.json")
    files += (root / VENDOR).glob("*.schema.json")
    return {str(path.relative_to(root)): path.read_bytes() for path in files}


class ShippedTree(unittest.TestCase):
    def test_script_passes(self):
        result = run(REPO_ROOT)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        names = fixture_names(REPO_ROOT)
        self.assertTrue(names)
        for name in names:
            with self.subTest(fixture=name):
                self.assertIn(f"PASS  {name} (", result.stdout)
        self.assertNotIn("FAIL", result.stdout)
        self.assertEqual(result.stdout.splitlines()[-1], summary(len(names), 0))

    def test_every_payload_member_is_carried_by_a_fixture(self):
        # Each schema the script loads is put to use: a payload member no
        # fixture carries would leave its schema unread by the step.
        carried = set()
        for name in fixture_names(REPO_ROOT):
            doc = json.loads((REPO_ROOT / FIXTURES / name).read_text(encoding="utf-8"))
            carried.update(member for member in PAYLOAD_MEMBERS if member in doc)
        self.assertEqual(carried, set(PAYLOAD_MEMBERS))


class CopiedTree(unittest.TestCase):
    """A copy of the script, the fixtures and the vendored schemas, made for
    each test."""

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = pathlib.Path(tmp.name)
        (self.root / SCRIPT).parent.mkdir()
        shutil.copyfile(REPO_ROOT / SCRIPT, self.root / SCRIPT)
        shutil.copytree(REPO_ROOT / FIXTURES, self.root / FIXTURES)
        shutil.copytree(REPO_ROOT / VENDOR, self.root / VENDOR)
        self.names = fixture_names(self.root)

    def fixture_with(self, member: str) -> pathlib.Path:
        """The first copied fixture that carries the payload member."""
        for name in self.names:
            path = self.root / FIXTURES / name
            if member in json.loads(path.read_text(encoding="utf-8")):
                return path
        self.fail(f"no fixture carries {member}")

    def change(self, path: pathlib.Path, edit) -> None:
        """Rewrite the copied fixture at path with edit applied to it."""
        doc = json.loads(path.read_text(encoding="utf-8"))
        edit(doc)
        path.write_text(json.dumps(doc, indent=2) + "\n", encoding="utf-8")

    def assert_only_fails(self, path: pathlib.Path, *lines: str) -> str:
        """The script exits 1 without crashing, reports the fixture at path
        with each of lines, passes every other fixture, and counts one
        failure. Returns its stdout."""
        result = run(self.root)
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        self.assertEqual(result.stderr, "")
        for line in lines:
            self.assertIn(line, result.stdout.splitlines(), result.stdout)
        for name in self.names:
            if name != path.name:
                self.assertIn(f"PASS  {name} (", result.stdout)
        self.assertNotIn(f"PASS  {path.name} (", result.stdout)
        self.assertEqual(
            result.stdout.splitlines()[-1], summary(len(self.names) - 1, 1)
        )
        return result.stdout

    def test_unchanged_copy_passes(self):
        # The copy passes as it is made, so each failure below comes from
        # the one thing its test changes.
        result = run(self.root)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual(result.stdout.splitlines()[-1], summary(len(self.names), 0))

    def test_payload_member_of_the_wrong_type_fails(self):
        path = self.fixture_with("trustProof")

        def edit(doc):
            self.assertIsInstance(doc["trustProof"]["trustLevel"], int)
            doc["trustProof"]["trustLevel"] = str(doc["trustProof"]["trustLevel"])

        self.change(path, edit)
        out = self.assert_only_fails(path, f"FAIL  {path.name} (trustProof):")
        self.assertIn("      $.trustLevel: ", out)

    def test_payload_of_the_wrong_type_fails(self):
        for member in PAYLOAD_MEMBERS:
            with self.subTest(member=member):
                path = self.fixture_with(member)
                shipped = path.read_bytes()
                self.change(path, lambda doc: doc.__setitem__(member, "not an object"))
                out = self.assert_only_fails(path, f"FAIL  {path.name} ({member}):")
                self.assertIn("      $: ", out)
                path.write_bytes(shipped)

    def test_missing_required_member_fails(self):
        path = self.fixture_with("signedTreeHead")
        self.change(path, lambda doc: doc["signedTreeHead"].pop("rootHash"))
        out = self.assert_only_fails(path, f"FAIL  {path.name} (signedTreeHead):")
        self.assertIn("rootHash", out)

    def test_unknown_member_fails(self):
        path = self.fixture_with("revocationList")
        self.change(
            path, lambda doc: doc["revocationList"].__setitem__("notInTheSchema", True)
        )
        out = self.assert_only_fails(path, f"FAIL  {path.name} (revocationList):")
        self.assertIn("notInTheSchema", out)

    def test_embedded_tree_head_is_held_to_its_schema(self):
        # The inclusion proof schema refers to the signed tree head schema
        # by its $id, which the script resolves from the vendored copies.
        path = self.fixture_with("inclusionProof")

        def edit(doc):
            head = doc["inclusionProof"]["signedTreeHead"]
            self.assertIsInstance(head["treeSize"], int)
            head["treeSize"] = str(head["treeSize"])

        self.change(path, edit)
        out = self.assert_only_fails(path, f"FAIL  {path.name} (inclusionProof):")
        self.assertIn("      $.signedTreeHead.treeSize: ", out)

    def test_fixture_without_a_payload_member_fails(self):
        path = self.fixture_with("trustProof")
        self.change(path, lambda doc: doc.pop("trustProof"))
        self.assert_only_fails(
            path, f"FAIL  {path.name}: expected exactly one payload member, found []"
        )

    def test_fixture_with_two_payload_members_fails(self):
        path = self.fixture_with("trustProof")
        head = json.loads(self.fixture_with("signedTreeHead").read_text(encoding="utf-8"))
        self.change(
            path, lambda doc: doc.__setitem__("signedTreeHead", head["signedTreeHead"])
        )
        self.assert_only_fails(
            path,
            f"FAIL  {path.name}: expected exactly one payload member, "
            "found ['trustProof', 'signedTreeHead']",
        )

    def test_tree_without_fixtures_fails(self):
        for name in self.names:
            (self.root / FIXTURES / name).unlink()
        result = run(self.root)
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        self.assertEqual(result.stderr, "")
        self.assertEqual(result.stdout, "error: no fixtures found\n")

    def test_shipped_tree_is_left_as_it_was(self):
        before = inputs(REPO_ROOT)
        self.assertEqual(inputs(self.root), before)
        path = self.fixture_with("trustProof")
        self.change(path, lambda doc: doc["trustProof"].__setitem__("trustLevel", "3"))
        self.assert_only_fails(path, f"FAIL  {path.name} (trustProof):")
        self.assertEqual(inputs(REPO_ROOT), before)
        self.assertNotEqual(inputs(self.root), before)


if __name__ == "__main__":
    unittest.main()

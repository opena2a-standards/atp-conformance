#!/usr/bin/env python3
"""Regression tests for the fixture names docs/fixtures.md gives.

docs/fixtures.md names a fixture by its path from the repository root,
`fixtures/<file>.json`, and links to one by its path from docs/,
`../fixtures/<file>.json`. The tests here hold the whole document to
fixtures/ in both directions:

- every fixtures/*.json is named in the document at least once;
- every fixture the document names is a file in fixtures/.

check_readme_counts.py already holds one part of the document to fixtures/
in both directions: the rows of its Fixtures table. It does not read the
names outside that table, in the "What this suite verifies" table, the
prose and the links, and no unit test shows it failing on a fixture name.
What a row says beside the name is left to that script.

The tests of a broken tree alter a copy of the document and of fixtures/,
made in a temporary directory. The repository's own files are only read.

Run from the repository root:
    python3 scripts/test_docs_fixture_names.py -v
"""

from __future__ import annotations

import pathlib
import re
import shutil
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parent.parent
DOCUMENT = pathlib.Path("docs") / "fixtures.md"
FIXTURES = "fixtures"

# A fixture's name in the document: `fixtures/<file>.json`, or the same after
# `../` in a link. A path that only ends that way, such as
# `other/fixtures/<file>.json`, is another file's.
NAME = re.compile(r"(?<![\w./-])(?:\.\./)?(fixtures/[\w./-]+\.json)(?![\w-])")


def names(root: pathlib.Path) -> list[tuple[int, str]]:
    """The (line number, `fixtures/<file>.json`) pairs of the document under
    `root`, one for each time it names a fixture."""
    text = (root / DOCUMENT).read_text(encoding="utf-8")
    return [
        (number, name)
        for number, line in enumerate(text.splitlines(), start=1)
        for name in NAME.findall(line)
    ]


def shipped(root: pathlib.Path) -> set[str]:
    """`fixtures/<file>.json` for each fixture under `root`."""
    return {f"{FIXTURES}/{path.name}" for path in (root / FIXTURES).glob("*.json")}


def unnamed(root: pathlib.Path) -> list[str]:
    """Each fixture under `root` that the document does not name."""
    return sorted(shipped(root) - {name for _, name in names(root)})


def without_file(root: pathlib.Path) -> list[str]:
    """One message for each name in the document that is no file in
    fixtures/."""
    present = shipped(root)
    return [
        f"{DOCUMENT.as_posix()}:{number}: {name}"
        for number, name in names(root)
        if name not in present
    ]


class ShippedTreeTest(unittest.TestCase):
    def test_every_fixture_is_named(self):
        self.assertTrue(shipped(ROOT), f"no fixture in {FIXTURES}/")
        self.assertEqual(unnamed(ROOT), [])

    def test_every_name_has_a_file(self):
        self.assertTrue(names(ROOT), f"{DOCUMENT} names no fixture")
        self.assertEqual(without_file(ROOT), [])


class BrokenCopyTest(unittest.TestCase):
    """A copy of the document and of fixtures/, made for each test."""

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = pathlib.Path(tmp.name)
        self.document = self.root / DOCUMENT
        self.document.parent.mkdir()
        shutil.copyfile(ROOT / DOCUMENT, self.document)
        shutil.copytree(ROOT / FIXTURES, self.root / FIXTURES)
        self.text = self.document.read_text(encoding="utf-8")
        # The failures below come from the change each test makes.
        self.assertEqual(unnamed(self.root), [])
        self.assertEqual(without_file(self.root), [])

    def test_removed_name_is_reported(self):
        """One fixture's name at a time is taken out wherever it stands.
        That fixture, and no other, is reported."""
        for name in sorted(shipped(self.root)):
            with self.subTest(removed=name):
                self.assertIn(name, self.text)
                self.document.write_text(self.text.replace(name, ""), encoding="utf-8")
                self.assertEqual(unnamed(self.root), [name])
                self.assertEqual(without_file(self.root), [])

    def test_name_without_a_file_is_reported(self):
        """In a table cell, in prose and in a link, with its line."""
        name = f"{FIXTURES}/no-such-fixture.json"
        self.assertNotIn(name, shipped(self.root))
        number = len(self.text.splitlines()) + 1
        for line in (
            f"| Some item | `{name}` |",
            f"See {name}.",
            f"See [the fixture](../{name}).",
            f"See [the fixture](../{name}#expected).",
        ):
            with self.subTest(line=line):
                self.document.write_text(f"{self.text}{line}\n", encoding="utf-8")
                self.assertEqual(
                    without_file(self.root), [f"{DOCUMENT.as_posix()}:{number}: {name}"]
                )
                self.assertEqual(unnamed(self.root), [])

    def test_added_fixture_is_reported(self):
        (self.root / FIXTURES / "added.json").write_text("{}\n", encoding="utf-8")
        self.assertEqual(unnamed(self.root), [f"{FIXTURES}/added.json"])

    def test_removed_fixture_is_reported_at_each_line_that_names_it(self):
        for name in sorted(shipped(self.root)):
            with self.subTest(removed=name):
                path = self.root / name
                original = path.read_bytes()
                path.unlink()
                found = without_file(self.root)
                path.write_bytes(original)
                lines = [number for number, named in names(self.root) if named == name]
                self.assertTrue(lines)
                self.assertEqual(
                    found, [f"{DOCUMENT.as_posix()}:{number}: {name}" for number in lines]
                )

    def test_path_in_another_directory_is_not_a_name(self):
        self.document.write_text(
            f"{self.text}See `other/{FIXTURES}/no-such-fixture.json`.\n", encoding="utf-8"
        )
        self.assertEqual(without_file(self.root), [])


if __name__ == "__main__":
    unittest.main()

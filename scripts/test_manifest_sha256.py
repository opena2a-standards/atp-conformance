#!/usr/bin/env python3
"""Regression tests for MANIFEST.sha256, the byte pin of the fixtures.

The fixture generator writes one manifest line for each fixture it writes:
the SHA-256 of the file as 64 lowercase hex digits, two spaces, and the
file's path from the repository root. The tests here hold the shipped tree
to that:

- the manifest lists at least one file, and every line has that form;
- every listed file exists and hashes to the digest recorded for it;
- every fixtures/*.json is listed.

The tests of a broken tree alter a copy of the manifest and the files it
lists, made in a temporary directory. The repository's own files are only
read.

Run from the repository root:
    python3 scripts/test_manifest_sha256.py -v
"""

from __future__ import annotations

import hashlib
import pathlib
import re
import shutil
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parent.parent
MANIFEST = "MANIFEST.sha256"
LINE = re.compile(r"([0-9a-f]{64})  (\S+)")


def read_manifest(root: pathlib.Path) -> list[tuple[str, str]]:
    """The (digest, path) pairs of the manifest under `root`, in its order."""
    entries = []
    text = (root / MANIFEST).read_text(encoding="utf-8")
    for number, line in enumerate(text.splitlines(), start=1):
        match = LINE.fullmatch(line)
        if match is None:
            raise ValueError(f"{MANIFEST} line {number} is malformed: {line!r}")
        entries.append((match[1], match[2]))
    return entries


def mismatches(root: pathlib.Path) -> list[str]:
    """One message for each listed file under `root` that is missing or does
    not hash to its recorded digest."""
    problems = []
    for recorded, name in read_manifest(root):
        path = root / name
        if not path.is_file():
            problems.append(f"{name}: missing")
            continue
        actual = hashlib.sha256(path.read_bytes()).hexdigest()
        if actual != recorded:
            problems.append(f"{name}: recorded {recorded}, actual {actual}")
    return problems


def unlisted(root: pathlib.Path) -> list[str]:
    """Each fixtures/*.json under `root` that the manifest does not list."""
    listed = {name for _, name in read_manifest(root)}
    present = {f"fixtures/{path.name}" for path in (root / "fixtures").glob("*.json")}
    return sorted(present - listed)


class ManifestTest(unittest.TestCase):
    def copy_tree(self) -> pathlib.Path:
        """A temporary copy of the manifest and the files it lists."""
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = pathlib.Path(tmp.name)
        shutil.copyfile(ROOT / MANIFEST, root / MANIFEST)
        for _, name in read_manifest(ROOT):
            (root / name).parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(ROOT / name, root / name)
        return root

    # The shipped tree.

    def test_shipped_files_hash_to_their_recorded_digests(self):
        self.assertTrue(read_manifest(ROOT), f"{MANIFEST} lists no file")
        self.assertEqual(mismatches(ROOT), [])

    def test_every_shipped_fixture_is_listed(self):
        self.assertEqual(unlisted(ROOT), [])

    # A broken copy.

    def test_changed_byte_is_reported_for_the_file_it_is_in(self):
        """One byte of one listed file at a time is changed. That file, and
        no other, is reported."""
        root = self.copy_tree()
        self.assertEqual(mismatches(root), [], "the unaltered copy must pass")
        for _, name in read_manifest(root):
            with self.subTest(file=name):
                path = root / name
                original = path.read_bytes()
                changed = bytearray(original)
                changed[len(changed) // 2] ^= 0x01
                path.write_bytes(changed)
                problems = mismatches(root)
                path.write_bytes(original)
                self.assertEqual(len(problems), 1, problems)
                self.assertTrue(problems[0].startswith(f"{name}: recorded "), problems)

    def test_missing_file_is_reported(self):
        root = self.copy_tree()
        _, name = read_manifest(root)[0]
        (root / name).unlink()
        self.assertEqual(mismatches(root), [f"{name}: missing"])

    def test_unlisted_fixture_is_reported(self):
        root = self.copy_tree()
        (root / "fixtures" / "extra.json").write_text("{}\n", encoding="utf-8")
        self.assertEqual(unlisted(root), ["fixtures/extra.json"])


if __name__ == "__main__":
    unittest.main()

#!/usr/bin/env python3
"""Regression tests for the byte pin of the fixture generator.

The generator, generate-fixtures/main.go, writes every file of fixtures/ and
MANIFEST.sha256 from the keypair vectors. The workflow's byte-pin step runs
it and requires that the committed files do not change. The tests here do the
same: they run the generator as that step does, with `go run .` in its own
directory, and compare the bytes of fixtures/ and MANIFEST.sha256 after the
run with the bytes before it.

The generator writes to the tree it is run in, so every run is made in a
temporary copy of what it needs: its own directory, vectors/, fixtures/,
MANIFEST.sha256, and the LICENSE file by which it recognises the repository
root. The repository's own files are only read. The generator is built
through the Go module and build caches, like the Go verifier.

Run from the repository root:
    python3 scripts/test_generate_fixtures.py -v
"""

from __future__ import annotations

import pathlib
import shutil
import subprocess
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parent.parent
GENERATOR = pathlib.Path("scripts") / "generate-fixtures"
FIXTURES = pathlib.Path("fixtures")
MANIFEST = "MANIFEST.sha256"


def pinned(root: pathlib.Path) -> dict[str, bytes]:
    """The bytes of every file the byte pin covers under `root`, by path."""
    files = [path for path in (root / FIXTURES).rglob("*") if path.is_file()]
    files.append(root / MANIFEST)
    return {path.relative_to(root).as_posix(): path.read_bytes() for path in files}


def differences(before: dict[str, bytes], after: dict[str, bytes]) -> list[str]:
    """The path of each file that was added, removed or changed."""
    return sorted(
        name for name in before.keys() | after.keys() if before.get(name) != after.get(name)
    )


def change_byte(path: pathlib.Path) -> None:
    data = bytearray(path.read_bytes())
    data[len(data) // 2] ^= 0x01
    path.write_bytes(data)


class GeneratorBytePinTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = pathlib.Path(tmp.name)
        for folder in (GENERATOR, FIXTURES, pathlib.Path("vectors")):
            shutil.copytree(ROOT / folder, self.root / folder)
        for name in (MANIFEST, "LICENSE"):
            shutil.copyfile(ROOT / name, self.root / name)

    def rerun_differences(self) -> list[str]:
        """Run the generator in the copy, and return the files whose bytes
        are not what they were before the run."""
        before = pinned(self.root)
        result = subprocess.run(
            ["go", "run", "."],
            cwd=self.root / GENERATOR,
            capture_output=True,
            encoding="utf-8",
        )
        # A generator that did not run changes nothing, which must not read
        # as a match.
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        return differences(before, pinned(self.root))

    def test_rerun_reproduces_the_shipped_files(self):
        shipped = pinned(ROOT)
        self.assertGreater(len(shipped), 1, "no fixture to compare")
        self.assertEqual(self.rerun_differences(), [])
        self.assertEqual(differences(shipped, pinned(self.root)), [])
        self.assertEqual(differences(shipped, pinned(ROOT)), [], "the shipped tree changed")

    def test_changed_byte_in_one_fixture_is_reported(self):
        name = min(name for name in pinned(self.root) if name != MANIFEST)
        change_byte(self.root / name)
        self.assertEqual(self.rerun_differences(), [name])

    def test_changed_byte_is_reported_in_every_file(self):
        """The generator writes every file the pin covers. One it does not
        write would keep its changed byte and be missing from the list."""
        names = sorted(pinned(self.root))
        for name in names:
            change_byte(self.root / name)
        self.assertEqual(self.rerun_differences(), names)


if __name__ == "__main__":
    unittest.main()

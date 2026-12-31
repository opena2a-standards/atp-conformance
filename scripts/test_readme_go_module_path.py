#!/usr/bin/env python3
"""Regression tests for the module path in the documented `go run` commands
that need no clone.

The first command README.md gives is `go run <path>@latest`. It works only
while <path> is the module path verifiers/go/go.mod declares: the verifier's
main package is at the root of that module. The tests here hold the
documents to go.mod:

- each `go run <path>@<version>` command in README.md, or in a Markdown file
  under docs/, names the declared module path, in a fenced code block or in
  running text;
- README.md gives at least one such command.

The version is not compared. A command that runs a directory, such as
`go run .`, names no module path and is not read.

TestModulePathIsTheReadmeEntryPoint in verifiers/go/verify_test.go holds
go.mod and the README's first command to one constant. The tests here need no
Go toolchain, and read every such command of the README and of docs/.

The tests of a drifted path run the same comparison on a copy of the files
in a temporary directory, with one path changed. The repository's own files
are only read.

Run from any directory:
    python3 scripts/test_readme_go_module_path.py -v
"""

from __future__ import annotations

import pathlib
import re
import tempfile
import unittest

from test_doc_commands import documents

ROOT = pathlib.Path(__file__).resolve().parent.parent
README = "README.md"
DOCS = "docs"
GO_MOD = "verifiers/go/go.mod"

MODULE_LINE = re.compile(r'^module[ \t]+"?([^\s"]+)"?[ \t]*(?://.*)?$', re.MULTILINE)

# `go run <path>@<version>`, with or without flags before the path. The words
# may be on two lines, as in a paragraph that wraps inside a code span.
GO_RUN = re.compile(r"(?<![\w-])go\s+run\s+(?:-\S+\s+)*([^\s@`]+)@[^\s`]+")


def declared_module_path(text: str) -> str | None:
    """The module path the go.mod `text` declares, or None."""
    match = MODULE_LINE.search(text)
    return None if match is None else match[1]


def problems(root: pathlib.Path) -> list[str]:
    """One message for each `go run <path>@<version>` command in the
    documents of the tree at `root` whose path is not the declared module
    path, and one if the README gives no such command."""
    declared = declared_module_path((root / GO_MOD).read_text(encoding="utf-8"))
    if declared is None:
        return [f"{GO_MOD} has no module line"]
    found = []
    for path in documents(root):
        name = path.relative_to(root).as_posix()
        text = path.read_text(encoding="utf-8")
        commands = list(GO_RUN.finditer(text))
        if name == README and not commands:
            found.append(f"{README} gives no go run <path>@<version> command")
        for match in commands:
            if match[1] != declared:
                number = text.count("\n", 0, match.start(1)) + 1
                found.append(
                    f"{name}:{number}: go run names {match[1]}, "
                    f"{GO_MOD} declares {declared}"
                )
    return found


class ShippedTreeTest(unittest.TestCase):
    def test_readme_gives_a_command_that_names_a_module_path(self):
        text = (ROOT / README).read_text(encoding="utf-8")
        self.assertTrue(GO_RUN.findall(text))

    def test_each_documented_path_is_the_declared_module_path(self):
        self.assertEqual(problems(ROOT), [])


class ReadingTest(unittest.TestCase):
    def test_module_line_is_read(self):
        for text, expected in (
            ("module example.org/m\n\ngo 1.22.0\n", "example.org/m"),
            ("// note\nmodule example.org/m // why\n", "example.org/m"),
            ('module "example.org/m"\n', "example.org/m"),
            ("// module example.org/m\n\ngo 1.22.0\n", None),
        ):
            with self.subTest(text=text):
                self.assertEqual(declared_module_path(text), expected)

    def test_commands_that_name_a_module_path_are_read(self):
        for text in (
            "```bash\ngo run example.org/m@latest\n```\n",
            "$ go run example.org/m@v1.2.3 fixtures\n",
            "so `go run example.org/m@latest` verifies the suite\n",
            "so `go run\nexample.org/m@latest` verifies the suite\n",
            "GOFLAGS=-mod=mod go run -v example.org/m@latest\n",
        ):
            with self.subTest(text=text):
                self.assertEqual(GO_RUN.findall(text), ["example.org/m"])

    def test_other_commands_are_not_read(self):
        for text in (
            "go run .\n",
            "go run . ../../fixtures\n",
            "go install example.org/m@latest\n",
            "cargo run example.org/m@latest\n",
        ):
            with self.subTest(text=text):
                self.assertEqual(GO_RUN.findall(text), [])


class DriftedCopyTest(unittest.TestCase):
    """The documents and go.mod in a temporary directory, with one path
    changed."""

    def setUp(self):
        self.declared = declared_module_path(
            (ROOT / GO_MOD).read_text(encoding="utf-8")
        )
        self.assertIsNotNone(self.declared)

    def copy_tree(self) -> pathlib.Path:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = pathlib.Path(tmp.name)
        for path in (*documents(ROOT), ROOT / GO_MOD):
            target = root / path.relative_to(ROOT)
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(path.read_bytes())
        return root

    def drifted_paths(self) -> list[str]:
        """The declared path with each one of its segments changed in turn,
        with its last segment removed, and with one segment added."""
        segments = self.declared.split("/")
        changed = [
            "/".join([*segments[:i], segments[i] + "x", *segments[i + 1 :]])
            for i in range(len(segments))
        ]
        return [*changed, "/".join(segments[:-1]), self.declared + "/v2"]

    def assert_one_mismatch(self, root: pathlib.Path, name: str, stated: str) -> None:
        found = problems(root)
        self.assertEqual(len(found), 1, found)
        self.assertTrue(found[0].startswith(f"{name}:"), found[0])
        self.assertIn(f"names {stated}, {GO_MOD} declares {self.declared}", found[0])

    def test_unaltered_copy_passes(self):
        self.assertEqual(problems(self.copy_tree()), [])

    def test_each_command_with_one_segment_changed_is_reported(self):
        root = self.copy_tree()
        for path in documents(root):
            name = path.relative_to(root).as_posix()
            original = path.read_text(encoding="utf-8")
            for match in GO_RUN.finditer(original):
                for drifted in self.drifted_paths():
                    with self.subTest(file=name, offset=match.start(), path=drifted):
                        start, end = match.span(1)
                        path.write_text(
                            original[:start] + drifted + original[end:],
                            encoding="utf-8",
                        )
                        self.assert_one_mismatch(root, name, drifted)
            path.write_text(original, encoding="utf-8")

    def test_drifted_command_in_a_new_file_under_docs_is_reported(self):
        root = self.copy_tree()
        path = root / DOCS / "deeper" / "new.md"
        path.parent.mkdir(parents=True)
        drifted = self.declared + "x"
        path.write_text(f"Run `go run {drifted}@latest`.\n", encoding="utf-8")
        self.assert_one_mismatch(root, f"{DOCS}/deeper/new.md", drifted)

    def test_moved_module_is_reported(self):
        """A new path in go.mod that leaves the documents as they were."""
        root = self.copy_tree()
        moved = self.declared + "/v2"
        (root / GO_MOD).write_text(f"module {moved}\n\ngo 1.22.0\n", encoding="utf-8")
        found = problems(root)
        self.assertTrue(any(m.startswith(f"{README}:") for m in found), found)
        for message in found:
            self.assertIn(
                f"names {self.declared}, {GO_MOD} declares {moved}", message
            )

    def test_readme_without_a_command_is_reported(self):
        """The comparison does not pass for want of a path to compare."""
        root = self.copy_tree()
        text = (root / README).read_text(encoding="utf-8")
        (root / README).write_text(GO_RUN.sub("go run .", text), encoding="utf-8")
        self.assertEqual(
            problems(root), [f"{README} gives no go run <path>@<version> command"]
        )

    def test_go_mod_without_a_module_line_is_reported(self):
        root = self.copy_tree()
        (root / GO_MOD).write_text("go 1.22.0\n", encoding="utf-8")
        self.assertEqual(problems(root), [f"{GO_MOD} has no module line"])


if __name__ == "__main__":
    unittest.main()

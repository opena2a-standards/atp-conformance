#!/usr/bin/env python3
"""Regression tests for the relative links of README.md and docs/.

README.md sends a reader to a rule or a scope note by a relative link with
a heading anchor. A renamed heading or a moved file leaves such a link
dead. The tests here hold every inline link of README.md and of the
Markdown files under docs/ to the tree:

- the path of the link, read from the folder of the file that holds it, is
  a file or a folder of the repository, in the same letter case;
- the `#fragment` of a link to a Markdown file, or of a link into the same
  file, is the anchor of one of that file's headings.

A link with a scheme (`https:`, `mailto:`) or a host (`//host/`) is not
judged, and nothing is fetched. Text in a fenced code block is read neither
for links nor for headings, and text in a code span is not read for links.
Headings are the `#` form, the only one these documents use.

The tests of a broken tree run the same checking function on a small tree
built here, and on a copy of the shipped documents whose headings are
renamed, in a temporary directory. The repository's own files are only
read.

Run from any directory:
    python3 scripts/test_doc_links.py -v
"""

from __future__ import annotations

import os
import pathlib
import re
import shutil
import tempfile
import unittest
from urllib.parse import unquote

from test_doc_commands import documents, fenced_lines

ROOT = pathlib.Path(__file__).resolve().parent.parent

HEADING = re.compile(r" {0,3}#{1,6}[ \t]+(.*?)(?:[ \t]+#+)?[ \t]*")

# A code span: a run of backticks up to the next run of the same length, in
# one paragraph.
CODE_SPAN = re.compile(r"(?<![`\\])(`+)(?!`)((?:(?!\n[ \t]*\n).)+?)(?<!`)\1(?!`)", re.S)

# The end of an inline link, from the bracket that closes its text: the
# target, bare or in angle brackets, and an optional title.
LINK = re.compile(
    r"\]\(\s*"
    r"(?:<([^<>\n]*)>|((?:[^\s()<]|\([^\s()]*\))(?:[^\s()]|\([^\s()]*\))*))"
    r"(?:\s+(?:\"[^\"]*\"|'[^']*'|\([^()]*\)))?"
    r"\s*\)"
)

# A target that is not a path in the repository: it starts with a scheme or
# with a host.
ABSOLUTE = re.compile(r"[A-Za-z][A-Za-z0-9+.-]*:|//")


def unfenced(text: str) -> str:
    """`text` with each line inside a fenced code block emptied, so that
    the other lines keep their numbers."""
    inside = {number for number, _ in fenced_lines(text)}
    return "\n".join(
        "" if number in inside else line
        for number, line in enumerate(text.splitlines(), start=1)
    )


def links(text: str) -> list[tuple[int, str]]:
    """The (line number, target) pairs of the inline links of the Markdown
    `text` that are not absolute. The line is the one the link's text ends
    on."""
    prose = CODE_SPAN.sub(lambda span: re.sub(r"[^\n]", "x", span[0]), unfenced(text))
    found = []
    for match in LINK.finditer(prose):
        target = match[1] if match[1] is not None else match[2]
        if not ABSOLUTE.match(target):
            found.append((prose.count("\n", 0, match.start()) + 1, target))
    return found


def headings(text: str) -> list[tuple[int, str]]:
    """The (line number, text) pairs of the headings of the Markdown
    `text`. A link in a heading counts as its text."""
    found = []
    for number, line in enumerate(unfenced(text).split("\n"), start=1):
        match = HEADING.fullmatch(line)
        if match is not None:
            found.append((number, re.sub(r"\[([^]]*)\]\([^)]*\)", r"\1", match[1])))
    return found


def anchors(text: str) -> list[str]:
    """The anchor of each heading of the Markdown `text`, in order: the
    heading lower-cased, with only its letters, digits, spaces, hyphens and
    underscores kept and each space turned into a hyphen. An anchor the
    file already has gets the first free suffix of -1, -2 and so on."""
    found: list[str] = []
    for _, heading in headings(text):
        kept = "".join(c for c in heading.lower() if c.isalnum() or c in " -_")
        base = anchor = kept.replace(" ", "-")
        count = 0
        while anchor in found:
            count += 1
            anchor = f"{base}-{count}"
        found.append(anchor)
    return found


def resolve(root: pathlib.Path, document: pathlib.Path, path: str) -> pathlib.Path | None:
    """The file or folder under `root` that `path` names in a link of
    `document`, or None if there is none. Names are compared as the folder
    lists them, so a wrong letter case fails on every file system."""
    if not path:
        return document
    relative = os.path.relpath(os.path.join(document.parent, path), root)
    current = root
    for part in pathlib.PurePath(relative).parts:
        if not current.is_dir() or part not in os.listdir(current):
            return None
        current = current / part
    return current


def problems(root: pathlib.Path) -> list[str]:
    """One message for each relative link of the documents of the tree at
    `root` that names no file, or no heading of the file it names."""
    found = []
    for document in documents(root):
        name = document.relative_to(root).as_posix()
        for number, target in links(document.read_text(encoding="utf-8")):
            path, _, fragment = target.partition("#")
            file = resolve(root, document, unquote(path.partition("?")[0]))
            if file is None:
                found.append(f"{name}:{number}: {target}: no such file")
            elif fragment and file.is_file() and file.suffix == ".md":
                if unquote(fragment) not in anchors(file.read_text(encoding="utf-8")):
                    found.append(f"{name}:{number}: {target}: no such heading")
    return found


class ShippedDocumentsTest(unittest.TestCase):
    def test_every_relative_link_resolves(self) -> None:
        self.assertEqual(problems(ROOT), [])

    def test_renamed_heading_fails_at_each_link_to_it(self) -> None:
        # Every heading the README links to in docs/ is renamed in turn, in
        # a copy of the repository without its hidden files at the top,
        # .github aside, which the README links to.
        readme = (ROOT / "README.md").read_text(encoding="utf-8")
        linked: dict[str, list[int]] = {}
        for number, target in links(readme):
            if target.startswith("docs/") and "#" in target:
                linked.setdefault(target, []).append(number)
        self.assertTrue(linked, "README.md links to no heading in docs/")

        def hidden(folder: str, names: list[str]) -> list[str]:
            if pathlib.Path(folder) != ROOT:
                return []
            return [name for name in names if name.startswith(".") and name != ".github"]

        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp) / "copy"
            shutil.copytree(ROOT, root, ignore=hidden)
            self.assertEqual(problems(root), [])
            for target, numbers in linked.items():
                with self.subTest(target=target):
                    path, _, fragment = target.partition("#")
                    document = root / path
                    text = document.read_text(encoding="utf-8")
                    line = headings(text)[anchors(text).index(fragment)][0]
                    lines = text.splitlines(keepends=True)
                    lines[line - 1] = "## A heading no link names\n"
                    document.write_text("".join(lines), encoding="utf-8")
                    found = problems(root)
                    document.write_text(text, encoding="utf-8")
                    for number in numbers:
                        self.assertIn(f"README.md:{number}: {target}: no such heading", found)


class BuiltTreeTest(unittest.TestCase):
    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = pathlib.Path(tmp.name) / "tree"
        (self.root / "docs").mkdir(parents=True)

    def problems(self, readme: str, guide: str = "# Guide\n\n## First rule\n") -> list[str]:
        """problems() of a tree of README.md and docs/guide.md."""
        (self.root / "README.md").write_text(readme, encoding="utf-8")
        (self.root / "docs" / "guide.md").write_text(guide, encoding="utf-8")
        return problems(self.root)

    def test_missing_file_and_missing_anchor_are_both_reported(self) -> None:
        readme = (
            "# Title\n\n"
            "[good](docs/guide.md#first-rule)\n"
            "[no file](docs/gone.md#first-rule)\n"
            "[no heading](docs/guide.md#second-rule)\n"
            "[no heading here](#first-rule)\n"
        )
        self.assertEqual(
            self.problems(readme),
            [
                "README.md:4: docs/gone.md#first-rule: no such file",
                "README.md:5: docs/guide.md#second-rule: no such heading",
                "README.md:6: #first-rule: no such heading",
            ],
        )

    def test_path_is_read_from_the_folder_of_the_linking_file(self) -> None:
        guide = "# Guide\n\n[up](../README.md#title)\n[not up](README.md)\n"
        self.assertEqual(
            self.problems("# Title\n", guide),
            ["docs/guide.md:4: README.md: no such file"],
        )

    def test_path_outside_the_tree_or_in_another_case_is_reported(self) -> None:
        (self.root.parent / "outside.md").write_text("# Outside\n", encoding="utf-8")
        for target in ("../outside.md", str(self.root.parent / "outside.md"), "docs/Guide.md"):
            with self.subTest(target=target):
                self.assertEqual(
                    self.problems(f"[link]({target})\n"),
                    [f"README.md:1: {target}: no such file"],
                )

    def test_forms_of_a_link_are_read(self) -> None:
        cases = {
            "code in the text": ("[`gone`](gone.md)", 1),
            "text over two lines": ("[one\ntwo](gone.md)", 2),
            "two on one line": ("[a](docs/guide.md) [b](gone.md)", 1),
            "title": ('[a](gone.md "A title")', 1),
            "angle brackets": ("[a](<gone.md>)", 1),
            "image": ("![a](gone.md)", 1),
            "after a code block": ("```\ncode\n```\n[a](gone.md)", 4),
        }
        for case, (text, line) in cases.items():
            with self.subTest(case=case):
                self.assertEqual(
                    self.problems(text + "\n"), [f"README.md:{line}: gone.md: no such file"]
                )

    def test_absolute_links_and_code_are_not_judged(self) -> None:
        readme = (
            "[a](https://example.org/gone.md#gone) [b](http://example.org/)\n"
            "[c](mailto:someone@example.org)\n"
            "`[d](gone.md)`\n\n"
            "```\n[e](gone.md)\n```\n"
        )
        self.assertEqual(self.problems(readme), [])

    def test_heading_in_a_code_block_is_not_an_anchor(self) -> None:
        self.assertEqual(
            self.problems("[a](docs/guide.md#first-rule)\n", "```\n# First rule\n```\n"),
            ["README.md:1: docs/guide.md#first-rule: no such heading"],
        )

    def test_anchor_rule(self) -> None:
        text = (
            "# Scope: what it does NOT verify (v0.3)\n"
            "## `snake_case` and well-known, §5.6 ##\n"
            "## One - two\n"
            "## Again\n### Again\n## Again\n"
            "#Not a heading\n"
        )
        self.assertEqual(
            anchors(text),
            [
                "scope-what-it-does-not-verify-v03",
                "snake_case-and-well-known-56",
                "one---two",
                "again",
                "again-1",
                "again-2",
            ],
        )


if __name__ == "__main__":
    unittest.main()

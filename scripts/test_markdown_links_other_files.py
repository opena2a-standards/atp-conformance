#!/usr/bin/env python3
"""Regression tests for the relative links of the Markdown files outside
README.md and docs/.

test_doc_links.py holds the links of README.md and docs/ to the tree. The
tests here hold every other Markdown file to the same rule, wherever it is
in the repository: COSIGNERS.md today, and any file added later in the root
or in a folder such as scripts/ or verifiers/. Each relative link names a
file or a folder of the repository, and each heading anchor is the anchor of
a heading of the Markdown file it points into.

The files are found by a walk from the root. A folder whose name begins with
a dot (.git, .venv, .github) is not walked, though a link may point into
one. How a link, a path and an anchor are read is the rule of
test_doc_links.py, imported from there: inline links are read, a link with a
scheme (`https:`, `mailto:`) is not judged, and nothing is fetched.

The tests of a broken link run the same checking function on a copy of the
repository in a temporary directory. The repository's own files are only
read.

Run from any directory:
    python3 scripts/test_markdown_links_other_files.py -v
"""

from __future__ import annotations

import os
import pathlib
import shutil
import tempfile
import unittest
from urllib.parse import unquote

from test_doc_links import anchors, links, resolve

ROOT = pathlib.Path(__file__).resolve().parent.parent
README = "README.md"
DOCS = "docs"
COSIGNERS = "COSIGNERS.md"


def other_documents(root: pathlib.Path) -> list[pathlib.Path]:
    """Every Markdown file of the tree at `root` but the README.md and the
    docs/ of the root itself, without those in a folder whose name begins
    with a dot."""
    found = []
    for folder, subfolders, names in os.walk(root):
        here = pathlib.Path(folder)
        subfolders[:] = [
            name
            for name in subfolders
            if not name.startswith(".") and here / name != root / DOCS
        ]
        found += [
            here / name
            for name in names
            if name.endswith(".md") and here / name != root / README
        ]
    return sorted(found)


def problems(root: pathlib.Path) -> list[str]:
    """One message for each relative link of other_documents(root) that names
    no file, or no heading of the Markdown file it names."""
    found = []
    for document in other_documents(root):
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


class ShippedFilesTest(unittest.TestCase):
    def test_every_relative_link_resolves(self) -> None:
        self.assertIn(ROOT / COSIGNERS, other_documents(ROOT))
        self.assertEqual(problems(ROOT), [])


class BrokenCopyTest(unittest.TestCase):
    """Links added to a copy of COSIGNERS.md, in a copy of the repository
    that holds the files its own links name."""

    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = pathlib.Path(tmp.name) / "copy"
        shutil.copytree(ROOT, self.root, ignore=shutil.ignore_patterns(".git", ".venv"))
        self.text = (self.root / COSIGNERS).read_text(encoding="utf-8").rstrip("\n")

    def problems_with(self, *targets: str) -> list[str]:
        """problems() of the copy with a link to each of `targets`, one to a
        line, at the end of COSIGNERS.md."""
        added = "".join(f"[link]({target})\n" for target in targets)
        (self.root / COSIGNERS).write_text(f"{self.text}\n\n{added}", encoding="utf-8")
        return problems(self.root)

    def test_each_broken_target_is_reported(self) -> None:
        first = len(self.text.splitlines()) + 2
        self.assertEqual(
            self.problems_with(
                "no-such-file.md",
                "scripts/no-such-folder/",
                "#no-such-heading",
                "README.md#no-such-heading",
            ),
            [
                f"{COSIGNERS}:{first}: no-such-file.md: no such file",
                f"{COSIGNERS}:{first + 1}: scripts/no-such-folder/: no such file",
                f"{COSIGNERS}:{first + 2}: #no-such-heading: no such heading",
                f"{COSIGNERS}:{first + 3}: README.md#no-such-heading: no such heading",
            ],
        )

    def test_good_and_absolute_targets_are_not_reported(self) -> None:
        own = anchors(self.text)[-1]
        readme = anchors((self.root / README).read_text(encoding="utf-8"))[-1]
        self.assertEqual(
            self.problems_with(
                "scripts/",
                f"#{own}",
                f"README.md#{readme}",
                "https://example.org/gone.md#gone",
                "http://example.org/gone.md",
                "mailto:someone@example.org",
            ),
            [],
        )


class WalkTest(unittest.TestCase):
    def test_walk_reads_every_folder_but_docs_and_hidden_ones(self) -> None:
        read = ["NOTES.md", "scripts/README.md", "verifiers/go/docs/guide.md"]
        left_out = [
            "README.md",
            "docs/guide.md",
            "docs/deep/guide.md",
            ".github/guide.md",
            ".venv/lib/guide.md",
            "scripts/.cache/guide.md",
        ]
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            for name in read + left_out:
                path = root / name
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text("[link](gone.md)\n", encoding="utf-8")
            self.assertEqual(
                problems(root), [f"{name}:1: gone.md: no such file" for name in read]
            )


if __name__ == "__main__":
    unittest.main()

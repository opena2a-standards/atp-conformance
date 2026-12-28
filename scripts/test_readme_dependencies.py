#!/usr/bin/env python3
"""Regression tests for the dependency versions README.md states for the
two reference verifiers.

The README tells a reader what each verifier depends on. The files that
decide those versions are verifiers/go/go.mod and
verifiers/python/requirements.txt. The tests here hold the README to them:

- each Go version floor the README states ("Go X.Y or later") equals the go
  directive of go.mod, compared as major.minor, and the "Depends on" list
  under the "Go from a clone" heading states one;
- each module version that list states equals the version go.mod requires
  for the module, and the list states at least one;
- the cryptography floor in the "Depends on" list under the "Python from a
  clone" heading equals the specifier in requirements.txt, whitespace aside.

The Python version floor in the README ("Python X.Y or later") is not
pinned: no file in the tree declares one. The conformance workflow names the
one version it runs, which is not a floor, and docs/how-it-works.md refers
back to the README for it.

The tests of a drifted version run the same comparison on a copy of the
three files in a temporary directory, with one version changed. The
repository's own files are only read.

Run from any directory:
    python3 scripts/test_readme_dependencies.py -v
"""

from __future__ import annotations

import pathlib
import re
import tempfile
import unittest

from test_doc_commands import fenced_lines

ROOT = pathlib.Path(__file__).resolve().parent.parent
README = "README.md"
GO_MOD = "verifiers/go/go.mod"
REQUIREMENTS = "verifiers/python/requirements.txt"

GO_HEADING = "### Go from a clone"
PYTHON_HEADING = "### Python from a clone"
LIST_INTRO = "Depends on:"
PACKAGE = "cryptography"

GO_FLOOR = re.compile(r"\bGo\s+(\d+(?:\.\d+)*)\s+or\s+later\b")
MODULE_VERSION = re.compile(r"([\w.~-]+(?:/[\w.~-]+)+)\s+(v\d[\w.+-]*)")
PACKAGE_SPECIFIER = re.compile(rf"`{PACKAGE}\s*([<>=!~][^`]*)`")


def major_minor(version: str) -> str:
    """`version` cut to its first two numbers: 1.22 for 1.22.0."""
    return ".".join(version.split(".")[:2])


def depends_on(text: str, heading: str) -> str:
    """The items of the "Depends on" list in the section of the Markdown
    `text` whose heading starts with `heading`, or "" if there is none. The
    section ends at the next heading, the list at the first line after its
    items that is neither an item nor an indented continuation of one."""
    fenced = {number for number, _ in fenced_lines(text)}
    in_section = in_list = False
    items: list[str] = []
    for number, line in enumerate(text.splitlines(), start=1):
        if number in fenced:
            continue
        if line.startswith("#"):
            if in_section:
                break
            in_section = line.startswith(heading)
        elif in_section and not in_list:
            in_list = line.strip() == LIST_INTRO
        elif in_list and (line.startswith("- ") or (items and line.startswith(" "))):
            items.append(line)
        elif in_list and line.strip():
            break
    return "\n".join(items)


def go_mod_versions(text: str) -> tuple[str | None, dict[str, str]]:
    """The version of the go directive of the go.mod `text`, and the version
    it requires for each module, in a require line or a require block."""
    directive = None
    required = {}
    in_block = False
    for line in text.splitlines():
        words = line.split("//", 1)[0].split()
        if in_block:
            if words == [")"]:
                in_block = False
            elif len(words) == 2:
                required[words[0]] = words[1]
        elif words == ["require", "("]:
            in_block = True
        elif len(words) == 3 and words[0] == "require":
            required[words[1]] = words[2]
        elif len(words) == 2 and words[0] == "go":
            directive = words[1]
    return directive, required


def package_specifier(text: str) -> str | None:
    """The specifier the requirements `text` gives PACKAGE, without
    whitespace, or None if it does not name the package."""
    for line in text.splitlines():
        requirement = re.split(r"[#;]", line, maxsplit=1)[0]
        match = re.fullmatch(rf"\s*{PACKAGE}\s*([<>=!~].*)?", requirement)
        if match is not None:
            return "".join((match[1] or "").split())
    return None


def problems(root: pathlib.Path) -> list[str]:
    """One message for each version the README of the tree at `root` states
    that the dependency files do not, and for each it no longer states."""
    readme = (root / README).read_text(encoding="utf-8")
    directive, required = go_mod_versions((root / GO_MOD).read_text(encoding="utf-8"))
    specifier = package_specifier((root / REQUIREMENTS).read_text(encoding="utf-8"))
    go_list = depends_on(readme, GO_HEADING)
    python_list = depends_on(readme, PYTHON_HEADING)
    found = []

    if directive is None:
        found.append(f"{GO_MOD} has no go directive")
    else:
        for stated in GO_FLOOR.findall(readme):
            if major_minor(stated) != major_minor(directive):
                found.append(f"{README} states Go {stated}, {GO_MOD} has go {directive}")
    if not GO_FLOOR.search(go_list):
        found.append(f"{README} lists no Go version under {GO_HEADING!r}")

    modules = MODULE_VERSION.findall(go_list)
    for module, stated in modules:
        if stated != required.get(module):
            found.append(
                f"{README} states {module} {stated}, {GO_MOD} requires "
                f"{required.get(module, 'no such module')}"
            )
    if not modules:
        found.append(f"{README} lists no module version under {GO_HEADING!r}")

    specifiers = ["".join(s.split()) for s in PACKAGE_SPECIFIER.findall(python_list)]
    for stated in specifiers:
        if stated != specifier:
            found.append(
                f"{README} states {PACKAGE}{stated}, {REQUIREMENTS} has "
                f"{'no such package' if specifier is None else PACKAGE + specifier}"
            )
    if not specifiers:
        found.append(f"{README} lists no {PACKAGE} version under {PYTHON_HEADING!r}")
    return found


class ShippedTreeTest(unittest.TestCase):
    def test_readme_states_the_versions_of_the_dependency_files(self):
        self.assertEqual(problems(ROOT), [])


class DependencyFileTest(unittest.TestCase):
    def test_go_mod_require_line_and_block_are_read(self):
        text = (
            "module example.org/m\n\ngo 1.30.1\n\n"
            "require example.org/a v1.0.0\n\n"
            "require (\n\texample.org/b v2.0.0\n"
            "\texample.org/c v3.0.0 // indirect\n)\n"
        )
        self.assertEqual(
            go_mod_versions(text),
            (
                "1.30.1",
                {
                    "example.org/a": "v1.0.0",
                    "example.org/b": "v2.0.0",
                    "example.org/c": "v3.0.0",
                },
            ),
        )

    def test_requirement_is_read_without_whitespace_or_comment(self):
        for text, expected in (
            (f"{PACKAGE}>=1.0\n", ">=1.0"),
            (f"# note\nother==2\n{PACKAGE} >= 1.0, < 3  # why\n", ">=1.0,<3"),
            (f"{PACKAGE}\n", ""),
            (f"{PACKAGE}-other>=1.0\n", None),
        ):
            with self.subTest(text=text):
                self.assertEqual(package_specifier(text), expected)


class DriftedCopyTest(unittest.TestCase):
    """The README and the two dependency files in a temporary directory,
    with one version changed."""

    def copy_tree(self) -> pathlib.Path:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = pathlib.Path(tmp.name)
        for name in (README, GO_MOD, REQUIREMENTS):
            target = root / name
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes((ROOT / name).read_bytes())
        return root

    def change(self, path: pathlib.Path, start: int, end: int, new: str) -> None:
        """Put `new` in place of the characters `start` to `end` of `path`."""
        text = path.read_text(encoding="utf-8")
        path.write_text(text[:start] + new + text[end:], encoding="utf-8")

    def assert_one_problem(self, root: pathlib.Path, *parts: str) -> None:
        found = problems(root)
        self.assertEqual(len(found), 1, found)
        for part in parts:
            self.assertIn(part, found[0])

    def test_unaltered_copy_passes(self):
        self.assertEqual(problems(self.copy_tree()), [])

    def test_each_drifted_go_floor_in_the_readme_is_reported(self):
        text = (ROOT / README).read_text(encoding="utf-8")
        matches = list(GO_FLOOR.finditer(text))
        self.assertTrue(matches)
        for match in matches:
            with self.subTest(offset=match.start()):
                root = self.copy_tree()
                self.change(root / README, *match.span(1), "1.999")
                self.assert_one_problem(root, "states Go 1.999", GO_MOD)

    def test_drifted_module_version_in_the_readme_is_reported(self):
        text = (ROOT / README).read_text(encoding="utf-8")
        matches = list(MODULE_VERSION.finditer(text))
        self.assertTrue(matches)
        for match in matches:
            with self.subTest(module=match[1]):
                root = self.copy_tree()
                self.change(root / README, *match.span(2), "v0.0.999")
                self.assert_one_problem(root, f"{match[1]} v0.0.999", GO_MOD)

    def test_drifted_package_floor_in_the_readme_is_reported(self):
        text = (ROOT / README).read_text(encoding="utf-8")
        match = PACKAGE_SPECIFIER.search(text)
        self.assertIsNotNone(match)
        root = self.copy_tree()
        self.change(root / README, *match.span(1), ">= 999.0.0")
        self.assert_one_problem(root, f"{PACKAGE}>=999.0.0", REQUIREMENTS)

    def test_bumped_dependency_file_is_reported(self):
        """A bump that leaves the README as it was."""
        root = self.copy_tree()
        (root / REQUIREMENTS).write_text(f"{PACKAGE}>=999.0.0\n", encoding="utf-8")
        self.assert_one_problem(root, f"{PACKAGE}>=999.0.0", REQUIREMENTS)

        root = self.copy_tree()
        text = (root / GO_MOD).read_text(encoding="utf-8")
        bumped = re.sub(r"(?m)^go .*$", "go 1.999.0", text)
        (root / GO_MOD).write_text(bumped, encoding="utf-8")
        found = problems(root)
        self.assertTrue(found)
        for message in found:
            self.assertIn(f"{GO_MOD} has go 1.999.0", message)

    def test_removed_lists_are_reported(self):
        """The comparison does not pass for want of versions to compare."""
        root = self.copy_tree()
        text = (root / README).read_text(encoding="utf-8")
        self.assertIn(LIST_INTRO, text)
        (root / README).write_text(
            text.replace(LIST_INTRO, "Another line."), encoding="utf-8"
        )
        self.assertEqual(
            problems(root),
            [
                f"{README} lists no Go version under {GO_HEADING!r}",
                f"{README} lists no module version under {GO_HEADING!r}",
                f"{README} lists no {PACKAGE} version under {PYTHON_HEADING!r}",
            ],
        )


if __name__ == "__main__":
    unittest.main()

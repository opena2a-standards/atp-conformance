#!/usr/bin/env python3
"""Regression tests for the Python commands README.md and docs/ tell a
reader to type.

A machine may have `python3` and no program named `python`. The commands
the README gives for the Python verifier run on such a machine because
each names `python3`. The tests here hold the documented commands to that:

- no line inside a fenced code block of README.md, or of a Markdown file
  under docs/, invokes the bare program name `python`: as the first word
  of the line, or as the first word after `&&`, `||`, `;` or `|`;
- the block under the README's "Python from a clone" heading still gives
  its two commands in the `python3` form.

`python3` passes, and so does `python` anywhere but the place of a program
name: in a path such as `verifiers/python/`, in a comment, or as an
argument.

The tests of a broken text run the same checking functions on text built
here, and on a copy of the shipped README.md, in a temporary directory,
whose commands are changed to the bare name. The repository's own files
are only read.

Run from any directory:
    python3 scripts/test_doc_commands.py -v
"""

from __future__ import annotations

import pathlib
import re
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parent.parent
README = "README.md"
DOCS = "docs"

# The heading of the README section that gives the Python verifier's
# commands, and the commands its fenced block gives.
PYTHON_HEADING = "### Python from a clone"
PYTHON_COMMANDS = [
    "python3 -m pip install -r requirements.txt",
    "python3 verify.py ../../fixtures",
]

# The line that opens or closes a fenced code block: at least three
# backticks or three tildes, indented or not.
FENCE = re.compile(r"\s*(`{3,}|~{3,})(.*)")

# The bare program name `python` where a shell reads a program name: at the
# start of the line or after `&&`, `||`, `;` or `|`. A prompt (`$`), an
# opening parenthesis or brace, and variable assignments (`NAME=value`) may
# stand before it. The name must end there: `python3` and `python3.11` are
# other names.
BARE_PYTHON = re.compile(
    r"(?:^|&&|\|\||[;|])"
    r"\s*(?:[$({]\s*)*"
    r"(?:[A-Za-z_][A-Za-z0-9_]*=\S*\s+)*"
    r"python(?=\s|[;&|)]|$)"
)


def fenced_lines(text: str) -> list[tuple[int, str]]:
    """The (line number, line) pairs inside the fenced code blocks of the
    Markdown `text`. The fence lines themselves are left out. A block that
    is never closed runs to the end of the text."""
    lines = []
    fence = None
    for number, line in enumerate(text.splitlines(), start=1):
        match = FENCE.fullmatch(line)
        if fence is None:
            if match is not None:
                fence = match[1]
            continue
        closes = (
            match is not None
            and match[1][0] == fence[0]
            and len(match[1]) >= len(fence)
            and not match[2].strip()
        )
        if closes:
            fence = None
        else:
            lines.append((number, line))
    return lines


def bare_python_lines(text: str) -> list[tuple[int, str]]:
    """The (line number, line) pairs inside the fenced code blocks of
    `text` that invoke the bare program name `python`."""
    return [
        (number, line.strip())
        for number, line in fenced_lines(text)
        if BARE_PYTHON.search(line)
    ]


def documents(root: pathlib.Path) -> list[pathlib.Path]:
    """README.md and every Markdown file under docs/, of the tree at
    `root`."""
    return [root / README, *sorted((root / DOCS).rglob("*.md"))]


def problems(root: pathlib.Path) -> list[str]:
    """One message for each bare `python` command line in the documents of
    the tree at `root`."""
    found = []
    for path in documents(root):
        name = path.relative_to(root).as_posix()
        text = path.read_text(encoding="utf-8")
        for number, line in bare_python_lines(text):
            found.append(f"{name}:{number}: {line}")
    return found


def python_section_commands(text: str) -> list[str]:
    """The lines that start with `python` in the fenced code blocks of the
    README section whose heading starts with PYTHON_HEADING. The section
    ends at the next heading."""
    inside = dict(fenced_lines(text))
    start = end = None
    for number, line in enumerate(text.splitlines(), start=1):
        if number in inside or not line.startswith("#"):
            continue
        if start is not None:
            end = number
            break
        if line.startswith(PYTHON_HEADING):
            start = number
    if start is None:
        return []
    return [
        line.strip()
        for number, line in sorted(inside.items())
        if number > start
        and (end is None or number < end)
        and line.strip().startswith("python")
    ]


def fenced(*lines: str, fence: str = "```", language: str = "bash") -> str:
    """A Markdown text with `lines` in one fenced code block."""
    return "\n".join(["Some text.", "", fence + language, *lines, fence, ""])


class ShippedTreeTest(unittest.TestCase):
    def test_documents_are_found(self):
        names = [path.relative_to(ROOT).as_posix() for path in documents(ROOT)]
        self.assertEqual(names[0], README)
        self.assertGreater(len(names), 1, f"no Markdown file under {DOCS}/")
        for path in documents(ROOT):
            self.assertTrue(path.is_file(), path)

    def test_no_document_has_a_bare_python_command(self):
        self.assertEqual(problems(ROOT), [])

    def test_readme_gives_the_python_verifier_commands_as_python3(self):
        text = (ROOT / README).read_text(encoding="utf-8")
        self.assertEqual(python_section_commands(text), PYTHON_COMMANDS)

    def test_fenced_blocks_of_the_readme_are_read(self):
        """The check is not passing for want of lines to read."""
        text = (ROOT / README).read_text(encoding="utf-8")
        lines = [line.strip() for _, line in fenced_lines(text)]
        for command in PYTHON_COMMANDS:
            self.assertIn(command, lines)


class BarePythonTest(unittest.TestCase):
    def test_bare_python_line_is_reported(self):
        text = fenced("cd verifiers/python", "python verify.py ../../fixtures")
        self.assertEqual(
            bare_python_lines(text), [(5, "python verify.py ../../fixtures")]
        )

    def test_python3_line_passes(self):
        text = fenced("cd verifiers/python", "python3 verify.py ../../fixtures")
        self.assertEqual(bare_python_lines(text), [])

    def test_bare_python_is_reported_where_a_program_name_stands(self):
        for line in (
            "python",
            "python verify.py ../../fixtures",
            "  python verify.py ../../fixtures",
            "\tpython verify.py ../../fixtures",
            "$ python verify.py ../../fixtures",
            "cd verifiers/python && python verify.py ../../fixtures",
            "cd verifiers/python&&python verify.py ../../fixtures",
            "cd verifiers/python; python verify.py ../../fixtures",
            "cat fixture.json | python verify.py /dev/stdin",
            "test -d fixtures || python scripts/parity/parity.py",
            "(cd verifiers/python && python verify.py ../../fixtures)",
            "(python verify.py ../../fixtures)",
            "PYTHONDONTWRITEBYTECODE=1 python verify.py ../../fixtures",
            "python3 -m pip install -r requirements.txt && python verify.py .",
            "python -m unittest test_verify",
            "(cd verifiers/python && python)",
            "python; echo done",
        ):
            with self.subTest(line=line):
                self.assertEqual(bare_python_lines(fenced(line)), [(4, line.strip())])

    def test_python_elsewhere_passes(self):
        for line in (
            "python3 verify.py ../../fixtures",
            "python3 -m pip install -r requirements.txt",
            "python3 -m unittest test_verify",
            "python3.11 verify.py ../../fixtures",
            "cd verifiers/python",
            "cd verifiers/python && python3 verify.py ../../fixtures",
            "(cd verifiers/python && python3 -m unittest test_verify)",
            "cat fixture.json | python3 verify.py /dev/stdin",
            "PYTHONDONTWRITEBYTECODE=1 python3 verify.py ../../fixtures",
            "verifiers/python/                Python reference verifier (Ed25519)",
            "# python verify.py is the older form",
            "echo python verify.py",
            "ls verifiers/python | wc -l",
            "python-config --version",
            "pythonw verify.py",
            "go=14 pass, 0 fail; python=14 pass, 0 fail",
        ):
            with self.subTest(line=line):
                self.assertEqual(bare_python_lines(fenced(line)), [])

    def test_only_fenced_lines_are_read(self):
        text = "\n".join(
            [
                "python verify.py ../../fixtures",
                "",
                "Run `python verify.py ../../fixtures` in the directory.",
                "",
                "```bash",
                "python3 verify.py ../../fixtures",
                "```",
                "",
                "python verify.py ../../fixtures",
                "",
            ]
        )
        self.assertEqual(bare_python_lines(text), [])

    def test_every_form_of_fence_is_read(self):
        line = "python verify.py ../../fixtures"
        for fence, language in (
            ("```", "bash"),
            ("```", "sh"),
            ("```", ""),
            ("````", "bash"),
            ("~~~", "bash"),
            ("~~~", ""),
            ("   ```", "bash"),
            ("    ```", "bash"),
        ):
            with self.subTest(fence=fence, language=language):
                text = fenced(line, fence=fence, language=language)
                self.assertEqual(bare_python_lines(text), [(4, line)])

    def test_fence_of_another_kind_does_not_close_a_block(self):
        text = "\n".join(
            ["````bash", "```", "python verify.py .", "~~~", "python -V", "````", ""]
        )
        self.assertEqual(
            bare_python_lines(text), [(3, "python verify.py ."), (5, "python -V")]
        )

    def test_line_after_a_closed_block_is_not_read(self):
        text = fenced("python3 verify.py ../../fixtures") + "python verify.py .\n"
        self.assertEqual(bare_python_lines(text), [])

    def test_unclosed_block_is_read_to_the_end(self):
        text = "```bash\ncd verifiers/python\npython verify.py ../../fixtures\n"
        self.assertEqual(
            bare_python_lines(text), [(3, "python verify.py ../../fixtures")]
        )

    def test_each_bare_line_is_reported_with_its_line_number(self):
        text = fenced(
            "python -m pip install -r requirements.txt",
            "python3 verify.py ../../fixtures",
            "python verify.py ../../fixtures",
        )
        self.assertEqual(
            bare_python_lines(text),
            [
                (4, "python -m pip install -r requirements.txt"),
                (6, "python verify.py ../../fixtures"),
            ],
        )


class BrokenCopyTest(unittest.TestCase):
    """The shipped README.md and docs/ in a temporary directory, with one
    command changed to the bare name."""

    def copy_tree(self) -> pathlib.Path:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = pathlib.Path(tmp.name)
        for path in documents(ROOT):
            target = root / path.relative_to(ROOT)
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(path.read_bytes())
        return root

    def replace(self, path: pathlib.Path, old: str, new: str) -> int:
        """Change the one line `old` of `path` to `new`. The number of the
        line is returned."""
        lines = path.read_text(encoding="utf-8").splitlines(keepends=True)
        numbers = [n for n, line in enumerate(lines, start=1) if line.strip() == old]
        self.assertEqual(len(numbers), 1, f"{old!r} must be one line of {path.name}")
        index = numbers[0] - 1
        lines[index] = lines[index].replace(old, new)
        path.write_text("".join(lines), encoding="utf-8")
        return numbers[0]

    def test_unaltered_copy_passes(self):
        self.assertEqual(problems(self.copy_tree()), [])

    def test_bare_python_in_the_readme_is_reported(self):
        for command in PYTHON_COMMANDS:
            with self.subTest(command=command):
                root = self.copy_tree()
                bare = command.replace("python3", "python", 1)
                number = self.replace(root / README, command, bare)
                self.assertEqual(problems(root), [f"{README}:{number}: {bare}"])
                text = (root / README).read_text(encoding="utf-8")
                self.assertNotEqual(python_section_commands(text), PYTHON_COMMANDS)

    def test_bare_python_in_a_file_under_docs_is_reported(self):
        root = self.copy_tree()
        added = "```bash\npython verify.py ../../fixtures\n```\n"
        for path in documents(root)[1:]:
            name = path.relative_to(root).as_posix()
            with self.subTest(file=name):
                original = path.read_text(encoding="utf-8")
                self.assertTrue(original.endswith("\n"), name)
                path.write_text(original + "\n" + added, encoding="utf-8")
                number = len(original.splitlines()) + 3
                found = problems(root)
                path.write_text(original, encoding="utf-8")
                self.assertEqual(
                    found, [f"{name}:{number}: python verify.py ../../fixtures"]
                )

    def test_bare_python_in_a_new_file_under_docs_is_reported(self):
        root = self.copy_tree()
        path = root / DOCS / "deeper" / "new.md"
        path.parent.mkdir()
        path.write_text(fenced("python verify.py ../../fixtures"), encoding="utf-8")
        self.assertEqual(
            problems(root), [f"{DOCS}/deeper/new.md:4: python verify.py ../../fixtures"]
        )

    def test_removed_python_section_is_reported(self):
        text = (ROOT / README).read_text(encoding="utf-8")
        self.assertIn(PYTHON_HEADING, text)
        without = text.replace(PYTHON_HEADING, "### Another heading")
        self.assertEqual(python_section_commands(without), [])


if __name__ == "__main__":
    unittest.main()

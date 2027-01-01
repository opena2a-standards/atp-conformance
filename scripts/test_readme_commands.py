#!/usr/bin/env python3
"""Regression tests for the paths in the commands README.md gives for a
clone.

The README tells a reader to type `cd verifiers/go`, then
`go run . ../../fixtures`, and further commands of that kind. Each names
folders and files of this repository. A renamed folder or file would leave
a command that fails on its first line. The tests here hold those commands
to the tree.

What is read: the fenced code blocks of README.md whose info string is
`bash`, `sh`, `shell` or `zsh`. Each block starts in the root of the
repository. Each line is split as a shell splits it, a line that ends in a
backslash is joined to the next, and `&&`, `||`, `;`, `|` and `&` end a
command. A prompt `$` and `NAME=value` before a program name are passed
over. A `cd` inside parentheses holds until the closing parenthesis. A
line that cannot be split, for a quotation it does not close, is reported.

The folders: every `cd <folder>` is followed from the folder the block is
in at that line, and the folder must exist. A `cd` the text does not
decide (no target, `-`, an absolute path, or a target with `$`, `~` or a
backtick) leaves the tree: the rest of its block, or of its parentheses,
is not read.

The rule that decides which other words are paths of the repository. A
word is read when it is an argument of a command other than `cd`, the
value of an option written `--name=value`, or the program name itself if
that has a slash. It is a path when it has the shape of one:

- it is `.` or `..`, or it has a slash, or its name ends in a suffix that
  starts with a letter (`requirements.txt`, `verify.py`);

and nothing in it says it lies outside the tree or is known only when the
command runs:

- it does not start with `/` or `-`;
- it has none of `$`, `~`, a backtick, `*`, `?`, `[`, `]`, `{`, `}`, `=`,
  `@` or `:`, so a variable, a pattern, a URL and `<module>@<version>` are
  left out;
- its first segment, when it has a slash, is not a host name (labels
  joined by dots, as in `example.org/m`), so a module path fetched from
  the network is left out (scripts/test_readme_go_module_path.py holds
  that one to go.mod);
- no segment is `...`, the wildcard of a Go package pattern;
- it does not follow `>` or `>>`: that file is written, not read.

A bare word with no slash and no suffix (`run`, `install`, `pip`) is not a
path: a subcommand cannot be told from a folder name. The rule reads the
shape of a word, not its meaning, so a word of another kind with the shape
of a path is reported, and the rule here is the place to except it.

Each path is resolved against the folder the block is in at that line and
must exist, with the same upper and lower case on any file system, and a
word that ends in a slash must be a folder. A path that resolves outside
the root is reported. Nothing is reported for a command in a folder that
does not exist: its `cd` was.

The tests of an altered text run the same function on a copy of the
README's text with one word changed, and on a small tree built in a
temporary directory. The repository's own files are only read.

Run from any directory:
    python3 scripts/test_readme_commands.py -v
"""

from __future__ import annotations

import os
import pathlib
import posixpath
import re
import shlex
import tempfile
import unittest
from typing import NamedTuple

ROOT = pathlib.Path(__file__).resolve().parent.parent
README = "README.md"

# The line that opens or closes a fenced code block: at least three
# backticks or three tildes, indented or not.
FENCE = re.compile(r"\s*(`{3,}|~{3,})(.*)")

# The first word of the info string of a block that holds shell commands.
SHELLS = {"bash", "sh", "shell", "zsh"}

# The characters a shell reads as an operator wherever they stand.
OPERATOR = re.compile(r"[();<>|&]+")

# `NAME=value` before a program name.
ASSIGNMENT = re.compile(r"[A-Za-z_][A-Za-z0-9_]*=.*")

# A character that makes a word something other than a path of the tree.
NOT_A_PATH = re.compile(r"[$~`*?\[\]{}=@:]")

# A host name: labels joined by dots, none empty.
HOST = re.compile(r"[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+")

# A file name with a suffix that starts with a letter.
SUFFIXED = re.compile(r".*\.[A-Za-z][A-Za-z0-9]*")

# The words the commands the README gives for a clone must keep, each as
# (kind, folder the block is in, word).
EXPECTED = [
    ("cd", ".", "verifiers/go"),
    ("argument", "verifiers/go", "."),
    ("argument", "verifiers/go", "../../fixtures"),
    ("cd", ".", "verifiers/python"),
    ("argument", "verifiers/python", "requirements.txt"),
    ("argument", "verifiers/python", "verify.py"),
    ("argument", "verifiers/python", "../../fixtures"),
    ("argument", ".", "scripts/parity/parity.py"),
]


class Reference(NamedTuple):
    """One word of a command that names a folder or file of the tree."""

    line: int  # the line of the text the command starts on
    kind: str  # "cd" or "argument"
    folder: str  # the folder the block is in, from the root; "." is the root
    word: str  # the word as the command gives it


def shell_blocks(text: str) -> list[list[tuple[int, str]]]:
    """The fenced shell blocks of the Markdown `text`, each as its (line
    number, line) pairs without the fence lines. A block that is never
    closed runs to the end of the text."""
    blocks = []
    fence = None
    block = None
    for number, line in enumerate(text.splitlines(), start=1):
        match = FENCE.fullmatch(line)
        if fence is None:
            if match is not None:
                fence = match[1]
                info = match[2].split()
                block = [] if info and info[0].lower() in SHELLS else None
                if block is not None:
                    blocks.append(block)
            continue
        closes = (
            match is not None
            and match[1][0] == fence[0]
            and len(match[1]) >= len(fence)
            and not match[2].strip()
        )
        if closes:
            fence = None
        elif block is not None:
            block.append((number, line))
    return blocks


def command_lines(block: list[tuple[int, str]]) -> list[tuple[int, str]]:
    """The lines of `block` with each line that ends in a backslash joined
    to the next, under the number of the first."""
    joined = []
    pending = None
    for number, line in block:
        if pending is not None:
            number, line = pending[0], pending[1] + " " + line
            pending = None
        if line.rstrip().endswith("\\"):
            pending = (number, line.rstrip()[:-1])
        else:
            joined.append((number, line))
    if pending is not None:
        joined.append(pending)
    return joined


def split(line: str) -> list[str]:
    """The words and operators of the shell command `line`. Raises
    ValueError for a line that does not close a quotation."""
    lexer = shlex.shlex(line, posix=True, punctuation_chars=True)
    lexer.whitespace_split = True
    return list(lexer)


def names_a_path(word: str) -> bool:
    """Whether `word` has the shape of a path of the repository: the rule
    of the module's docstring."""
    if not word or word[0] in "/-" or NOT_A_PATH.search(word):
        return False
    segments = word.split("/")
    if "..." in segments:
        return False
    if len(segments) > 1:
        return HOST.fullmatch(segments[0]) is None
    return word in (".", "..") or SUFFIXED.fullmatch(word) is not None


def resolve(folder: str, word: str) -> str:
    """The path `word` names from `folder`, from the root. It starts with
    `..` when it lies outside the root."""
    return posixpath.normpath(posixpath.join(folder, word))


def outside(path: str) -> bool:
    return path == ".." or path.startswith("../")


def references(text: str) -> tuple[list[Reference], list[str]]:
    """The folders and files the shell blocks of `text` name, in order,
    and one message for each line that cannot be split."""
    found = []
    unread = []
    for block in shell_blocks(text):
        folder = "."  # None once a `cd` has left the tree
        stack = []
        for number, line in command_lines(block):
            try:
                tokens = split(line)
            except ValueError as error:
                unread.append(f"line {number}: cannot be split: {error}")
                continue
            program = None
            target_pending = False
            written = False
            for token in [*tokens, ";"]:
                if OPERATOR.fullmatch(token):
                    if "<" in token or ">" in token:
                        written = ">" in token
                        continue
                    if program == "cd" and target_pending:
                        folder = None
                    program = None
                    target_pending = False
                    for character in token:
                        if character == "(":
                            stack.append(folder)
                        elif character == ")" and stack:
                            folder = stack.pop()
                    continue
                if written:
                    written = False
                    continue
                if program is None:
                    if token == "$" or ASSIGNMENT.fullmatch(token):
                        continue
                    program = token
                    target_pending = token == "cd"
                    if folder is not None and "/" in token and names_a_path(token):
                        found.append(Reference(number, "argument", folder, token))
                    continue
                if folder is None:
                    continue
                if program == "cd":
                    if not target_pending or (token != "-" and token[0] == "-"):
                        continue
                    target_pending = False
                    if token == "-" or token[0] == "/" or re.search(r"[$~`]", token):
                        folder = None
                        continue
                    found.append(Reference(number, "cd", folder, token))
                    folder = resolve(folder, token)
                    if outside(folder):
                        folder = None
                    continue
                if token.startswith("--") and "=" in token:
                    token = token.split("=", 1)[1]
                if names_a_path(token):
                    found.append(Reference(number, "argument", folder, token))
    return found, unread


def entry(root: pathlib.Path, path: str) -> str | None:
    """"folder" or "file" for what `path`, from `root`, names in the tree,
    or None when nothing has that name in that upper and lower case."""
    current = root
    for part in pathlib.PurePosixPath(path).parts:
        try:
            names = os.listdir(current)
        except OSError:
            return None
        if part not in names:
            return None
        current = current / part
    return "folder" if current.is_dir() else "file"


def problems(text: str, root: pathlib.Path) -> list[str]:
    """One message for each folder or file the shell blocks of the README
    `text` name that the tree at `root` does not have, and for each line
    that cannot be split."""
    named, found = references(text)
    for reference in named:
        if entry(root, reference.folder) != "folder":
            continue  # reported at the `cd` that led here
        where = f"line {reference.line}: "
        if reference.kind == "cd":
            where += f"cd {reference.word}"
        else:
            where += reference.word
        if reference.folder != ".":
            where += f" in {reference.folder}"
        path = resolve(reference.folder, reference.word)
        if outside(path):
            found.append(f"{where}: lies outside the repository")
            continue
        kind = entry(root, path)
        if reference.kind == "cd" or reference.word.endswith("/"):
            if kind != "folder":
                found.append(f"{where}: no folder {path}")
        elif kind is None:
            found.append(f"{where}: no file or folder {path}")
    return found


def with_word(text: str, reference: Reference, word: str) -> str:
    """`text` with the word of `reference` replaced by `word` on its
    line."""
    lines = text.splitlines(keepends=True)
    pattern = r"(?<!\S)" + re.escape(reference.word) + r"(?!\S)"
    line = lines[reference.line - 1]
    changed, count = re.subn(pattern, lambda _: word, line, count=1)
    if count != 1:
        raise AssertionError(f"{reference} is not on its line")
    lines[reference.line - 1] = changed
    return "".join(lines)


def block(*lines: str) -> str:
    return "\n".join(["Text.", "", "```bash", *lines, "```", ""])


class ShippedReadmeTest(unittest.TestCase):
    def setUp(self):
        self.text = (ROOT / README).read_text(encoding="utf-8")

    def test_every_folder_and_file_the_commands_name_exists(self):
        self.assertEqual(problems(self.text, ROOT), [])

    def test_the_commands_for_a_clone_are_read(self):
        """The comparison does not pass for want of a path to compare."""
        named, unread = references(self.text)
        self.assertEqual(unread, [])
        read = [(r.kind, r.folder, r.word) for r in named]
        for expected in EXPECTED:
            with self.subTest(expected=expected):
                self.assertIn(expected, read)

    def test_the_module_path_of_the_no_clone_command_is_not_read(self):
        fetched = re.findall(r"go run (\S+)@latest", self.text)
        self.assertTrue(fetched)
        named, _ = references(self.text)
        for reference in named:
            self.assertNotIn("@", reference.word)
            for path in fetched:
                self.assertNotIn(path, reference.word)


class AlteredReadmeTest(unittest.TestCase):
    """A copy of the README's text with one word changed, against the
    repository's tree."""

    def setUp(self):
        self.text = (ROOT / README).read_text(encoding="utf-8")
        self.named, _ = references(self.text)

    def assert_one_problem(self, text: str, line: int, word: str) -> None:
        self.assertNotEqual(text, self.text)
        found = problems(text, ROOT)
        self.assertEqual(len(found), 1, found)
        self.assertTrue(found[0].startswith(f"line {line}: "), found[0])
        self.assertIn(word, found[0])

    def test_each_cd_target_that_does_not_exist_is_reported(self):
        targets = [r for r in self.named if r.kind == "cd"]
        self.assertGreaterEqual(len(targets), 2)
        for reference in targets:
            for word in (reference.word + "x", "x" + reference.word):
                with self.subTest(line=reference.line, word=word):
                    text = with_word(self.text, reference, word)
                    self.assert_one_problem(text, reference.line, f"cd {word}")

    def test_each_argument_that_does_not_exist_is_reported(self):
        arguments = [
            r for r in self.named if r.kind == "argument" and r.word != "."
        ]
        self.assertGreaterEqual(len(arguments), 4)
        for reference in arguments:
            head, _, name = reference.word.rpartition("/")
            stem, dot, suffix = name.partition(".")
            word = f"{head}/{stem}x{dot}{suffix}" if head else f"{stem}x{dot}{suffix}"
            with self.subTest(line=reference.line, word=word):
                text = with_word(self.text, reference, word)
                self.assert_one_problem(text, reference.line, word)

    def test_misspelt_parity_script_is_reported(self):
        text = self.text.replace(
            "python3 scripts/parity/parity.py", "python3 scripts/parity/pairty.py"
        )
        self.assertNotEqual(text, self.text)
        found = problems(text, ROOT)
        self.assertEqual(len(found), 1, found)
        self.assertIn("no file or folder scripts/parity/pairty.py", found[0])

    def test_misspelt_fixture_folder_is_reported(self):
        """Once for each of the two commands that name it."""
        text = self.text.replace(" ../../fixtures\n", " ../../fixture\n")
        found = problems(text, ROOT)
        self.assertEqual(len(found), 2, found)
        for message in found:
            self.assertIn("../../fixture in verifiers/", message)
            self.assertIn("no file or folder fixture", message)

    def test_folder_in_another_case_is_reported_on_any_file_system(self):
        text = self.text.replace("cd verifiers/go\n", "cd Verifiers/go\n")
        self.assertNotEqual(text, self.text)
        found = problems(text, ROOT)
        self.assertEqual(len(found), 1, found)
        self.assertIn("cd Verifiers/go: no folder Verifiers/go", found[0])

    def test_file_where_a_folder_is_expected_is_reported(self):
        text = self.text.replace("cd verifiers/go\n", "cd verifiers/go/go.mod\n")
        found = problems(text, ROOT)
        self.assertEqual(len(found), 1, found)
        self.assertIn("no folder verifiers/go/go.mod", found[0])


class RenamedTreeTest(unittest.TestCase):
    """The README's text as shipped, against a tree in a temporary
    directory that has what the commands name, less one entry."""

    def setUp(self):
        self.text = (ROOT / README).read_text(encoding="utf-8")
        self.named, _ = references(self.text)
        self.paths = sorted({resolve(r.folder, r.word) for r in self.named})

    def tree(self, without: str | None = None) -> pathlib.Path:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = pathlib.Path(tmp.name)
        for path in self.paths:
            if path == without:
                continue
            if entry(ROOT, path) == "folder":
                (root / path).mkdir(parents=True, exist_ok=True)
            else:
                (root / path).parent.mkdir(parents=True, exist_ok=True)
                (root / path).touch()
        return root

    def test_tree_with_every_entry_passes(self):
        self.assertEqual(problems(self.text, self.tree()), [])

    def test_each_entry_left_out_is_reported(self):
        leaves = [
            path
            for path in self.paths
            if not any(other.startswith(path + "/") for other in self.paths)
        ]
        self.assertGreaterEqual(len(leaves), 5)
        for path in leaves:
            with self.subTest(path=path):
                found = problems(self.text, self.tree(without=path))
                self.assertTrue(found)
                for message in found:
                    self.assertTrue(message.endswith(f" {path}"), message)

    def test_empty_tree_reports_every_block(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        found = problems(self.text, pathlib.Path(tmp.name))
        self.assertGreaterEqual(len(found), 4, found)


class RuleTest(unittest.TestCase):
    """The rule, on text built here and a small tree in a temporary
    directory."""

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = pathlib.Path(tmp.name)
        (self.root / "tools" / "go").mkdir(parents=True)
        (self.root / "data").mkdir()
        (self.root / "tools" / "run.py").touch()
        (self.root / "tools" / "go" / "needs.txt").touch()
        (self.root / "build.sh").touch()

    def found(self, *lines: str) -> list[str]:
        return problems(block(*lines), self.root)

    def test_words_that_are_paths(self):
        for word in (
            ".",
            "..",
            "./data",
            "../data",
            "data/",
            "tools/run.py",
            "run.py",
            "needs.txt",
            ".hidden.cfg",
            "go.mod",
            "a/b/c",
            ".config/x",
        ):
            with self.subTest(word=word):
                self.assertTrue(names_a_path(word))

    def test_words_that_are_not_paths(self):
        for word in (
            "",
            "run",
            "install",
            "pip",
            "-r",
            "--json",
            "-o/x/y",
            "/usr/bin/env",
            "$HOME/report.json",
            "~/report.json",
            "`pwd`/x.py",
            "test_*.py",
            "file?.txt",
            "{a,b}.txt",
            "NAME=a/b.txt",
            "example.org/m/tools/go@latest",
            "example.org/m/tools/go",
            "https://example.org/a/b.json",
            "host:tools/run.py",
            "./...",
            "tools/...",
            "1.22",
        ):
            with self.subTest(word=word):
                self.assertFalse(names_a_path(word))

    def test_paths_that_exist_pass(self):
        self.assertEqual(
            self.found(
                "cd tools/go",
                "go run . ../../data",
                "python3 -m pip install -r needs.txt",
                "python3 ../run.py ../../data/ --list=needs.txt",
                "cd ../..",
                "./build.sh data > out.json 2>> log.txt",
                "python3 tools/run.py --json \"$HOME/report.json\" | sort",
            ),
            [],
        )

    def test_each_block_starts_in_the_root(self):
        text = block("cd tools/go") + block("python3 tools/run.py", "cat needs.txt")
        found = problems(text, self.root)
        self.assertEqual(len(found), 1, found)
        self.assertIn("needs.txt: no file or folder needs.txt", found[0])

    def test_cd_is_followed_line_by_line(self):
        found = self.found(
            "cd tools", "cd go", "cat needs.txt", "cd ..", "cat needs.txt"
        )
        self.assertEqual(
            found, ["line 8: needs.txt in tools: no file or folder tools/needs.txt"]
        )

    def test_cd_is_followed_within_a_line(self):
        self.assertEqual(self.found("cd tools/go && cat needs.txt; cat ../run.py"), [])
        found = self.found("cd tools && cat needs.txt")
        self.assertEqual(len(found), 1, found)

    def test_cd_in_parentheses_holds_until_they_close(self):
        self.assertEqual(
            self.found("(cd tools/go && cat needs.txt) && python3 tools/run.py"), []
        )
        found = self.found("(cd tools/go && cat needs.txt)", "cat needs.txt")
        self.assertEqual(found, ["line 5: needs.txt: no file or folder needs.txt"])

    def test_missing_cd_target_is_reported_once(self):
        """The commands that follow it are in a folder that does not
        exist: nothing more is said of them."""
        found = self.found("cd tools/gone", "go run . ../../data", "cat needs.txt")
        self.assertEqual(found, ["line 4: cd tools/gone: no folder tools/gone"])

    def test_cd_to_a_file_is_reported(self):
        found = self.found("cd tools/run.py")
        self.assertEqual(found, ["line 4: cd tools/run.py: no folder tools/run.py"])

    def test_cd_out_of_the_root_is_reported(self):
        found = self.found("cd tools", "cd ../..", "cat needs.txt")
        self.assertEqual(
            found, ["line 5: cd ../.. in tools: lies outside the repository"]
        )

    def test_argument_out_of_the_root_is_reported(self):
        found = self.found("cat ../data/x.json")
        self.assertEqual(found, ["line 4: ../data/x.json: lies outside the repository"])

    def test_cd_the_text_does_not_decide_ends_the_reading(self):
        for line in ("cd", "cd -", "cd /tmp", 'cd "$WORK"', "cd ~/work", "cd -P /tmp"):
            with self.subTest(line=line):
                self.assertEqual(self.found(line, "cat gone.txt", "cd gone"), [])

    def test_cd_with_an_option_is_followed(self):
        self.assertEqual(self.found("cd -P tools/go", "cat needs.txt"), [])
        found = self.found("cd -P tools/gone")
        self.assertEqual(found, ["line 4: cd tools/gone: no folder tools/gone"])

    def test_missing_argument_is_reported(self):
        for line, path in (
            ("python3 tools/ran.py", "tools/ran.py"),
            ("go run . ./dat", "dat"),
            ("pip install -r needs.txt", "needs.txt"),
            ("python3 tools/run.py --list=tools/go/need.txt", "tools/go/need.txt"),
            ("VERBOSE=1 python3 tools/run.py data/x.json", "data/x.json"),
            ("$ python3 run.py", "run.py"),
            ("./biuld.sh", "biuld.sh"),
            ("tools/run.sh data", "tools/run.sh"),
            ("sort < gone.txt", "gone.txt"),
            ("cat tools/run.py/", "tools/run.py"),
        ):
            with self.subTest(line=line):
                found = self.found(line)
                self.assertEqual(len(found), 1, found)
                self.assertTrue(found[0].startswith("line 4: "), found[0])
                self.assertTrue(found[0].endswith(f" {path}"), found[0])

    def test_line_joined_by_a_backslash_is_read_as_one_command(self):
        found = self.found("cd tools && \\", "  python3 ran.py \\", "  go/needs.txt")
        self.assertEqual(
            found, ["line 4: ran.py in tools: no file or folder tools/ran.py"]
        )

    def test_words_outside_the_tree_are_left_alone(self):
        self.assertEqual(
            self.found(
                "go run example.org/m/tools/gone@latest",
                "go test ./...",
                "curl -O https://example.org/gone/file.json",
                "python3 -m unittest discover -s gone -p 'test_*.py'",
                "python3 tools/run.py > gone/out.json",
                'cat "$HOME/gone.json" /etc/gone.conf',
                "echo done # see gone/file.txt",
                "# cd gone",
            ),
            [],
        )

    def test_only_shell_blocks_are_read(self):
        for fence, info in (
            ("```", ""),
            ("```", "text"),
            ("```", "json"),
            ("~~~", "go"),
        ):
            with self.subTest(info=info):
                text = f"{fence}{info}\ncd gone\ncat gone.txt\n{fence}\n"
                self.assertEqual(problems(text, self.root), [])
        self.assertEqual(problems("Run `cd gone` and `cat gone.txt`.\n", self.root), [])

    def test_every_shell_block_is_read(self):
        for fence, info in (
            ("```", "bash"),
            ("```", "sh"),
            ("~~~", "shell"),
            ("````", "zsh"),
            ("   ```", "bash title"),
        ):
            with self.subTest(info=info):
                text = f"{fence}{info}\ncd gone\n{fence.strip()}\n"
                self.assertEqual(
                    problems(text, self.root), ["line 2: cd gone: no folder gone"]
                )

    def test_block_that_is_never_closed_is_read_to_the_end(self):
        self.assertEqual(
            problems("```bash\ncat gone.txt\n", self.root),
            ["line 2: gone.txt: no file or folder gone.txt"],
        )

    def test_line_that_cannot_be_split_is_reported(self):
        found = self.found("echo 'no end", "cat gone.txt")
        self.assertEqual(len(found), 2, found)
        self.assertTrue(found[0].startswith("line 4: cannot be split"), found[0])
        self.assertTrue(found[1].startswith("line 5: gone.txt"), found[1])


if __name__ == "__main__":
    unittest.main()

#!/usr/bin/env python3
"""Regression tests for the parity gate, run as the program the check runs.

The unit suite beside the gate, parity/test_parity.py, calls the gate's
functions with canned verifier results. The tests here run
parity/parity.py itself, with the verifiers it starts, and read its exit
code, its output and the report it writes for --json.

One test runs the shipped script on the shipped tree. Every other test runs
a copy of the script in a temporary directory, beside copies of fixtures/
and the two verifiers. The script finds all of them from its own location,
so the copy reads only the temporary directory. Each report goes to a
temporary directory too, and each of these directories is removed when its
test ends. The Go verifier is built through the Go build cache, as in any
other run of the gate.

No test states how many fixtures there are; each reads them from the tree.

A failed gate and a crashed script both exit 1, so a test that expects a
failure also reads the divergences the report lists and requires an empty
stderr.

Run from the repository root:
    python3 scripts/test_parity.py -v
"""

from __future__ import annotations

import json
import os
import pathlib
import re
import shutil
import subprocess
import sys
import tempfile
import unittest

REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent
SCRIPT = pathlib.Path("scripts") / "parity" / "parity.py"
FIXTURES = pathlib.Path("fixtures")
GO_VERIFIER = pathlib.Path("verifiers") / "go"
PYTHON_VERIFIER = pathlib.Path("verifiers") / "python"
# The fixture set built into the Go verifier.
BUILTIN = GO_VERIFIER / "fixtures"
# The names the gate gives its verifier runs.
RUNS = ("go", "go-builtin", "python")

PASS_LINE = "PARITY: PASS (all implementations agree on gate, verdict, and category)"


def run_program(cwd: pathlib.Path, *args: str) -> subprocess.CompletedProcess:
    """Run a Python program from cwd. Neither it nor a program it starts
    writes bytecode."""
    return subprocess.run(
        [sys.executable, *args],
        cwd=cwd,
        env={**os.environ, "PYTHONDONTWRITEBYTECODE": "1", "PYTHONIOENCODING": "utf-8"},
        capture_output=True,
        encoding="utf-8",
    )


def run_gate(
    root: pathlib.Path, report: pathlib.Path
) -> tuple[subprocess.CompletedProcess, dict]:
    """Run the gate of the tree at root as the check does. Returns the run
    and the report it wrote."""
    result = run_program(root, str(SCRIPT), "--json", str(report))
    if not report.is_file():
        raise AssertionError(f"no report written\n{result.stdout}{result.stderr}")
    return result, json.loads(report.read_text(encoding="utf-8"))


def fixture_names(root: pathlib.Path) -> list[str]:
    return sorted(path.name for path in (root / FIXTURES).glob("*.json"))


def contents(root: pathlib.Path) -> dict[str, bytes]:
    """The bytes of every file directly in root and of every file in the
    folders the gate reads or runs a program in."""
    files = list(root.iterdir())
    for folder in (SCRIPT.parent, FIXTURES, GO_VERIFIER, PYTHON_VERIFIER):
        files += (root / folder).rglob("*")
    return {
        str(path.relative_to(root)): path.read_bytes()
        for path in files
        if path.is_file()
    }


class ParityGateTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.tmp = pathlib.Path(tmp.name)
        self.report = self.tmp / "parity-report.json"

    def assert_gate_passes(self, root: pathlib.Path) -> None:
        """The gate exits 0, and its report shows that every run saw every
        fixture and that nothing diverged."""
        result, report = run_gate(root, self.report)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual(result.stdout.splitlines()[-1], PASS_LINE)
        self.assertIs(report["agree"], True)
        self.assertEqual(report["divergences"], [])
        self.assertEqual(report["exitCodes"], {run: 0 for run in RUNS})
        names = fixture_names(root)
        self.assertTrue(names)
        self.assertEqual(sorted(report["fixtures"]), names)
        for name, row in report["fixtures"].items():
            with self.subTest(fixture=name):
                self.assertEqual(sorted(row), sorted(RUNS))
                for record in row.values():
                    self.assertEqual(record["gate"], "PASS")
                    self.assertIn(record["verdict"], ("ACCEPT", "REJECT"))


class ShippedTree(ParityGateTest):
    def test_gate_passes_and_leaves_the_tree_as_it_was(self):
        before = contents(REPO_ROOT)
        self.assert_gate_passes(REPO_ROOT)
        after = contents(REPO_ROOT)
        self.assertEqual(sorted(after), sorted(before))
        self.assertEqual([name for name in before if after[name] != before[name]], [])


class CopiedTree(ParityGateTest):
    """A copy of the script, the fixtures and both verifiers, made for each
    test."""

    def setUp(self):
        super().setUp()
        self.root = self.tmp / "tree"
        (self.root / SCRIPT).parent.mkdir(parents=True)
        shutil.copyfile(REPO_ROOT / SCRIPT, self.root / SCRIPT)
        for folder in (FIXTURES, GO_VERIFIER, PYTHON_VERIFIER):
            shutil.copytree(
                REPO_ROOT / folder,
                self.root / folder,
                ignore=shutil.ignore_patterns("__pycache__"),
            )

    def assert_gate_fails(self) -> list[str]:
        """The gate exits 1 without crashing, though every verifier run
        exits 0. Returns the divergences it reports."""
        result, report = run_gate(self.root, self.report)
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        self.assertEqual(result.stderr, "")
        self.assertIn("PARITY: FAIL", result.stdout.splitlines())
        self.assertNotIn(PASS_LINE, result.stdout)
        self.assertIs(report["agree"], False)
        self.assertEqual(report["exitCodes"], {run: 0 for run in RUNS})
        for divergence in report["divergences"]:
            self.assertIn(f"  - {divergence}", result.stdout.splitlines())
        return report["divergences"]

    def fixture_expecting(self, verdict: str) -> str:
        """The first fixture whose expected block pins the verdict."""
        for name in fixture_names(self.root):
            text = (self.root / FIXTURES / name).read_text(encoding="utf-8")
            if json.loads(text)["expected"]["verifyResult"] == verdict:
                return name
        self.fail(f"no fixture expects {verdict}")

    def change_python_result(self, name: str, pattern: str, new: str) -> None:
        """Put a program in the place of the copied Python verifier that
        prints what the verifier prints, but with the result it observed for
        one fixture changed. The program exits 0, so only the comparison of
        the verifiers can find the change."""
        folder = self.root / PYTHON_VERIFIER
        shipped = run_program(folder, "verify.py", "../../fixtures")
        self.assertEqual(shipped.returncode, 0, shipped.stdout + shipped.stderr)
        changed, count = re.subn(
            rf"(^PASS +\S*/{re.escape(name)} .*\n.*\n +observed: +){pattern}",
            rf"\g<1>{new}",
            shipped.stdout,
            flags=re.MULTILINE,
        )
        self.assertEqual(count, 1, shipped.stdout)
        (folder / "verify.py").write_text(
            f"import sys\n\nsys.stdout.write({ascii(changed)})\n", encoding="utf-8"
        )

    def test_unchanged_copy_passes(self):
        # The copy passes as it is made, so each failure below comes from
        # the one thing its test changes.
        self.assert_gate_passes(self.root)

    def test_changed_byte_in_the_builtin_set_fails(self):
        # The final newline becomes a space: the fixture still holds the same
        # JSON and every verifier still passes it, so the comparison of the
        # bytes is all that can fail.
        name = fixture_names(self.root)[0]
        path = self.root / BUILTIN / name
        data = path.read_bytes()
        self.assertEqual(data[-1:], b"\n")
        path.write_bytes(data[:-1] + b" ")
        [divergence] = self.assert_gate_fails()
        self.assertIn(
            f"verifiers/go/fixtures/{name} differs from fixtures/{name}", divergence
        )

    def test_file_missing_from_the_builtin_set_fails(self):
        name = fixture_names(self.root)[-1]
        (self.root / BUILTIN / name).unlink()
        missing, unseen = self.assert_gate_fails()
        self.assertIn(f"verifiers/go/fixtures/{name} is missing", missing)
        self.assertEqual(
            unseen, f"go-builtin fixture set mismatch: missing=['{name}'] extra=[]"
        )

    def test_verifiers_that_differ_on_a_verdict_fail(self):
        name = self.fixture_expecting("REJECT")
        self.change_python_result(name, r"REJECT\[.*", "ACCEPT")
        # An ACCEPT has no reject category, so the category differs as well.
        verdict, category = self.assert_gate_fails()
        self.assertTrue(verdict.startswith(f"{name}: verdict divergence "), verdict)
        self.assertIn("'python': 'ACCEPT'", verdict)
        self.assertTrue(category.startswith(f"{name}: category divergence "), category)

    def test_verifiers_that_differ_on_a_reject_category_fail(self):
        name = self.fixture_expecting("REJECT")
        self.change_python_result(name, r"REJECT\[[A-Z_]+", "REJECT[OTHER_CATEGORY")
        [divergence] = self.assert_gate_fails()
        self.assertTrue(
            divergence.startswith(f"{name}: category divergence "), divergence
        )
        self.assertIn("'python': 'OTHER_CATEGORY'", divergence)


if __name__ == "__main__":
    unittest.main()

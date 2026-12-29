#!/usr/bin/env python3
"""Regression tests for the Go verifier's run with no arguments.

The first command the README gives runs the Go verifier with no arguments.
The README says that this run verifies the fixture set built into the
verifier (verifiers/go/fixtures), that its first line of output names the
module version, and that its summary reports every fixture passing. The
tests here read that run's own output:

- the shipped module: exit code 0, a first line that counts the built-in
  fixtures and names the module path and version, one PASS line for each
  *.json file in verifiers/go/fixtures, and a summary with 0 fail;
- a copy of the module in which one built-in fixture expects another
  result: a FAIL line for that fixture alone, a summary that counts it and
  a nonzero exit code. The same copy without the change passes.

The version depends on how the verifier was obtained and on the Go release
that built it, so the tests hold its form and not its value. No test states
how many fixtures there are.

The repository's own files are only read. The copy goes to a temporary
directory that is removed when the test ends.

Run from the repository root:
    python3 scripts/test_go_builtin_run.py -v
"""

from __future__ import annotations

import json
import os
import pathlib
import re
import shutil
import subprocess
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parent.parent
MODULE = ROOT / "verifiers" / "go"

# A module version as the Go toolchain records it in a binary: "(devel)" for
# a build from a source tree, else a semantic version, which a pre-release or
# pseudo-version suffix and build metadata may follow.
VERSION = r"(?:\(devel\)|v\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?)"

# The first line the verifier prints for a fixture: status, path, and then
# the fixture type in brackets or an error in parentheses.
STATUS_LINE = re.compile(r"^(PASS|FAIL)  (.+?)  [\[(]", re.MULTILINE)


def builtin_names(module: pathlib.Path) -> list[str]:
    """The names of the fixtures built into the verifier at `module`."""
    return sorted(path.name for path in (module / "fixtures").glob("*.json"))


def module_path(module: pathlib.Path) -> str:
    """The module path the go.mod at `module` declares."""
    text = (module / "go.mod").read_text(encoding="utf-8")
    return re.search(r"^module\s+(\S+)", text, re.MULTILINE)[1]


def run(module: pathlib.Path) -> subprocess.CompletedProcess:
    """One run of the verifier at `module` with no arguments."""
    return subprocess.run(
        ["go", "run", "."],
        cwd=module,
        capture_output=True,
        encoding="utf-8",
    )


class BuiltinRunTests(unittest.TestCase):
    def assert_report(
        self, result: subprocess.CompletedProcess, module: pathlib.Path, failed: list[str]
    ) -> None:
        """The first line of the run names the module version, each built-in
        fixture is reported once, FAIL for those in `failed` and PASS for the
        others, and the last line counts them."""
        output = result.stdout + result.stderr
        names = builtin_names(module)
        self.assertTrue(names, "no built-in fixture")
        lines = result.stdout.splitlines()
        self.assertTrue(lines, output)

        self.assertRegex(
            lines[0],
            rf"\Averifying the {len(names)} fixtures built into"
            rf" {re.escape(module_path(module))} {VERSION}\Z",
        )
        reported = [
            (pathlib.PurePosixPath(path).name, status)
            for status, path in STATUS_LINE.findall(result.stdout)
        ]
        wanted = [(name, "FAIL" if name in failed else "PASS") for name in names]
        self.assertEqual(sorted(reported), wanted, output)
        self.assertEqual(
            lines[-1],
            f"summary: {len(names) - len(failed)} pass, {len(failed)} fail"
            f" ({len(names)} fixtures)",
            output,
        )


class ShippedModuleTest(BuiltinRunTests):
    def test_run_names_the_version_and_passes_every_builtin_fixture(self):
        result = run(MODULE)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assert_report(result, MODULE, [])


class CopiedModuleTest(BuiltinRunTests):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.module = pathlib.Path(tmp.name) / "go"
        shutil.copytree(MODULE, self.module)

    def test_unchanged_copy_passes(self):
        result = run(self.module)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assert_report(result, self.module, [])

    def test_changed_expected_outcome_fails_that_fixture_alone(self):
        for verdict, other in (("ACCEPT", "REJECT"), ("REJECT", "ACCEPT")):
            with self.subTest(expects=verdict, changed_to=other):
                path, original = self.fixture_expecting(verdict)
                fixture = json.loads(original)
                fixture["expected"] = {"verifyResult": other}
                path.write_text(json.dumps(fixture, indent=2) + "\n", encoding="utf-8")
                result = run(self.module)
                path.write_bytes(original)

                self.assertNotEqual(result.returncode, 0, result.stdout + result.stderr)
                self.assert_report(result, self.module, [path.name])
                # The verifier still observes what the shipped fixture
                # expects: only the expectation was changed.
                self.assertRegex(
                    result.stdout,
                    rf"(?m)^FAIL  fixtures/{re.escape(path.name)}  .*\n"
                    rf" +expected: {other}\n +observed: {verdict}\b",
                )

    def fixture_expecting(self, verdict: str) -> tuple[pathlib.Path, bytes]:
        """The path and bytes of the copy's first built-in fixture that
        expects `verdict`."""
        for name in builtin_names(self.module):
            path = self.module / "fixtures" / name
            content = path.read_bytes()
            if json.loads(content)["expected"]["verifyResult"] == verdict:
                return path, content
        self.fail(f"no built-in fixture expects {verdict}")


if __name__ == "__main__":
    unittest.main()

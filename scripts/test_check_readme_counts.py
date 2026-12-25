#!/usr/bin/env python3
"""Regression tests for the README count claims and unit-suite commands
check_readme_counts.py reads.

Each test runs check_readme_counts.main() against a README.md and a
conformance.yml written for the test, and the shipped fixtures/ and
docs/fixtures.md.

A count test changes one count claim in a copy of the shipped README.md and
reads it against a copy of .github/workflows/conformance.yml.

A unit-suite test does not depend on which unit suites the shipped workflow
runs, or on which commands the shipped README gives. It builds both texts
here: the workflow from WORKFLOW_BASE and the steps GO_STEP and PYTHON_STEP,
and the README from the shipped one with its Continuous verification section
replaced by section(). So the same tests hold while the workflow runs
neither suite and the section gives both commands, and after the workflow
runs both and the section gives neither. test_shipped_readme_passes is the
one test that reads the shipped section against the shipped workflow.

Run from the repository root:
    python3 scripts/test_check_readme_counts.py -v
"""

from __future__ import annotations

import contextlib
import io
import json
import pathlib
import tempfile
import unittest
from unittest import mock

import check_readme_counts as crc

SHIPPED = crc.README.read_text(encoding="utf-8")
WORKFLOW = crc.WORKFLOW.read_text(encoding="utf-8")
HEADING = f"## {crc.CI_SECTION}\n"
GO_SUITE = "(cd verifiers/go && go test ./...)\n"
PYTHON_SUITE = "(cd verifiers/python && python3 -m unittest test_verify)\n"
GO = "verifiers/go"
PYTHON = "verifiers/python"

# A workflow that runs both verifiers over the fixtures and neither unit
# suite: `go run` is not `go test`, and verify.py is not test_verify.
WORKFLOW_BASE = """\
name: Conformance

on:
  pull_request:

permissions:
  contents: read

jobs:
  conformance:
    runs-on: ubuntu-latest
    steps:
      - name: Go verifier over fixtures
        working-directory: verifiers/go
        run: go run . ../../fixtures

      - name: Python verifier over fixtures
        working-directory: verifiers/python
        run: python3 verify.py ../../fixtures
"""
GO_STEP = """
      - name: Go verifier unit suite
        working-directory: verifiers/go
        run: go test ./...
"""
PYTHON_STEP = """
      - name: Python verifier unit suite
        working-directory: verifiers/python
        run: python3 -m unittest -v test_verify
"""
# Each unit suite by its directory: the line that gives its command in a
# README code block, the command as a README writes it inline, and the
# workflow step that runs it.
SUITES = {
    GO: (GO_SUITE, "`go test ./...`", GO_STEP),
    PYTHON: (PYTHON_SUITE, "`python3 -m unittest test_verify`", PYTHON_STEP),
}
OUTCOMES = [
    json.loads(path.read_text(encoding="utf-8"))["expected"]["verifyResult"]
    for path in sorted(crc.FIXTURES.glob("*.json"))
]
N = len(OUTCOMES)
ACCEPT = OUTCOMES.count("ACCEPT")
REJECT = OUTCOMES.count("REJECT")


def line_of(needle: str) -> int:
    """1-based README line of the single occurrence of `needle`."""
    assert SHIPPED.count(needle) == 1, f"{needle!r} occurs {SHIPPED.count(needle)} times"
    return SHIPPED.count("\n", 0, SHIPPED.index(needle)) + 1


def mutate(needle: str, replacement: str) -> str:
    line_of(needle)
    return SHIPPED.replace(needle, replacement)


def workflow_running(*directories: str) -> str:
    """A workflow that runs the unit suites of `directories` and no other."""
    return WORKFLOW_BASE + "".join(SUITES[directory][2] for directory in directories)


def section(*directories: str, prose: str = "") -> str:
    """The body of a Continuous verification section that gives, in one code
    block, the commands of the unit suites of `directories`. With none it
    has no code block. `prose` follows the list of checks."""
    body = (
        "\nThe workflow runs these checks:\n\n"
        f"1. Both reference verifiers must report `{N} pass, 0 fail`.\n"
    )
    if prose:
        body += f"\n{prose}\n"
    if directories:
        commands = "".join(SUITES[directory][0] for directory in directories)
        body += f"\nRun after changing a verifier:\n\n```bash\n{commands}```\n"
    return body + "\n"


def readme_with(body: str, later: str = "") -> str:
    """The shipped README with the body of its Continuous verification
    section replaced by `body`, and `later` added after its last section.
    What the shipped section gives does not reach the result."""
    assert SHIPPED.count(HEADING) == 1, f"{HEADING!r} occurs {SHIPPED.count(HEADING)} times"
    start = SHIPPED.index(HEADING) + len(HEADING)
    following = SHIPPED.find("\n## ", start)
    rest = SHIPPED[following + 1 :] if following != -1 else ""
    return SHIPPED[:start] + body + rest + later


def line_in(text: str, needle: str) -> int:
    """1-based line of the single occurrence of `needle` in `text`."""
    assert text.count(needle) == 1, f"{needle!r} occurs {text.count(needle)} times"
    return text.count("\n", 0, text.index(needle)) + 1


def run_main(text: str, workflow: str = WORKFLOW) -> tuple[int, str, str]:
    """main()'s exit code, stdout and stderr with README.md replaced by
    `text` and conformance.yml by `workflow`."""
    with tempfile.TemporaryDirectory() as tmp:
        readme = pathlib.Path(tmp) / "README.md"
        readme.write_text(text, encoding="utf-8")
        conformance = pathlib.Path(tmp) / "conformance.yml"
        conformance.write_text(workflow, encoding="utf-8")
        out = io.StringIO()
        err = io.StringIO()
        with mock.patch.object(crc, "README", readme), mock.patch.object(
            crc, "WORKFLOW", conformance
        ), contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = crc.main()
    return code, out.getvalue(), err.getvalue()


def run_with_readme(text: str, workflow: str = WORKFLOW) -> tuple[int, str]:
    """main()'s exit code and stderr with README.md replaced by `text` and
    conformance.yml by `workflow`."""
    code, _, err = run_main(text, workflow)
    return code, err


class ReadmeCountsTest(unittest.TestCase):
    def assertFailsAt(
        self, text: str, line: int, message: str, workflow: str = WORKFLOW
    ) -> None:
        code, err = run_with_readme(text, workflow)
        self.assertEqual(code, 1, err)
        self.assertIn(f"README.md:{line}: {message}", err)

    def test_shipped_readme_passes(self) -> None:
        code, err = run_with_readme(SHIPPED)
        self.assertEqual(code, 0, err)

    def test_summary_counts_are_read(self) -> None:
        needle = f"summary: {N} pass, 0 fail ({N} fixtures)"
        text = mutate(needle, f"summary: {N - 1} pass, 0 fail ({N - 1} fixtures)")
        self.assertFailsAt(text, line_of(needle), f"README claims `{N - 1} pass`")
        self.assertFailsAt(text, line_of(needle), f"README claims {N - 1} fixtures")

    def test_summary_fixture_count_alone_is_read(self) -> None:
        needle = f"({N} fixtures)"
        text = mutate(needle, f"({N - 1} fixtures)")
        self.assertFailsAt(text, line_of(needle), f"README claims {N - 1} fixtures")

    def test_summary_fail_count_is_read(self) -> None:
        needle = f"summary: {N} pass, 0 fail"
        text = mutate(needle, f"summary: {N} pass, 1 fail")
        self.assertFailsAt(text, line_of(needle), "README claims `1 fail`, expected 0")

    def test_accept_reject_split_is_read(self) -> None:
        needle = f"({ACCEPT} ACCEPT, {REJECT} REJECT)"
        text = mutate(needle, f"({ACCEPT + 1} ACCEPT, {REJECT - 1} REJECT)")
        self.assertFailsAt(
            text, line_of(needle), f"README claims {ACCEPT + 1} ACCEPT, {REJECT - 1} REJECT"
        )

    def test_missing_accept_reject_split_is_reported(self) -> None:
        code, err = run_with_readme(mutate(f" ({ACCEPT} ACCEPT, {REJECT} REJECT)", ""))
        self.assertEqual(code, 1, err)
        self.assertIn("no `(N ACCEPT, M REJECT)` claim found in README", err)

    def test_cosigner_example_is_read(self) -> None:
        needle = f"python={N} pass, 0 fail"
        text = mutate(needle, f"python={N - 1} pass, 0 fail")
        self.assertFailsAt(text, line_of(needle), f"README claims `{N - 1} pass`")

    def test_wrapped_pass_fail_claim_is_read(self) -> None:
        needle = f"`{N} pass, 0 fail`"
        text = mutate(needle, f"`{N - 1} pass,\n   0 fail`")
        self.assertFailsAt(text, line_of(needle), f"README claims `{N - 1} pass`")

    def test_table_row_names_its_line(self) -> None:
        needle = f"ML-DSA-65 | {N} / {N} PASS"
        text = mutate(needle, f"ML-DSA-65 | {N - 1} / {N - 1} PASS")
        self.assertFailsAt(
            text, line_of(needle), f"README implementations table claims {N - 1} / {N - 1} PASS"
        )

    def assertPasses(self, text: str, workflow: str) -> None:
        code, err = run_with_readme(text, workflow)
        self.assertEqual(code, 0, err)

    def test_unit_suite_the_workflow_does_not_run_must_be_given(self) -> None:
        for directory, other in ((GO, PYTHON), (PYTHON, GO)):
            with self.subTest(directory=directory):
                text = readme_with(section(other))
                code, err = run_with_readme(text, workflow_running())
                self.assertEqual(code, 1, err)
                self.assertIn(
                    f"README.md:{line_in(text, HEADING)}: conformance.yml does not "
                    f"run the {directory} unit suite",
                    err,
                )
                self.assertNotIn(f"the {other} unit suite", err)

    def test_section_without_a_code_block_fails_for_each_suite_not_run(self) -> None:
        text = readme_with(section())
        for directory in SUITES:
            with self.subTest(directory=directory):
                self.assertFailsAt(
                    text,
                    line_in(text, HEADING),
                    f"conformance.yml does not run the {directory} unit suite",
                    workflow_running(),
                )

    def test_unit_suite_the_workflow_runs_must_not_be_given(self) -> None:
        text = readme_with(section(GO, PYTHON))
        for directory, other in ((GO, PYTHON), (PYTHON, GO)):
            with self.subTest(directory=directory):
                code, err = run_with_readme(text, workflow_running(directory))
                self.assertEqual(code, 1, err)
                self.assertIn(
                    f"README.md:{line_in(text, SUITES[directory][0])}: conformance.yml "
                    f"runs the {directory} unit suite",
                    err,
                )
                self.assertNotIn(f"the {other} unit suite", err)

    def test_both_unit_suites_run_and_given_fail_at_their_lines(self) -> None:
        text = readme_with(section(GO, PYTHON))
        for directory, (suite, _, _) in SUITES.items():
            with self.subTest(directory=directory):
                self.assertFailsAt(
                    text,
                    line_in(text, suite),
                    f"conformance.yml runs the {directory} unit suite",
                    workflow_running(GO, PYTHON),
                )

    def test_unit_suite_the_workflow_runs_may_be_left_out(self) -> None:
        for directory, other in ((GO, PYTHON), (PYTHON, GO)):
            with self.subTest(directory=directory):
                self.assertPasses(readme_with(section(other)), workflow_running(directory))
        with self.subTest("both run, no code block"):
            self.assertPasses(readme_with(section()), workflow_running(GO, PYTHON))

    def test_workflow_comment_is_not_a_run(self) -> None:
        comments = {
            "after the steps": "  # go test ./... and test_verify\n",
            "a step commented out": (
                "\n      # - name: unit suites\n"
                "      #   run: go test ./... && python3 -m unittest test_verify\n"
            ),
        }
        for case, comment in comments.items():
            workflow = workflow_running() + comment
            with self.subTest(case=case, section="gives both"):
                self.assertPasses(readme_with(section(GO, PYTHON)), workflow)
            for directory in SUITES:
                with self.subTest(case=case, section="gives neither", directory=directory):
                    text = readme_with(section())
                    self.assertFailsAt(
                        text,
                        line_in(text, HEADING),
                        f"conformance.yml does not run the {directory} unit suite",
                        workflow,
                    )

    def test_command_outside_the_section_code_blocks_is_not_given(self) -> None:
        for directory, other in ((GO, PYTHON), (PYTHON, GO)):
            suite, inline, _ = SUITES[directory]
            cases = {
                "inline in the section": readme_with(
                    section(other, prose=f"Run {inline} in {directory}.")
                ),
                "in a later section": readme_with(
                    section(other), later=f"\n## Unit suites\n\n```bash\n{suite}```\n"
                ),
            }
            for case, text in cases.items():
                with self.subTest(directory=directory, case=case):
                    # The command is in the README, and only outside the
                    # section's code blocks.
                    self.assertIn(inline.strip("`"), text)
                    self.assertFailsAt(
                        text,
                        line_in(text, HEADING),
                        f"conformance.yml does not run the {directory} unit suite",
                        workflow_running(),
                    )

    def test_built_section_passes_where_the_cases_above_fail(self) -> None:
        # The texts the failing cases start from pass once the section
        # gives exactly the suites the workflow does not run, so each
        # failure above comes from the one thing its case changes.
        self.assertPasses(readme_with(section(GO, PYTHON)), workflow_running())
        self.assertPasses(
            readme_with(section(GO, PYTHON), later="\n## Unit suites\n\nNone.\n"),
            workflow_running(),
        )

    def test_summary_names_the_suites_the_workflow_runs_and_does_not_run(self) -> None:
        # The closing line says of each suite what the workflow does with
        # it, so it is true with neither suite run, with both and with one.
        lead = f"README {crc.CI_SECTION}: conformance.yml "
        cases = [
            (
                (),
                (GO, PYTHON),
                "does not run the verifiers/go and verifiers/python unit suites, "
                "and the section's code blocks give their commands",
            ),
            (
                (GO, PYTHON),
                (),
                "runs the verifiers/go and verifiers/python unit suites, "
                "and the section's code blocks leave them out",
            ),
            (
                (GO,),
                (PYTHON,),
                "runs the verifiers/go unit suite, and the section's code blocks "
                "leave it out; it does not run the verifiers/python unit suite, "
                "and the section's code blocks give its command",
            ),
            (
                (PYTHON,),
                (GO,),
                "runs the verifiers/python unit suite, and the section's code blocks "
                "leave it out; it does not run the verifiers/go unit suite, "
                "and the section's code blocks give its command",
            ),
        ]
        for run, given, said in cases:
            with self.subTest(run=run):
                code, out, err = run_main(readme_with(section(*given)), workflow_running(*run))
                self.assertEqual(code, 0, err)
                self.assertEqual(out.splitlines()[-1], lead + said)

    def test_summary_does_not_say_a_suite_the_workflow_runs_is_not_run(self) -> None:
        code, out, err = run_main(readme_with(section()), workflow_running(GO, PYTHON))
        self.assertEqual(code, 0, err)
        last = out.splitlines()[-1]
        self.assertNotIn("does not run", last)
        self.assertNotIn("give", last)

    def test_suites_run_reads_the_workflow_text(self) -> None:
        cases = {
            "neither": (workflow_running(), []),
            "go": (workflow_running(GO), [GO]),
            "python": (workflow_running(PYTHON), [PYTHON]),
            "both": (workflow_running(PYTHON, GO), [GO, PYTHON]),
            "comment": (workflow_running() + "  # go test ./... and test_verify\n", []),
        }
        for case, (workflow, expected) in cases.items():
            with self.subTest(case=case), tempfile.TemporaryDirectory() as tmp:
                conformance = pathlib.Path(tmp) / "conformance.yml"
                conformance.write_text(workflow, encoding="utf-8")
                with mock.patch.object(crc, "WORKFLOW", conformance):
                    self.assertEqual(crc.suites_run(), expected)

    def test_missing_ci_section_is_reported(self) -> None:
        code, err = run_with_readme(mutate(f"## {crc.CI_SECTION}\n", "## CI\n"))
        self.assertEqual(code, 1, err)
        self.assertIn(f"no `## {crc.CI_SECTION}` section found in README", err)


if __name__ == "__main__":
    unittest.main()

#!/usr/bin/env python3
"""Regression tests for the edges of a trust proof's validity window.

The fixtures hold one trust proof well inside its validity window and one
well past it. Two independent implementations differ most easily at the
edges, where one may compare inclusively and the other exclusively. The
tests here run both verifiers on copies of trust-proof-baseline.json with the
verifier's clock (`clockRfc3339`) at, just outside and well past those edges,
and require the same verdict and reject category from both, and the verdict
that VERDICTS below gives for the instant.

The instants are computed from the fixture's own issuedAt and expiresAt. A
copy differs from the shipped text in the clock and, where the verdict is a
REJECT, in the expected outcome; the text of the signed proof is the shipped
one.

Each verifier runs as test_verifier_exit.py runs it, in its own directory,
with the one copy as its argument. Each copy is in a temporary directory; the
repository's own files are only read.

Run from any directory:
    python3 scripts/test_clock_boundaries.py -v
"""

from __future__ import annotations

import datetime
import functools
import json
import pathlib
import subprocess
import tempfile
import unittest

import test_single_defect
import test_verifier_arguments
import test_verifier_exit

BASELINE = "trust-proof-baseline.json"

VERIFIERS = test_verifier_arguments.VERIFIERS

TIME_FORMAT = test_single_defect.TIME_FORMAT

SECOND = datetime.timedelta(seconds=1)
DAY = datetime.timedelta(days=1)

ACCEPT = ("ACCEPT", "")
EXPIRED = ("REJECT", "EXPIRED")

# Each instant: the member of the proof it is measured from, and how far from
# it the clock is.
INSTANTS = {
    "one second before issuedAt": ("issuedAt", -SECOND),
    "exactly issuedAt": ("issuedAt", 0 * SECOND),
    "exactly expiresAt": ("expiresAt", 0 * SECOND),
    "one second after expiresAt": ("expiresAt", SECOND),
    "one day after expiresAt": ("expiresAt", DAY),
}

# The result and reject category both verifiers must give at each instant.
VERDICTS = {
    # Neither docs/how-it-works.md nor the vendored trust-proof-v1 schema
    # states a verdict for a clock at or before issuedAt, or a tolerance for
    # one. The document lists the steps that compare times, and none of them
    # compares the clock with issuedAt. These two are the verdict that both
    # verifiers share, pinned as it is; no text here requires it.
    "one second before issuedAt": ACCEPT,
    "exactly issuedAt": ACCEPT,
    # docs/how-it-works.md, "Fractions of a second": a clock that is read as
    # the expiry time is ACCEPT, and a clock a microsecond after it is
    # EXPIRED. So the edge is inclusive and there is no clock tolerance
    # after it.
    "exactly expiresAt": ACCEPT,
    "one second after expiresAt": EXPIRED,
    "one day after expiresAt": EXPIRED,
}


def clock_at(instant: str) -> str:
    """The clock for the instant, from the shipped proof's own window."""
    member, offset = INSTANTS[instant]
    written = json.loads(test_single_defect.shipped(BASELINE))["trustProof"][member]
    edge = datetime.datetime.strptime(written, TIME_FORMAT)
    return (edge + offset).strftime(TIME_FORMAT)


def replace_once(text: str, old: str, new: str) -> str:
    if text.count(old) != 1:
        raise AssertionError(f"{BASELINE}: {old} is there {text.count(old)} times, not once")
    return text.replace(old, new)


def copy_at(instant: str) -> str:
    """The shipped text with the clock at the instant, expecting the verdict
    VERDICTS gives for it."""
    text = test_single_defect.shipped(BASELINE)
    shipped_clock = json.loads(text)["verifierState"]["clockRfc3339"]
    text = replace_once(
        text,
        f'"clockRfc3339": {json.dumps(shipped_clock)}',
        f'"clockRfc3339": {json.dumps(clock_at(instant))}',
    )
    result, category = VERDICTS[instant]
    if result == "REJECT":
        text = replace_once(
            text,
            '"verifyResult": "ACCEPT"',
            f'"verifyResult": "REJECT",\n    "rejectCategory": {json.dumps(category)}',
        )
    return text


def proof_text(text: str) -> str:
    """The signed proof as it is written in the text of a fixture."""
    _, name, rest = text.partition('"trustProof": ')
    if not name:
        raise AssertionError(f"{BASELINE}: no trustProof member")
    _, end = json.JSONDecoder().raw_decode(rest)
    return rest[:end]


@functools.lru_cache(maxsize=None)
def run_at(label: str, instant: str) -> subprocess.CompletedProcess:
    """One run of the named verifier on the copy for the instant. A run is
    kept, so the cases that read the same run start it once."""
    verifier = VERIFIERS[label]
    with tempfile.TemporaryDirectory() as tmp:
        path = pathlib.Path(tmp) / BASELINE
        path.write_bytes(copy_at(instant).encode("utf-8"))
        return verifier.run_verifier(verifier, path)


def outputs(instant: str) -> str:
    """The instant and what each verifier printed, for a failure message."""
    parts = [f"clock {clock_at(instant)}, {instant}"]
    for label in VERIFIERS:
        result = run_at(label, instant)
        parts.append(f"{label} (exit {result.returncode}):\n{result.stdout}{result.stderr}")
    return "\n".join(parts)


class ClockBoundariesTest(unittest.TestCase):
    def observed(self, label: str, instant: str) -> tuple[str, str]:
        """The result and reject category the verifier observed."""
        found = test_verifier_arguments.verdicts(run_at(label, instant))
        self.assertEqual([verdict[0] for verdict in found], [BASELINE], outputs(instant))
        [(_, _, _, result, category)] = found
        return result, category

    def test_copies_differ_in_the_clock_and_expected_outcome_alone(self):
        shipped_text = test_single_defect.shipped(BASELINE)
        self.assertEqual(json.loads(shipped_text)["expected"], {"verifyResult": "ACCEPT"})
        for instant, (result, category) in VERDICTS.items():
            with self.subTest(instant=instant):
                text = copy_at(instant)
                self.assertEqual(proof_text(text), proof_text(shipped_text))
                wanted = json.loads(shipped_text)
                wanted["verifierState"]["clockRfc3339"] = clock_at(instant)
                wanted["expected"] = {"verifyResult": result}
                if category:
                    wanted["expected"]["rejectCategory"] = category
                self.assertEqual(json.loads(text), wanted)

    def test_both_verifiers_agree_at_every_instant(self):
        for instant in INSTANTS:
            with self.subTest(instant=instant):
                self.assertEqual(
                    self.observed("go", instant),
                    self.observed("python", instant),
                    outputs(instant),
                )

    def test_each_verifier_gives_the_pinned_verdict(self):
        for instant, verdict in VERDICTS.items():
            for label in VERIFIERS:
                with self.subTest(instant=instant, verifier=label):
                    self.assertEqual(self.observed(label, instant), verdict, outputs(instant))
                    # The copy expects that verdict, so the run passes too.
                    result = run_at(label, instant)
                    self.assertEqual(result.returncode, 0, outputs(instant))
                    test_verifier_exit.VerifierExitTests.assert_report(
                        self, result, [BASELINE], []
                    )


if __name__ == "__main__":
    unittest.main()

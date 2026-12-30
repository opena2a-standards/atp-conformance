#!/usr/bin/env python3
"""Regression tests for the signed content of the Signed Tree Head fixture.

transparency-log-sth.json expects ACCEPT. test_sth_signature.py holds that a
copy with only its signature changed is refused. The tests here hold the
other half: the signature is left exactly as shipped and what it was made
over is changed, in a copy that still expects ACCEPT.

docs/how-it-works.md ("Signed Tree Head: literal reading of §5.6") says what
the signature covers: the 32 raw bytes that `rootHash` decodes to, and
nothing else. docs/fixtures.md describes the fixture the same way. So the
members of the fixture's tree head are these:

- `rootHash` is the one signed member. test_sth_signature.py changes its
  last hex digit, which is in the last of its 32 bytes. A verifier that
  checked the signature over only a part of those bytes could still refuse
  that one copy. The tests here change each of the 32 bytes in turn, by the
  first of its two hex digits, and also put in the root hash of each other
  tree head the suite ships: a root the same key did sign, with a signature
  of its own, under the signature of this one. Each value keeps the
  `SHA256:` prefix and 64 lower-case hex digits, so it is a well-formed root
  hash that this signature was not made over;
- `treeSize` and `timestamp` are not signed, and no refusal is asserted for
  them. The scope note says of the signature that "it does NOT also cover
  `treeSize` and `timestamp`", and that a rewritten `treeSize` or
  `timestamp` "would not break the signature". It records that as an open
  question about the specification, which a test here must not settle;
- `signedBy` is not signed either, by the same note: the signature is "over
  the raw root-hash bytes only". No refusal is asserted for it;
- `signature` is the signature itself, and test_sth_signature.py holds it.

One test holds the shipped tree head to these five members, so a member
added later has to be placed in this list.

All other text of the fixture stays as shipped. Each verifier must accept
the copy without a change, and for a copy with one must report no PASS, a
FAIL that names the signature, and a nonzero exit. Both must give the same
verdict and the same reject category, which are read from their output.

Each verifier runs as test_verifier_exit.py runs it, in its own directory,
with the one copy as its argument. Each copy is in a temporary directory;
the repository's own files are only read.

Run from any directory:
    python3 scripts/test_sth_signed_members.py -v
"""

from __future__ import annotations

import concurrent.futures
import functools
import json
import pathlib
import subprocess
import tempfile
import unittest

import test_single_defect
import test_sth_signature
import test_verifier_arguments
import test_verifier_exit

STH = test_sth_signature.STH
assert STH == "transparency-log-sth.json"

PREFIX = test_sth_signature.PREFIX
NOT_VERIFIED = test_sth_signature.NOT_VERIFIED

# The member the signature covers, by the scope note.
SIGNED = "rootHash"

# The members the same note leaves outside the signature. No copy changes
# one of them and no refusal is asserted for one: see the text above.
NOT_SIGNED = ("treeSize", "timestamp", "signedBy")

# The other tree heads the suite ships, each in a fixture that expects
# ACCEPT: the fixture, its payload and the member that holds the head.
OTHER_HEADS = (
    ("transparency-inclusion-proof-valid.json", "inclusionProof", "signedTreeHead"),
    ("transparency-consistency-proof-valid.json", "consistencyProof", "fromSignedTreeHead"),
)

ROOT_BYTES = 32

shipped = test_single_defect.shipped
other_digit = test_sth_signature.other_digit


@functools.lru_cache(maxsize=None)
def run_on(label: str, text: str) -> subprocess.CompletedProcess:
    """One run of the named verifier with a single file of the given text.
    A run is kept, so the cases that read the same run start it once."""
    verifier = test_verifier_arguments.VERIFIERS[label]
    with tempfile.TemporaryDirectory() as tmp:
        copy = pathlib.Path(tmp) / STH
        copy.write_text(text, encoding="utf-8")
        return verifier.run_verifier(verifier, copy)


def start_runs(label: str, texts: list[str]) -> None:
    """Runs the named verifier on each text, each run on its own and the
    runs side by side, and keeps them: the cases that read them then do not
    wait for one run after another."""
    with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
        list(pool.map(functools.partial(run_on, label), texts))


class SignedTreeHeadSignedMembersTest(unittest.TestCase):
    # The helpers are taken on their own: a subclass would run the cases of
    # the files they come from here again.
    replace_once = test_single_defect.SingleDefectTests.replace_once
    head = test_sth_signature.SignedTreeHeadSignatureTest.head
    with_member_changed = test_sth_signature.SignedTreeHeadSignatureTest.with_member_changed

    def root_bytes(self, root_hash: str) -> bytes:
        """The 32 bytes a well-formed root hash decodes to."""
        self.assertRegex(root_hash, rf"\A{PREFIX}[0-9a-f]{{{2 * ROOT_BYTES}}}\Z")
        return bytes.fromhex(root_hash.removeprefix(PREFIX))

    def other_roots(self) -> dict[str, str]:
        """The root hash of each other shipped tree head, by where it is.
        Each is signed by the key that signed the fixture's own."""
        roots = {}
        for name, payload, member in OTHER_HEADS:
            fixture = json.loads(shipped(name))
            self.assertEqual(fixture["expected"], {"verifyResult": "ACCEPT"})
            other = fixture[payload][member]
            self.assertEqual(other["signedBy"], self.head()["signedBy"])
            roots[f"the root hash of {payload}.{member} in {name}"] = other[SIGNED]
        return roots

    def altered(self) -> dict[str, str]:
        """Each altered copy by the name of its one change. A copy differs
        from the shipped text in the signed member alone."""
        head = self.head()
        original = head[SIGNED]
        digits = original.removeprefix(PREFIX)
        values = {}
        for byte in range(ROOT_BYTES):
            at = 2 * byte
            values[f"byte {byte} of {SIGNED}"] = (
                PREFIX + digits[:at] + other_digit(digits[at]) + digits[at + 1 :]
            )
        values.update(self.other_roots())

        copies = {}
        for change, value in values.items():
            self.assertNotEqual(self.root_bytes(value), self.root_bytes(original), change)
            text = self.with_member_changed(SIGNED, value)
            # with_member_changed holds every other member to the shipped
            # one; the signature is named here because it is the point.
            self.assertEqual(json.loads(text)["signedTreeHead"]["signature"], head["signature"])
            copies[change] = text
        self.assertEqual(len(set(copies.values())), len(copies))
        return copies

    def altered_and_run(self, *labels: str) -> dict[str, str]:
        """The altered copies, once each named verifier has run on each."""
        copies = self.altered()
        for label in labels:
            start_runs(label, list(copies.values()))
        return copies

    def assert_accepted(self, label: str) -> tuple:
        """The verifier accepts the unaltered copy, reports PASS and exits
        0. Returns the verdict it reports."""
        result = run_on(label, shipped(STH))
        output = result.stdout + result.stderr
        self.assertEqual(result.returncode, 0, output)
        test_verifier_exit.VerifierExitTests.assert_report(self, result, [STH], [])
        [verdict] = test_verifier_arguments.verdicts(result)
        self.assertEqual(verdict, (STH, "PASS", "ACCEPT", "ACCEPT", ""), output)
        return verdict

    def assert_refused(self, label: str, text: str) -> tuple:
        """The verifier rejects the altered copy because its signature did
        not verify, reports FAIL and no PASS, and exits nonzero. Returns the
        verdict it reports, which holds the reject category."""
        result = run_on(label, text)
        output = result.stdout + result.stderr
        self.assertNotEqual(result.returncode, 0, output)
        self.assertNotRegex(result.stdout, r"(?m)^PASS\b")
        test_verifier_exit.VerifierExitTests.assert_report(self, result, [STH], [STH])
        [verdict] = test_verifier_arguments.verdicts(result)
        category = verdict[-1]
        self.assertEqual(verdict, (STH, "FAIL", "ACCEPT", "REJECT", category), output)
        self.assertIn(category, test_verifier_exit.CATEGORIES, output)
        self.assertRegex(
            result.stdout,
            rf"(?m)^ +observed: REJECT\[{category}: {NOT_VERIFIED}\]$",
        )
        return verdict

    def test_shipped_head_has_the_members_placed_above(self):
        # The premise of this file, checked on the shipped text: one signed
        # member of 32 bytes, the members the scope note leaves unsigned,
        # and the signature.
        head = self.head()
        self.assertEqual(sorted(head), sorted([SIGNED, *NOT_SIGNED, "signature"]))
        self.assertEqual(len(self.root_bytes(head[SIGNED])), ROOT_BYTES)

    def test_altered_copies_change_every_byte_of_the_root_hash(self):
        original = self.root_bytes(self.head()[SIGNED])
        changed = set()
        for change, text in self.altered().items():
            root = self.root_bytes(json.loads(text)["signedTreeHead"][SIGNED])
            differing = [at for at in range(ROOT_BYTES) if root[at] != original[at]]
            self.assertTrue(differing, change)
            if len(differing) == 1:
                changed.update(differing)
        self.assertEqual(changed, set(range(ROOT_BYTES)))

    def test_no_altered_copy_repeats_test_sth_signature(self):
        # That file's copy changes the last hex digit of rootHash.
        original = self.head()[SIGNED]
        theirs = self.with_member_changed(SIGNED, original[:-1] + other_digit(original[-1]))
        self.assertNotIn(theirs, self.altered().values())

    def test_go_accepts_unaltered_copy(self):
        self.assert_accepted("go")

    def test_python_accepts_unaltered_copy(self):
        self.assert_accepted("python")

    def test_go_refuses_altered_root_hash(self):
        for change, text in self.altered_and_run("go").items():
            with self.subTest(change=change):
                self.assert_refused("go", text)

    def test_python_refuses_altered_root_hash(self):
        for change, text in self.altered_and_run("python").items():
            with self.subTest(change=change):
                self.assert_refused("python", text)

    def test_both_verifiers_give_the_same_verdict_and_reject_category(self):
        self.assertEqual(self.assert_accepted("go"), self.assert_accepted("python"))
        for change, text in self.altered_and_run("go", "python").items():
            with self.subTest(change=change):
                self.assertEqual(
                    self.assert_refused("go", text),
                    self.assert_refused("python", text),
                )


if __name__ == "__main__":
    unittest.main()

#!/usr/bin/env python3
"""Regression tests for the inputs of the two valid transparency proofs other
than the path.

transparency-inclusion-proof-valid.json and
transparency-consistency-proof-valid.json expect ACCEPT. Their shipped
negative counterparts, and test_single_defect_transparency.py, alter only the
proof's path, so the shipped expectations would still hold if a verifier
mishandled the leaf index, a tree size, the leaf hash or a root hash. The
tests here change one of those inputs at a time, in a copy that still expects
ACCEPT, to another well-formed value of the same type, and require that
neither verifier passes the copy.

docs/fixtures.md says what each verification reads. The inclusion proof: the
tree head verifies (ATP §5.6), and recomputing the root from `leafHash` along
`auditPath` reproduces `signedTreeHead.rootHash` (ATP §5.4, RFC 9162
§2.1.3.2), for log entry 3 of a tree of 8 leaves. The consistency proof: both
tree heads verify, and both roots are reproduced from `consistencyPath` (ATP
§5.5, RFC 9162 §2.1.4.2), from the state of 4 leaves to that of 8.
docs/how-it-works.md ("Signed Tree Head: literal reading of §5.6") adds that
a tree head's signature is over the 32 raw bytes of `rootHash` and over
nothing else.

The inputs, under the names the fixtures give them:

- inclusion proof: `leafHash`, `logIndex`, `signedTreeHead.treeSize` and
  `signedTreeHead.rootHash`. The fixture carries the leaf as its hash only,
  so there is no leaf data to change;
- consistency proof: the first tree size, which the fixture states twice, as
  `fromSize` and as `fromSignedTreeHead.treeSize`; the second, as `toSize`
  and as `toSignedTreeHead.treeSize`; and the two roots,
  `fromSignedTreeHead.rootHash` and `toSignedTreeHead.rootHash`.

What each change is, and what must refuse it:

- a hash keeps its `SHA256:` prefix and its 64 hex digits, and one digit
  differs. A changed `leafHash` gives another root. A changed `rootHash` is a
  root that was not signed, so the tree head's signature no longer verifies;
- `logIndex` names another leaf of the same tree, which gives another root;
- a tree size of the consistency proof changed in one of its two members no
  longer equals the other, and both verifiers require them to be equal.
  Changed in both members alike, it is one input changed and the proof is
  judged by the recomputation, as is the tree size of the inclusion proof.

docs/fixtures.md names the category of a failed root recomputation,
`PROOF_INVALID`, and the cases that fail there require it. For the others
the reason is required, and the category to be one the README documents.
Every case requires the same verdict and category from both verifiers.

Tree sizes left out. The sizes used here are those for which the
recomputation differs: 4 and 9, the nearest on each side, and 16 for the
inclusion proof; 2 and 16 for the consistency proof. Sizes 5, 6 and 7 are
not among them, neither as `signedTreeHead.treeSize` of the inclusion proof
nor as the second tree size of the consistency proof in both its members:
both verifiers ACCEPT those copies. The path of leaf 3 has the same three
hashes on the same sides in a tree of 5, 6, 7 or 8 leaves, and the path
from 4 leaves is the same one hash to each of those sizes, so RFC 9162
recomputes the same root; and `treeSize` is not covered by the tree head's
signature, as the scope note above says. No copy here can therefore show
that such a size is refused, and no case asserts either verdict for one.

Also left out: wire types, repeated member names, whitespace and hex digits
of these members, which test_verifier_structure_rules.py and each verifier's
own tests hold.

Each verifier runs as test_verifier_exit.py runs it, in its own directory,
with the one copy as its argument. Each change is made in the fixture's
text, so everything else in the copy is as shipped, and each copy is in a
temporary directory; the repository's own files are only read.

Run from any directory:
    python3 scripts/test_transparency_proof_inputs.py -v
"""

from __future__ import annotations

import json
import pathlib
import subprocess
import tempfile
import unittest

import test_single_defect
import test_verifier_arguments
import test_verifier_exit

INCLUSION = "transparency-inclusion-proof-valid.json"
CONSISTENCY = "transparency-consistency-proof-valid.json"

# For each fixture: the member that holds its proof, and the member of the
# proof that holds the path, which no case here changes.
PROOFS = {
    INCLUSION: ("inclusionProof", "auditPath"),
    CONSISTENCY: ("consistencyProof", "consistencyPath"),
}

VERIFIERS = test_verifier_arguments.VERIFIERS

# The form of a hash in these fixtures: this prefix, then the digest in hex.
HASH_PREFIX = "SHA256:"

# The category docs/fixtures.md gives a proof whose root recomputation fails.
PROOF_INVALID = "PROOF_INVALID"

# What both verifiers say when a recomputation fails, for each fixture.
NOT_RECOMPUTED = {
    INCLUSION: "recomputed root from leafHash along auditPath does not equal"
    " signedTreeHead.rootHash",
    CONSISTENCY: "consistencyPath does not connect fromSignedTreeHead.rootHash to"
    " toSignedTreeHead.rootHash",
}

# What both verifiers say when no configured key verifies a tree head's
# signature, after the name of the head.
NOT_VERIFIED = "Ed25519 signature did not verify against any configured public key"

# What both verifiers say when a tree size of the consistency proof differs
# between the two members that state it.
SIZES_DIFFER = "fromSize/toSize must equal the embedded tree heads' treeSize values"

# The two members that state each tree size of the consistency proof.
FIRST_SIZE = (("fromSize",), ("fromSignedTreeHead", "treeSize"))
SECOND_SIZE = (("toSize",), ("toSignedTreeHead", "treeSize"))

# Another size for each, for which the recomputation differs (the docstring
# says which sizes are left out, and why).
OTHER_FIRST_SIZE = 2
OTHER_SECOND_SIZE = 16

shipped = test_single_defect.shipped


def other_digit(digit: str) -> str:
    """A hex digit of the same case that is not the given one."""
    return format(int(digit, 16) ^ 1, "x")


class TransparencyProofInputsTest(unittest.TestCase):
    # The helper is taken on its own: a subclass would run the cases of
    # test_single_defect.py here again.
    replace_once = test_single_defect.SingleDefectTests.replace_once

    def proof(self, name: str) -> dict:
        """The proof of the shipped fixture, which expects ACCEPT."""
        fixture = json.loads(shipped(name))
        self.assertEqual(fixture["expected"], {"verifyResult": "ACCEPT"})
        return fixture[PROOFS[name][0]]

    def member(self, name: str, path: tuple[str, ...]) -> object:
        """The shipped value of the member of the proof at path."""
        value = self.proof(name)
        for key in path:
            value = value[key]
        return value

    def changed(self, name: str, changes: dict[tuple[str, ...], object]) -> str:
        """The shipped text with each member of the proof named in changes
        set to its new value, of the type of the shipped one. Nothing else
        differs, and the path is as shipped."""
        proof_member, path_member = PROOFS[name]
        text = shipped(name)
        wanted = json.loads(text)
        for path, value in changes.items():
            holder = wanted[proof_member]
            for key in path[:-1]:
                holder = holder[key]
            original = holder[path[-1]]
            self.assertIs(type(value), type(original))
            self.assertNotEqual(value, original)
            holder[path[-1]] = value
            text = self.replace_once(
                text,
                f"{json.dumps(path[-1])}: {json.dumps(original)}",
                f"{json.dumps(path[-1])}: {json.dumps(value)}",
            )
        self.assertEqual(json.loads(text), wanted)
        self.assertEqual(wanted[proof_member][path_member], self.proof(name)[path_member])
        return text

    def other_hash(self, name: str, path: tuple[str, ...]) -> str:
        """The hash at path with its last hex digit changed: the same prefix
        and 64 hex digits, so only its value is wrong."""
        original = self.member(name, path)
        self.assertRegex(original, rf"\A{HASH_PREFIX}[0-9a-f]{{64}}\Z")
        return original[:-1] + other_digit(original[-1])

    def run_on(self, label: str, name: str, text: str) -> subprocess.CompletedProcess:
        """One run of the named verifier with a single file of the given
        text."""
        verifier = VERIFIERS[label]
        with tempfile.TemporaryDirectory() as tmp:
            path = pathlib.Path(tmp) / name
            path.write_text(text, encoding="utf-8")
            return verifier.run_verifier(verifier, path)

    def refused_verdict(self, label: str, name: str, text: str, reason: str) -> tuple:
        """The verifier rejects the copy with a reason that contains the given
        words, prints a FAIL line and no PASS line, and exits nonzero. Returns
        the verdict it reports, whose last part is the reject category."""
        result = self.run_on(label, name, text)
        output = result.stdout + result.stderr
        self.assertNotEqual(result.returncode, 0, output)
        self.assertNotRegex(output, r"(?m)^\s*PASS\b")
        test_verifier_exit.VerifierExitTests.assert_report(self, result, [name], [name])
        [verdict] = test_verifier_arguments.verdicts(result)
        category = verdict[-1]
        self.assertEqual(verdict, (name, "FAIL", "ACCEPT", "REJECT", category), output)
        self.assertIn(category, test_verifier_exit.CATEGORIES, output)
        [observed] = [line for line in result.stdout.splitlines() if "observed: " in line]
        self.assertIn(reason, observed)
        return verdict

    def assert_refused(
        self,
        name: str,
        changes: dict[tuple[str, ...], object],
        reason: str,
        category: str = "",
    ) -> None:
        """Both verifiers refuse the copy with these changes, for the given
        reason and with the same verdict and category: the given one, where
        the documentation names it."""
        text = self.changed(name, changes)
        verdicts = {}
        for label in VERIFIERS:
            with self.subTest(verifier=label):
                verdicts[label] = self.refused_verdict(label, name, text, reason)
                if category:
                    self.assertEqual(verdicts[label][-1], category)
        if len(verdicts) == len(VERIFIERS):
            self.assertEqual(verdicts["go"], verdicts["python"])

    def assert_not_recomputed(self, name: str, changes: dict[tuple[str, ...], object]) -> None:
        """Both verifiers refuse the copy because the recomputation fails."""
        self.assert_refused(name, changes, NOT_RECOMPUTED[name], PROOF_INVALID)

    def test_shipped_proofs_are_as_the_documentation_describes_them(self):
        # The premise of the cases below, checked on the shipped text: log
        # entry 3 of a tree of 8 leaves, and the growth from 4 leaves to 8,
        # each size stated alike in the two members that carry it. The leaf
        # is carried as its hash and as nothing else.
        self.assertEqual(self.member(INCLUSION, ("logIndex",)), 3)
        self.assertEqual(self.member(INCLUSION, ("signedTreeHead", "treeSize")), 8)
        self.assertEqual(
            sorted(self.proof(INCLUSION)),
            ["auditPath", "leafHash", "logIndex", "signedTreeHead"],
        )
        for members, size in ((FIRST_SIZE, 4), (SECOND_SIZE, 8)):
            for path in members:
                self.assertEqual(self.member(CONSISTENCY, path), size, path)

    def test_unaltered_copies_pass(self):
        for name in PROOFS:
            for label in VERIFIERS:
                with self.subTest(fixture=name, verifier=label):
                    result = self.run_on(label, name, shipped(name))
                    output = result.stdout + result.stderr
                    self.assertEqual(result.returncode, 0, output)
                    test_verifier_exit.VerifierExitTests.assert_report(self, result, [name], [])
                    self.assertEqual(
                        test_verifier_arguments.verdicts(result),
                        [(name, "PASS", "ACCEPT", "ACCEPT", "")],
                        output,
                    )

    def test_inclusion_proof_with_another_leaf_hash_is_refused(self):
        path = ("leafHash",)
        self.assert_not_recomputed(INCLUSION, {path: self.other_hash(INCLUSION, path)})

    def test_inclusion_proof_with_another_log_index_is_refused(self):
        # The sibling of leaf 3, for which the first hash of the path is on
        # the other side, and the first leaf of the other half of the tree.
        for index in (2, 4):
            with self.subTest(logIndex=index):
                self.assert_not_recomputed(INCLUSION, {("logIndex",): index})

    def test_inclusion_proof_with_another_tree_size_is_refused(self):
        # A tree of 4 leaves has a shorter path for leaf 3, and one of 9 or
        # of 16 a longer one. The docstring says why 5, 6 and 7 are not here.
        for size in (4, 9, 16):
            with self.subTest(treeSize=size):
                self.assert_not_recomputed(INCLUSION, {("signedTreeHead", "treeSize"): size})

    def test_inclusion_proof_with_another_root_hash_is_refused(self):
        path = ("signedTreeHead", "rootHash")
        self.assert_refused(
            INCLUSION,
            {path: self.other_hash(INCLUSION, path)},
            f"signedTreeHead {NOT_VERIFIED}",
        )

    def test_consistency_proof_with_a_tree_size_changed_in_one_member_is_refused(self):
        for members, size in ((FIRST_SIZE, OTHER_FIRST_SIZE), (SECOND_SIZE, OTHER_SECOND_SIZE)):
            for path in members:
                with self.subTest(member=".".join(path)):
                    self.assert_refused(CONSISTENCY, {path: size}, SIZES_DIFFER)

    def test_consistency_proof_with_another_first_tree_size_is_refused(self):
        self.assert_not_recomputed(
            CONSISTENCY, {path: OTHER_FIRST_SIZE for path in FIRST_SIZE}
        )

    def test_consistency_proof_with_another_second_tree_size_is_refused(self):
        # The docstring says why 5, 6 and 7 are not here.
        self.assert_not_recomputed(
            CONSISTENCY, {path: OTHER_SECOND_SIZE for path in SECOND_SIZE}
        )

    def test_consistency_proof_with_another_root_hash_is_refused(self):
        for head in ("fromSignedTreeHead", "toSignedTreeHead"):
            with self.subTest(head=head):
                path = (head, "rootHash")
                self.assert_refused(
                    CONSISTENCY,
                    {path: self.other_hash(CONSISTENCY, path)},
                    f"{head} {NOT_VERIFIED}",
                )


if __name__ == "__main__":
    unittest.main()

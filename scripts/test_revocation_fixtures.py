#!/usr/bin/env python3
"""Hold the two ATP §8.1 revocation fixtures to §8.1 as it reads today.

The vendored revocation-list-v1 schema is the one pinned before §8.1 made
`transparencyLogIndex` OPTIONAL and before §8.1.1 registered the reason
codes: it takes any non-empty string as a `reason`, so
scripts/schema_validation.py passes a fixture whose `reason` is free text.
Until the schema that carries those rules is vendored, these tests check
what it will check, and what no schema checks:

- every entry's `reason` is a §8.1.1 code, registered or private use;
- the body of revocation-list-valid is the §8.1 example, and the body of
  revocation-list-malformed-timestamp differs from it in `revokedAt` only;
- the description of revocation-list-valid says which entries carry a
  `transparencyLogIndex` as §8.1 does, and conformance.json repeats it;
- the description and the `reason` are written in the generator source,
  because a fixture is regenerated and never edited by hand.

Run from the repository root:
    python3 scripts/test_revocation_fixtures.py -v
"""

from __future__ import annotations

import json
import pathlib
import re
import unittest

ROOT = pathlib.Path(__file__).resolve().parent.parent
FIXTURES = ROOT / "fixtures"
GENERATOR = ROOT / "scripts" / "generate-fixtures" / "main.go"
PROFILE = ROOT / "conformance.json"

VALID = "revocation-list-valid.json"
MALFORMED = "revocation-list-malformed-timestamp.json"

# The Reason column of the ATP §8.1.1 revocation reason registry, read from
# ATP-SPEC.md of opena2a-standards/agent-trust-protocol at commit
# 5ba25736964fdaaac7dc363cd87ebb70151e68be, the commit that makes
# transparencyLogIndex OPTIONAL in §8.1. security_incident is the code
# registered for "a compromise of the agent or its supply chain".
REGISTERED_REASONS = frozenset(
    {
        "unspecified",
        "content_hash_violation",
        "security_incident",
        "manual",
        "expiry_reissuance_failed",
    }
)
# §8.1.1: `x-` followed by 1 to 32 characters from a-z, 0-9 and _ is private use.
PRIVATE_USE_REASON = re.compile(r"x-[a-z0-9_]{1,32}")

# The §8.1 example response body at the same commit.
SPEC_EXAMPLE = {
    "revocations": [
        {
            "agentDid": "did:opena2a:mcp_server:compromised-package",
            "revokedAt": "2026-03-22T15:00:00Z",
            "reason": "security_incident",
            "transparencyLogIndex": 1847300,
            "revokedByKeyId": "did:opena2a:authority:opena2a.org#key-v3",
        }
    ],
    "nextSince": "2026-03-22T15:00:00Z",
}


def load(name: str) -> dict:
    return json.loads((FIXTURES / name).read_text(encoding="utf-8"))


def revocation_fixtures() -> dict[str, dict]:
    found = {}
    for path in sorted(FIXTURES.glob("*.json")):
        doc = json.loads(path.read_text(encoding="utf-8"))
        if doc.get("fixtureType") == "revocationList":
            found[path.name] = doc
    return found


def is_reason_code(reason: object) -> bool:
    if not isinstance(reason, str):
        return False
    return reason in REGISTERED_REASONS or PRIVATE_USE_REASON.fullmatch(reason) is not None


class ReasonCodeTest(unittest.TestCase):
    def test_the_check_tells_a_code_from_free_text(self) -> None:
        for reason in sorted(REGISTERED_REASONS) + ["x-a", "x-" + "a" * 32, "x-local_rule_7"]:
            self.assertTrue(is_reason_code(reason), reason)
        for reason in [
            "Supply chain compromise detected",
            "",
            "Security_Incident",
            "security_incident ",
            "x-",
            "x-" + "a" * 33,
            "x-Upper",
            None,
            7,
        ]:
            self.assertFalse(is_reason_code(reason), repr(reason))

    def test_both_revocation_fixtures_are_checked(self) -> None:
        self.assertEqual(sorted(revocation_fixtures()), [MALFORMED, VALID])

    def test_every_entry_reason_is_a_section_8_1_1_code(self) -> None:
        for name, doc in revocation_fixtures().items():
            entries = doc["revocationList"]["revocations"]
            self.assertTrue(entries, f"{name} holds no revocation entry")
            for i, entry in enumerate(entries):
                with self.subTest(fixture=name, entry=i):
                    self.assertTrue(
                        is_reason_code(entry["reason"]),
                        f"{name}: revocations[{i}].reason {entry['reason']!r} is not an ATP §8.1.1 code",
                    )


class SpecExampleTest(unittest.TestCase):
    def test_valid_fixture_body_is_the_section_8_1_example(self) -> None:
        self.assertEqual(load(VALID)["revocationList"], SPEC_EXAMPLE)

    def test_malformed_fixture_differs_in_revoked_at_only(self) -> None:
        body = load(MALFORMED)["revocationList"]
        self.assertNotEqual(body["revocations"][0]["revokedAt"], SPEC_EXAMPLE["revocations"][0]["revokedAt"])
        body["revocations"][0]["revokedAt"] = SPEC_EXAMPLE["revocations"][0]["revokedAt"]
        self.assertEqual(body, SPEC_EXAMPLE)

    def test_expected_results_are_the_published_ones(self) -> None:
        self.assertEqual(load(VALID)["expected"], {"verifyResult": "ACCEPT"})
        self.assertEqual(
            load(MALFORMED)["expected"],
            {"verifyResult": "REJECT", "rejectCategory": "PARSE_ERROR", "reasonContains": "revokedAt"},
        )


class DescriptionTest(unittest.TestCase):
    def test_description_does_not_give_every_entry_an_index(self) -> None:
        description = load(VALID)["description"]
        # §8.1: authenticity rides on the transport and, for an entry that
        # carries one, on its transparencyLogIndex; an entry without one
        # rests on the transport alone.
        self.assertNotIn("each entry's transparencyLogIndex", description)
        self.assertIn("for an entry that carries one, on its transparencyLogIndex", description)
        self.assertIn("an entry without one rests on the transport alone", description)

    def test_conformance_profile_repeats_the_description(self) -> None:
        profile = json.loads(PROFILE.read_text(encoding="utf-8"))
        for name in (VALID, MALFORMED):
            with self.subTest(fixture=name):
                rows = [r for r in profile["requirements"] if r["fixture"] == f"fixtures/{name}"]
                self.assertEqual(len(rows), 1, rows)
                self.assertEqual(rows[0]["description"], load(name)["description"])


class GeneratorSourceTest(unittest.TestCase):
    """The workflow's byte-pin step runs the generator and compares every
    byte. This is the part of it a run without Go can make: the text a
    fixture carries is the text the generator writes."""

    def test_generator_writes_the_description_and_the_reason(self) -> None:
        source = GENERATOR.read_text(encoding="utf-8")
        for name, doc in revocation_fixtures().items():
            with self.subTest(fixture=name):
                self.assertEqual(source.count(json.dumps(doc["description"], ensure_ascii=False)), 1)
                for entry in doc["revocationList"]["revocations"]:
                    self.assertRegex(source, r"Reason:\s+" + re.escape(json.dumps(entry["reason"])) + ",")


if __name__ == "__main__":
    unittest.main()

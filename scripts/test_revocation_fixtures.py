#!/usr/bin/env python3
"""Hold the three ATP §8.1 revocation fixtures to §8.1 as it reads today.

The vendored revocation-list-v1 schema is the copy at the specification
commit that made `transparencyLogIndex` OPTIONAL in §8.1 and wrote the
§8.1.1 reason codes into the schema, so scripts/schema_validation.py now
refuses a `reason` that is free text and passes an entry without the index.
These tests hold the vendored copy to both rules, repeat the reason check
without the schema library, and check what no schema checks:

- the vendored schema does not require `transparencyLogIndex` of an entry
  and still requires the other four members;
- every entry's `reason` is a §8.1.1 code, registered or private use;
- the body of revocation-list-valid is the §8.1 example, and the body of
  revocation-list-malformed-timestamp differs from it in `revokedAt` only;
- the body of revocation-list-entry-without-log-index is the §8.1 example
  with `transparencyLogIndex` absent from its entry, and nothing else
  changed;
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
SCHEMA = ROOT / "schemas" / "vendor" / "agent-trust-protocol" / "revocation-list-v1.schema.json"

VALID = "revocation-list-valid.json"
MALFORMED = "revocation-list-malformed-timestamp.json"
WITHOUT_INDEX = "revocation-list-entry-without-log-index.json"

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

    def test_all_revocation_fixtures_are_checked(self) -> None:
        self.assertEqual(sorted(revocation_fixtures()), [WITHOUT_INDEX, MALFORMED, VALID])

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

    def test_entry_without_log_index_differs_in_that_member_only(self) -> None:
        body = load(WITHOUT_INDEX)["revocationList"]
        self.assertEqual(len(body["revocations"]), 1)
        # Absent, not null and not 0: §8.1 speaks of an entry without the member.
        self.assertNotIn("transparencyLogIndex", body["revocations"][0])
        body["revocations"][0]["transparencyLogIndex"] = SPEC_EXAMPLE["revocations"][0]["transparencyLogIndex"]
        self.assertEqual(body, SPEC_EXAMPLE)

    def test_expected_results_are_the_published_ones(self) -> None:
        self.assertEqual(load(VALID)["expected"], {"verifyResult": "ACCEPT"})
        # §8.1: a client MUST NOT reject the entry or the response for the
        # absence of transparencyLogIndex.
        self.assertEqual(load(WITHOUT_INDEX)["expected"], {"verifyResult": "ACCEPT"})
        self.assertEqual(
            load(MALFORMED)["expected"],
            {"verifyResult": "REJECT", "rejectCategory": "PARSE_ERROR", "reasonContains": "revokedAt"},
        )


class VendoredSchemaTest(unittest.TestCase):
    """The vendored schema is a byte copy of the specification's and is never
    edited here; these read it and fail if a copy that predates the §8.1
    change is put back."""

    def setUp(self) -> None:
        schema = json.loads(SCHEMA.read_text(encoding="utf-8"))
        self.entry = schema["properties"]["revocations"]["items"]

    def test_schema_does_not_require_the_log_index(self) -> None:
        self.assertEqual(
            sorted(self.entry["required"]),
            ["agentDid", "reason", "revokedAt", "revokedByKeyId"],
        )
        self.assertIn("transparencyLogIndex", self.entry["properties"])

    def test_schema_reason_codes_are_the_ones_checked_here(self) -> None:
        registered, private_use = self.entry["properties"]["reason"]["anyOf"]
        self.assertEqual(frozenset(registered["enum"]), REGISTERED_REASONS)
        self.assertEqual(private_use["pattern"], "^" + PRIVATE_USE_REASON.pattern + "$")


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
        for name in (VALID, MALFORMED, WITHOUT_INDEX):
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

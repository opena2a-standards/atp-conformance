#!/usr/bin/env python3
"""Regression tests for the item-to-fixture mapping docs/fixtures.md gives.

The table under "What this suite verifies" in docs/fixtures.md lists ATP
items and the fixtures that cover each. conformance.json gives the same
mapping from the other side: one requirement per fixture, with the ATP
sections it tests in `specRefs` and its outcome in `expected`. The tests here
hold the table to conformance.json.

Both files identify what a fixture tests by its ATP section, by the
verification step where they give one, and by whether the fixture must be
rejected:

    document     ATP §4.4 step 1 must-reject: expired proof (...)
    profile      "§4.4 Verification (step 1: expiry)", "REJECT[EXPIRED]"
    identifier   §4.4 step 1 must-reject

In the document the identifier is what the item starts with. In the profile
the sections are the comma-separated parts of an ATP reference that start
with `§`; a section of another document ("RFC 6962 §2.1.1") and one inside
parentheses ("§10.2 maximum") are not what the requirement is filed under.

Several items can share an identifier, as the valid and the OPTIONAL-member
item of §8.1 do. Their fixtures together must be the ones the profile gives
for the identifier, each named once, and no item may name none. So a fixture
that is left out, added, repeated or moved is reported. Two items that share
an identifier and exchange their fixtures are not: the profile holds nothing
that tells such items apart.

test_docs_fixture_names.py holds the names in the document to fixtures/, and
test_conformance_profile.py holds conformance.json to fixtures/; neither
reads which item a name stands under. The drifted documents and profiles
here are made in memory, and nothing is written.

Run from the repository root:
    python3 scripts/test_docs_fixture_mapping.py -v
"""

from __future__ import annotations

import collections
import copy
import json
import pathlib
import re
import unittest

ROOT = pathlib.Path(__file__).resolve().parent.parent
DOCUMENT = ROOT / "docs" / "fixtures.md"
PROFILE = ROOT / "conformance.json"

HEADING = "## What this suite verifies"
TABLE_HEADER = ["Item", "Covered by"]

ITEM_ID = re.compile(r"ATP (§\d+(?:\.\d+)*(?: step \d+)?(?: must-reject)?)(?![\w.-])")
FIXTURE = re.compile(r"`(fixtures/[^`]+\.json)`")

# A comma outside parentheses, and a part that starts with a section.
PART_BREAK = re.compile(r",\s*(?![^()]*\))")
SECTION = re.compile(r"(§\d+(?:\.\d+)*)[^(]*(?:\((step \d+)\b)?")

Item = collections.namedtuple("Item", "line text fixtures")


def read_items(document: str) -> list[Item]:
    """The rows of the table under HEADING: line number, item, fixtures."""
    items = []
    inside = False
    for number, line in enumerate(document.splitlines(), start=1):
        if line.startswith("## "):
            inside = line.strip() == HEADING
        elif inside and line.startswith("|"):
            cells = [cell.strip() for cell in re.split(r"(?<!\\)\|", line)[1:-1]]
            if cells == TABLE_HEADER or all(re.fullmatch(r":?-+:?", c) for c in cells):
                continue
            items.append(Item(number, cells[0], FIXTURE.findall(" ".join(cells[1:]))))
    return items


def requirement_ids(requirement: dict) -> list[str]:
    """The identifiers conformance.json files one requirement under."""
    verdict = " must-reject" if requirement["expected"].startswith("REJECT") else ""
    found = []
    for ref in requirement["specRefs"]:
        if ref["id"] != "ATP":
            continue
        for part in PART_BREAK.split(ref["section"]):
            match = SECTION.match(part)
            if match:
                found.append(" ".join(filter(None, match.groups())) + verdict)
    return found


def drift(document: str, profile: dict) -> list[str]:
    """One message for each disagreement between the document's table and the
    profile, sorted; empty when they give the same mapping."""
    found = []
    documented = collections.defaultdict(collections.Counter)
    for item in read_items(document):
        match = ITEM_ID.match(item.text)
        if not match:
            found.append(f"line {item.line}: the item starts with no ATP section")
            continue
        documented[match.group(1)].update(item.fixtures)
        if not item.fixtures:
            found.append(f"line {item.line}: the item names no fixture")

    required = collections.defaultdict(set)
    for requirement in profile["requirements"]:
        ids = requirement_ids(requirement)
        if not ids:
            found.append(f"{requirement['fixture']}: the requirement gives no ATP section")
        for identifier in ids:
            required[identifier].add(requirement["fixture"])

    for identifier in documented.keys() | required.keys():
        if identifier not in required:
            found.append(f"{identifier}: no requirement for this item")
            continue
        if identifier not in documented:
            found.append(f"{identifier}: no item for this requirement")
            continue
        named, expected = documented[identifier], required[identifier]
        found += [f"{identifier}: {name} is left out" for name in expected - named.keys()]
        found += [f"{identifier}: {name} does not belong" for name in named.keys() - expected]
        found += [
            f"{identifier}: {name} is named {count} times"
            for name, count in named.items()
            if count > 1
        ]
    return sorted(found)


class ShippedMappingTest(unittest.TestCase):
    def test_document_and_profile_give_the_same_mapping(self):
        document = DOCUMENT.read_text(encoding="utf-8")
        profile = json.loads(PROFILE.read_text(encoding="utf-8"))
        self.assertTrue(read_items(document), f"no item under {HEADING!r}")
        self.assertTrue(profile["requirements"], "no requirement in conformance.json")
        self.assertEqual(drift(document, profile), [])


class IdentifierTest(unittest.TestCase):
    def ids(self, section: str, expected: str = "ACCEPT") -> list[str]:
        refs = [
            {"id": "ATP", "section": section},
            {"id": "RFC 8032", "section": "§7.1 Test 1"},
        ]
        return requirement_ids({"specRefs": refs, "expected": expected})

    def test_sections_of_a_requirement(self):
        for section, expected, ids in (
            ("§4.2 Trust Proof Format, §4.3 Signing", "ACCEPT", ["§4.2", "§4.3"]),
            ("§4.3 Signing (hybrid mode), FIPS 204 ML-DSA-65", "ACCEPT", ["§4.3"]),
            ("§5.4 Inclusion Proof, RFC 6962 §2.1.1", "ACCEPT", ["§5.4"]),
            (
                "§4.4 Verification (step 5: validity window, §10.2 maximum)",
                "REJECT[SEMANTIC_INVALID]",
                ["§4.4 step 5 must-reject"],
            ),
            ("Verification", "ACCEPT", []),
        ):
            with self.subTest(section=section):
                self.assertEqual(self.ids(section, expected), ids)


class DriftTest(unittest.TestCase):
    """The shipped document and profile, altered in memory by each test."""

    def setUp(self):
        self.document = DOCUMENT.read_text(encoding="utf-8")
        self.profile = json.loads(PROFILE.read_text(encoding="utf-8"))
        self.items = read_items(self.document)
        self.assertTrue(self.items)
        # The failures below come from the change each test makes.
        self.assertEqual(drift(self.document, self.profile), [])

    def altered(self, changes: dict[int, str | None]) -> str:
        """The document with the line at each number replaced, or removed."""
        lines = self.document.splitlines()
        return "\n".join(
            changes.get(number, line)
            for number, line in enumerate(lines, start=1)
            if changes.get(number, line) is not None
        )

    def line(self, item: Item) -> str:
        return self.document.splitlines()[item.line - 1]

    def without(self, item: Item, name: str) -> str:
        return self.line(item).replace(f"`{name}`", "")

    def with_added(self, item: Item, name: str) -> str:
        return f"{self.line(item).rstrip().removesuffix('|')}, `{name}` |"

    @staticmethod
    def identifier(item: Item) -> str:
        return ITEM_ID.match(item.text).group(1)

    def test_each_removed_name_is_reported(self):
        for item in self.items:
            for name in item.fixtures:
                with self.subTest(item=item.text, removed=name):
                    found = drift(
                        self.altered({item.line: self.without(item, name)}), self.profile
                    )
                    self.assertIn(f"{self.identifier(item)}: {name} is left out", found)

    def test_each_moved_name_is_reported(self):
        """Every name, moved to every other item."""
        for source in self.items:
            for name in source.fixtures:
                for target in self.items:
                    if target is source:
                        continue
                    with self.subTest(moved=name, to=target.text):
                        changes = {
                            source.line: self.without(source, name),
                            target.line: self.with_added(target, name),
                        }
                        found = drift(self.altered(changes), self.profile)
                        self.assertTrue(found)
                        if self.identifier(source) != self.identifier(target):
                            self.assertIn(
                                f"{self.identifier(source)}: {name} is left out", found
                            )

    def test_each_added_name_is_reported(self):
        """Every name, repeated under every other item."""
        for source in self.items:
            for name in source.fixtures:
                for target in self.items:
                    if target is source or name in target.fixtures:
                        continue
                    with self.subTest(added=name, to=target.text):
                        found = drift(
                            self.altered({target.line: self.with_added(target, name)}),
                            self.profile,
                        )
                        named = any(
                            name in item.fixtures
                            for item in self.items
                            if self.identifier(item) == self.identifier(target)
                        )
                        problem = "is named 2 times" if named else "does not belong"
                        self.assertEqual(
                            found, [f"{self.identifier(target)}: {name} {problem}"]
                        )

    def test_each_removed_item_is_reported(self):
        for item in self.items:
            with self.subTest(removed=item.text):
                self.assertTrue(drift(self.altered({item.line: None}), self.profile))

    def test_item_without_a_requirement_is_reported(self):
        name = self.items[0].fixtures[0]
        last = self.items[-1]
        for text, message in (
            ("ATP §99.1 some rule", "§99.1: no requirement for this item"),
            ("ATP §4.4 steps 1-5", "§4.4: no requirement for this item"),
            ("Some rule", f"line {last.line + 1}: the item starts with no ATP section"),
        ):
            with self.subTest(item=text):
                row = f"{self.line(last)}\n| {text} | `{name}` |"
                self.assertEqual(
                    drift(self.altered({last.line: row}), self.profile), [message]
                )

    def test_item_that_names_no_fixture_is_reported(self):
        last = self.items[-1]
        row = f"{self.line(last)}\n| {last.text} | both fixtures |"
        self.assertEqual(
            drift(self.altered({last.line: row}), self.profile),
            [f"line {last.line + 1}: the item names no fixture"],
        )

    def test_missing_section_is_reported(self):
        renamed = self.document.replace(HEADING, "## Something else")
        self.assertEqual(read_items(renamed), [])
        self.assertTrue(drift(renamed, self.profile))

    def test_requirement_without_an_item_is_reported(self):
        for index, requirement in enumerate(self.profile["requirements"]):
            with self.subTest(requirement=requirement["fixture"]):
                profile = copy.deepcopy(self.profile)
                refs = profile["requirements"][index]["specRefs"]
                atp = next(ref for ref in refs if ref["id"] == "ATP")
                atp["section"] += ", §99.1 Some Rule"
                verdict = " must-reject" if requirement["expected"] != "ACCEPT" else ""
                self.assertEqual(
                    drift(self.document, profile),
                    [f"§99.1{verdict}: no item for this requirement"],
                )

    def test_requirement_without_a_section_is_reported(self):
        requirement = self.profile["requirements"][0]
        requirement["specRefs"] = [r for r in requirement["specRefs"] if r["id"] != "ATP"]
        self.assertIn(
            f"{requirement['fixture']}: the requirement gives no ATP section",
            drift(self.document, self.profile),
        )


if __name__ == "__main__":
    unittest.main()

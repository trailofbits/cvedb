"""Test the JSON Lines output: its fields, escaping and streaming."""

from collections.abc import Iterator
from datetime import datetime, UTC
from io import StringIO
import json
from unittest import TestCase

from cvss import CVSS2, CVSS3

from cvedb.cpe import And, CPE, CPEMatch, Negate, Or, VersionRange
from cvedb.cve import Configurations, CVE, Description, Reference
from cvedb.jsonl import cve_to_json_line, print_json_lines

DAY = datetime(2026, 1, 1, tzinfo=UTC)


class BrokenStream(StringIO):
    """Act like a pipe whose reader has already closed."""

    def write(self, text: str) -> int:  # ty: ignore[missing-override-decorator]
        """Fail as a closed pipe does."""
        raise BrokenPipeError


class TestJsonLines(TestCase):
    def test_missing_values_are_explicit(self) -> None:
        """Every field is present even when the CVE has almost no data."""
        record = json.loads(cve_to_json_line(CVE("CVE-2026-0001", DAY, DAY)))
        expected = {
            "id": "CVE-2026-0001",
            "assigner": None,
            "published": "2026-01-01T00:00:00+00:00",
            "last_modified": "2026-01-01T00:00:00+00:00",
            "severity": "UNKNOWN",
            "cvss": None,
            "descriptions": [],
            "references": [],
            "applicability": [],
        }
        self.assertEqual(expected, record)

    def test_text_stays_on_one_line_and_round_trips(self) -> None:
        """Unicode, line breaks and terminal codes are escaped but not lost."""
        text = 'línea 漏洞 😀 "quoted"\n\r\t\x1b[31mred\x9b\u2028end'
        cve = CVE("CVE-2026-0002", DAY, DAY, descriptions=(Description("es", text),))
        line = cve_to_json_line(cve)
        self.assertTrue(line.isascii() and line.isprintable())
        self.assertEqual([{"lang": "es", "value": text}], json.loads(line)["descriptions"])

    def test_cvss_versions(self) -> None:
        """Each supported CVSS version is named and keeps its vector and score."""
        v2 = "AV:N/AC:L/Au:N/C:P/I:N/A:N"
        v3 = "AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"
        cases = (
            (CVSS2(v2), "2.0", v2, 5.0),
            (CVSS3(f"CVSS:3.0/{v3}"), "3.0", f"CVSS:3.0/{v3}", 7.5),
            (CVSS3(f"CVSS:3.1/{v3}"), "3.1", f"CVSS:3.1/{v3}", 7.5),
        )
        for impact, version, vector, score in cases:
            with self.subTest(version=version):
                record = json.loads(cve_to_json_line(CVE("CVE-2026-0003", DAY, DAY, impact)))
                expected = {"version": version, "vector": vector, "base_score": score}
                self.assertEqual(expected, record["cvss"])

    def test_references_and_assigner(self) -> None:
        """References keep their order, and a missing name is null."""
        references = (Reference("https://b.example", None), Reference("https://a.example", "A"))
        cve = CVE("CVE-2026-0004", DAY, DAY, references=references, assigner="cna@example.com")
        record = json.loads(cve_to_json_line(cve))
        self.assertEqual("cna@example.com", record["assigner"])
        self.assertEqual(
            [{"url": "https://b.example", "name": None}, {"url": "https://a.example", "name": "A"}],
            record["references"],
        )

    def test_applicability_keeps_the_rule_tree(self) -> None:
        """AND, OR, NOT, version limits and vulnerable marks all survive."""
        affected = VersionRange(CPE(product="app"), end="2.0", include_end=False)
        rule = And((Or((CPEMatch(affected),), negate=True), Negate(CPE(product="os"))))
        cve = CVE("CVE-2026-0005", DAY, DAY, configurations=Configurations((rule,)))
        (tree,) = json.loads(cve_to_json_line(cve))["applicability"]
        either, excluded = tree["children"]
        self.assertEqual(("and", False), (tree["type"], tree["negate"]))
        self.assertEqual(("or", True), (either["type"], either["negate"]))
        self.assertEqual(
            {
                "type": "match",
                "vulnerable": True,
                "cpe": CPE(product="app").formatted_string(),
                "version_start": None,
                "version_start_inclusive": None,
                "version_end": "2.0",
                "version_end_inclusive": False,
            },
            either["children"][0],
        )
        self.assertEqual("not", excluded["type"])
        self.assertIsNone(excluded["child"]["vulnerable"])

    def test_large_results_are_streamed(self) -> None:
        """Each record is written before the next one is read."""
        stream = StringIO()
        count = 5000

        def records() -> Iterator[CVE]:
            """Yield CVEs, checking that all earlier ones are already written."""
            previous = -1
            for number in range(count):
                self.assertGreater(stream.tell(), previous)
                previous = stream.tell()
                yield CVE(f"CVE-2026-{number:04d}", DAY, DAY)

        print_json_lines(records(), stream)
        lines = stream.getvalue().splitlines()
        self.assertEqual(count, len(lines))
        self.assertEqual("CVE-2026-4999", json.loads(lines[-1])["id"])

    def test_broken_pipe_reaches_the_caller(self) -> None:
        """A closed pipe is reported, so the command can stop early."""
        with self.assertRaises(BrokenPipeError):
            print_json_lines([CVE("CVE-2026-0006", DAY, DAY)], BrokenStream())

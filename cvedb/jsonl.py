"""Convert CVE records to JSON Lines: one complete JSON Object per line."""

from collections.abc import Iterable
import json
from typing import TextIO

from cvss import CVSS2, CVSS3
from cvedb.cpe import And, CPE, CPEMatch, LogicalTest, Negate, Testable, VersionRange

from cvedb.cve import CVE
from cvedb.dates import utc_datetime


def _impact_to_dict(impact: CVSS3 | CVSS2 | None) -> dict[str, object] | None:
    """Return the CVSS version, vector and base score, or None when there is no score."""
    if impact is None:
        return None
    version = "2.0" if isinstance(impact, CVSS2) else f"3.{impact.minor_version}"
    score = None if impact.base_score is None else float(impact.base_score)
    return {"version": version, "vector": impact.vector, "base_score": score}


def cve_to_json_line(cve: CVE) -> str:
    """Return one CVE as a single line of JSON, without the ending newline."""
    record = {
        "id": cve.cve_id,
        "assigner": cve.assigner,
        "published": utc_datetime(cve.published_date).isoformat(),
        "last_modified": utc_datetime(cve.last_modified_date).isoformat(),
        "severity": cve.severity.name,
        "cvss": _impact_to_dict(cve.impact),
        "descriptions": [
            {
                "lang": item.lang,
                "value": item.value,
            }
            for item in cve.descriptions
        ],
        "references": [{"url": item.url, "name": item.name} for item in cve.references],
        "applicability": [_rule_to_dict(rule) for rule in cve.configurations],
    }
    return json.dumps(record)


def _criterion_to_dict(criterion: CPE | VersionRange, vulnerable: bool | None) -> dict[str, object]:
    """Return one Product rule; an absent version limit has a null inclusive flag."""
    limits = criterion if isinstance(criterion, VersionRange) else VersionRange(criterion)
    return {
        "type": "match",
        "vulnerable": vulnerable,
        "cpe": limits.wrapped.formatted_string(),
        "version_start": limits.start,
        "version_start_inclusive": None if limits.start is None else limits.include_start,
        "version_end": limits.end,
        "version_end_inclusive": None if limits.end is None else limits.include_end,
    }


def _rule_to_dict(rule: Testable) -> dict[str, object]:
    """Return one applicability rule as nested dictionaries, keeping AND, OR and NOT."""
    if isinstance(rule, LogicalTest):
        return {
            "type": "and" if isinstance(rule, And) else "or",
            "negate": rule.negate,
            "children": [_rule_to_dict(child) for child in rule.children],
        }
    if isinstance(rule, Negate):
        return {
            "type": "not",
            "child": _rule_to_dict(rule.wrapped),
        }
    if isinstance(rule, CPEMatch):
        return _criterion_to_dict(rule.criterion, rule.vulnerable)
    if isinstance(rule, CPE | VersionRange):
        return _criterion_to_dict(rule, None)
    raise TypeError(f"Unsupported applicable rule: {type(rule).__name__}")


def print_json_lines(cves: Iterable[CVE], stream: TextIO) -> None:
    """Write each CVE as one JSON line, one at a time so large results use little memory"""
    for cve in cves:
        stream.write(cve_to_json_line(cve) + "\n")

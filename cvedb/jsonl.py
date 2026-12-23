"""Convert CVE records to JSON Lines: one complete JSON Object per line."""
import json 

from cvss import CVSS2, CVSS3

from cvedb.cve import CVE
from cvedb.dates import utc_datetime

def _impact_to_dic(impact: CVSS3 | CVSS2 | None) -> dict[str, object] | None:
    """Return the CVSS version, vector and base score, or None when there is no score."""
    if impact is None: 
        return None
    version = "2.0" if isinstance(impact, CVSS2) else f"3.{impact.minor_version}"
    score = None if impact.base_score is None else float(impact.base_score)
    return {"version": version, "vector": impact.vector, "base_score": score}

def cve_to_json_line(cve:CVE) -> str:
    # Return one CVE as a single line of JSON, without the ending newline.
    record = {
        "id": cve.cve_id,
        "assigner": cve.assigner,
        "published": utc_datetime(cve.published_date).isoformat(),
        "last_modified": utc_datetime(cve.last_modified_date).isoformat(),
        "severity": cve.severity.name,
        "cvss": _impact_to_dic(cve.impact),
        "descriptions": [{
            "lang": item.lang, 
            "value": item.value,
        } for item in cve.descriptions],
        "references": [{
            "url": item.url,
            "name": item.name
        } for item in cve.references],

    }
    return json.dumps(record)
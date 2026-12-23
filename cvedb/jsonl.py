import json 

from cvedb.cve import CVE
from cvedb.dates import utc_datetime

def cve_to_json_line(cve:CVE) -> str:
    # Return one CVE as a single line of JSON, without the ending newline.
    record = {
        "id": cve.cve_id,
        "assigner": cve.assigner,
        "published": utc_datetime(cve.published_date).isoformat(),
        "last_modified": utc_datetime(cve.last_modified_date).isoformat(),
        "severity": cve.severity.name,
    }
    return json.dumps(record)
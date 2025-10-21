import json
from datetime import datetime
import uuid

def ingest_alert(alert_path):
    with open(alert_path, "r") as f:
        alert = json.load(f)

    
    indicators = []
    for ioc_type, values in alert.get("indicators", {}).items():
        for v in values:
            indicators.append({
                "type": ioc_type,
                "value": v,
                "risk": {},
                "allowlisted": False
            })

    incident = {
        "incident_id": f"INC-{datetime.utcnow().strftime('%Y%m%d%H%M%S')}",
        "source_alert": alert,
        "asset": alert.get("asset", {}),
        "indicators": indicators,
        "triage": {
            "severity": 0,
            "bucket": "Unknown",
            "tags": [],
            "suppressed": False
        },
        "mitre": {"techniques": []},
        "actions": [],
        "timeline": [
            {
                "stage": "ingest",
                "ts": datetime.utcnow().isoformat(),
                "details": f"Ingested alert from {alert_path}"
            },
            {
                "stage": "normalize",
                "ts": datetime.utcnow().isoformat(),
                "details": "Normalized alert fields and IOC list."
            }
        ]
    }

    return incident

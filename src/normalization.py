import json
from datetime import datetime
import uuid

def normalize_alert(incident):
    """
    Normalize alert fields and indicators.

    """
    indicators = []
    inds = incident.get("indicators", {})

    
    if isinstance(inds, dict):
        for ioc_type, values in inds.items():
            for v in values:
                indicators.append({
                    "type": ioc_type,
                    "value": v,
                    "risk": {},
                    "allowlisted": False
                })

    
    elif isinstance(inds, list):
        for i in inds:
            indicators.append({
                "type": i.get("type", "unknown"),
                "value": i.get("value"),
                "risk": i.get("risk", {}),
                "allowlisted": i.get("allowlisted", False)
            })

    incident["indicators"] = indicators

    incident["timeline"].append({
        "stage": "normalize",
        "ts": datetime.utcnow().isoformat(),
        "details": "Normalized alert fields and IOC list."
    })

    return incident




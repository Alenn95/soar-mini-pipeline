import yaml
from datetime import datetime

def triage_incident(incident):
   

    # === 1. Base severity by alert type ===
    base_severity_map = {
        "Malware": 70,
        "Phishing": 60,
        "Beaconing": 65,
        "CredentialAccess": 75,
        "C2": 80
    }

    alert_type = incident.get("type", "Unknown")
    severity = base_severity_map.get(alert_type, 40)  
    tags = []
    suppressed = False

   
    flagged_iocs = [ioc for ioc in incident.get("indicators", []) 
                    if ioc.get("risk", {}).get("verdict") in ["malicious", "suspicious"]]

    if any(ioc["risk"].get("verdict") == "malicious" for ioc in flagged_iocs):
        severity += 20
    elif any(ioc["risk"].get("verdict") == "suspicious" for ioc in flagged_iocs):
        severity += 10

    
    extra_flags = max(0, len(flagged_iocs) - 1)
    severity += min(extra_flags * 5, 20)

    
    try:
        with open("configs/allowlists.yml", "r") as f:
            allowlists = yaml.safe_load(f)
    except FileNotFoundError:
        allowlists = {}

    allowed_iocs = allowlists.get("indicators", {})
    allowed_assets = allowlists.get("assets", {})

    
    allowlisted_iocs = []
    for ioc in incident["indicators"]:
        if ioc["value"] in allowed_iocs.get(ioc["type"], []):
            ioc["allowlisted"] = True
            tags.append("allowlisted")
            severity -= 25
            allowlisted_iocs.append(ioc)

    
    if len(incident["indicators"]) > 0 and len(allowlisted_iocs) == len(incident["indicators"]):
        severity = 0
        suppressed = True
        tags.append("suppressed=true")

    
    severity = max(0, min(severity, 100))
    if severity == 0:
        bucket = "Suppressed"
    elif severity < 40:
        bucket = "Low"
    elif severity < 70:
        bucket = "Medium"
    elif severity < 90:
        bucket = "High"
    else:
        bucket = "Critical"

    
    try:
        with open("configs/mitre_map.yml", "r") as f:
            mitre_map = yaml.safe_load(f)
    except FileNotFoundError:
        mitre_map = {}

    mitre_types = mitre_map.get("types", {})
    mitre_techniques = mitre_types.get(alert_type, mitre_types.get("defaults", ["T0000"]))

    
    incident["triage"] = {
        "severity": severity,
        "bucket": bucket,
        "tags": list(set(tags)),
        "suppressed": suppressed
    }

    incident["mitre"] = {
        "techniques": mitre_techniques
    }

    incident["timeline"].append({
        "stage": "triage",
        "ts": datetime.utcnow().isoformat(),
        "details": f"Triage complete: severity={severity}, bucket={bucket}"
    })

    return incident

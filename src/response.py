import os
from datetime import datetime

def respond_to_incident(incident):
    """
    Simulate automated response actions for the incident.
    If severity >= 70 and device_id is present (and not allowlisted), 
    simulate isolation and log it to out/isolation.log.
    """

    severity = incident.get("triage", {}).get("severity", 0)
    asset = incident.get("asset", {})
    device_id = asset.get("device_id")
    suppressed = incident.get("triage", {}).get("suppressed", False)

    
    if suppressed or severity < 70 or not device_id:
        incident["timeline"].append({
            "stage": "respond",
            "ts": datetime.utcnow().isoformat(),
            "details": "No response action taken (low severity or suppressed)."
        })
        return incident

    
    os.makedirs("out", exist_ok=True)
    log_path = "out/isolation.log"

  
    ts = datetime.utcnow().isoformat()
    log_entry = f"{ts} isolate device_id={device_id} incident={incident['incident_id']} result=isolated\n"

    with open(log_path, "a") as log_file:
        log_file.write(log_entry)

    
    incident.setdefault("actions", []).append({
        "type": "isolate",
        "target": f"device:{device_id}",
        "result": "isolated",
        "ts": ts
    })

    incident["timeline"].append({
        "stage": "respond",
        "ts": ts,
        "details": f"Device {device_id} isolated successfully."
    })

    print(f"✅ Device {device_id} isolation completed. Logged to {log_path}.")
    return incident

SOAR Mini Pipeline – Async Test

A lightweight Security Orchestration, Automation, and Response (SOAR) pipeline that:

Ingests an alert (JSON file)

Normalizes alert fields into a unified schema

Enriches IOCs using local mock Threat Intelligence data (no external calls)

Triages the incident with deterministic rules (severity, allowlists, MITRE ATT&CK tagging)

Responds by simulating device isolation (logged to file)

Outputs a normalized Incident JSON and a Jinja2 Markdown analyst summary

📁 Project Structure
.
├─ alerts/                      # Example alerts (input)
├─ configs/                     # YAML configs (allowlist, MITRE map, connectors)
├─ mocks/                       # Mock TI providers (DefenderTI, ReversingLabs, Anomali)
├─ out/
│  ├─ incidents/                # Final incident JSON outputs
│  ├─ summaries/                # Analyst summaries (Markdown)
│  └─ isolation.log             # Simulated isolation responses
├─ src/
│  ├─ ingestion.py
│  ├─ normalization.py
│  ├─ enrichment.py
│  ├─ triage.py
│  ├─ response.py
│  └─ output_generator.py
├─ requirements.txt
└─ src/main.py

- Requirements

Python 3.10+

(Optional) Virtual environment

- Setup
python -m venv venv
# Windows
venv\Scripts\activate
# macOS / Linux
source venv/bin/activate

pip install -r requirements.txt
# Or install manually
pip install pyyaml jinja2
pip freeze > requirements.txt

-  Run the Pipeline
Option 1: Direct Python Execution
python -m src.main alerts/sentinel.json



-  Pipeline Stages
1. Ingestion

Reads an alert JSON file and initializes the incident structure.

2. Normalization

Converts alert data into a standard schema:

{
  "type": "ipv4|domain|url|sha256",
  "value": "..."
}


Preserves asset.device_id, asset.hostname, and asset.ip.

3. Enrichment (Mock TI)

Reads local JSON mock data from mocks/ for the three providers:

Defender TI

ReversingLabs

Anomali

Merges risk intelligence:

"risk": { 
  "verdict": "malicious|suspicious|clean|unknown", 
  "score": 0–100, 
  "sources": ["defender_ti", "reversinglabs"]
}

4. Triage

Severity and tagging logic:

Base severity by alert type:

Malware=70, Phishing=60, Beaconing=65, CredentialAccess=75, C2=80

Unknown defaults to 40

Intel boosts:

+20 if any IOC verdict == malicious

+10 if any IOC verdict == suspicious

+5 for each additional flagged IOC (max +20)

Allowlist suppression (configs/allowlist.yaml):

Allowlisted IOC → subtract 25 and tag allowlisted

If all IOCs are allowlisted → severity=0, tag suppressed=true, skip response

Clamp severity: 0–100

Severity buckets: Suppressed | Low | Medium | High | Critical

MITRE ATT&CK mapping from configs/mitre_map.yaml

5. Response (Simulated)

If severity ≥ 70 and device is not allowlisted:

<ISO-TS> isolate device_id=<ID> incident=<INCIDENT_ID> result=isolated


→ Logged to out/isolation.log.

6. Outputs

Incident JSON: out/incidents/<incident_id>.json

Markdown Summary: out/summaries/<incident_id>.md

🧾 Example Output
✅ Alert ingested successfully!
✅ Alert normalized successfully!
✅ Indicators enriched successfully!
✅ Triage complete → Severity: 90 (Critical)
✅ Device dev-9001 isolation simulated. Logged to out/isolation.log.
✅ Response simulation complete!
✅ Outputs generated:
 - out/incidents/INC-20251021T170943Z.json
 - out/summaries/INC-20251021T170943Z.md



Supports adding more mock TI providers easily via mocks/*.json.

Configurable YAMLs make it easy to adapt for enterprise pipelines.

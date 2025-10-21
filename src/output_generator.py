import os
import json
from datetime import datetime
from jinja2 import Template

def save_incident_output(incident):
    

    os.makedirs("out/incidents", exist_ok=True)
    os.makedirs("out/summaries", exist_ok=True)

    # === JSON Output ===
    json_path = f"out/incidents/{incident['incident_id']}.json"
    with open(json_path, "w") as f:
        json.dump(incident, f, indent=2)

    # === Markdown Summary ===
    md_template = """
# 🧩 Incident Summary: {{ incident.incident_id }}

**Source:** {{ incident.source_alert.source }}
**Type:** {{ incident.source_alert.type }}
**Severity:** {{ incident.triage.bucket }} ({{ incident.triage.severity }})
**Tags:** {{ incident.triage.tags | join(', ') if incident.triage.tags else 'None' }}
**Suppressed:** {{ 'Yes' if incident.triage.suppressed else 'No' }}

---

### 🔍 Indicators
| Type | Value | Verdict | Score |
|------|--------|----------|--------|
{% for ioc in incident.indicators -%}
| {{ ioc.type }} | {{ ioc.value }} | {{ ioc.risk.verdict }} | {{ ioc.risk.score }} |
{% endfor %}

---

### ⚙️ MITRE ATT&CK Techniques
{{ incident.mitre.techniques | join(', ') }}

---

### 🧠 Actions Taken
{% if incident.actions %}
{% for a in incident.actions -%}
- **{{ a.type }}** → {{ a.target }} → {{ a.result }} ({{ a.ts }})
{% endfor %}
{% else %}
_No actions performed (suppressed or low severity)._
{% endif %}

---

### 🕓 Timeline
{% for t in incident.timeline -%}
- **{{ t.stage }}** → {{ t.details }} ({{ t.ts }})
{% endfor %}
"""

    template = Template(md_template)
    md_content = template.render(incident=incident)
    md_path = f"out/summaries/{incident['incident_id']}.md"

    with open(md_path, "w", encoding="utf-8") as f:
        f.write(md_content)

    print(f"\n✅ Outputs generated:\n - {json_path}\n - {md_path}")

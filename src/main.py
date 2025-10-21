import sys
import json
from src.ingestion import ingest_alert
from src.normalization import normalize_alert
from src.enrichment import enrich_indicators
from src.triage import triage_incident
from src.response import respond_to_incident
from src.output_generator import save_incident_output





def main():
    if len(sys.argv) < 2:
        print("Usage: python src/main.py <path_to_alert_json>")
        sys.exit(1)

    alert_path = sys.argv[1]

    try:
        # === INGEST ===
        incident = ingest_alert(alert_path)
        print("\n✅ Alert ingested successfully!")
        print(f"Incident ID: {incident['incident_id']}")
        print(f"Timeline: {incident['timeline'][0]['details']}\n")

        # === NORMALIZE ===
        normalized = normalize_alert(incident)
        print("✅ Alert normalized successfully!")
        print(json.dumps(normalized, indent=2))

        # === ENRICH ===
        enriched = enrich_indicators(normalized)
        print("\n✅ Indicators enriched successfully!")
        for ioc in enriched["indicators"]:
            print(f" - {ioc['type']} {ioc['value']} → {ioc['risk']['verdict']} ({ioc['risk']['score']})")

        # === TRIAGE ===
        triaged = triage_incident(enriched)
        print(f"\n✅ Triage complete → Severity: {triaged['triage']['severity']} ({triaged['triage']['bucket']})")

        # === RESPONSE ===
        final_incident = respond_to_incident(triaged) 
        save_incident_output(final_incident)
        print("\n✅ Response simulation complete!\n")

        
       

    except Exception as e:
        print(f"❌ Error: {e}")

if __name__ == "__main__":
    main()

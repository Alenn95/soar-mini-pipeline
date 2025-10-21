import json
from datetime import datetime
from pathlib import Path

def load_ti_data():
   
    ti_dir = Path("mocks/it")
    ti_sources = []

    for file in ti_dir.glob("*.json"):
        try:
            with open(file, "r") as f:
                data = json.load(f)
                # Keep full provider token if present (e.g., defender_ti)
                stem_tokens = file.stem.split("_")
                provider = stem_tokens[0] if len(stem_tokens) == 1 else "_".join(stem_tokens[:2])
                ti_sources.append({"provider": provider.lower(), "data": data})
        except Exception as e:
            print(f"⚠️ Error reading {file.name}: {e}")
    return ti_sources


def parse_ioc_data(ioc_value, provider, data):
   
    verdict = "unknown"
    score = 0

    # Defender TI schema
    if "reputation" in data:
        verdict = data.get("reputation", "unknown")
        score = data.get("score", 0)

    # Anomali schema
    elif "risk" in data or "confidence" in data:
        verdict = data.get("risk", "unknown")
        score = data.get("confidence", 0)

    # ReversingLabs schema
    elif "classification" in data:
        verdict = data.get("classification", "unknown")
        score = data.get("score", 0)

    return {
        "verdict": verdict,
        "score": score,
        "sources": [provider]
    }


def enrich_indicators(incident):
    
    ti_files = load_ti_data()

    for indicator in incident["indicators"]:
        ioc_value = indicator["value"]
        all_scores = []
        verdicts = []
        sources = []

        for ti in ti_files:
            provider = ti["provider"]
            ti_data = ti["data"]

            
            if any(str(v) == str(ioc_value) for v in ti_data.values()):
                ioc_info = parse_ioc_data(ioc_value, provider, ti_data)
                verdicts.append(ioc_info["verdict"])
                all_scores.append(ioc_info["score"])
                sources.extend(ioc_info["sources"])

        
        if verdicts:
            avg_score = sum(all_scores) // len(all_scores)
            if any(v == "malicious" for v in verdicts):
                verdict = "malicious"
            elif any(v == "suspicious" for v in verdicts):
                verdict = "suspicious"
            else:
                verdict = "clean"
        else:
            verdict = "unknown"
            avg_score = 0

        indicator["risk"] = {
            "verdict": verdict,
            "score": avg_score,
            "sources": sources
        }

    incident["timeline"].append({
        "stage": "enrich",
        "ts": datetime.utcnow().isoformat(),
        "details": "Indicators enriched from local TI mocks"
    })

    return incident

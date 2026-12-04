import ijson
import json
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent

INPUT_FILE = BASE_DIR / "knowledge_base" / "mitre" / "enterprise-attack.json"
OUTPUT_FILE = BASE_DIR / "knowledge_base" / "mitre" / "attack_techniques.jsonl"

count = 0

with open(INPUT_FILE, "rb") as source, open(
    OUTPUT_FILE, "w", encoding="utf-8"
) as output:

    for obj in ijson.items(source, "objects.item"):

        if obj.get("type") != "attack-pattern":
            continue

        if obj.get("revoked") or obj.get("x_mitre_deprecated"):
            continue

        external_id = ""

        for ref in obj.get("external_references", []):
            if ref.get("source_name") == "mitre-attack":
                external_id = ref.get("external_id", "")
                break

        if not external_id:
            continue

        techniques = {
            "id": external_id,
            "name": obj.get("name", ""),
            "description": obj.get("description", ""),
            "tactics": [
                phase.get("phase_name", "")
                for phase in obj.get("kill_chain_phases", [])
            ],
            "platforms": obj.get("x_mitre_platforms", []),
            "data_sources": obj.get("x_mitre_data_sources", []),
            "detection": obj.get("x_mitre_detection", ""),
        }

        output.write(json.dumps(techniques, ensure_ascii=False) + "\n")
        count += 1

print(f"Extraction complete!")
print(f"Attack techniques extracted: {count}")
print(f"Output file: {OUTPUT_FILE}")

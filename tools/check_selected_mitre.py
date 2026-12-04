
import json
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent

MITRE_FILE = (
    BASE_DIR
    / "knowledge_base"
    / "mitre"
    / "attack_techniques.jsonl"
)

SELECTED_IDS = {
    "T1078",
    "T1110",
    "T1059.001",
    "T1021.001",
    "T1021.002",
}


def check_selected_techniques():

    if not MITRE_FILE.exists():
        raise FileNotFoundError(MITRE_FILE)

    found = {}

    with MITRE_FILE.open("r", encoding="utf-8") as file:

        for line in file:

            if not line.strip():
                continue

            technique = json.loads(line)

            technique_id = technique.get("id")

            if technique_id in SELECTED_IDS:
                found[technique_id] = technique

    print("\n===== THREATLENS: SELECTED MITRE TECHNIQUES =====")

    for technique_id in sorted(SELECTED_IDS):

        technique = found.get(technique_id)

        if not technique:
            print(f"\nMISSING: {technique_id}")
            continue

        print("\n" + "=" * 60)
        print("ID:", technique["id"])
        print("Name:", technique["name"])
        print("Tactics:", technique.get("tactics", []))
        print("Platforms:", technique.get("platforms", []))
        print("Data Sources:", technique.get("data_sources", []))
        print("Detection:", technique.get("detection", ""))
        print("Description:", technique.get("description", "")[:500])

    print("\n===== SUMMARY =====")
    print(f"Found: {len(found)}/{len(SELECTED_IDS)}")


if __name__ == "__main__":
    check_selected_techniques()

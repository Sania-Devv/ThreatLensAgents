
import json
from pathlib import Path

from agno.knowledge.knowledge import Knowledge
from agno.knowledge.embedder.ollama import OllamaEmbedder
from agno.vectordb.lancedb import LanceDb


# Project paths
BASE_DIR = Path(__file__).resolve().parent.parent

MITRE_FILE = BASE_DIR / "knowledge_base" / "mitre" / "attack_techniques.jsonl"
LANCEDB_PATH = BASE_DIR / "tmp" / "lancedb"


# Ollama embedding model
embedder = OllamaEmbedder(
    id="nomic-embed-text:latest",
    dimensions=768,
)


# LanceDB vector database
vector_db = LanceDb(
    uri=str(LANCEDB_PATH),
    table_name="mitre_techniques",
    embedder=embedder,
)


# Agno Knowledge
knowledge = Knowledge(
    name="ThreatLens Cybersecurity Knowledge",
    description="MITRE ATT&CK Enterprise techniques",
    vector_db=vector_db,
    max_results=3,
)


def load_mitre_knowledge():

    if not MITRE_FILE.exists():
        raise FileNotFoundError(f"MITRE file not found: {MITRE_FILE}")

    total = 0

    print("\n===== THREATLENS MITRE KNOWLEDGE LOADING =====")

    with MITRE_FILE.open("r", encoding="utf-8") as file:

        for line in file:

            technique = json.loads(line)

            technique_id = technique.get("id", "")
            name = technique.get("name", "")
            description = technique.get("description", "")
            tactics = technique.get("tactics", [])
            platforms = technique.get("platforms", [])

            document = f"""
Technique ID: {technique_id}
Technique Name: {name}

Tactics: {", ".join(tactics)}
Platforms: {", ".join(platforms)}

Description:
{description}
"""

            knowledge.insert(
                name=f"{technique_id} - {name}",
                text_content=document,
                metadata={
                    "technique_id": technique_id,
                    "technique_name": name,
                    "tactics": tactics,
                    "platforms": platforms,
                    "source": "MITRE ATT&CK",
                },
                skip_if_exists=True,
            )

            total += 1

            if total % 25 == 0:
                print(f"Processed {total} techniques...")

    print("\nMITRE knowledge loading complete!")
    print(f"Techniques processed: {total}")


if __name__ == "__main__":
    load_mitre_knowledge()

    print("\n===== MITRE KNOWLEDGE SEARCH TEST =====")

    results = knowledge.search(
        query="How can attackers use Windows PowerShell to execute malicious commands?",
        max_results=3,
    )

    for result in results:
        print("\n----------------------------")
        print(result.content)

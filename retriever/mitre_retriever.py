
import json
import re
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

# Investigation guidance for our selected techniques.
# These are our curated investigation requirements,
# not fields copied from the MITRE JSONL file.

INVESTIGATION_GUIDANCE = {
    "T1078": {
        "keywords": [
            "login", "logon", "account", "authentication",
            "successful login", "failed login", "credentials",
            "user access", "vpn"
        ],
        "evidence_to_check": [
            "Successful and failed authentication events",
            "User account and source/destination computer",
            "Unusual login time or source, if baseline is available"
        ],
        "limitations": [
            "A successful login alone does not prove an account was compromised"
        ]
    },

    "T1110": {
        "keywords": [
            "brute force", "password guessing", "repeated failures",
            "multiple failed logins", "password attack",
            "authentication failures"
        ],
        "evidence_to_check": [
            "Repeated failed authentication attempts",
            "Attempts against the same account or from the same source",
            "A successful login following repeated failures"
        ],
        "limitations": [
            "Repeated failures can also result from user error or misconfiguration"
        ]
    },

    "T1059.001": {
        "keywords": [
            "powershell", "ps1", "powershell.exe",
            "script execution", "command execution"
        ],
        "evidence_to_check": [
            "PowerShell process execution events",
            "Command-line arguments",
            "PowerShell script-block and module logs, if available"
        ],
        "limitations": [
            "PowerShell process presence alone does not prove malicious execution"
        ]
    },

    "T1021.001": {
        "keywords": [
            "rdp", "remote desktop", "3389",
            "remote login", "remote access"
        ],
        "evidence_to_check": [
            "RDP authentication and session events",
            "Remote logon records",
            "Related network connections"
        ],
        "limitations": [
            "Port 3389 alone does not prove an RDP session or malicious activity"
        ]
    },

    "T1021.002": {
        "keywords": [
            "smb", "445", "admin shares",
            "windows shares", "file share",
            "remote share", "network share"
        ],
        "evidence_to_check": [
            "SMB authentication events",
            "File share access events",
            "Related remote network connections"
        ],
        "limitations": [
            "Port 445 alone does not prove malicious SMB activity"
        ]
    }
}


def load_selected_techniques():

    if not MITRE_FILE.exists():
        raise FileNotFoundError(MITRE_FILE)

    techniques = {}

    with MITRE_FILE.open("r", encoding="utf-8") as file:

        for line in file:

            if not line.strip():
                continue

            item = json.loads(line)
            technique_id = item.get("id")

            if technique_id in SELECTED_IDS:
                techniques[technique_id] = item

    missing = SELECTED_IDS - techniques.keys()

    if missing:
        raise ValueError(
            f"Missing MITRE techniques: {sorted(missing)}"
        )

    return techniques


def retrieve_mitre_knowledge(query, top_k=3):

    techniques = load_selected_techniques()

    query_lower = query.lower()
    query_words = set(re.findall(r"[a-z0-9.]+", query_lower))

    results = []

    for technique_id, technique in techniques.items():

        guidance = INVESTIGATION_GUIDANCE[technique_id]

        searchable_terms = [
            technique_id.lower(),
            technique["name"].lower(),
            *guidance["keywords"]
        ]

        score = 0

        for term in searchable_terms:

            term_lower = term.lower()

            if term_lower in query_lower:
                score += 3

            elif len(term_lower.split()) == 1:
                if term_lower in query_words:
                    score += 2

        if score > 0:

            results.append({
                "id": technique_id,
                "name": technique["name"],
                "score": score,
                "description": technique.get("description", ""),
                "tactics": technique.get("tactics", []),
                "evidence_to_check": guidance["evidence_to_check"],
                "limitations": guidance["limitations"],
            })

    results.sort(
        key=lambda item: item["score"],
        reverse=True
    )

    return results[:top_k]


if __name__ == "__main__":

    question = "Show me authentication failures, repeated failures and password guessing"

    matches = retrieve_mitre_knowledge(question)

    print("\n===== MITRE RETRIEVER TEST =====")

    for item in matches:

        print("\n" + "=" * 55)
        print("ID:", item["id"])
        print("Technique:", item["name"])
        print("Relevance score:", item["score"])
        print("Evidence to check:")

        for evidence in item["evidence_to_check"]:
            print("-", evidence)

        print("Limitations:")

        for limitation in item["limitations"]:
            print("-", limitation)

    print("\nTotal techniques retrieved:", len(matches))

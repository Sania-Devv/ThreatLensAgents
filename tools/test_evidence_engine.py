import sys
import json
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent

sys.path.insert(0, str(BASE_DIR / "parser"))
sys.path.insert(0, str(BASE_DIR / "evidence"))

from log_parser import read_log_file
from normalizer import normalize_records
from evidence_engine import analyze_logs


# Sample dataset schemas (headerless TXT files)

FILE_SCHEMAS = {
    "auth.txt": [
        "time", "source_user", "destination_user",
        "source_computer", "destination_computer",
        "authentication_type", "logon_type",
        "authentication_orientation", "success_failure"
    ],

    "proc.txt": [
        "time", "user", "computer",
        "process_id", "process_name", "action"
    ],

    "flows.txt": [
        "time", "unknown1", "source_computer",
        "unknown2", "destination_computer",
        "destination_port", "protocol",
        "unknown_traffic_stat1", "unknown_traffic_stat2"
    ],

    "dns.txt": [
        "time", "source_computer",
        "destination_computer"
    ],

    "redteam.txt": [
        "time", "user",
        "source_computer", "destination_computer"
    ],
}


def main():

    normalized_files = {}

    dataset_dir = BASE_DIR / "ThreatLens_Sample_Dataset"

    for file_name, columns in FILE_SCHEMAS.items():

        file_path = dataset_dir / file_name

        if not file_path.exists():
            print(f"Missing file: {file_name}")
            continue

        records = read_log_file(
            file_path,
            column_names=columns
        )

        normalized = normalize_records(records)

        normalized_files[file_name] = normalized

        print(
            f"{file_name}: "
            f"{len(normalized)} records normalized"
        )

    print("\n===== EVIDENCE ENGINE =====")

    result = analyze_logs(normalized_files)

    print(
        "Total records analyzed:",
        result["total_records_analyzed"]
    )

    print(
        "Total findings:",
        result["total_findings"]
    )

    print("\n===== FINDINGS =====")

    for number, finding in enumerate(
        result["findings"], start=1
    ):

        print(f"\nFinding #{number}")
        print("Title:", finding["title"])
        print("Severity:", finding["severity"])
        print("Description:", finding["description"])

        print("Evidence references:")

        for evidence in finding["evidence"]:
            print(
                f"  File: {evidence['file']} | "
                f"Record: {evidence['record_number']} | "
                f"Time: {evidence['timestamp']}"
            )

    # Save test report for inspection

    output_path = BASE_DIR / "tmp" / "evidence_test_report.json"

    output_path.parent.mkdir(
        parents=True,
        exist_ok=True
    )

    with output_path.open(
        "w",
        encoding="utf-8"
    ) as file:

        json.dump(
            result,
            file,
            indent=4,
            ensure_ascii=False
        )

    print("\nReport saved:", output_path)


if __name__ == "__main__":
    main()
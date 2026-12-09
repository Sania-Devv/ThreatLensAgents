
from pathlib import Path

from parser.log_parser import read_log_file
from parser.schema_detector import detect_schema
from parser.analyst_mapping import create_mapping
from evidence.normalizer import normalize_records
from evidence.evidence_engine import analyze_logs
from evidence.trust_assessment import assess_evidence

SAMPLE_COLUMN_NAMES = {
    "auth.txt": [
        "time", "source_user", "destination_user",
        "source_computer", "destination_computer",
        "authentication_type", "logon_type",
        "authentication_orientation", "success_failure"
    ],
    "proc.txt": [
        "time", "user", "computer",
        "process_id", "process_name", "event_type"
    ],
    "flows.txt": [
        "time", "field_2", "source_computer",
        "field_4", "destination_computer",
        "destination_port", "protocol", "field_8", "field_9"
    ],
    "dns.txt": [
        "time", "source_computer", "destination_computer"
    ],
    "redteam.txt": [
        "time", "user", "source_computer", "destination_computer"
    ]
}


def process_log_files(file_paths, analyst_mappings=None):

    analyst_mappings = analyst_mappings or {}

    all_normalized = []
    schema_results = []

    for file_path in file_paths:

        file_path = Path(file_path)

        
        # Step 1: Read log file
        column_names = SAMPLE_COLUMN_NAMES.get(file_path.name)

        records = read_log_file(
            file_path,
            column_names=column_names
        )

        if not records:
            continue


        # Step 2: Detect schema
        schema = detect_schema(records)
        schema_results.append(schema)

        # Step 3: Get mapping
        mapping = analyst_mappings.get(
            file_path.name,
            schema["field_mapping"]
        )

        # Step 4: Validate mapping
        result = create_mapping(
            list(records[0].keys()),
            mapping
        )

        if not result["validation"]["valid"]:
            raise ValueError(
                f"Invalid mapping in {file_path.name}: "
                f"{result['validation']['errors']}"
            )

        # Step 5: Normalize records
        normalized = normalize_records(
            records,
            result["mapping"]
        )

        all_normalized.extend(normalized)


    report = analyze_logs(all_normalized)

    trust_report = assess_evidence(
        schemas=schema_results,
        findings=report["findings"],
        total_records=report["total_records_analyzed"]
    )

    return {
            "total_records": report["total_records_analyzed"],
            "total_findings": report["total_findings"],
            "schemas": schema_results,
            "findings": report["findings"],
            "trust_assessment": trust_report
    }
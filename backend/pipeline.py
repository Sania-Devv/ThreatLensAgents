from pathlib import Path

from evidence.evidence_engine import analyze_logs
from evidence.normalizer import normalize_records
from evidence.trust_assessment import assess_evidence
from parser.analyst_mapping import create_mapping
from parser.log_parser import read_log_file
from parser.schema_detector import detect_schema
from collections import Counter

SAMPLE_COLUMN_NAMES = {
    "auth.txt": [
        "time",
        "source_user",
        "destination_user",
        "source_computer",
        "destination_computer",
        "authentication_type",
        "logon_type",
        "authentication_orientation",
        "success_failure",
    ],
    "proc.txt": [
        "time",
        "user",
        "computer",
        "process_id",
        "process_name",
        "event_type",
    ],
    "flows.txt": [
        "time",
        "field_2",
        "source_computer",
        "field_4",
        "destination_computer",
        "destination_port",
        "protocol",
        "field_8",
        "field_9",
    ],
    "dns.txt": [
        "time",
        "source_computer",
        "destination_computer",
    ],
    "redteam.txt": [
        "time",
        "user",
        "source_computer",
        "destination_computer",
    ],
}


def process_log_files(file_paths, analyst_mappings=None):
    analyst_mappings = analyst_mappings or {}
    all_normalized = []
    schema_results = []

    for file_path in file_paths:
        file_path = Path(file_path)
        records = read_log_file(
            file_path,
            column_names=SAMPLE_COLUMN_NAMES.get(file_path.name),
        )

        if not records:
            continue

        schema = detect_schema(records)
        mapping = analyst_mappings.get(
            file_path.name,
            schema.get("field_mapping", {}),
        )

        mapping_result = create_mapping(
            list(records[0].keys()),
            mapping,
        )

        if not mapping_result["validation"]["valid"]:
            raise ValueError(
                f"Invalid mapping in {file_path.name}: "
                f"{mapping_result['validation']['errors']}"
            )

        normalized_records = normalize_records(
            records,
            mapping_result["mapping"],
        )

        all_normalized.extend(normalized_records)

        schema_results.append(
            {
                **schema,
                "source_file": file_path.name,
                "records_read": len(records),
                "records_normalized": len(normalized_records),
            }
        )

    if not all_normalized:
        raise ValueError("No readable log records were found in the supplied files.")

    report = analyze_logs(all_normalized)
        # Authentication statistics from normalized records
    auth_statuses = [
        str(record.get("status", "")).strip().lower()
        for record in all_normalized
        if str(record.get("status", "")).strip().lower()
        in {"success", "failure"}
    ]

    auth_counts = Counter(auth_statuses)

    authentication_statistics = {
        "total_authentication_events": len(auth_statuses),
        "successful_logins": auth_counts.get("success", 0),
        "failed_logins": auth_counts.get("failure", 0),
    }

    trust_report = assess_evidence(
        schemas=schema_results,
        findings=report["findings"],
        total_records=report["total_records_analyzed"],
    )

    return {
        "total_records": report["total_records_analyzed"],
        "total_findings": report["total_findings"],
        "schemas": schema_results,
        "findings": report["findings"],
        "trust_assessment": trust_report,
        "authentication_statistics": authentication_statistics,
    }
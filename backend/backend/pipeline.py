
from parser.log_parser import parse_log_file
from parser.schema_detector import detect_schema
from parser.analyst_mapping import create_mapping
from evidence.normalizer import normalize_records
from evidence.evidence_engine import analyze_logs


def process_log_files(file_paths, analyst_mappings=None):
    all_records = []
    all_normalized = []
    schema_results = []

    analyst_mappings = analyst_mappings or {}

    for file_path in file_paths:
        records = parse_log_file(file_path)

        if not records:
            continue

        schema = detect_schema(records)
        schema_results.append(schema)

        mapping = analyst_mappings.get(file_path.name, schema["field_mapping"])

        result = create_mapping(
            list(records[0].keys()),
            mapping
        )

        if not result["validation"]["valid"]:
            raise ValueError(
                f"Invalid mapping for {file_path.name}: "
                f"{result['validation']['errors']}"
            )

        normalized = normalize_records(
            records,
            result["mapping"]
        )

        all_records.extend(records)
        all_normalized.extend(normalized)

    findings = analyze_logs(all_normalized)

    return {
        "total_records": len(all_records),
        "total_findings": len(findings),
        "schemas": schema_results,
        "normalized_records": all_normalized,
        "findings": findings,
    }

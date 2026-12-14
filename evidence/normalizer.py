
import re
from datetime import datetime, timezone


FIELD_ALIASES = {
    "timestamp": [
        "timestamp", "time", "event_time", "datetime",
        "@timestamp", "date"
    ],
    "user": ["user", "username", "account", "account_name"],
    "source_user": ["source_user", "src_user", "initiating_user"],
    "destination_user": ["destination_user", "dest_user", "target_user"],

    "host": ["host", "hostname", "device", "computer"],
    "source_host": [
        "source_computer", "source_host", "src_host"
    ],
    "destination_host": [
        "destination_computer", "destination_host", "dest_host"
    ],

    "source_ip": [
        "source_ip", "src_ip", "client_ip", "source_address"
    ],
    "destination_ip": [
        "destination_ip", "dest_ip", "dst_ip", "server_ip"
    ],
    "destination_port": ["destination_port", "dest_port", "dst_port"],

    "method": ["method", "http_method"],
    "endpoint": ["endpoint", "path", "request_path", "uri"],
    "protocol": ["protocol", "http_protocol"],
    "response_time": ["response_time", "request_time"],
    "response_bytes": ["response_bytes", "bytes_sent"],
    "user_agent": ["user_agent", "http_user_agent"],
    "referrer": ["referrer", "http_referer"],
    "forwarded_ip": ["forwarded_ip", "x_forwarded_for"],

    "process_name": ["process_name", "process", "image", "executable"],
    "command_line": ["command_line", "cmdline", "command"],
    "status": ["status", "result", "success_failure", "outcome"],
    "event_type": ["event_type", "event", "event_name", "event_id", "type"],
}


def normalize_key(key):
    return re.sub(r"[^a-z0-9]", "", str(key).lower())


ALIAS_LOOKUP = {
    normalize_key(alias): canonical
    for canonical, aliases in FIELD_ALIASES.items()
    for alias in aliases
}


def normalize_record(record, field_mapping=None):

    custom_lookup = {}

    if field_mapping:
        custom_lookup = {
            normalize_key(original): standard
            for standard, original in field_mapping.items()
        }

    normalized = {
        "timestamp": None,
        "user": None,
        "source_user": None,
        "destination_user": None,
        "host": None,
        "source_host": None,
        "destination_host": None,
        "source_ip": None,
        "destination_ip": None,
        "destination_port": None,
        "process_name": None,
        "command_line": None,
        "status": None,
        "event_type": None,

        # HTTP / Web access log fields
        "method": None,
        "endpoint": None,
        "protocol": None,
        "response_time": None,
        "response_bytes": None,
        "user_agent": None,
        "referrer": None,
        "forwarded_ip": None,
    }

    for key, value in record.items():

        canonical = (
            custom_lookup.get(normalize_key(key))
            or ALIAS_LOOKUP.get(normalize_key(key))
        )

        if canonical is None:
            continue

        if canonical in normalized and normalized[canonical] is None and value not in (None, ""):
            normalized[canonical] = value

    normalized["_source_file"] = record.get("_source_file")
    normalized["_record_number"] = record.get("_record_number")
    normalized["_raw_record"] = record.get("_raw_record", record.copy())

    normalized["_original_fields"] = {
        key: value
        for key, value in record.items()
        if not key.startswith("_")
    }

    return normalized


def normalize_records(records, field_mapping=None):

    if not isinstance(records, list):
        raise TypeError("Expected a list of log records.")

    return [
        normalize_record(record, field_mapping)
        for record in records
    ]


if __name__ == "__main__":
    import sys
    from pathlib import Path

    BASE_DIR = Path(__file__).resolve().parent.parent
    sys.path.insert(0, str(BASE_DIR / "parser"))

    from log_parser import read_log_file

    columns = [
        "time", "source_user", "destination_user",
        "source_computer", "destination_computer",
        "authentication_type", "logon_type",
        "authentication_orientation", "success_failure"
    ]

    file_path = BASE_DIR / "ThreatLens_Sample_Dataset" / "auth.txt"

    records = read_log_file(file_path, column_names=columns)
    normalized = normalize_records(records)

    print("===== NORMALIZER TEST =====")
    print("Total normalized records:", len(normalized))
    print("First normalized record:")
    print(normalized[0])


from collections import Counter


# Standard fields and their common aliases
FIELD_ALIASES = {
    "timestamp": [
        "timestamp", "time", "event_time", "datetime", "@timestamp", "date"
    ],
    "user": [
        "user", "username", "account", "account_name"
    ],
    "source_user": [
        "source_user", "src_user", "initiating_user"
    ],
    "destination_user": [
        "destination_user", "dest_user", "target_user"
    ],
    "host": [
        "host", "hostname", "computer", "device"
    ],
    "source_host": [
        "source_host", "source_computer", "src_host"
    ],
    "destination_host": [
        "destination_host", "destination_computer", "dest_host"
    ],
    "source_ip": [
        "source_ip", "src_ip", "client_ip", "source_address"
    ],
    "method": ["method", "http_method"],
    "endpoint": ["endpoint", "path", "request_path", "uri"],
    "protocol": ["protocol", "http_protocol"],
    "response_time": ["response_time", "request_time"],
    "response_bytes": ["response_bytes", "bytes_sent"],
    "user_agent": ["user_agent", "http_user_agent"],
    "referrer": ["referrer", "http_referer"],
    "destination_ip": [
        "destination_ip", "dest_ip", "server_ip"
    ],
    "destination_port": [
        "destination_port", "dest_port", "dst_port"
    ],
    "process_name": [
        "process_name", "process", "image", "executable"
    ],
    "command_line": [
        "command_line", "cmdline", "command"
    ],
    "status": [
        "status", "result", "success_failure", "outcome"
    ],
    "event_type": [
        "event_type", "event", "event_name", "event_id"
    ],
}


def normalize_key(value):
    return "".join(
        char.lower()
        for char in str(value)
        if char.isalnum()
    )


ALIAS_LOOKUP = {
    normalize_key(alias): standard
    for standard, aliases in FIELD_ALIASES.items()
    for alias in aliases
}


def detect_schema(records):
    """
    Inspect records and suggest their log type and field mapping.
    Does not assume source/destination host direction.
    """

    if not isinstance(records, list) or not records:
        raise ValueError("Expected a non-empty list of records.")

    records = [
        record for record in records
        if isinstance(record, dict)
    ]

    if not records:
        raise ValueError("No valid dictionary records found.")

    # Collect field names across all records
    mapping_candidates = {}

    for record in records:
        for original_key, value in record.items():

            if value in (None, "") or str(original_key).startswith("_"):
                continue

            standard = ALIAS_LOOKUP.get(
                normalize_key(original_key)
            )

            if standard:
                mapping_candidates.setdefault(
                    standard, Counter()
                )[original_key] += 1

    # Select the most frequently occurring original field
    mapping = {}

    for standard, candidates in mapping_candidates.items():
        mapping[standard] = candidates.most_common(1)[0][0]

        detected_fields = set(mapping.keys())

    # Identify likely log type
    confidence = "HIGH"

    if (
        "method" in detected_fields
        and "endpoint" in detected_fields
        and "status" in detected_fields
        and "source_ip" in detected_fields
    ):
        log_type = "WEB_ACCESS"

    elif "process_name" in detected_fields or "command_line" in detected_fields:
        log_type = "PROCESS"

    elif "destination_port" in detected_fields:
        log_type = "NETWORK"

    elif (
        (
            "source_user" in detected_fields
            or "destination_user" in detected_fields
            or "user" in detected_fields
        )
        and "status" in detected_fields
    ):
        log_type = "AUTHENTICATION"

    elif "event_type" in detected_fields:
        log_type = "EVENT"

    elif (
        "source_host" in detected_fields
        and "destination_host" in detected_fields
        and "user" in detected_fields
    ):
        log_type = "REDTEAM_CANDIDATE"
        confidence = "LOW"

    elif (
        "source_host" in detected_fields
        and "destination_host" in detected_fields
    ):
        log_type = "DNS_CANDIDATE"
        confidence = "LOW"

    else:
        log_type = "UNKNOWN"
        confidence = "LOW"

    # Do not guess source/destination host direction

    # Do not guess source/destination host direction
    direction_status = "NOT_APPLICABLE"

    if (
        "source_host" in detected_fields
        and "destination_host" in detected_fields
    ):
        direction_status = "ANALYST_CONFIRMATION_REQUIRED"

    return {
        "confidence": confidence,
        "log_type": log_type,
        "total_records": len(records),
        "field_mapping": mapping,
        "detected_fields": sorted(detected_fields),
        "host_direction": {
            "status": direction_status,
            "source_host": mapping.get("source_host"),
            "destination_host": mapping.get("destination_host"),
            "confirmed": False,
        },
    }

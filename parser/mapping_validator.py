
# Standard fields supported by ThreatLens
STANDARD_FIELDS = {
    "timestamp", "user", "source_user", "destination_user",
    "host", "source_host", "destination_host",
    "source_ip", "destination_ip", "destination_port",
    "process_name", "command_line", "status", "event_type",

    # HTTP / Web access fields
    "method", "endpoint", "protocol",
    "response_bytes", "referrer", "user_agent",
    "response_time", "forwarded_ip"
}


def validate_mapping(field_mapping, available_fields):
    """
    Validate suggested standard-field mappings
    against the actual uploaded file columns.
    """

    errors = []

    if not isinstance(field_mapping, dict):
        return {
            "valid": False,
            "errors": ["Field mapping must be a dictionary."]
        }

    available_fields = set(available_fields)

    for standard, original in field_mapping.items():

        if standard not in STANDARD_FIELDS:
            errors.append(
                f"Unknown standard field: {standard}"
            )
            continue

        if original not in available_fields:
            errors.append(
                f"Field not found in uploaded file: {original}"
            )

    original_fields = list(field_mapping.values())

    if len(original_fields) != len(set(original_fields)):
        errors.append(
            "Duplicate original field mapping found."
        )

    return {
        "valid": len(errors) == 0,
        "errors": errors
    }


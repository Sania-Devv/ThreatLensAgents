
from collections import defaultdict
from datetime import datetime, timezone

# CONFIGURATION
#time diff  2 logs event 300 is qual to 5 min 
CORRELATION_WINDOW_SECONDS = 300
FAILED_LOGIN_THRESHOLD = 5

SUSPICIOUS_PROCESS_NAMES = {
    "powershell.exe",
    "pwsh.exe",
    "cmd.exe",
    "wscript.exe",
    "cscript.exe",
}

SUSPICIOUS_COMMAND_TERMS = (
    "encodedcommand",
    "frombase64string",
    "downloadstring",
    "invoke-expression",
    " -enc ",
)


# =====================================
# HELPER FUNCTIONS
# =====================================

def parse_timestamp(value):

    if value is None or value == "":
        return None

    try:
        return float(value)
    except (ValueError, TypeError):
        pass

    try:
        parsed = datetime.fromisoformat(
            str(value).replace("Z", "+00:00")
        )

        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=timezone.utc)

        return parsed.timestamp()

    except (ValueError, TypeError):
        return None


def get_value(record, *keys):

    for key in keys:
        value = record.get(key)

        if value is not None and str(value).strip():
            return str(value).strip()

    return None

def get_host_values(record):

    return {
        "host": (
            get_value(record, "host") or ""
        ).lower(),

        "source_host": (
            get_value(record, "source_host") or ""
        ).lower(),

        "destination_host": (
            get_value(record, "destination_host") or ""
        ).lower(),
    }


def make_reference(record):

    return {
        "file": record.get("_source_file", "Unknown"),
        "record_number": record.get("_record_number"),
        "timestamp": record.get("timestamp"),
        "user": get_value(
            record,
            "user",
            "source_user",
            "destination_user",
        ),
        "host": get_value(
            record,
            "host",
            "source_host",
            "destination_host",
        ),
        "process_name": get_value(
            record,
            "process_name",
            "process",
            "image",
            "executable",
        ),
    }


def is_failed_login(record):

    status = get_value(record, "status")

    return bool(
        status and status.lower() in {
            "failure", "failed", "fail", "denied"
        }
    )


def is_successful_login(record):

    status = get_value(record, "status")

    return bool(
        status and status.lower() in {
            "success", "successful", "succeeded", "allowed"
        }
    )


def is_auth_record(record):

    return (
        is_failed_login(record)
        or is_successful_login(record)
    )


def add_finding(
    findings,
    title,
    severity,
    description,
    records,
):

    findings.append({
        "title": title,
        "severity": severity,
        "description": description,
        "evidence": [
            make_reference(record)
            for record in records
        ],
    })


# =====================================
# INPUT HANDLING
# =====================================

def prepare_records(normalized_files):

    records = []

    # Multiple files:
    # {"auth.txt": [...], "proc.txt": [...]}

    if isinstance(normalized_files, dict):

        for file_name, file_records in normalized_files.items():

            if not isinstance(file_records, list):
                raise TypeError(
                    f"Records for {file_name} must be a list."
                )

            for record in file_records:

                if not isinstance(record, dict):
                    continue

                record = record.copy()

                record.setdefault(
                    "_source_file",
                    file_name,
                )

                records.append(record)

    # Combined records:
    # [...]

    elif isinstance(normalized_files, list):

        records = [
            record
            for record in normalized_files
            if isinstance(record, dict)
        ]

    else:

        raise TypeError(
            "Expected a dictionary of files or a list of records."
        )

    return records


# =====================================
# MAIN EVIDENCE ENGINE
# =====================================

def analyze_logs(
    normalized_files,
    correlation_window=CORRELATION_WINDOW_SECONDS,
):

    records = prepare_records(normalized_files)

    findings = []

    # ---------------------------------
    # 1. Authentication records
    # ---------------------------------

    auth_records = [
        record
        for record in records
        if is_auth_record(record)
    ]

    # ---------------------------------
    # 2. Repeated failed logins
    # ---------------------------------

    failed_groups = defaultdict(list)

    for record in auth_records:

        if not is_failed_login(record):
            continue

        user = get_value(
            record,
            "user",
            "source_user",
            "destination_user",
        )

        host = get_value(
            record,
            "host",
            "source_host",
            "destination_host",
        )

        if not user and not host:
            continue

        failed_groups[(user, host)].append(record)

    for (user, host), group in failed_groups.items():

        if len(group) >= FAILED_LOGIN_THRESHOLD:

            add_finding(
                findings,
                "Repeated failed login attempts",
                "High",
                (
                    f"{len(group)} failed login events found "
                    f"for user={user}, host={host}. "
                    "Possible brute-force activity; "
                    "legitimate causes must also be considered."
                ),
                group,
            )

    # ---------------------------------
    # 3. Failed login followed by success
    # ---------------------------------

    success_groups = defaultdict(list)

    for record in auth_records:

        if is_successful_login(record):

            user = get_value(
                record,
                "user",
                "source_user",
                "destination_user",
            )

            host = get_value(
                record,
                "host",
                "source_host",
                "destination_host",
            )

            if user or host:
                success_groups[(user, host)].append(record)

    for key, failed_group in failed_groups.items():

        successful_group = success_groups.get(key, [])

        for failed in failed_group:

            failed_time = parse_timestamp(
                failed.get("timestamp")
            )

            if failed_time is None:
                continue

            for successful in successful_group:

                success_time = parse_timestamp(
                    successful.get("timestamp")
                )

                if success_time is None:
                    continue

                difference = success_time - failed_time

                if 0 <= difference <= correlation_window:

                    add_finding(
                        findings,
                        "Failed login followed by successful login",
                        "High",
                        (
                            f"Successful login followed a failed "
                            f"login for user={key[0]}, host={key[1]} "
                            f"within {difference:g} seconds. "
                            "This needs investigation but does not "
                            "prove account compromise."
                        ),
                        [failed, successful],
                    )

    # ---------------------------------
    # 4. Suspicious process activity
    # ---------------------------------

    process_records = []

    for record in records:

        process_name = get_value(
            record,
            "process_name",
        )

        command_line = get_value(
            record,
            "command_line",
        )

        process_name_lower = (
            process_name.lower()
            if process_name else ""
        )

        command_lower = (
            command_line.lower()
            if command_line else ""
        )

        suspicious_name = (
            process_name_lower in SUSPICIOUS_PROCESS_NAMES
        )

        suspicious_command = any(
            term in f" {command_lower} "
            for term in SUSPICIOUS_COMMAND_TERMS
        )

        if suspicious_name or suspicious_command:

            process_records.append(record)

            reasons = []

            if suspicious_name:
                reasons.append(
                    f"Process name: {process_name}"
                )

            if suspicious_command:
                reasons.append(
                    "Command line contains a suspicious pattern"
                )

            add_finding(
                findings,
                "Process requiring investigation",
                "Medium",
                (
                    "; ".join(reasons)
                    + ". This alone does not prove malicious activity."
                ),
                [record],
            )

    # ---------------------------------
    # 5. RDP and SMB network indicators
    # ---------------------------------

    network_records = []

    for record in records:

        port = get_value(
            record,
            "destination_port",
        )

        if port in {"3389", "445"}:

            network_records.append(record)

            service = (
                "RDP" if port == "3389" else "SMB"
            )

            
            add_finding(
                findings,
                f"{service} network activity",
                "Medium",
                (
                    f"Network activity to destination port {port} "
                    "was observed. This does not prove "
                    + (
                        "a successful RDP session."
                        if service == "RDP"
                        else "successful SMB share access."
                    )
                ),
                [record],
            )

        
    # ---------------------------------
    # 6. Cross-log correlation
    # ---------------------------------

    # Avoid adding the same source record more than once
    def get_record_key(record):
        source_file = record.get("_source_file")
        record_number = record.get("_record_number")

        if source_file is not None and record_number is not None:
            return (source_file, record_number)

        # Fallback when source reference is unavailable
        return id(record)

    def get_auth_username(record):
        return get_value(
            record,
            "user",
            "destination_user",
            "source_user",
        )

    def username_matches(auth, related):
        auth_user = get_auth_username(auth)
        related_user = get_value(related, "user")

        # Compare usernames when both records provide them
        if auth_user and related_user:
            return auth_user.lower() == related_user.lower()

        # Missing username does not automatically reject a match
        return True

    for auth in auth_records:

        # Only successful authentication is used
        if not is_successful_login(auth):
            continue

        auth_time = parse_timestamp(auth.get("timestamp"))

        if auth_time is None:
            continue

        auth_hosts = get_host_values(auth)
        auth_source = (
            auth_hosts["source_host"]
            or auth_hosts["host"]
         )
        
        

        # ---------------------------------
        # 6A. Authentication -> Process
        # ---------------------------------

        matched_processes = []
        seen_processes = set()

        for process in process_records:

            process_time = parse_timestamp(
                process.get("timestamp")
            )

            if process_time is None:
                continue

            difference = process_time - auth_time

            # Process must occur after authentication
            if not (0 <= difference <= correlation_window):
                continue

            process_hosts = get_host_values(process)

            process_host = (
                process_hosts["host"]
                or process_hosts["source_host"]
            )

            # Process must run on the authenticated destination host
            if not (
                auth_source
                and process_host
                and auth_source == process_host
            ):
                continue

            # Compare usernames whenever both are available
            if not username_matches(auth, process):
                continue

            record_key = get_record_key(process)

            if record_key in seen_processes:
                continue

            seen_processes.add(record_key)
            matched_processes.append(process)

        if matched_processes:

            add_finding(
                findings,
                "Authentication followed by process activity",
                "Medium",
                (
                    f"Successful authentication was followed by "
                    f"{len(matched_processes)} related process event(s) "
                    f"on the authenticated destination host within "
                    f"{correlation_window} seconds. "
                    "Available usernames were compared. "
                    "Correlation does not prove malicious activity."
                ),
                [auth] + matched_processes,
            )

        # ---------------------------------
        # 6B. Authentication -> Network
        # ---------------------------------

        matched_network = []
        seen_network = set()

        for network in network_records:

            network_time = parse_timestamp(
                network.get("timestamp")
            )

            if network_time is None:
                continue

            difference = network_time - auth_time

            # Network event must occur after authentication
            if not (0 <= difference <= correlation_window):
                continue

            network_hosts = get_host_values(network)

            same_source = (
                auth_hosts["source_host"]
                and network_hosts["source_host"]
                and auth_hosts["source_host"]
                == network_hosts["source_host"]
            )

            same_destination = (
                auth_hosts["destination_host"]
                and network_hosts["destination_host"]
                and auth_hosts["destination_host"]
                == network_hosts["destination_host"]
            )

            # Preserve source-to-source and destination-to-destination roles
            if not (same_source or same_destination):
                continue

            # Compare usernames whenever both are available
            if not username_matches(auth, network):
                continue

            record_key = get_record_key(network)

            if record_key in seen_network:
                continue

            seen_network.add(record_key)
            matched_network.append(network)

        if matched_network:

            add_finding(
                findings,
                "Authentication followed by network activity",
                "Medium",
                (
                    f"Successful authentication was followed by "
                    f"{len(matched_network)} related network event(s) "
                    f"within {correlation_window} seconds. "
                    "Source and destination host roles were compared "
                    "separately. Available usernames were compared. "
                    "Correlation does not prove causation."
                ),
                [auth] + matched_network,
            )

    # ---------------------------------
    # 7. Final result
    # ---------------------------------

    return {
        "total_records_analyzed": len(records),
        "total_findings": len(findings),
        "findings": findings,
    }

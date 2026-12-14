
import csv
import json
import re
from pathlib import Path


SUPPORTED_FORMATS = {
    ".csv", ".txt", ".json", ".jsonl", ".ndjson", ".log"
}


APACHE_LOG_PATTERN = re.compile(
    r'^(?P<ip>\S+) \S+ \S+ '
    r'\[(?P<timestamp>[^\]]+)\] '
    r'"(?P<method>\S+) (?P<endpoint>.*?) (?P<protocol>[^"]+)" '
    r'(?P<status>\d{3}) (?P<response_bytes>\S+) '
    r'"(?P<referrer>[^"]*)" '
    r'"(?P<user_agent>[^"]*)" '
    r'"(?P<forwarded_ip>[^"]*)" '
    r'response-time=(?P<response_time>[\d.]+)$'
)


def attach_metadata(record, file_path, record_number, raw_record):
    return {
        **record,
        "_source_file": file_path.name,
        "_record_number": record_number,
        "_raw_record": raw_record,
    }


def read_json(file_path):
    with file_path.open("r", encoding="utf-8-sig") as file:
        data = json.load(file)

    if isinstance(data, list):
        records = data
    elif isinstance(data, dict):
        records = next(
            (
                data[key]
                for key in ("records", "events", "data", "logs")
                if isinstance(data.get(key), list)
            ),
            [data]
        )
    else:
        raise ValueError("JSON must contain an object or list.")

    result = []

    for number, record in enumerate(records, start=1):
        if not isinstance(record, dict):
            raise ValueError(f"Invalid JSON record: {number}")

        result.append(
            attach_metadata(record, file_path, number, record.copy())
        )

    return result


def read_jsonl(file_path):
    result = []

    with file_path.open("r", encoding="utf-8-sig") as file:
        for number, line in enumerate(file, start=1):
            if not line.strip():
                continue

            record = json.loads(line)

            if not isinstance(record, dict):
                raise ValueError(f"Invalid JSON object at line {number}")

            result.append(
                attach_metadata(record, file_path, number, record.copy())
            )

    return result


def read_delimited(file_path, column_names=None):
    with file_path.open(
        "r", encoding="utf-8-sig", newline=""
    ) as file:

        sample = file.read(8192)
        file.seek(0)

        try:
            dialect = csv.Sniffer().sniff(
                sample, delimiters=",\t|;"
            )
        except csv.Error:
            raise ValueError("Could not detect file delimiter.")

        reader = csv.reader(file, dialect)

        if column_names:
            headers = column_names
        else:
            if file_path.suffix.lower() == ".txt":
                raise ValueError(
                    "Headerless TXT requires explicit column_names."
                )

            headers = next(reader, None)

        if not headers:
            raise ValueError("No column headers found.")

        if len(set(headers)) != len(headers):
            raise ValueError("Duplicate column names found.")

        result = []

        for number, values in enumerate(reader, start=1):
            if not values:
                continue

            if len(values) != len(headers):
                raise ValueError(
                    f"Column mismatch at record {number}: "
                    f"expected {len(headers)}, got {len(values)}"
                )

            record = dict(zip(headers, values))

            result.append(
                attach_metadata(
                    record, file_path, number, values.copy()
                )
            )

        return result


def read_apache_log(file_path):
    result = []

    with file_path.open("r", encoding="utf-8-sig") as file:
        for number, line in enumerate(file, start=1):
            line = line.rstrip("\r\n")

            if not line:
                continue

            match = APACHE_LOG_PATTERN.match(line)

            if not match:
                raise ValueError(
                    f"Unsupported Apache log format at line {number}: "
                    f"{line[:150]}"
                )

            record = match.groupdict()

            record["status"] = record.pop("status")
            record["source_ip"] = record.pop("ip")

            result.append(
                attach_metadata(
                    record,
                    file_path,
                    number,
                    line
                )
            )

    return result


def read_log_file(file_path, column_names=None):
    file_path = Path(file_path)

    if not file_path.is_file():
        raise FileNotFoundError(file_path)

    extension = file_path.suffix.lower()

    if extension not in SUPPORTED_FORMATS:
        raise ValueError(
            f"Unsupported file format: {extension}"
        )

    if extension == ".json":
        if column_names:
            raise ValueError(
                "JSON does not require column_names."
            )
        records = read_json(file_path)

    elif extension in {".jsonl", ".ndjson"}:
        if column_names:
            raise ValueError(
                "JSONL does not require column_names."
            )
        records = read_jsonl(file_path)

    elif extension == ".log":
        if column_names:
            raise ValueError(
                "Apache logs do not require column_names."
            )
        records = read_apache_log(file_path)

    else:
        records = read_delimited(file_path, column_names)

    if not records:
        raise ValueError("No log records found.")

    return records

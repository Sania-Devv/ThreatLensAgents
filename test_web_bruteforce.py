
from datetime import datetime, timedelta, timezone
import json

from backend.pipeline import process_log_files

base_time = datetime(2026, 10, 19, 8, 30, tzinfo=timezone.utc)

with open("test_bruteforce.log", "w", encoding="utf-8") as f:
    for i in range(5):
        timestamp = (
            base_time + timedelta(seconds=i * 30)
        ).strftime("%d/%b/%Y:%H:%M:%S +0000")

        f.write(
            f'192.0.2.10 - - [{timestamp}] '
            '"POST //user/login/ HTTP/1.1" 404 120 '
            '"-" "Test-Agent" '
            '"192.0.2.10" response-time=0.5\n'
        )

result = process_log_files(["test_bruteforce.log"])

print(json.dumps({
    "total_records": result.get("total_records"),
    "total_findings": result.get("total_findings"),
    "findings": result.get("findings"),
    "trust_assessment": result.get("trust_assessment")
}, indent=2, default=str))

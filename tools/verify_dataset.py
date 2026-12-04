
import csv
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent
DATASET_DIR = BASE_DIR / "ThreatLens_Sample_Dataset"

expected = {
    "auth.txt": (1000, 9),
    "proc.txt": (400, 6),
    "flows.txt": (300, 9),
    "dns.txt": (200, 3),
    "redteam.txt": (100, 4)
}

for filename, (expected_records, expected_columns) in expected.items():

    file_path = DATASET_DIR / filename

    with open(file_path, "r", encoding="utf-8") as file:
        rows = list(csv.reader(file))

    wrong_columns = sum(
        len(row) != expected_columns for row in rows
    )

    passed = (
        len(rows) == expected_records
        and wrong_columns == 0
    )

    status = "PASS" if passed else "FAIL"

    print(
        f"{filename}: Records={len(rows)}, "
        f"Wrong columns={wrong_columns}, Status={status}"
    )

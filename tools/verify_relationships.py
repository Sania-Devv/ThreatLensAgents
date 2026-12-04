
import csv
from pathlib import Path

# Project paths
BASE_DIR = Path(__file__).resolve().parent.parent
DATA_DIR = BASE_DIR / "ThreatLens_Sample_Dataset"


def read_file(filename):
    file_path = DATA_DIR / filename

    with open(file_path, "r", newline="") as file:
        return list(csv.reader(file))


# Read dataset files
auth = read_file("auth.txt")
proc = read_file("proc.txt")
flows = read_file("flows.txt")
dns = read_file("dns.txt")
redteam = read_file("redteam.txt")


# Convert timestamps to integers
def to_time(value):
    return int(value)


# Create lookup sets for faster matching

proc_events = {
    (to_time(row[0]), row[1], row[2])
    for row in proc
}

flow_events = {
    (to_time(row[0]), row[2], row[4])
    for row in flows
}

dns_events = {
    (to_time(row[0]), row[1], row[2])
    for row in dns
}

redteam_events = {
    (row[0], row[1], row[2], row[3])
    for row in redteam
}


# Counters
redteam_matches = 0
proc_matches = 0
flow_matches = 0
dns_matches = 0


# Check every AUTH event
for row in auth:

    auth_time = to_time(row[0])
    user = row[1]
    source = row[3]
    destination = row[4]

    # 1. AUTH -> REDTEAM
    redteam_key = (row[0], user, source, destination)

    if redteam_key in redteam_events:
        redteam_matches += 1

    # 2. AUTH -> PROC
    # Process activity should occur 1 or 2 time units later
    for offset in [1, 2]:
        if (auth_time + offset, user, source) in proc_events:
            proc_matches += 1
            break

    # 3. AUTH -> FLOWS
    # Network activity should occur 2 or 3 time units later
    for offset in [2, 3]:
        if (auth_time + offset, source, destination) in flow_events:
            flow_matches += 1
            break

    # 4. AUTH -> DNS
    # DNS activity should occur 1 time unit later
    if (auth_time + 1, source, destination) in dns_events:
        dns_matches += 1


# Display results
print("\n===== TIMESTAMP RELATIONSHIP VERIFICATION =====")

print(f"Total AUTH records: {len(auth)}")

print(f"AUTH-REDTEAM matches: {redteam_matches}")
print(f"AUTH-PROC matches: {proc_matches}")
print(f"AUTH-FLOWS matches: {flow_matches}")
print(f"AUTH-DNS matches: {dns_matches}")

print("\nVerification completed!")

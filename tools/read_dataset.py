import csv 
from pathlib import Path

# Dataset folder
BASE_DIR = Path(__file__).resolve().parent.parent
DATASET_DIR = BASE_DIR / "ThreatLens_Sample_Dataset"

#read txt file function 
def read_dataset(file_name):
    file_path = DATASET_DIR / file_name
    with open(file_path, "r", encoding="utf-8") as file:
        reader = csv.reader(file)
        rows = list(reader)
    return rows

#read the datset files
auth = read_dataset("auth.txt")
proc = read_dataset("proc.txt")
flows = read_dataset("flows.txt")
dns = read_dataset("dns.txt")
redteam = read_dataset("redteam.txt")

#check records counts 
print("AUTH records:", len(auth))
print("PROC records:", len(proc))
print("FLOWS records:", len(flows))
print("DNS records:", len(dns))
print("REDTEAM records:", len(redteam))


print("\nFirst Auth record:", auth[0])
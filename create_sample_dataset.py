
import csv
import random
from pathlib import Path

# Same random data har run par generate hoga
random.seed(42)

# Dataset folder
folder = Path("ThreatLens_Sample_Dataset")
folder.mkdir(exist_ok=True)

# Fictional users aur computers
users = [f"U{i}@DOM1" for i in range(100, 151)]
computers = [f"C{i}" for i in range(1001, 1101)]


# Function: Records TXT files mein save karega
def save_file(name, rows):
    with open(folder / name, "w", newline="", encoding="utf-8") as file:
        writer = csv.writer(file)
        writer.writerows(rows)


# =====================================
# 1. AUTH FILE: 1000 EVENTS
# =====================================

auth = []

for i in range(1000):

    source = random.choice(computers)

    destination = random.choice(
        [c for c in computers if c != source]
    )

    user = random.choice(users)

    auth_type = random.choice(["Kerberos", "NTLM"])

    # Kerberos ke liye TGS, NTLM ke liye N/A
    authentication_orientation = (
        "TGS" if auth_type == "Kerberos" else "N/A"
    )

    auth.append([
        1000 + i * 10,
        user,
        user,
        source,
        destination,
        auth_type,
        random.choice(["Network", "Interactive"]),
        authentication_orientation,
        random.choice(["Success", "Failure"])
    ])


# =====================================
# 2. REDTEAM FILE: 100 EVENTS
# =====================================

redteam = []

for i in range(100):

    # Har 10th AUTH event select hoga
    index = i * 10

    # Selected event successful hoga
    auth[index][8] = "Success"

    row = auth[index]

    redteam.append([
        row[0],
        row[1],
        row[3],
        row[4]
    ])


# Selected AUTH events ko alag rakhna
redteam_auth = [
    auth[i * 10] for i in range(100)
]


# Baqi AUTH events normal events hain
normal_auth = [
    row for i, row in enumerate(auth)
    if i % 10 != 0
]


# 100 normal AUTH events select karna
normal_selected = random.sample(normal_auth, 100)


# =====================================
# 3. PROC FILE: 400 EVENTS
# =====================================

proc = []

process_names = [
    "chrome.exe",
    "cmd.exe",
    "powershell.exe",
    "notepad.exe",
    "outlook.exe",
    "python.exe",
    "explorer.exe",
    "svchost.exe"
]

process_id = 2000


# Red Team events ke saath 2 related processes
for row in redteam_auth:

    for offset in [1, 2]:

        proc.append([
            row[0] + offset,
            row[1],
            row[3],
            process_id,
            random.choice([
                "powershell.exe",
                "cmd.exe",
                "python.exe"
            ]),
            "START"
        ])

        process_id += 1


# Normal AUTH events ke saath 2 processes
for row in normal_selected:

    for offset in [1, 2]:

        proc.append([
            row[0] + offset,
            row[1],
            row[3],
            process_id,
            random.choice(process_names),
            random.choice(["START", "END"])
        ])

        process_id += 1


# =====================================
# 4. FLOWS FILE: 300 EVENTS
# =====================================

flows = []


# Red Team events ke saath 2 network events
for row in redteam_auth:

    # First network event
    flows.append([
        row[0] + 2,
        random.randint(1, 500),
        row[3],
        random.randint(1000, 65000),
        row[4],
        445,
        "TCP",
        random.randint(1, 500),
        random.randint(100, 50000)
    ])

    # Second network event
    flows.append([
        row[0] + 3,
        random.randint(1, 500),
        row[3],
        random.randint(1000, 65000),
        row[4],
        3389,
        "TCP",
        random.randint(1, 500),
        random.randint(100, 50000)
    ])


# Normal AUTH events ke saath 1 network event
for row in normal_selected:

    flows.append([
        row[0] + 2,
        random.randint(1, 500),
        row[3],
        random.randint(1000, 65000),
        row[4],
        random.choice([53, 80, 443]),
        random.choice(["TCP", "UDP"]),
        random.randint(1, 500),
        random.randint(100, 50000)
    ])


# =====================================
# 5. DNS FILE: 200 EVENTS
# =====================================

dns = []


# Red Team events ke saath 100 DNS events
for row in redteam_auth:

    dns.append([
        row[0] + 1,
        row[3],
        row[4]
    ])


# Normal AUTH events ke saath 100 DNS events
for row in normal_selected:

    dns.append([
        row[0] + 1,
        row[3],
        row[4]
    ])


# =====================================
# 6. EVENTS TIME KE ORDER MEIN
# =====================================

proc.sort(key=lambda row: row[0])
flows.sort(key=lambda row: row[0])
dns.sort(key=lambda row: row[0])


# =====================================
# 7. SAVE ALL FIVE FILES
# =====================================

save_file("auth.txt", auth)
save_file("proc.txt", proc)
save_file("flows.txt", flows)
save_file("dns.txt", dns)
save_file("redteam.txt", redteam)


# =====================================
# 8. README DOCUMENTATION
# =====================================

readme = """
THREATLENS SYNTHETIC SAMPLE DATASET

IMPORTANT:
This is fictional synthetic practice data.
It is NOT the original LANL dataset.

FILES AND RECORD COUNTS:

auth.txt = 1000 records
proc.txt = 400 records
flows.txt = 300 records
dns.txt = 200 records
redteam.txt = 100 records

TOTAL = 2000 RECORDS

RELATIONSHIPS:

1. REDTEAM:
100 selected successful AUTH events.

2. PROC:
Process events linked to the same user
and source computer as selected AUTH events.

3. FLOWS:
Network events linked to the same source
and destination computers as AUTH events.

4. DNS:
DNS-related events linked to the same
source and destination computers as AUTH events.

5. NORMAL EVENTS:
Additional process, network and DNS records
are also linked to 100 normal AUTH events.

IMPORTANT LIMITATION:
These are synthetic relationships created
for investigation and correlation practice.

Matching events are supporting evidence.
They do not prove that a real cyberattack occurred.
"""


with open(folder / "README.txt", "w", encoding="utf-8") as file:
    file.write(readme)


# =====================================
# 9. FINAL RESULT
# =====================================

total = (
    len(auth)
    + len(proc)
    + len(flows)
    + len(dns)
    + len(redteam)
)

print("ThreatLens dataset created successfully!")

print("AUTH records:", len(auth))
print("PROC records:", len(proc))
print("FLOWS records:", len(flows))
print("DNS records:", len(dns))
print("REDTEAM records:", len(redteam))

print("TOTAL records:", total)

print("Dataset folder:", folder.resolve())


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

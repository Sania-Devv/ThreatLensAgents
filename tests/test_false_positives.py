import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from evidence.evidence_engine import analyze_logs

def test_normal_process():
    records = [
        {
            "timestamp": "2026-12-08 10:00:00",
            "user": "user1",
            "host": "PC01",
            "process_name": "notepad.exe",
            "command_line": "notepad.exe"
        }
    ]

    report = analyze_logs(records)

    suspicious = [
        f for f in report["findings"]
        if f.get("title") == "Process requiring investigation"
    ]

    assert len(suspicious) == 0
    print("PASS: Normal process did not trigger suspicious finding")

def test_suspicious_process():
    records = [
        {
            "timestamp": "2026-12-08 10:00:00",
            "user": "user1",
            "host": "PC01",
            "process_name": "powershell.exe",
            "command_line": "powershell.exe"
        }
    ]

    report = analyze_logs(records)

    suspicious = [
        f for f in report["findings"]
        if f.get("title") == "Process requiring investigation"
    ]

    assert len(suspicious) > 0
    print("PASS: Suspicious process was detected")


def test_failed_logins_below_threshold():
    records = []

    for i in range(3):
        records.append({
            "timestamp": f"2026-12-08 10:0{i}:00",
            "user": "user1",
            "host": "PC01",
            "status": "FAILURE"
        })

    report = analyze_logs(records)

    repeated = [
        f for f in report["findings"]
        if f.get("title") == "Repeated failed login attempts"
    ]

    assert len(repeated) == 0
    print("PASS: 3 failed logins did not trigger repeated-failure finding")

def test_failed_logins_at_threshold():
    records = []

    for i in range(5):
        records.append({
            "timestamp": f"2026-12-08 10:0{i}:00",
            "user": "user1",
            "host": "PC01",
            "status": "FAILURE"
        })

    report = analyze_logs(records)

    repeated = [
        f for f in report["findings"]
        if f.get("title") == "Repeated failed login attempts"
    ]

    assert len(repeated) > 0
    print("PASS: 5 failed logins triggered repeated-failure finding")

def test_failed_login_followed_by_success():
    records = [
        {
            "timestamp": "2026-12-08 10:00:00",
            "user": "user1",
            "host": "PC01",
            "status": "FAILURE"
        },
        {
            "timestamp": "2026-12-08 10:01:00",
            "user": "user1",
            "host": "PC01",
            "status": "SUCCESS"
        }
    ]

    report = analyze_logs(records)

    findings = [
        f for f in report["findings"]
        if f.get("title") == "Failed login followed by successful login"
    ]

    assert len(findings) > 0
    print("PASS: Failed login followed by success was detected")

def test_auth_process_correlation():
    records = [
        {
            "timestamp": "2026-12-08 10:00:00",
            "user": "user1",
            "source_host": "PC01",
            "status": "SUCCESS"
        },
        {
            "timestamp": "2026-12-08 10:01:00",
            "user": "user1",
            "host": "PC01",
            "process_name": "powershell.exe","command_line": "powershell.exe"
        }
    ]

    report = analyze_logs(records)

    correlated = [
        f for f in report["findings"]
        if f.get("title") == "Authentication followed by process activity"
    ]

    assert len(correlated) > 0
    print("PASS: Related authentication and process events were correlated")


if __name__ == "__main__":
    test_normal_process()
    test_suspicious_process()
    test_failed_logins_below_threshold()
    test_failed_logins_at_threshold()
    test_failed_login_followed_by_success()
    test_auth_process_correlation()
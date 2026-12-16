
import json
import os
import sys
from pathlib import Path
from datetime import datetime
from dotenv import load_dotenv
from agno.agent import Agent
from agno.models.google import Gemini
from retriever.mitre_retriever import retrieve_mitre_knowledge


BASE_DIR = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(BASE_DIR))

load_dotenv(BASE_DIR / ".env")

MODEL = os.getenv("GEMINI_MODEL", "gemini-3.5-flash-lite")

from backend.pipeline import process_log_files

RESULT_FILE = BASE_DIR / "tmp" / "last_investigation.json"

FOOD_ORDERING_EVENTS_FILE = (
    BASE_DIR / "evidence" / "food_ordering_events.jsonl"
)


def load_last_result():
    if RESULT_FILE.exists():
        try:
            return json.loads(RESULT_FILE.read_text(encoding="utf-8"))
        except (json.JSONDecodeError, OSError):
            return None
    return None


def save_last_result(result):
    RESULT_FILE.parent.mkdir(parents=True, exist_ok=True)
    RESULT_FILE.write_text(
        json.dumps(result, indent=2, default=str),
        encoding="utf-8"
    )


LAST_RESULT = load_last_result()


def summarize_findings(findings: list[dict]) -> list[dict]:
    return [
        {
            "title": finding.get("title"),
            "severity": finding.get("severity"),
            "description": finding.get("description"),
            "evidence_count": len(finding.get("evidence", [])),
        }
        for finding in findings
    ]
REPORT_DIR = BASE_DIR / "reports"


def save_soc_report(report: str) -> str:
    REPORT_DIR.mkdir(parents=True, exist_ok=True)

    filename = (
        f"soc_report_{datetime.now().strftime('%Y%m%d_%H%M%S')}.txt"
    )

    report_path = REPORT_DIR / filename

    report_path.write_text(report, encoding="utf-8")

    print(f"\n[ThreatLens] SOC report saved: {report_path}")

    return str(report_path)


def investigate_logs(file_paths: list[str], analyst_question: str) -> str:
    global LAST_RESULT

    try:
        paths = list(dict.fromkeys(Path(path).resolve() for path in file_paths))

        for path in paths:
            if not path.is_file():
                return f"File not found: {path}"

        print("\n[ThreatLens] Processing log files...")

        LAST_RESULT = process_log_files(paths)
        save_last_result(LAST_RESULT)

        result = {
            "analyst_question": analyst_question,
            "total_records": LAST_RESULT.get("total_records", 0),
            "total_findings": LAST_RESULT.get("total_findings", 0),
            "finding_categories": summarize_findings(
                LAST_RESULT.get("findings", [])
            ),
            "schemas": LAST_RESULT.get("schemas", {}),
            "trust_assessment": LAST_RESULT.get("trust_assessment", {}),
        }

        return json.dumps(result, default=str)

    except Exception as error:
        return f"Investigation failed: {error}"


def get_investigation_context(include_evidence: bool = False) -> str:
    global LAST_RESULT

    if LAST_RESULT is None:
        LAST_RESULT = load_last_result()

    if LAST_RESULT is None:
        return "No investigation is available. Start a new investigation first."

    findings = LAST_RESULT.get("findings", [])

    context = {
        "total_records": LAST_RESULT.get("total_records", 0),
        "total_findings": LAST_RESULT.get("total_findings", 0),
        "finding_categories": summarize_findings(findings),
        "schemas": LAST_RESULT.get("schemas", {}),
        "trust_assessment": LAST_RESULT.get("trust_assessment", {}),
        "authentication_statistics": LAST_RESULT.get(
            "authentication_statistics", {}
        ),
    }

    if include_evidence:
        context["findings"] = findings

    return json.dumps(context, default=str)


def get_food_ordering_security_events(
    include_evidence: bool = True
) -> str:
    """Read and summarize Food Ordering security events."""

    if not FOOD_ORDERING_EVENTS_FILE.exists():
        return "No Food Ordering security events file found."

    events = []

    try:
        with FOOD_ORDERING_EVENTS_FILE.open(
            "r", encoding="utf-8"
        ) as file:
            for line in file:
                if not line.strip():
                    continue

                try:
                    events.append(json.loads(line))
                except json.JSONDecodeError:
                    continue

        alerts = [
            event for event in events
            if event.get("event_type") == "threat_detection"
        ]

        technique_counts = {}

        for alert in alerts:
            technique = alert.get("details", {}).get(
                "technique_id", "Unknown"
            )
            technique_counts[technique] = (
                technique_counts.get(technique, 0) + 1
            )

        result = {
            "application": "FoodOrdering",
            "total_events": len(events),
            "total_alerts": len(alerts),
            "technique_counts": technique_counts,
            "alert_types": [
                alert.get("action") for alert in alerts
            ],
        }

        if include_evidence:
            result["alert_evidence"] = alerts

        return json.dumps(result, default=str)

    except OSError as error:
        return f"Unable to read Food Ordering events: {error}"


threatlens_agent = Agent(
    name="ThreatLens Investigation Agent",
    model=Gemini(id=MODEL),
    tools=[
        investigate_logs,
        get_investigation_context,
        get_food_ordering_security_events,
        retrieve_mitre_knowledge,
    ],
    instructions=[
        "For Food Ordering investigations, never generate or assume a trust score.",

"Describe T1110 and T1078 as detected suspicious activity, "
"not confirmed attacks or account compromise.",

"Report only event counts, alert details, timestamps, and evidence "
"actually returned by the Food Ordering tool.",
    ],
    markdown=True,
)


if __name__ == "__main__":
    while True:
        files = []

        print("\n" + "=" * 55)
        print("THREATLENS - AGNO INVESTIGATION AGENT")
        print("=" * 55)
        print("\nEnter security log file paths.")
        print("Press Enter when finished. Type exit to close.")

        while True:
            raw_path = input("\nFile path: ").strip().strip('"')

            if raw_path.lower() in {"exit", "quit"}:
                raise SystemExit

            if not raw_path:
                break

            path = Path(raw_path)

            if not path.is_absolute():
                path = (Path.cwd() / path).resolve()

            if not path.is_file():
                print("File not found. Try again.")
                continue

            if path in files:
                print("Duplicate file skipped.")
                continue

            files.append(path)
            print(f"Added: {path.name}")

        if not files:
            print("No files provided.")
            continue

        question = input(
            "\nWhat would you like to investigate? "
        ).strip()

        if not question:
            question = "Investigate these logs and generate a short SOC report."

        prompt = f"""
        The analyst provided these security log files:

        {json.dumps([str(path) for path in files])}

        Analyst question:
        {question}

        Call investigate_logs with the exact file paths and analyst question.
        Use actual investigation evidence only.
        Generate a short SOC investigation report.
        """

        print("\n" + "=" * 55)
        print("THREATLENS AGENT RESPONSE")
        print("=" * 55)

        try:
            response = threatlens_agent.run(prompt)
            report_text = str(response.content or "")
            print("\n" + report_text)
            save_soc_report(report_text)

            while True:
                followup = input(
                    "\nFollow-up question (new / exit): "
                ).strip()

                if followup.lower() == "new":
                    break

                if followup.lower() in {"exit", "quit"}:
                    raise SystemExit

                if followup:
                    response = threatlens_agent.run(
                        f"""
                        Answer the analyst's follow-up using the
                        appropriate existing investigation tool.

                        If the question is about Food Ordering events,
                        call get_food_ordering_security_events.

                        If the question is about uploaded logs,
                        call get_investigation_context.

                        Analyst question:
                        {followup}
                        """,
                        stream=True,
                    )

        except Exception as error:
            print(f"Agent error: {error}")

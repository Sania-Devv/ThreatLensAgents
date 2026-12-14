import json
import os
import sys
from pathlib import Path

from dotenv import load_dotenv
from agno.agent import Agent
from agno.models.google import Gemini

BASE_DIR = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(BASE_DIR))

load_dotenv(BASE_DIR / ".env")

MODEL = os.getenv("GEMINI_MODEL", "gemini-3.5-flash-lite")

from backend.pipeline import process_log_files

LAST_RESULT = None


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


def investigate_logs(file_paths: list[str], analyst_question: str) -> str:
    global LAST_RESULT

    try:
        paths = list(dict.fromkeys(Path(path).resolve() for path in file_paths))

        for path in paths:
            if not path.is_file():
                return f"File not found: {path}"

        print("\n[ThreatLens] Processing log files...")

        LAST_RESULT = process_log_files(paths)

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
    if LAST_RESULT is None:
        return "No investigation is available. Start a new investigation first."

    findings = LAST_RESULT.get("findings", [])

    context = {
        "total_records": LAST_RESULT.get("total_records", 0),
        "total_findings": LAST_RESULT.get("total_findings", 0),
        "finding_categories": summarize_findings(findings),
        "schemas": LAST_RESULT.get("schemas", {}),
        "trust_assessment": LAST_RESULT.get("trust_assessment", {}),
        "authentication_statistics": LAST_RESULT.get("authentication_statistics", {}),
    }

    if include_evidence:
        context["findings"] = findings

    return json.dumps(context, default=str)


threatlens_agent = Agent(
    name="ThreatLens Investigation Agent",
    model=Gemini(id=MODEL),
    tools=[
        investigate_logs,
        get_investigation_context,
    ],
    instructions=[
        "You are ThreatLens, a SOC investigation assistant.",

        "For every new investigation, call investigate_logs.",

       "For follow-up questions, call get_investigation_context only. "
       "Do not call investigate_logs again  unless the analyst explicitly "
       "provides new files or requests a new   investigation.",

       "Use authentication_statistics directly for exact successful "
       "and failed login counts. Never estimate or infer these numbers.",

       "Set include_evidence to true only when the analyst asks for exact "
       "evidence, timestamps, source files, or record numbers.",

        "Use tool results only. Never invent events, users, hosts, "
        "timestamps, source files, record numbers, or attacks.",

        "Suspicious indicators are not confirmed attacks. Clearly state "
        "evidence limitations and detection gaps.",

        "For a new investigation, provide a short report of maximum "
        "150 words. Include total records, total findings, trust score, "
        "top risks, and 2 or 3 practical recommendations.",

        "For follow-up questions, answer directly and briefly. Do not "
        "repeat the full report unless the analyst asks for it.",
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
            threatlens_agent.print_response(prompt, stream=True)

            while True:
                followup = input(
                    "\nFollow-up question (new / exit): "
                ).strip()

                if followup.lower() == "new":
                    break

                if followup.lower() in {"exit", "quit"}:
                    raise SystemExit

                if followup:
                    threatlens_agent.print_response(
                        f"""
                        Call get_investigation_context when needed.

                        Analyst question:
                        {followup}
                        """,
                        stream=True,
                    )

        except Exception as error:
            print(f"Agent error: {error}")
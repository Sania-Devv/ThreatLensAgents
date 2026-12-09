
import os
import sys
import json
from pathlib import Path

from dotenv import load_dotenv
from agno.agent import Agent
from agno.models.google import Gemini

# ==========================================
# 1. PROJECT SETUP
# ==========================================

BASE_DIR = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(BASE_DIR))

load_dotenv(BASE_DIR / ".env")

MODEL = os.getenv("GEMINI_MODEL", "gemini-3.5-flash-lite")

from backend.pipeline import process_log_files
from ai_core.agent import prepare_findings_summary


LAST_RESULT = None


# ==========================================
# 2. TOOL: INVESTIGATE LOGS
# ==========================================

def investigate_logs(file_paths: list[str], analyst_question: str) -> str:
    global LAST_RESULT

    try:
        paths = list(dict.fromkeys(
            Path(p).resolve() for p in file_paths
        ))

        for path in paths:
            if not path.is_file():
                return f"File not found: {path}"

        print("\n[ThreatLens] Processing uploaded log files...")

        LAST_RESULT = process_log_files(paths)

        summary = {
            "analyst_question": analyst_question,
            "total_records": LAST_RESULT["total_records"],
            "total_findings": LAST_RESULT["total_findings"],
            "finding_categories": prepare_findings_summary(
                LAST_RESULT["findings"]
            ),
            "schemas": LAST_RESULT["schemas"],
            "trust_assessment": LAST_RESULT["trust_assessment"],
        }

        return json.dumps(summary, default=str)

    except Exception as error:
        return f"Investigation failed: {error}"


# ==========================================
# 3. TOOL: INVESTIGATION CONTEXT
# ==========================================

def get_investigation_context() -> str:

    if LAST_RESULT is None:
        return "No investigation available. Upload log files first."

    context = {
        "total_records": LAST_RESULT["total_records"],
        "total_findings": LAST_RESULT["total_findings"],
        "finding_categories": prepare_findings_summary(
            LAST_RESULT["findings"]
        ),
        "schemas": LAST_RESULT["schemas"],
        "trust_assessment": LAST_RESULT["trust_assessment"],
    }

    return json.dumps(context, default=str)

def get_detailed_findings() -> str:
    if LAST_RESULT is None:
        return "No investigation available."

    results = []

    for finding in LAST_RESULT["findings"]:
        if finding.get("title") != "Authentication followed by process activity":
            continue

        evidence = finding.get("evidence", [])

        auth = [e for e in evidence if e.get("file") == "auth.txt"]
        processes = [e for e in evidence if e.get("file") == "proc.txt"]

        for a in auth:
            for p in processes:
                results.append({
                    "user": a.get("user"),
                    "host": a.get("host"),
                    "auth_record": a.get("record_number"),
                    "auth_timestamp": a.get("timestamp"),
                    "process_record": p.get("record_number"),
                    "process_timestamp": p.get("timestamp"),
                    "process_user": p.get("user"),
                    "process_name": p.get("process_name", "Not available")
                })

    return json.dumps(results, indent=2)
# ==========================================
# 4. AGNO INVESTIGATION AGENT
# ==========================================

threatlens_agent = Agent(
    name="ThreatLens Investigation Agent",

    model=Gemini(id=MODEL),

    tools=[
        investigate_logs,
        get_investigation_context,
        get_detailed_findings,
    ],

    instructions=[
        "You are ThreatLens, a professional SOC investigation agent.",

        "For every new investigation, call investigate_logs.",
        "Use actual backend results and evidence only.",
        "Never invent events, timestamps, users or hosts.",

        "Default investigation reports must be short, maximum 150 words.",
        "Include total records, findings, trust score and top risks.",
        "Give 2-3 practical analyst recommendations.",

        "For follow-up questions, call get_investigation_context.",
        "Answer follow-up questions directly and briefly.",
        "Do not generate a complete report for simple questions.",

        "Suspicious indicators do not automatically mean confirmed attacks.",
        "Clearly explain evidence limitations and detection gaps.",
        "Use get_detailed_findings for complete evidence and source record numbers.",
        "Do not summarize or truncate get_detailed_findings results. "
        "Report the exact total returned by the tool.",
    ],

    markdown=True,
)


if __name__ == "__main__":

    while True:

        files = []

        print("\n" + "=" * 55)
        print("THREATLENS - AGNO INVESTIGATION AGENT")
        print("=" * 55)

        print("\nEnter your security log file paths.")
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
The analyst has provided these security log files:

{json.dumps([str(p) for p in files])}

Analyst question:
{question}

You MUST call investigate_logs with these exact file paths
and the analyst question.

Use actual investigation evidence only.
Generate a short SOC investigation report.
"""

        print("\n" + "=" * 55)
        print("THREATLENS AGENT RESPONSE")
        print("=" * 55)

        try:
            threatlens_agent.print_response(
                prompt,
                stream=True
            )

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
Call get_investigation_context.
Answer using actual investigation evidence only.

Analyst question: {followup}
""",
                        stream=True
                    )

        except Exception as error:
            print("Agent error:", error)

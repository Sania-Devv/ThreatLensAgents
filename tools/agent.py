import time
import os
from pathlib import Path

from dotenv import load_dotenv
from agno.agent import Agent
from agno.models.google import Gemini
from agno.tools.duckdb import DuckDbTools
from knowledge_base import knowledge

# Project paths
BASE_DIR = Path(__file__).resolve().parent.parent
DB_PATH = BASE_DIR / "tmp" / "threatlens.duckdb"

# Load Gemini API key from .env
load_dotenv(BASE_DIR / ".env")

if not os.getenv("GOOGLE_API_KEY"):
    raise ValueError("GOOGLE_API_KEY not found in .env file")

# Connect DuckDB
duckdb_tools = DuckDbTools(
    db_path=DB_PATH.as_posix()
)

# Create ThreatLens Agent
agent = Agent(
    name="ThreatLens Investigation Agent",

    model = Gemini(
        id="gemini-3.5-flash-lite"
    ),

    tools=[duckdb_tools],
    knowledge=knowledge,
    search_knowledge=True,
   instructions=[
    """    
    Custom local retriever
    You are ThreatLens, a cybersecurity investigation agent.
    Understand the user's question and independently select
    the relevant DuckDB tables and MITRE ATT&CK knowledge.
    Retrieve actual evidence, correlate related activities when
    needed, and generate clear answers based on available data.
    Never invent evidence or present assumptions as confirmed facts.
    If the required information is unavailable, clearly say so.
    """
   ],
    markdown=True
)


if __name__ == "__main__":

    prompt = """
    Investigate all successful login activity in the database.

    Identify logins that have related process, network, DNS,
    and REDTEAM reference activity.

    Find suspicious patterns, explain the evidence,
    search relevant MITRE ATT&CK knowledge,
    and recommend what a SOC analyst should investigate next.

    Separate confirmed database observations from possible attack hypotheses.
    """


    for attempt in range(1, 4):
        try:
            print(f"\nGemini request attempt {attempt}/3")

            agent.print_response(
                prompt,
                stream=True
            )

            break

        except Exception as e:
            error = str(e).upper()

            if "503" in error or "UNAVAILABLE" in error:
                if attempt < 3:
                    wait_time = attempt * 10

                    print(
                        f"\nGemini server busy. "
                        f"Retrying after {wait_time} seconds..."
                    )

                    time.sleep(wait_time)

                else:
                    print(
                        "\nGemini is still unavailable after 3 attempts."
                        "\nPlease try again later."
                    )
            else:
                print(f"\nAgent error: {e}")
                break

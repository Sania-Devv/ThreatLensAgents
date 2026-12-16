
import json
import os
import hmac
import threading
from pathlib import Path

from dotenv import load_dotenv
from fastapi import FastAPI, Header, HTTPException, Body

BASE_DIR = Path(__file__).resolve().parent
load_dotenv(BASE_DIR / ".env")

API_KEY = os.getenv("THREATLENS_INGEST_API_KEY")

EVENT_FILE = BASE_DIR / "evidence" / "food_ordering_events.jsonl"

app = FastAPI(
    title="ThreatLens Security Event Ingestion API",
    version="1.0.0",
)

file_lock = threading.Lock()


@app.get("/health")
def health_check():
    return {
        "status": "online",
        "service": "ThreatLens Ingestion API",
    }


@app.post("/api/v1/security-events")
def receive_security_event(
    event: dict = Body(...),
    x_api_key: str = Header(default=""),
):
    if not API_KEY:
        raise HTTPException(
            status_code=503,
            detail="API key is not configured",
        )

    if not hmac.compare_digest(x_api_key, API_KEY):
        raise HTTPException(
            status_code=401,
            detail="Invalid API key",
        )

    required_fields = [
        "event_id",
        "timestamp",
        "application",
        "event_type",
        "action",
        "status",
    ]

    if any(not event.get(field) for field in required_fields):
        raise HTTPException(
            status_code=422,
            detail="Missing required event fields",
        )

    if event.get("application") != "FoodOrdering":
        raise HTTPException(
            status_code=400,
            detail="Unsupported application",
        )

    EVENT_FILE.parent.mkdir(parents=True, exist_ok=True)

    with file_lock:
        if EVENT_FILE.exists():
            with EVENT_FILE.open("r", encoding="utf-8") as file:
                for line in file:
                    try:
                        saved_event = json.loads(line)
                        if saved_event.get("event_id") == event["event_id"]:
                            return {
                                "status": "duplicate",
                                "event_id": event["event_id"],
                            }
                    except json.JSONDecodeError:
                        continue

        with EVENT_FILE.open("a", encoding="utf-8") as file:
            file.write(json.dumps(event) + "\n")

    return {
        "status": "received",
        "event_id": event["event_id"],
    }

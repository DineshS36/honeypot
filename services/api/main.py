from __future__ import annotations

import asyncio
import json
import os
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any, AsyncGenerator
from fastapi import FastAPI, HTTPException, Query
from fastapi.responses import StreamingResponse

from shared.event_schema import TelemetryEvent
from shared.feature_schema import FeatureSnapshot, ProcessFeatures, SourceIPFeatures
from services.api.database import (
    get_db_connection,
    get_event_by_id,
    get_latest_feature_snapshot,
    init_db,
    insert_event,
)

# In-memory queues for real-time SSE subscribers
active_queues: set[asyncio.Queue] = set()

QUEUE_DIR = Path(os.getenv("QUEUE_DIR", "/shared/events"))
NORMALIZED_EVENTS_FILE = Path(os.getenv("NORMALIZED_EVENTS_FILE", str(QUEUE_DIR / "normalized.jsonl")))


async def ingestion_loop() -> None:
    NORMALIZED_EVENTS_FILE.parent.mkdir(
        parents=True,
        exist_ok=True,
    )
    NORMALIZED_EVENTS_FILE.touch(exist_ok=True)

    offset = 0

    while True:
        try:
            with NORMALIZED_EVENTS_FILE.open(
                "r",
                encoding="utf-8",
            ) as handle:
                handle.seek(offset)
                while True:
                    line_start = handle.tell()
                    line = handle.readline()

                    if not line:
                        break

                    if not (line.endswith("\n") or line.endswith("\r")):
                        offset = line_start
                        break

                    offset = handle.tell()

                    if not line.strip():
                        continue

                    try:
                        event_dict = json.loads(line)
                    except Exception:
                        continue

                    try:
                        insert_event(event_dict)
                    except Exception:
                        pass

                    for q in list(active_queues):
                        try:
                            q.put_nowait(event_dict)
                        except asyncio.QueueFull:
                            pass

        except Exception:
            pass

        await asyncio.sleep(0.25)


@asynccontextmanager
async def lifespan(app: FastAPI):
    init_db()
    task = asyncio.create_task(ingestion_loop())
    try:
        yield
    finally:
        task.cancel()
        active_queues.clear()


app = FastAPI(title="Honeypot Telemetry Platform API", version="2.0.0", lifespan=lifespan)


@app.get("/health")
def health() -> dict[str, str]:
    return {"status": "ok", "milestone": "2"}


@app.get("/events")
def list_events(limit: int = Query(default=50, le=500), event_type: str | None = None) -> list[dict]:
    with get_db_connection() as conn:
        if event_type:
            rows = conn.execute(
                "SELECT payload_json FROM events WHERE event_type = ? ORDER BY timestamp DESC LIMIT ?",
                (event_type, limit),
            ).fetchall()
        else:
            rows = conn.execute(
                "SELECT payload_json FROM events ORDER BY timestamp DESC LIMIT ?", (limit,)
            ).fetchall()
        return [json.loads(row["payload_json"]) for row in rows]


@app.get("/events/stream")
async def stream_events() -> StreamingResponse:
    queue: asyncio.Queue = asyncio.Queue(maxsize=100)
    active_queues.add(queue)

    async def event_generator() -> AsyncGenerator[str, None]:
        try:
            while True:
                data = await queue.get()
                yield f"data: {json.dumps(data)}\n\n"
        except asyncio.CancelledError:
            active_queues.remove(queue)

    return StreamingResponse(event_generator(), media_type="text/event-stream")


@app.get("/events/{event_id}")
def get_event(event_id: str) -> dict:
    event = get_event_by_id(event_id)
    if not event:
        raise HTTPException(status_code=404, detail=f"Event {event_id} not found")
    return event


@app.get("/features", response_model=FeatureSnapshot)
def get_features():
    snapshot = get_latest_feature_snapshot()
    if not snapshot:
        raise HTTPException(status_code=404, detail="No feature snapshots available yet.")
    return snapshot


@app.get("/features/source/{ip}", response_model=SourceIPFeatures)
def get_source_ip_features(ip: str):
    snapshot = get_latest_feature_snapshot()
    if not snapshot:
        raise HTTPException(status_code=404, detail="No feature snapshots available.")
    for item in snapshot.get("source_ip_features", []):
        if item["key"] == ip:
            return item
    raise HTTPException(status_code=404, detail=f"No features found for source IP: {ip}")


@app.get("/features/process/{key:path}", response_model=ProcessFeatures)
def get_process_features(key: str):
    snapshot = get_latest_feature_snapshot()
    if not snapshot:
        raise HTTPException(status_code=404, detail="No feature snapshots available.")
    for item in snapshot.get("process_features", []):
        if item["key"] == key:
            return item
    raise HTTPException(status_code=404, detail=f"No features found for process key: {key}")

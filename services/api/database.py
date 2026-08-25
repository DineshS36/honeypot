from __future__ import annotations

import json
import os
import sqlite3
from pathlib import Path
from typing import Any

_default_path = "/app/data/honeypot.db" if os.name != "nt" else "./data/honeypot.db"
DB_PATH = Path(os.getenv("DATABASE_PATH", os.getenv("DB_PATH", _default_path)))


def get_db_connection() -> sqlite3.Connection:
    DB_PATH.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL;")
    conn.execute("PRAGMA synchronous=NORMAL;")
    return conn


def init_db() -> None:
    with get_db_connection() as conn:
        conn.executescript("""
            CREATE TABLE IF NOT EXISTS events (
                event_id TEXT PRIMARY KEY,
                timestamp TEXT NOT NULL,
                source TEXT NOT NULL,
                event_type TEXT NOT NULL,
                sensor_id TEXT NOT NULL,
                host_id TEXT NOT NULL,
                source_ip TEXT,
                destination_ip TEXT,
                source_port INTEGER,
                destination_port INTEGER,
                protocol TEXT,
                payload_json TEXT NOT NULL
            );

            CREATE INDEX IF NOT EXISTS idx_events_timestamp ON events(timestamp);
            CREATE INDEX IF NOT EXISTS idx_events_source_ip ON events(source_ip);
            CREATE INDEX IF NOT EXISTS idx_events_type ON events(event_type);

            CREATE TABLE IF NOT EXISTS feature_snapshots (
                feature_id TEXT PRIMARY KEY,
                generated_at TEXT NOT NULL,
                window_seconds INTEGER NOT NULL,
                payload_json TEXT NOT NULL
            );

            CREATE INDEX IF NOT EXISTS idx_snapshots_generated ON feature_snapshots(generated_at);
        """)


def insert_event(event_dict: dict[str, Any]) -> None:
    with get_db_connection() as conn:
        conn.execute(
            """
            INSERT OR REPLACE INTO events (
                event_id, timestamp, source, event_type, sensor_id, host_id,
                source_ip, destination_ip, source_port, destination_port, protocol, payload_json
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                event_dict["event_id"],
                event_dict["timestamp"],
                event_dict["source"],
                event_dict["event_type"],
                event_dict["sensor_id"],
                event_dict["host_id"],
                event_dict.get("source_ip"),
                event_dict.get("destination_ip"),
                event_dict.get("source_port"),
                event_dict.get("destination_port"),
                event_dict.get("protocol"),
                json.dumps(event_dict),
            ),
        )


def insert_feature_snapshot(snapshot_dict: dict[str, Any]) -> None:
    with get_db_connection() as conn:
        conn.execute(
            """
            INSERT OR REPLACE INTO feature_snapshots (
                feature_id, generated_at, window_seconds, payload_json
            ) VALUES (?, ?, ?, ?)
            """,
            (
                snapshot_dict["feature_id"],
                snapshot_dict["generated_at"],
                snapshot_dict.get("window_seconds", 60),
                json.dumps(snapshot_dict),
            ),
        )


def get_latest_feature_snapshot() -> dict[str, Any] | None:
    with get_db_connection() as conn:
        row = conn.execute(
            "SELECT payload_json FROM feature_snapshots ORDER BY generated_at DESC LIMIT 1"
        ).fetchone()
        return json.loads(row["payload_json"]) if row else None


def get_event_by_id(event_id: str) -> dict[str, Any] | None:
    with get_db_connection() as conn:
        row = conn.execute(
            "SELECT payload_json FROM events WHERE event_id = ?", (event_id,)
        ).fetchone()
        return json.loads(row["payload_json"]) if row else None


def get_all_events(limit: int = 1000) -> list[dict[str, Any]]:
    with get_db_connection() as conn:
        rows = conn.execute(
            "SELECT payload_json FROM events ORDER BY timestamp DESC LIMIT ?", (limit,)
        ).fetchall()
        return [json.loads(row["payload_json"]) for row in rows]


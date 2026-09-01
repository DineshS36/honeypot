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
            
            CREATE TABLE IF NOT EXISTS detections (
                detection_id TEXT PRIMARY KEY,
                timestamp TEXT NOT NULL,
                detection_type TEXT NOT NULL,
                severity TEXT NOT NULL,
                rule_name TEXT NOT NULL,
                source_ip TEXT,
                host_id TEXT,
                sensor_id TEXT,
                payload_json TEXT NOT NULL
            );

            CREATE INDEX IF NOT EXISTS idx_detections_timestamp ON detections(timestamp);
            CREATE INDEX IF NOT EXISTS idx_detections_type ON detections(detection_type);
            CREATE INDEX IF NOT EXISTS idx_detections_severity ON detections(severity);
            CREATE INDEX IF NOT EXISTS idx_detections_source_ip ON detections(source_ip);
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


def insert_detection(detection_dict: dict[str, Any]) -> None:
    """Insert a detection alert into the database."""
    with get_db_connection() as conn:
        conn.execute(
            """
            INSERT OR REPLACE INTO detections (
                detection_id, timestamp, detection_type, severity, rule_name,
                source_ip, host_id, sensor_id, payload_json
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                detection_dict["detection_id"],
                detection_dict["timestamp"],
                detection_dict["detection_type"],
                detection_dict["severity"],
                detection_dict["rule_name"],
                detection_dict.get("source_ip"),
                detection_dict.get("host_id"),
                detection_dict.get("sensor_id"),
                json.dumps(detection_dict),
            ),
        )


def get_detections(
    limit: int = 100,
    detection_type: str | None = None,
    severity: str | None = None,
    source_ip: str | None = None,
) -> list[dict[str, Any]]:
    """Retrieve detections from the database with optional filtering."""
    with get_db_connection() as conn:
        query = "SELECT payload_json FROM detections WHERE 1=1"
        params = []
        
        if detection_type:
            query += " AND detection_type = ?"
            params.append(detection_type)
        if severity:
            query += " AND severity = ?"
            params.append(severity)
        if source_ip:
            query += " AND source_ip = ?"
            params.append(source_ip)
        
        query += " ORDER BY timestamp DESC LIMIT ?"
        params.append(limit)
        
        rows = conn.execute(query, params).fetchall()
        return [json.loads(row["payload_json"]) for row in rows]


def get_detection_by_id(detection_id: str) -> dict[str, Any] | None:
    """Retrieve a specific detection by ID."""
    with get_db_connection() as conn:
        row = conn.execute(
            "SELECT payload_json FROM detections WHERE detection_id = ?", (detection_id,)
        ).fetchone()
        return json.loads(row["payload_json"]) if row else None


def get_detections_summary() -> dict[str, Any]:
    """Get a summary of detections."""
    with get_db_connection() as conn:
        total = conn.execute("SELECT COUNT(*) FROM detections").fetchone()[0]
        
        by_type = conn.execute(
            "SELECT detection_type, COUNT(*) FROM detections GROUP BY detection_type"
        ).fetchall()
        
        by_severity = conn.execute(
            "SELECT severity, COUNT(*) FROM detections GROUP BY severity"
        ).fetchall()
        
        latest = conn.execute(
            "SELECT payload_json FROM detections ORDER BY timestamp DESC LIMIT 5"
        ).fetchall()
        
        return {
            "total_detections": total,
            "by_type": {row["detection_type"]: row[1] for row in by_type},
            "by_severity": {row["severity"]: row[1] for row in by_severity},
            "latest": [json.loads(row["payload_json"]) for row in latest],
        }

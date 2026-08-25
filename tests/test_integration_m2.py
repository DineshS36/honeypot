import json
from datetime import datetime, timezone
from fastapi.testclient import TestClient
import pytest

from services.api.database import init_db, insert_event, insert_feature_snapshot
from services.api.main import app
from services.feature_builder.builder import compute_feature_snapshot
from services.normalizer.main import normalize_event
from shared.event_schema import EventSource, EventType, TelemetryEvent

client = TestClient(app)


def test_e2e_pipeline_flow(tmp_path, monkeypatch):
    db_file = tmp_path / "honeypot.db"
    monkeypatch.setattr("services.api.database.DB_PATH", db_file)

    init_db()

    # 1. Raw event from Network Sensor
    raw_net = {
        "raw_id": "net-e2e-001",
        "timestamp": 1700000000.0,
        "source": "network_sensor",
        "event_type": "network_activity",
        "host_id": "test-host",
        "sensor_id": "sensor-net-1",
        "network": {
            "src_ip": "192.168.1.50",
            "dst_ip": "10.0.0.1",
            "src_port": 54321,
            "dst_port": 80,
            "protocol": "tcp",
            "payload_size": 128,
        },
    }

    # 2. Raw event from Host Sensor
    raw_host = {
        "event_id": "host-e2e-002",
        "timestamp": 1700000001.0,
        "source": "host_sensor",
        "event_type": "process_start",
        "host_id": "test-host",
        "sensor_id": "sensor-host-1",
        "process_name": "python",
        "process_pid": 4321,
        "command": "python app.py",
        "attributes": {"cpu_percent": 15.5},
    }

    # 3. Raw event from Test Generator
    raw_test = {
        "event_id": "gen-e2e-003",
        "timestamp": 1700000002.0,
        "source": "test_generator",
        "event_type": "file_modification",
        "host_id": "test-host",
        "sensor_id": "gen-01",
        "process_name": "python",
        "process_pid": 4321,
        "file_path": "/tmp/test.txt",
    }

    # Normalize events
    norm_net = normalize_event(raw_net)
    norm_host = normalize_event(raw_host)
    norm_test = normalize_event(raw_test)

    assert norm_net.source == EventSource.NETWORK_SENSOR
    assert norm_host.source == EventSource.HOST_SENSOR
    assert norm_test.source == EventSource.TEST_GENERATOR

    # Insert into Event Store (SQLite DB)
    insert_event(norm_net.model_dump(mode="json"))
    insert_event(norm_host.model_dump(mode="json"))
    insert_event(norm_test.model_dump(mode="json"))

    # Compute Feature Snapshot
    events = [
        norm_net.model_dump(mode="json"),
        norm_host.model_dump(mode="json"),
        norm_test.model_dump(mode="json"),
    ]
    snapshot = compute_feature_snapshot(events)
    insert_feature_snapshot(snapshot.model_dump(mode="json"))

    # API Queries via TestClient
    # GET /health
    res = client.get("/health")
    assert res.status_code == 200
    assert res.json()["status"] == "ok"

    # GET /events
    res = client.get("/events")
    assert res.status_code == 200
    events_list = res.json()
    assert len(events_list) == 3

    # GET /events/{event_id}
    res = client.get("/events/net-e2e-001")
    assert res.status_code == 200
    assert res.json()["source_ip"] == "192.168.1.50"

    # GET /features
    res = client.get("/features")
    assert res.status_code == 200
    feat_data = res.json()
    assert len(feat_data["source_ip_features"]) == 1
    assert len(feat_data["process_features"]) == 1

    # GET /features/source/{ip}
    res = client.get("/features/source/192.168.1.50")
    assert res.status_code == 200
    assert res.json()["request_count"] == 1

    # GET /features/process/{key:path}
    res = client.get("/features/process/test-host:4321:python")
    assert res.status_code == 200
    assert res.json()["file_modifications"] == 1

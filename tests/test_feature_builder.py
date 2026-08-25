import base64
from datetime import datetime, timedelta, timezone
from services.feature_builder.builder import calculate_shannon_entropy, compute_feature_snapshot


def test_calculate_shannon_entropy():
    assert calculate_shannon_entropy(None) == 0.0
    assert calculate_shannon_entropy("") == 0.0

    # Low entropy: repeating character
    b64_low = base64.b64encode(b"AAAAAAA").decode()
    assert calculate_shannon_entropy(b64_low) == 0.0

    # Higher entropy: distinct bytes
    b64_high = base64.b64encode(bytes(range(256))).decode()
    assert calculate_shannon_entropy(b64_high) > 7.0


def test_compute_source_ip_features():
    t0 = datetime(2026, 8, 24, 12, 0, 0, tzinfo=timezone.utc)
    t1 = t0 + timedelta(seconds=1)
    t2 = t0 + timedelta(seconds=3)

    events = [
        {
            "event_id": "e1",
            "timestamp": t0.isoformat(),
            "source": "network_sensor",
            "event_type": "network_activity",
            "sensor_id": "net-1",
            "host_id": "h1",
            "source_ip": "192.168.1.10",
            "destination_ip": "10.0.0.1",
            "destination_port": 80,
            "packet_size_bytes": 100,
            "payload_sample_b64": base64.b64encode(b"hello").decode(),
        },
        {
            "event_id": "e2",
            "timestamp": t1.isoformat(),
            "source": "network_sensor",
            "event_type": "network_activity",
            "sensor_id": "net-1",
            "host_id": "h1",
            "source_ip": "192.168.1.10",
            "destination_ip": "10.0.0.1",
            "destination_port": 443,
            "packet_size_bytes": 200,
            "payload_sample_b64": base64.b64encode(b"world").decode(),
        },
        {
            "event_id": "e3",
            "timestamp": t2.isoformat(),
            "source": "network_sensor",
            "event_type": "network_activity",
            "sensor_id": "net-1",
            "host_id": "h1",
            "source_ip": "192.168.1.10",
            "destination_ip": "10.0.0.1",
            "destination_port": 80,
            "packet_size_bytes": 300,
        },
    ]

    snapshot = compute_feature_snapshot(events)
    assert len(snapshot.source_ip_features) == 1
    ip_feat = snapshot.source_ip_features[0]

    assert ip_feat.key == "192.168.1.10"
    assert ip_feat.request_count == 3
    assert ip_feat.unique_ports == 2  # {80, 443}
    assert ip_feat.average_payload_size == 200.0  # (100+200+300)/3
    assert ip_feat.interarrival_mean_ms is not None
    assert ip_feat.interarrival_mean_ms > 0  # 1000ms and 2000ms -> mean 1500ms


def test_compute_process_features_and_missing_cpu():
    t0 = datetime.now(timezone.utc)

    events = [
        {
            "event_id": "p1",
            "timestamp": t0.isoformat(),
            "source": "host_sensor",
            "event_type": "process_start",
            "sensor_id": "host-1",
            "host_id": "lab-host",
            "process_name": "curl",
            "process_pid": 1234,
            "command": "curl http://example.com",
            "attributes": {"cpu_percent": 10.0},
        },
        {
            "event_id": "p2",
            "timestamp": t0.isoformat(),
            "source": "host_sensor",
            "event_type": "file_modification",
            "sensor_id": "host-1",
            "host_id": "lab-host",
            "process_name": "curl",
            "process_pid": 1234,
            "file_path": "/tmp/curl.out",
            "attributes": {},  # Missing CPU percent attribute
        },
        {
            "event_id": "p3",
            "timestamp": t0.isoformat(),
            "source": "host_sensor",
            "event_type": "network_activity",
            "sensor_id": "host-1",
            "host_id": "lab-host",
            "process_name": "curl",
            "process_pid": 1234,
            "attributes": {"cpu_percent": 30.0},
        },
    ]

    snapshot = compute_feature_snapshot(events)
    assert len(snapshot.process_features) == 1
    proc_feat = snapshot.process_features[0]

    assert proc_feat.key == "lab-host:1234:curl"
    assert proc_feat.file_modifications == 1
    assert proc_feat.network_connections == 1
    assert proc_feat.cpu_mean_percent == 20.0  # mean of (10.0, 30.0)
    assert proc_feat.cpu_max_percent == 30.0


def test_feature_builder_determinism():
    t0 = datetime(2026, 8, 24, 12, 0, 0, tzinfo=timezone.utc)
    events = [
        {
            "event_id": "det-1",
            "timestamp": t0.isoformat(),
            "source": "network_sensor",
            "event_type": "network_activity",
            "sensor_id": "net-1",
            "host_id": "h1",
            "source_ip": "10.0.0.1",
            "destination_port": 80,
            "packet_size_bytes": 100,
        }
    ]

    s1 = compute_feature_snapshot(events)
    s2 = compute_feature_snapshot(events)

    assert s1.source_ip_features[0].request_count == s2.source_ip_features[0].request_count
    assert s1.source_ip_features[0].average_payload_size == s2.source_ip_features[0].average_payload_size


def test_feature_builder_uses_trailing_window_and_skips_invalid_events():
    t0 = datetime(2026, 8, 24, 12, 0, 0, tzinfo=timezone.utc)
    events = [
        {
            "event_id": "old",
            "timestamp": (t0 - timedelta(seconds=61)).isoformat(),
            "source": "network_sensor",
            "event_type": "network_activity",
            "sensor_id": "net-1",
            "source_ip": "192.168.1.10",
            "destination_port": 22,
        },
        {
            "event_id": "current",
            "timestamp": t0.isoformat(),
            "source": "network_sensor",
            "event_type": "network_activity",
            "sensor_id": "net-1",
            "source_ip": "192.168.1.10",
            "destination_port": 80,
        },
        {"event_id": "invalid", "timestamp": "not-a-timestamp"},
    ]

    snapshot = compute_feature_snapshot(events, window_seconds=60)

    assert len(snapshot.source_ip_features) == 1
    assert snapshot.source_ip_features[0].request_count == 1
    assert snapshot.source_ip_features[0].unique_ports == 1


def test_feature_builder_has_stable_snapshot_id_and_sorted_metadata():
    timestamp = datetime(2026, 8, 24, 12, 0, tzinfo=timezone.utc).isoformat()
    events = [
        {
            "event_id": "process-1",
            "timestamp": timestamp,
            "source": "host_sensor",
            "event_type": "command_execution",
            "sensor_id": "host-1",
            "process_name": "shell",
            "process_pid": 1,
            "command": "z-command",
            "file_path": "/z",
        },
        {
            "event_id": "process-2",
            "timestamp": timestamp,
            "source": "host_sensor",
            "event_type": "file_modification",
            "sensor_id": "host-1",
            "process_name": "shell",
            "process_pid": 1,
            "command": "a-command",
            "file_path": "/a",
        },
    ]

    first = compute_feature_snapshot(events)
    second = compute_feature_snapshot(events)

    assert first.feature_id == second.feature_id
    assert first.process_features[0].metadata["file_paths"] == ["/a", "/z"]


def test_feature_builder_rejects_invalid_numeric_events():
    event = {
        "event_id": "invalid-number",
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "source": "host_sensor",
        "event_type": "process_start",
        "sensor_id": "host-1",
        "process_name": "worker",
        "process_pid": 9,
        "attributes": {"cpu_percent": float("nan")},
    }

    snapshot = compute_feature_snapshot([event])

    assert len(snapshot.process_features) == 1
    assert snapshot.process_features[0].cpu_mean_percent == 0.0
    assert snapshot.process_features[0].cpu_max_percent == 0.0
    assert snapshot.process_features[0].metadata["cpu_min_percent"] == 0.0

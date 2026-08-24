import pytest
from datetime import datetime, timezone
from pydantic import ValidationError
from shared.event_schema import EventSource, EventType, TelemetryEvent
from shared.feature_schema import FeatureSnapshot, ProcessFeatures, SourceIPFeatures


def test_valid_network_event():
    event = TelemetryEvent(
        source=EventSource.NETWORK_SENSOR,
        event_type=EventType.NETWORK_ACTIVITY,
        sensor_id="net-01",
        source_ip="192.168.1.100",
        destination_ip="192.168.1.1",
        source_port=44321,
        destination_port=80,
        protocol="TCP",
        tcp_flags=["SYN"],
        packet_size_bytes=64,
    )
    assert event.source_ip == "192.168.1.100"
    assert event.protocol == "TCP"


def test_valid_host_process_event():
    event = TelemetryEvent(
        source=EventSource.HOST_SENSOR,
        event_type=EventType.PROCESS_START,
        sensor_id="host-01",
        process_name="curl",
        process_pid=1234,
        attributes={"ppid": 1000, "username": "root"},
    )
    assert event.process_name == "curl"
    assert event.attributes["ppid"] == 1000


def test_invalid_ip_raises_validation_error():
    with pytest.raises(ValidationError):
        TelemetryEvent(
            source=EventSource.NETWORK_SENSOR,
            event_type=EventType.NETWORK_ACTIVITY,
            sensor_id="net-01",
            source_ip="999.999.999.999",  # Invalid IP
        )


def test_feature_snapshot_contract():
    now = datetime.now(timezone.utc)
    snapshot = FeatureSnapshot(
        feature_id="feat-test-01",
        generated_at=now,
        source_ip_features=[
            SourceIPFeatures(
                key="192.168.1.50",
                window_start=now,
                window_end=now,
                request_count=10,
                unique_ports=2,
                average_payload_size=128.0,
                payload_entropy=3.5,
                packets_per_second=0.5,
            )
        ],
        process_features=[],
    )
    assert len(snapshot.source_ip_features) == 1
    assert snapshot.source_ip_features[0].request_count == 10

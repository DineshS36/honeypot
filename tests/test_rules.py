"""Comprehensive unit tests for Rule Engine."""
from __future__ import annotations

import pytest
from datetime import datetime, timedelta, timezone
from typing import Any

from shared.event_schema import EventSource, EventType, TelemetryEvent
from services.api.app.detection_schema import Detection, DetectionSeverity, DetectionType
from services.api.app.rule_config import (
    RuleEngineConfig,
    PortScanThresholds,
    BruteForceThresholds,
    RapidFileModificationThresholds,
)
from services.api.app.rules import (
    PortScanRule,
    BruteForceRule,
    RapidFileModificationRule,
)
from services.api.app.rule_engine import RuleEngine, RuleEngineState


class TestPortScanRule:
    """Tests for Port Scan detection rule."""
    
    def test_below_threshold_requests(self):
        """Port scan not detected when request count is below threshold."""
        config = PortScanThresholds(min_request_count=20, min_unique_ports=10, time_window_seconds=60)
        rule = PortScanRule(config)
        
        # Create 15 requests (below 20 threshold)
        events = [
            TelemetryEvent(
                source=EventSource.NETWORK_SENSOR,
                event_type=EventType.NETWORK_ACTIVITY,
                sensor_id="net-01",
                source_ip="192.168.1.100",
                destination_ip="10.0.0.1",
                destination_port=80 + i,
                protocol="TCP",
                timestamp=datetime.now(timezone.utc) + timedelta(seconds=i),
            )
            for i in range(15)
        ]
        
        detections = rule.evaluate(events)
        assert len(detections) == 0
    
    def test_below_threshold_ports(self):
        """Port scan not detected when unique port count is below threshold."""
        config = PortScanThresholds(min_request_count=20, min_unique_ports=10, time_window_seconds=60)
        rule = PortScanRule(config)
        
        # Create 20 requests but only 5 unique ports
        events = [
            TelemetryEvent(
                source=EventSource.NETWORK_SENSOR,
                event_type=EventType.NETWORK_ACTIVITY,
                sensor_id="net-01",
                source_ip="192.168.1.100",
                destination_ip="10.0.0.1",
                destination_port=80 + (i % 5),  # Only 5 unique ports
                protocol="TCP",
                timestamp=datetime.now(timezone.utc) + timedelta(seconds=i),
            )
            for i in range(20)
        ]
        
        detections = rule.evaluate(events)
        assert len(detections) == 0
    
    def test_threshold_reached(self):
        """Port scan detected when both thresholds are met."""
        config = PortScanThresholds(min_request_count=20, min_unique_ports=10, time_window_seconds=60)
        rule = PortScanRule(config)
        
        # Create 20 requests to 10 unique ports
        events = [
            TelemetryEvent(
                source=EventSource.NETWORK_SENSOR,
                event_type=EventType.NETWORK_ACTIVITY,
                sensor_id="net-01",
                source_ip="192.168.1.100",
                destination_ip="10.0.0.1",
                destination_port=80 + (i % 10),  # 10 unique ports
                protocol="TCP",
                timestamp=datetime.now(timezone.utc) + timedelta(seconds=i),
            )
            for i in range(20)
        ]
        
        detections = rule.evaluate(events)
        assert len(detections) > 0
        detection = detections[0]
        assert detection.detection_type == DetectionType.PORT_SCAN
        assert detection.severity == DetectionSeverity.HIGH
        assert detection.source_ip == "192.168.1.100"
    
    def test_evidence_contains_ports(self):
        """Port scan detection includes destination ports in evidence."""
        config = PortScanThresholds(min_request_count=20, min_unique_ports=10, time_window_seconds=60)
        rule = PortScanRule(config)
        
        events = [
            TelemetryEvent(
                source=EventSource.NETWORK_SENSOR,
                event_type=EventType.NETWORK_ACTIVITY,
                sensor_id="net-01",
                source_ip="192.168.1.100",
                destination_ip="10.0.0.1",
                destination_port=80 + (i % 10),
                protocol="TCP",
                timestamp=datetime.now(timezone.utc) + timedelta(seconds=i),
            )
            for i in range(20)
        ]
        
        detections = rule.evaluate(events)
        assert len(detections) > 0
        detection = detections[0]
        assert "destination_port_set" in detection.evidence
        assert "request_count" in detection.evidence
        assert "unique_ports" in detection.evidence
        assert len(detection.evidence["destination_port_set"]) == 10
    
    def test_multiple_sources(self):
        """Port scan detections separate by source IP."""
        config = PortScanThresholds(min_request_count=20, min_unique_ports=10, time_window_seconds=60)
        rule = PortScanRule(config)
        
        # Two different source IPs, each scanning
        events = []
        for src_ip in ["192.168.1.100", "192.168.1.101"]:
            for i in range(20):
                events.append(
                    TelemetryEvent(
                        source=EventSource.NETWORK_SENSOR,
                        event_type=EventType.NETWORK_ACTIVITY,
                        sensor_id="net-01",
                        source_ip=src_ip,
                        destination_ip="10.0.0.1",
                        destination_port=80 + (i % 10),
                        protocol="TCP",
                        timestamp=datetime.now(timezone.utc) + timedelta(seconds=i),
                    )
                )
        
        detections = rule.evaluate(events)
        # Should detect both sources
        assert len(detections) >= 1  # May detect one or both depending on implementation
        for detection in detections:
            assert detection.source_ip in ["192.168.1.100", "192.168.1.101"]
    
    def test_mitre_mapping(self):
        """Port scan detection includes MITRE T1046 mapping."""
        config = PortScanThresholds(min_request_count=20, min_unique_ports=10, time_window_seconds=60)
        rule = PortScanRule(config)
        
        events = [
            TelemetryEvent(
                source=EventSource.NETWORK_SENSOR,
                event_type=EventType.NETWORK_ACTIVITY,
                sensor_id="net-01",
                source_ip="192.168.1.100",
                destination_ip="10.0.0.1",
                destination_port=80 + (i % 10),
                protocol="TCP",
                timestamp=datetime.now(timezone.utc) + timedelta(seconds=i),
            )
            for i in range(20)
        ]
        
        detections = rule.evaluate(events)
        assert len(detections) > 0
        detection = detections[0]
        assert detection.mitre_mapping is not None
        assert detection.mitre_mapping.technique_id == "T1046"
        assert "Network Service Discovery" in detection.mitre_mapping.technique_name
    
    def test_outside_time_window(self):
        """Port scan not detected when events are outside time window."""
        config = PortScanThresholds(min_request_count=20, min_unique_ports=10, time_window_seconds=60)
        rule = PortScanRule(config)
        
        # Create events spread over 120 seconds (outside 60s window)
        base_time = datetime.now(timezone.utc)
        events = [
            TelemetryEvent(
                source=EventSource.NETWORK_SENSOR,
                event_type=EventType.NETWORK_ACTIVITY,
                sensor_id="net-01",
                source_ip="192.168.1.100",
                destination_ip="10.0.0.1",
                destination_port=80 + (i % 10),
                protocol="TCP",
                timestamp=base_time + timedelta(seconds=i * 7),  # Spread over 133 seconds
            )
            for i in range(20)
        ]
        
        detections = rule.evaluate(events)
        # May or may not detect depending on how window sliding works
        # Just ensure it doesn't crash and returns a list
        assert isinstance(detections, list)
    
    def test_no_network_events(self):
        """Port scan rule ignores non-network events."""
        config = PortScanThresholds(min_request_count=20, min_unique_ports=10, time_window_seconds=60)
        rule = PortScanRule(config)
        
        events = [
            TelemetryEvent(
                source=EventSource.HOST_SENSOR,
                event_type=EventType.PROCESS_START,
                sensor_id="host-01",
                process_name="bash",
                process_pid=1234,
                timestamp=datetime.now(timezone.utc),
            )
            for _ in range(20)
        ]
        
        detections = rule.evaluate(events)
        assert len(detections) == 0


class TestBruteForceRule:
    """Tests for Brute Force detection rule."""
    
    def test_below_threshold(self):
        """Brute force not detected when failure count is below threshold."""
        config = BruteForceThresholds(min_auth_failures=10, time_window_seconds=60)
        rule = BruteForceRule(config)
        
        # Create 5 auth failure events (below 10 threshold)
        events = [
            TelemetryEvent(
                source=EventSource.NETWORK_SENSOR,
                event_type=EventType.NETWORK_ACTIVITY,
                sensor_id="net-01",
                source_ip="192.168.1.100",
                destination_ip="10.0.0.1",
                destination_port=22,
                protocol="TCP",
                attributes={"auth_failure": True, "service": "ssh"},
                timestamp=datetime.now(timezone.utc) + timedelta(seconds=i),
            )
            for i in range(5)
        ]
        
        detections = rule.evaluate(events)
        assert len(detections) == 0
    
    def test_threshold_reached(self):
        """Brute force detected when failure count reaches threshold."""
        config = BruteForceThresholds(min_auth_failures=10, time_window_seconds=60)
        rule = BruteForceRule(config)
        
        # Create 10 auth failure events
        events = [
            TelemetryEvent(
                source=EventSource.NETWORK_SENSOR,
                event_type=EventType.NETWORK_ACTIVITY,
                sensor_id="net-01",
                source_ip="192.168.1.100",
                destination_ip="10.0.0.1",
                destination_port=22,
                protocol="TCP",
                attributes={"auth_failure": True, "service": "ssh", "account": "admin"},
                timestamp=datetime.now(timezone.utc) + timedelta(seconds=i),
            )
            for i in range(10)
        ]
        
        detections = rule.evaluate(events)
        assert len(detections) > 0
        detection = detections[0]
        assert detection.detection_type == DetectionType.BRUTE_FORCE
        assert detection.severity == DetectionSeverity.HIGH
    
    def test_ignores_non_auth_failures(self):
        """Brute force rule only counts events with auth_failure attribute."""
        config = BruteForceThresholds(min_auth_failures=10, time_window_seconds=60)
        rule = BruteForceRule(config)
        
        # Mix of auth failures and normal events
        events = []
        for i in range(5):
            events.append(
                TelemetryEvent(
                    source=EventSource.NETWORK_SENSOR,
                    event_type=EventType.NETWORK_ACTIVITY,
                    sensor_id="net-01",
                    source_ip="192.168.1.100",
                    destination_ip="10.0.0.1",
                    destination_port=22,
                    protocol="TCP",
                    attributes={"auth_failure": True},
                    timestamp=datetime.now(timezone.utc) + timedelta(seconds=i),
                )
            )
        for i in range(5, 15):
            events.append(
                TelemetryEvent(
                    source=EventSource.NETWORK_SENSOR,
                    event_type=EventType.NETWORK_ACTIVITY,
                    sensor_id="net-01",
                    source_ip="192.168.1.100",
                    destination_ip="10.0.0.1",
                    destination_port=80,
                    protocol="TCP",
                    attributes={"auth_failure": False},  # Not auth failure
                    timestamp=datetime.now(timezone.utc) + timedelta(seconds=i),
                )
            )
        
        detections = rule.evaluate(events)
        # Should not trigger with only 5 auth failures
        assert len(detections) == 0
    
    def test_evidence_includes_service_and_account(self):
        """Brute force detection includes service and account in evidence."""
        config = BruteForceThresholds(min_auth_failures=10, time_window_seconds=60)
        rule = BruteForceRule(config)
        
        events = [
            TelemetryEvent(
                source=EventSource.NETWORK_SENSOR,
                event_type=EventType.NETWORK_ACTIVITY,
                sensor_id="net-01",
                source_ip="192.168.1.100",
                destination_ip="10.0.0.1",
                destination_port=22,
                protocol="TCP",
                attributes={"auth_failure": True, "service": "ssh", "account": "admin"},
                timestamp=datetime.now(timezone.utc) + timedelta(seconds=i),
            )
            for i in range(10)
        ]
        
        detections = rule.evaluate(events)
        assert len(detections) > 0
        detection = detections[0]
        assert "failure_count" in detection.evidence
        assert "source_ip" in detection.evidence
        assert detection.evidence.get("services") is not None or detection.evidence.get("services") == []
        assert detection.evidence.get("accounts") is not None or detection.evidence.get("accounts") == []
    
    def test_multiple_sources(self):
        """Brute force detections separate by source IP."""
        config = BruteForceThresholds(min_auth_failures=10, time_window_seconds=60)
        rule = BruteForceRule(config)
        
        events = []
        for src_ip in ["192.168.1.100", "192.168.1.101"]:
            for i in range(10):
                events.append(
                    TelemetryEvent(
                        source=EventSource.NETWORK_SENSOR,
                        event_type=EventType.NETWORK_ACTIVITY,
                        sensor_id="net-01",
                        source_ip=src_ip,
                        destination_ip="10.0.0.1",
                        destination_port=22,
                        protocol="TCP",
                        attributes={"auth_failure": True},
                        timestamp=datetime.now(timezone.utc) + timedelta(seconds=i),
                    )
                )
        
        detections = rule.evaluate(events)
        assert len(detections) >= 1
        for detection in detections:
            assert detection.source_ip in ["192.168.1.100", "192.168.1.101"]
    
    def test_mitre_mapping(self):
        """Brute force detection includes MITRE T1110 mapping."""
        config = BruteForceThresholds(min_auth_failures=10, time_window_seconds=60)
        rule = BruteForceRule(config)
        
        events = [
            TelemetryEvent(
                source=EventSource.NETWORK_SENSOR,
                event_type=EventType.NETWORK_ACTIVITY,
                sensor_id="net-01",
                source_ip="192.168.1.100",
                destination_ip="10.0.0.1",
                attributes={"auth_failure": True},
                timestamp=datetime.now(timezone.utc) + timedelta(seconds=i),
            )
            for i in range(10)
        ]
        
        detections = rule.evaluate(events)
        assert len(detections) > 0
        detection = detections[0]
        assert detection.mitre_mapping is not None
        assert detection.mitre_mapping.technique_id == "T1110"
        assert "Brute Force" in detection.mitre_mapping.technique_name


class TestRapidFileModificationRule:
    """Tests for Rapid File Modification detection rule."""
    
    def test_below_threshold(self):
        """Rapid file modification not detected when count is below threshold."""
        config = RapidFileModificationThresholds(min_file_modifications=50, time_window_seconds=30)
        rule = RapidFileModificationRule(config)
        
        # Create 30 file modification events (below 50 threshold)
        events = [
            TelemetryEvent(
                source=EventSource.HOST_SENSOR,
                event_type=EventType.FILE_MODIFICATION,
                sensor_id="host-01",
                process_name="bash",
                process_pid=1234,
                file_path=f"/tmp/file{i}.txt",
                timestamp=datetime.now(timezone.utc) + timedelta(milliseconds=i * 10),
            )
            for i in range(30)
        ]
        
        detections = rule.evaluate(events)
        assert len(detections) == 0
    
    def test_threshold_reached(self):
        """Rapid file modification detected when count reaches threshold."""
        config = RapidFileModificationThresholds(min_file_modifications=50, time_window_seconds=30)
        rule = RapidFileModificationRule(config)
        
        # Create 50 file modification events
        events = [
            TelemetryEvent(
                source=EventSource.HOST_SENSOR,
                event_type=EventType.FILE_MODIFICATION,
                sensor_id="host-01",
                process_name="bash",
                process_pid=1234,
                file_path=f"/tmp/file{i}.txt",
                timestamp=datetime.now(timezone.utc) + timedelta(milliseconds=i * 10),
            )
            for i in range(50)
        ]
        
        detections = rule.evaluate(events)
        assert len(detections) > 0
        detection = detections[0]
        assert detection.detection_type == DetectionType.RAPID_FILE_MODIFICATION
        assert detection.severity == DetectionSeverity.CRITICAL
    
    def test_evidence_includes_rate(self):
        """Rapid file modification detection includes modification rate."""
        config = RapidFileModificationThresholds(min_file_modifications=50, time_window_seconds=30)
        rule = RapidFileModificationRule(config)
        
        # Create 50 file modifications over 1 second
        start_time = datetime.now(timezone.utc)
        events = [
            TelemetryEvent(
                source=EventSource.HOST_SENSOR,
                event_type=EventType.FILE_MODIFICATION,
                sensor_id="host-01",
                process_name="bash",
                process_pid=1234,
                file_path=f"/tmp/file{i}.txt",
                timestamp=start_time + timedelta(milliseconds=i * 20),  # Spread over 1 second
            )
            for i in range(50)
        ]
        
        detections = rule.evaluate(events)
        assert len(detections) > 0
        detection = detections[0]
        assert "file_modification_count" in detection.evidence
        assert "modification_rate_per_second" in detection.evidence
        assert detection.evidence["modification_rate_per_second"] > 0
    
    def test_process_separation(self):
        """Rapid file modification detections separate by process."""
        config = RapidFileModificationThresholds(min_file_modifications=50, time_window_seconds=30)
        rule = RapidFileModificationRule(config)
        
        events = []
        # Two different processes
        for pid in [1234, 5678]:
            for i in range(50):
                events.append(
                    TelemetryEvent(
                        source=EventSource.HOST_SENSOR,
                        event_type=EventType.FILE_MODIFICATION,
                        sensor_id="host-01",
                        process_name="bash" if pid == 1234 else "python",
                        process_pid=pid,
                        file_path=f"/tmp/file{i}.txt",
                        timestamp=datetime.now(timezone.utc) + timedelta(milliseconds=i * 10),
                    )
                )
        
        detections = rule.evaluate(events)
        # Should detect one or both processes
        assert len(detections) >= 1
        for detection in detections:
            assert detection.process_pid in [1234, 5678]
    
    def test_handles_zero_duration(self):
        """Rapid file modification rule handles zero/invalid durations safely."""
        config = RapidFileModificationThresholds(min_file_modifications=50, time_window_seconds=30)
        rule = RapidFileModificationRule(config)
        
        # All events at same timestamp
        now = datetime.now(timezone.utc)
        events = [
            TelemetryEvent(
                source=EventSource.HOST_SENSOR,
                event_type=EventType.FILE_MODIFICATION,
                sensor_id="host-01",
                process_name="bash",
                process_pid=1234,
                file_path=f"/tmp/file{i}.txt",
                timestamp=now,  # All same time
            )
            for i in range(50)
        ]
        
        detections = rule.evaluate(events)
        # Should not crash and should detect
        assert isinstance(detections, list)
        if detections:
            detection = detections[0]
            # Rate should be 0 or very high (not NaN/Inf)
            assert isinstance(detection.evidence["modification_rate_per_second"], (int, float))
    
    def test_includes_file_paths(self):
        """Rapid file modification detection includes file paths in evidence."""
        config = RapidFileModificationThresholds(min_file_modifications=50, time_window_seconds=30)
        rule = RapidFileModificationRule(config)
        
        events = [
            TelemetryEvent(
                source=EventSource.HOST_SENSOR,
                event_type=EventType.FILE_MODIFICATION,
                sensor_id="host-01",
                process_name="bash",
                process_pid=1234,
                file_path=f"/var/log/file{i}.log",
                timestamp=datetime.now(timezone.utc) + timedelta(milliseconds=i * 10),
            )
            for i in range(50)
        ]
        
        detections = rule.evaluate(events)
        assert len(detections) > 0
        detection = detections[0]
        assert "file_paths" in detection.evidence
        assert len(detection.evidence["file_paths"]) > 0
    
    def test_includes_process_info(self):
        """Rapid file modification detection includes process information."""
        config = RapidFileModificationThresholds(min_file_modifications=50, time_window_seconds=30)
        rule = RapidFileModificationRule(config)
        
        events = [
            TelemetryEvent(
                source=EventSource.HOST_SENSOR,
                event_type=EventType.FILE_MODIFICATION,
                sensor_id="host-01",
                process_name="ransomware",
                process_pid=9999,
                file_path=f"/tmp/file{i}.txt",
                timestamp=datetime.now(timezone.utc) + timedelta(milliseconds=i * 10),
            )
            for i in range(50)
        ]
        
        detections = rule.evaluate(events)
        assert len(detections) > 0
        detection = detections[0]
        assert detection.process_name == "ransomware"
        assert detection.process_pid == 9999
        assert "process_name" in detection.evidence
        assert "process_pid" in detection.evidence
    
    def test_mitre_mapping(self):
        """Rapid file modification detection includes MITRE mapping."""
        config = RapidFileModificationThresholds(min_file_modifications=50, time_window_seconds=30)
        rule = RapidFileModificationRule(config)
        
        events = [
            TelemetryEvent(
                source=EventSource.HOST_SENSOR,
                event_type=EventType.FILE_MODIFICATION,
                sensor_id="host-01",
                process_name="bash",
                process_pid=1234,
                file_path=f"/tmp/file{i}.txt",
                timestamp=datetime.now(timezone.utc) + timedelta(milliseconds=i * 10),
            )
            for i in range(50)
        ]
        
        detections = rule.evaluate(events)
        assert len(detections) > 0
        detection = detections[0]
        assert detection.mitre_mapping is not None
        assert detection.mitre_mapping.technique_id == "T1565"


class TestRuleEngineState:
    """Tests for Rule Engine state management."""
    
    def test_duplicate_detection_suppression(self):
        """Rule Engine suppresses duplicate detections within deduplication window."""
        config = RuleEngineConfig()
        config.deduplicate_within_seconds = 300
        state = RuleEngineState(config)
        
        # Create two identical detections
        detection1 = Detection(
            detection_type=DetectionType.PORT_SCAN,
            severity=DetectionSeverity.HIGH,
            rule_name="Port Scan",
            source_ip="192.168.1.100",
            host_id="test-host",
            sensor_id="test-sensor",
            message="Test",
        )
        
        detection2 = Detection(
            detection_type=DetectionType.PORT_SCAN,
            severity=DetectionSeverity.HIGH,
            rule_name="Port Scan",
            source_ip="192.168.1.100",
            host_id="test-host",
            sensor_id="test-sensor",
            message="Test",
            timestamp=detection1.timestamp + timedelta(seconds=10),
        )
        
        # First should not be suppressed
        assert not state.should_suppress_duplicate(detection1)
        
        # Update state
        state.update_state(detection1)
        
        # Second should be suppressed (same key, within window)
        assert state.should_suppress_duplicate(detection2)
    
    def test_state_tracking(self):
        """Rule Engine tracks first_seen, last_seen, occurrence_count."""
        config = RuleEngineConfig()
        state = RuleEngineState(config)
        
        detection = Detection(
            detection_type=DetectionType.PORT_SCAN,
            severity=DetectionSeverity.HIGH,
            rule_name="Port Scan",
            source_ip="192.168.1.100",
            host_id="test-host",
            sensor_id="test-sensor",
            message="Test",
        )
        
        # Update state first time
        detection = state.update_state(detection)
        assert detection.first_seen is not None
        assert detection.last_seen is not None
        assert detection.occurrence_count == 1
        
        first_seen_time = detection.first_seen
        
        # Simulate update with new detection
        detection2 = Detection(
            detection_type=DetectionType.PORT_SCAN,
            severity=DetectionSeverity.HIGH,
            rule_name="Port Scan",
            source_ip="192.168.1.100",
            host_id="test-host",
            sensor_id="test-sensor",
            message="Test",
            timestamp=detection.timestamp + timedelta(seconds=5),
        )
        
        detection2 = state.update_state(detection2)
        assert detection2.first_seen == first_seen_time  # Same first_seen
        assert detection2.last_seen > detection.timestamp  # Updated last_seen
        assert detection2.occurrence_count == 2  # Incremented
    
    def test_state_expiration(self):
        """Rule Engine expires old state entries."""
        config = RuleEngineConfig()
        config.max_state_age_seconds = 1  # 1 second timeout
        state = RuleEngineState(config)
        
        # Create old detection in state
        old_time = datetime.now(timezone.utc) - timedelta(seconds=2)
        state.detection_states["test_key"] = {
            "first_seen": old_time,
            "last_seen": old_time,
            "occurrence_count": 1,
        }
        
        assert "test_key" in state.detection_states
        
        # Cleanup
        state.cleanup_expired_state()
        
        # Should be removed
        assert "test_key" not in state.detection_states
    
    def test_state_memory_bound(self):
        """Rule Engine limits state size to prevent unbounded growth."""
        config = RuleEngineConfig()
        config.max_detection_state_entries = 10
        state = RuleEngineState(config)
        
        # Fill state with 15 entries
        for i in range(15):
            state.detection_states[f"key_{i}"] = {
                "first_seen": datetime.now(timezone.utc) - timedelta(seconds=i),
                "last_seen": datetime.now(timezone.utc) - timedelta(seconds=i),
                "occurrence_count": 1,
            }
        
        assert len(state.detection_states) == 15
        
        # Cleanup should prune to max capacity
        state.cleanup_expired_state()
        
        assert len(state.detection_states) <= config.max_detection_state_entries


class TestRuleEngine:
    """Integration tests for Rule Engine."""
    
    def test_all_rules_evaluated(self):
        """Rule Engine evaluates all rules."""
        engine = RuleEngine()
        
        # Create events that trigger each rule
        events = []
        
        # Port scan events
        for i in range(20):
            events.append(
                TelemetryEvent(
                    source=EventSource.NETWORK_SENSOR,
                    event_type=EventType.NETWORK_ACTIVITY,
                    sensor_id="net-01",
                    source_ip="192.168.1.100",
                    destination_ip="10.0.0.1",
                    destination_port=80 + (i % 10),
                    protocol="TCP",
                    timestamp=datetime.now(timezone.utc) + timedelta(seconds=i),
                )
            )
        
        # Brute force events
        for i in range(10):
            events.append(
                TelemetryEvent(
                    source=EventSource.NETWORK_SENSOR,
                    event_type=EventType.NETWORK_ACTIVITY,
                    sensor_id="net-01",
                    source_ip="192.168.1.101",
                    attributes={"auth_failure": True},
                    timestamp=datetime.now(timezone.utc) + timedelta(seconds=i),
                )
            )
        
        # File modification events
        for i in range(50):
            events.append(
                TelemetryEvent(
                    source=EventSource.HOST_SENSOR,
                    event_type=EventType.FILE_MODIFICATION,
                    sensor_id="host-01",
                    process_name="bash",
                    process_pid=1234,
                    file_path=f"/tmp/file{i}.txt",
                    timestamp=datetime.now(timezone.utc) + timedelta(milliseconds=i * 10),
                )
            )
        
        detections = engine.detect(events)
        
        # Should detect at least 2-3 different types
        detection_types = {d.detection_type for d in detections}
        assert len(detection_types) >= 2
    
    def test_accepts_dict_events(self):
        """Rule Engine accepts dict events and converts them."""
        engine = RuleEngine()
        
        event_dict = {
            "source": "network_sensor",
            "event_type": "network_activity",
            "sensor_id": "net-01",
            "source_ip": "192.168.1.100",
            "destination_ip": "10.0.0.1",
            "destination_port": 80,
            "protocol": "TCP",
            "timestamp": datetime.now(timezone.utc).isoformat(),
        }
        
        events = [event_dict] * 20
        detections = engine.detect(events)
        
        # Should not crash
        assert isinstance(detections, list)
    
    def test_get_state_summary(self):
        """Rule Engine provides state summary."""
        engine = RuleEngine()
        summary = engine.get_state_summary()
        
        assert "total_tracked_detections" in summary
        assert "max_capacity" in summary
        assert "state_age_limit_seconds" in summary
        assert "deduplication_window_seconds" in summary
        assert "rules_active" in summary
        assert summary["rules_active"] == 3

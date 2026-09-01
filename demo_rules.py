from datetime import datetime, timezone, timedelta
from shared.event_schema import TelemetryEvent, EventSource, EventType
from services.api.app.rule_engine import RuleEngine

def demo_port_scan():
    """Test Port Scan Detection"""
    engine = RuleEngine()
    events = [
        TelemetryEvent(
            source=EventSource.NETWORK_SENSOR,
            event_type=EventType.NETWORK_ACTIVITY,
            sensor_id="net-01",
            source_ip="192.168.1.100",
            destination_port=80 + (i % 10),
            protocol="TCP",
            timestamp=datetime.now(timezone.utc) + timedelta(seconds=i),
        )
        for i in range(20)
    ]
    detections = engine.detect(events)
    print(f"\n[PORT SCAN] Detections: {len(detections)}")
    if detections:
        d = detections[0]
        print(f"  Rule: {d.rule_name}")
        print(f"  Severity: {d.severity}")
        print(f"  MITRE: {d.mitre_mapping.technique_id}")
        print(f"  Message: {d.message}")

def demo_brute_force():
    """Test Brute Force Detection"""
    engine = RuleEngine()
    events = [
        TelemetryEvent(
            source=EventSource.NETWORK_SENSOR,
            event_type=EventType.NETWORK_ACTIVITY,
            sensor_id="net-01",
            source_ip="192.168.1.200",
            attributes={"auth_failure": True, "service": "SSH", "account": "admin"},
            timestamp=datetime.now(timezone.utc) + timedelta(seconds=i),
        )
        for i in range(10)
    ]
    detections = engine.detect(events)
    print(f"\n[BRUTE FORCE] Detections: {len(detections)}")
    if detections:
        d = detections[0]
        print(f"  Rule: {d.rule_name}")
        print(f"  Severity: {d.severity}")
        print(f"  MITRE: {d.mitre_mapping.technique_id}")
        print(f"  Message: {d.message}")

def demo_file_modification():
    """Test Rapid File Modification Detection"""
    engine = RuleEngine()
    events = [
        TelemetryEvent(
            source=EventSource.HOST_SENSOR,
            event_type=EventType.FILE_MODIFICATION,
            sensor_id="host-01",
            host_id="host-001",
            process_name="ransomware.exe",
            process_pid=1234,
            file_path=f"C:\\Users\\victim\\file_{i}.txt",
            timestamp=datetime.now(timezone.utc) + timedelta(milliseconds=i*500),
        )
        for i in range(50)
    ]
    detections = engine.detect(events)
    print(f"\n[FILE MODIFICATION] Detections: {len(detections)}")
    if detections:
        d = detections[0]
        print(f"  Rule: {d.rule_name}")
        print(f"  Severity: {d.severity}")
        print(f"  MITRE: {d.mitre_mapping.technique_id}")
        print(f"  Message: {d.message}")
        print(f"  Rate: {d.evidence['modification_rate_per_second']:.2f} files/sec")

if __name__ == "__main__":
    print("=" * 70)
    print("RULE ENGINE EVALUATION")
    print("=" * 70)
    demo_port_scan()
    demo_brute_force()
    demo_file_modification()
    print("\n" + "=" * 70)
    print("All detections completed successfully!")
    print("=" * 70)
"""Rule implementations for the Rule Engine."""
from __future__ import annotations

import logging
from abc import ABC, abstractmethod
from datetime import datetime, timezone
from typing import Any

from shared.event_schema import TelemetryEvent
from services.api.app.detection_schema import Detection, DetectionSeverity, DetectionType, MitreMapping
from services.api.app.rule_config import (
    PortScanThresholds,
    BruteForceThresholds,
    RapidFileModificationThresholds,
)

logger = logging.getLogger("rule_engine")


class Rule(ABC):
    """Abstract base class for detection rules."""
    
    @abstractmethod
    def evaluate(self, events: list[TelemetryEvent]) -> list[Detection]:
        """
        Evaluate events against the rule.
        
        Args:
            events: List of telemetry events to evaluate
            
        Returns:
            List of detections if rule threshold is met, empty list otherwise
        """
        pass
    
    @abstractmethod
    def get_rule_name(self) -> str:
        """Get the human-readable rule name."""
        pass


class PortScanRule(Rule):
    """
    Detect Port Scan activity.
    
    MITRE ATT&CK T1046: Network Service Discovery
    Detects high request count combined with many unique destination ports
    within a short time window.
    """
    
    def __init__(self, thresholds: PortScanThresholds):
        self.thresholds = thresholds
    
    def get_rule_name(self) -> str:
        return "Port Scan Detector"
    
    def evaluate(self, events: list[TelemetryEvent]) -> list[Detection]:
        """
        Detect port scanning activity by analyzing network events from each source IP.
        
        Returns detection if:
        - request_count >= min_request_count AND
        - unique_ports >= min_unique_ports
        within time_window_seconds
        """
        if not events:
            return []
        
        detections: list[Detection] = []
        
        # Group events by source IP
        events_by_source_ip: dict[str, list[TelemetryEvent]] = {}
        for event in events:
            if event.source_ip and event.event_type.value == "network_activity":
                if event.source_ip not in events_by_source_ip:
                    events_by_source_ip[event.source_ip] = []
                events_by_source_ip[event.source_ip].append(event)
        
        # Analyze each source IP
        for source_ip, ip_events in events_by_source_ip.items():
            # Filter events within time window
            if not ip_events:
                continue
            
            # Sort by timestamp
            sorted_events = sorted(ip_events, key=lambda e: e.timestamp)
            
            # Check consecutive windows of time_window_seconds
            for i, event in enumerate(sorted_events):
                window_start = event.timestamp
                window_end_ts = window_start.timestamp() + self.thresholds.time_window_seconds
                
                # Collect events within window
                window_events = [
                    e for e in sorted_events
                    if window_start.timestamp() <= e.timestamp.timestamp() <= window_end_ts
                ]
                
                # Count unique destination ports
                dest_ports = {
                    e.destination_port
                    for e in window_events
                    if e.destination_port is not None
                }
                
                request_count = len(window_events)
                unique_ports = len(dest_ports)
                
                # Check threshold
                if (request_count >= self.thresholds.min_request_count and
                    unique_ports >= self.thresholds.min_unique_ports):
                    
                    detection = Detection(
                        detection_type=DetectionType.PORT_SCAN,
                        severity=DetectionSeverity.HIGH,
                        rule_name=self.get_rule_name(),
                        source_ip=source_ip,
                        host_id=event.host_id,
                        sensor_id=event.sensor_id,
                        message=(
                            f"Port scan detected from {source_ip}: "
                            f"{request_count} requests to {unique_ports} unique ports "
                            f"in {self.thresholds.time_window_seconds}s window"
                        ),
                        evidence={
                            "request_count": request_count,
                            "unique_ports": unique_ports,
                            "destination_port_set": sorted(list(dest_ports)),
                            "time_window_seconds": self.thresholds.time_window_seconds,
                            "threshold_requests": self.thresholds.min_request_count,
                            "threshold_ports": self.thresholds.min_unique_ports,
                        },
                        mitre_mapping=MitreMapping(
                            technique_id="T1046",
                            technique_name="Network Service Discovery",
                            tactic="Reconnaissance",
                        ),
                    )
                    detections.append(detection)
                    # Only report once per source IP per window check
                    break
        
        return detections


class BruteForceRule(Rule):
    """
    Detect Brute Force attack attempts.
    
    MITRE ATT&CK T1110: Brute Force
    Detects repeated authentication failures from the same source
    within a time window.
    """
    
    def __init__(self, thresholds: BruteForceThresholds):
        self.thresholds = thresholds
    
    def get_rule_name(self) -> str:
        return "Brute Force Detector"
    
    def evaluate(self, events: list[TelemetryEvent]) -> list[Detection]:
        """
        Detect brute force attempts by analyzing authentication failure patterns.
        
        Looks for the 'auth_failure' indicator in event attributes.
        Returns detection if failure_count >= min_auth_failures
        within time_window_seconds.
        """
        if not events:
            return []
        
        detections: list[Detection] = []
        
        # Identify authentication failure events
        # An event is considered an auth failure if it has auth_failure=true in attributes
        auth_failure_events: list[TelemetryEvent] = []
        for event in events:
            if event.attributes and event.attributes.get("auth_failure") is True:
                auth_failure_events.append(event)
        
        if not auth_failure_events:
            return []
        
        # Group by source IP
        events_by_source_ip: dict[str, list[TelemetryEvent]] = {}
        for event in auth_failure_events:
            if event.source_ip:
                if event.source_ip not in events_by_source_ip:
                    events_by_source_ip[event.source_ip] = []
                events_by_source_ip[event.source_ip].append(event)
        
        # Analyze each source IP
        for source_ip, ip_events in events_by_source_ip.items():
            if not ip_events:
                continue
            
            # Sort by timestamp
            sorted_events = sorted(ip_events, key=lambda e: e.timestamp)
            
            # Check consecutive windows
            for event in sorted_events:
                window_start = event.timestamp
                window_end_ts = window_start.timestamp() + self.thresholds.time_window_seconds
                
                # Collect auth failures within window
                window_events = [
                    e for e in sorted_events
                    if window_start.timestamp() <= e.timestamp.timestamp() <= window_end_ts
                ]
                
                failure_count = len(window_events)
                
                # Collect additional context
                services = set()
                accounts = set()
                for e in window_events:
                    if e.attributes:
                        service = e.attributes.get("service")
                        account = e.attributes.get("account") or e.attributes.get("username")
                        if service:
                            services.add(str(service))
                        if account:
                            accounts.add(str(account))
                
                # Check threshold
                if failure_count >= self.thresholds.min_auth_failures:
                    detection = Detection(
                        detection_type=DetectionType.BRUTE_FORCE,
                        severity=DetectionSeverity.HIGH,
                        rule_name=self.get_rule_name(),
                        source_ip=source_ip,
                        host_id=event.host_id,
                        sensor_id=event.sensor_id,
                        message=(
                            f"Brute force attack detected from {source_ip}: "
                            f"{failure_count} authentication failures "
                            f"in {self.thresholds.time_window_seconds}s window"
                        ),
                        evidence={
                            "failure_count": failure_count,
                            "source_ip": source_ip,
                            "services": sorted(list(services)) if services else None,
                            "accounts": sorted(list(accounts)) if accounts else None,
                            "time_window_seconds": self.thresholds.time_window_seconds,
                            "threshold_failures": self.thresholds.min_auth_failures,
                        },
                        mitre_mapping=MitreMapping(
                            technique_id="T1110",
                            technique_name="Brute Force",
                            tactic="Credential Access",
                        ),
                    )
                    detections.append(detection)
                    # Only report once per source IP per window
                    break
        
        return detections


class RapidFileModificationRule(Rule):
    """
    Detect Rapid File Modification activity.
    
    MITRE ATT&CK T1565/T1486: Data Destruction / Ransomware
    Detects high rate of file modifications within a short time window,
    which may indicate destructive or encryption activity.
    """
    
    def __init__(self, thresholds: RapidFileModificationThresholds):
        self.thresholds = thresholds
    
    def get_rule_name(self) -> str:
        return "Rapid File Modification Detector"
    
    def evaluate(self, events: list[TelemetryEvent]) -> list[Detection]:
        """
        Detect rapid file modifications by analyzing file modification events.
        
        Returns detection if file_modifications >= min_file_modifications
        within time_window_seconds.
        """
        if not events:
            return []
        
        detections: list[Detection] = []
        
        # Filter file modification events
        file_events = [
            e for e in events
            if e.event_type.value == "file_modification"
        ]
        
        if not file_events:
            return []
        
        # Group by process (host_id:pid:process_name)
        events_by_process: dict[str, list[TelemetryEvent]] = {}
        for event in file_events:
            pid_str = str(event.process_pid) if event.process_pid is not None else "unknown"
            name_str = event.process_name if event.process_name else "unknown"
            key = f"{event.host_id}:{pid_str}:{name_str}"
            
            if key not in events_by_process:
                events_by_process[key] = []
            events_by_process[key].append(event)
        
        # Analyze each process
        for process_key, process_events in events_by_process.items():
            if not process_events:
                continue
            
            # Sort by timestamp
            sorted_events = sorted(process_events, key=lambda e: e.timestamp)
            
            # Check consecutive windows
            for event in sorted_events:
                window_start = event.timestamp
                window_end_ts = window_start.timestamp() + self.thresholds.time_window_seconds
                
                # Collect file mods within window
                window_events = [
                    e for e in sorted_events
                    if window_start.timestamp() <= e.timestamp.timestamp() <= window_end_ts
                ]
                
                mod_count = len(window_events)
                
                # Calculate modification rate safely
                time_span_seconds = (
                    (sorted_events[-1].timestamp - sorted_events[0].timestamp).total_seconds()
                    if len(sorted_events) > 1 else 0
                )
                mod_rate = (
                    mod_count / time_span_seconds
                    if time_span_seconds > 0 else 0
                )
                
                # Collect file paths and process info
                file_paths = [
                    e.file_path for e in window_events
                    if e.file_path
                ]
                
                # Check threshold
                if mod_count >= self.thresholds.min_file_modifications:
                    # Extract process info from key
                    key_parts = process_key.split(":")
                    host_id = key_parts[0] if len(key_parts) > 0 else "lab-host"
                    pid_str = key_parts[1] if len(key_parts) > 1 else None
                    process_name = key_parts[2] if len(key_parts) > 2 else None
                    
                    try:
                        process_pid = int(pid_str) if pid_str and pid_str != "unknown" else None
                    except (ValueError, TypeError):
                        process_pid = None
                    
                    if process_name == "unknown":
                        process_name = None
                    
                    detection = Detection(
                        detection_type=DetectionType.RAPID_FILE_MODIFICATION,
                        severity=DetectionSeverity.CRITICAL,
                        rule_name=self.get_rule_name(),
                        host_id=host_id,
                        process_pid=process_pid,
                        process_name=process_name,
                        sensor_id=event.sensor_id,
                        message=(
                            f"Rapid file modification detected in process {process_name} (PID {process_pid}): "
                            f"{mod_count} files modified "
                            f"in {self.thresholds.time_window_seconds}s window "
                            f"({mod_rate:.2f} files/sec)"
                        ),
                        evidence={
                            "file_modification_count": mod_count,
                            "modification_rate_per_second": round(mod_rate, 2),
                            "time_window_seconds": self.thresholds.time_window_seconds,
                            "process_name": process_name,
                            "process_pid": process_pid,
                            "file_paths": sorted(list(set(file_paths)))[:10],  # First 10 unique paths
                            "threshold_modifications": self.thresholds.min_file_modifications,
                        },
                        mitre_mapping=MitreMapping(
                            technique_id="T1565",
                            technique_name="Data Destruction",
                            tactic="Impact",
                        ),
                    )
                    detections.append(detection)
                    # Only report once per process per window
                    break
        
        return detections

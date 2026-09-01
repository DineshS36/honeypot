"""Rule Engine configuration with configurable thresholds."""
from __future__ import annotations

import os
from dataclasses import dataclass
from typing import Any


@dataclass
class PortScanThresholds:
    """Configurable thresholds for Port Scan detection."""
    min_request_count: int = 20  # Minimum number of requests
    min_unique_ports: int = 10  # Minimum unique destination ports
    time_window_seconds: int = 60  # Time window for analysis


@dataclass
class BruteForceThresholds:
    """Configurable thresholds for Brute Force detection."""
    min_auth_failures: int = 10  # Minimum number of authentication failures
    time_window_seconds: int = 60  # Time window for analysis


@dataclass
class RapidFileModificationThresholds:
    """Configurable thresholds for Rapid File Modification detection."""
    min_file_modifications: int = 50  # Minimum number of file modifications
    time_window_seconds: int = 30  # Time window for analysis


@dataclass
class RuleEngineConfig:
    """Rule Engine configuration."""
    
    # State management
    max_state_age_seconds: int = 3600  # Maximum age of detection state before expiration
    max_detection_state_entries: int = 10000  # Maximum number of tracked detection states
    
    # Rule thresholds
    port_scan: PortScanThresholds = None
    brute_force: BruteForceThresholds = None
    rapid_file_modification: RapidFileModificationThresholds = None
    
    # Detection behavior
    deduplicate_within_seconds: int = 300  # Within this window, don't emit duplicate detections
    
    def __post_init__(self):
        """Initialize rule thresholds with defaults if not provided."""
        if self.port_scan is None:
            self.port_scan = PortScanThresholds()
        if self.brute_force is None:
            self.brute_force = BruteForceThresholds()
        if self.rapid_file_modification is None:
            self.rapid_file_modification = RapidFileModificationThresholds()


def load_config_from_env() -> RuleEngineConfig:
    """Load configuration from environment variables."""
    config = RuleEngineConfig()
    
    # Load Port Scan thresholds
    config.port_scan.min_request_count = int(
        os.getenv("RULE_PORT_SCAN_MIN_REQUESTS", "20")
    )
    config.port_scan.min_unique_ports = int(
        os.getenv("RULE_PORT_SCAN_MIN_PORTS", "10")
    )
    config.port_scan.time_window_seconds = int(
        os.getenv("RULE_PORT_SCAN_WINDOW", "60")
    )
    
    # Load Brute Force thresholds
    config.brute_force.min_auth_failures = int(
        os.getenv("RULE_BRUTE_FORCE_MIN_FAILURES", "10")
    )
    config.brute_force.time_window_seconds = int(
        os.getenv("RULE_BRUTE_FORCE_WINDOW", "60")
    )
    
    # Load Rapid File Modification thresholds
    config.rapid_file_modification.min_file_modifications = int(
        os.getenv("RULE_FILE_MOD_MIN_COUNT", "50")
    )
    config.rapid_file_modification.time_window_seconds = int(
        os.getenv("RULE_FILE_MOD_WINDOW", "30")
    )
    
    # Load general config
    config.max_state_age_seconds = int(
        os.getenv("RULE_MAX_STATE_AGE", "3600")
    )
    config.max_detection_state_entries = int(
        os.getenv("RULE_MAX_STATE_ENTRIES", "10000")
    )
    config.deduplicate_within_seconds = int(
        os.getenv("RULE_DEDUP_WINDOW", "300")
    )
    
    return config

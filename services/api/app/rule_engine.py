"""Rule Engine orchestration with state management."""
from __future__ import annotations

import logging
from datetime import datetime, timedelta, timezone
from typing import Any

from shared.event_schema import TelemetryEvent
from services.api.app.detection_schema import Detection
from services.api.app.rule_config import RuleEngineConfig
from services.api.app.rules import (
    PortScanRule,
    BruteForceRule,
    RapidFileModificationRule,
)

logger = logging.getLogger("rule_engine")


class RuleEngineState:
    """Manages detection state to prevent duplicates and track occurrences."""
    
    def __init__(self, config: RuleEngineConfig):
        self.config = config
        # Key: detection_id, Value: detection state dict
        self.detection_states: dict[str, dict[str, Any]] = {}
    
    def get_state_key(self, detection: Detection) -> str:
        """Generate a unique key for state tracking based on detection attributes."""
        # Key combines detection type, source info, and process info to identify unique detections
        parts = [
            detection.detection_type.value,
            detection.source_ip or "unknown",
            detection.process_pid or "unknown",
            detection.process_name or "unknown",
            detection.file_path or "unknown",
        ]
        return "|".join(str(p) for p in parts)
    
    def should_suppress_duplicate(self, detection: Detection) -> bool:
        """
        Check if a detection is a duplicate within deduplication window.
        
        Returns True if detection should be suppressed (duplicate),
        False if it should be emitted.
        """
        state_key = self.get_state_key(detection)
        
        if state_key in self.detection_states:
            state = self.detection_states[state_key]
            last_seen = state.get("last_seen")
            
            if last_seen:
                time_since_last = (
                    detection.timestamp - last_seen
                ).total_seconds()
                
                # Suppress if within deduplication window
                if time_since_last < self.config.deduplicate_within_seconds:
                    # Update occurrence count and last_seen
                    state["occurrence_count"] = state.get("occurrence_count", 0) + 1
                    state["last_seen"] = detection.timestamp
                    return True
        
        return False
    
    def update_state(self, detection: Detection) -> Detection:
        """
        Update internal state for a detection and return updated detection object.
        
        Sets first_seen, last_seen, and occurrence_count in the detection.
        """
        state_key = self.get_state_key(detection)
        
        if state_key not in self.detection_states:
            # New detection state
            self.detection_states[state_key] = {
                "first_seen": detection.timestamp,
                "last_seen": detection.timestamp,
                "occurrence_count": 1,
            }
            detection.first_seen = detection.timestamp
            detection.occurrence_count = 1
        else:
            # Update existing state
            state = self.detection_states[state_key]
            detection.first_seen = state.get("first_seen", detection.timestamp)
            state["last_seen"] = detection.timestamp
            state["occurrence_count"] = state.get("occurrence_count", 0) + 1
            detection.occurrence_count = state["occurrence_count"]
        
        detection.last_seen = detection.timestamp
        
        return detection
    
    def cleanup_expired_state(self) -> None:
        """Remove state entries older than max_state_age_seconds."""
        now = datetime.now(timezone.utc)
        expired_keys = []
        
        for state_key, state in self.detection_states.items():
            last_seen = state.get("last_seen")
            if last_seen:
                age_seconds = (now - last_seen).total_seconds()
                if age_seconds > self.config.max_state_age_seconds:
                    expired_keys.append(state_key)
        
        for key in expired_keys:
            del self.detection_states[key]
        
        if expired_keys:
            logger.info(f"Cleaned up {len(expired_keys)} expired detection states")
        
        # If state is still too large, prune oldest entries
        if len(self.detection_states) > self.config.max_detection_state_entries:
            # Sort by last_seen and remove oldest half
            sorted_states = sorted(
                self.detection_states.items(),
                key=lambda x: x[1].get("last_seen", datetime.now(timezone.utc))
            )
            entries_to_remove = len(self.detection_states) - self.config.max_detection_state_entries
            for i in range(entries_to_remove):
                del self.detection_states[sorted_states[i][0]]
            logger.warning(
                f"Pruned {entries_to_remove} oldest detection states "
                f"(total now: {len(self.detection_states)})"
            )


class RuleEngine:
    """Rule Engine orchestrating all detection rules with state management."""
    
    def __init__(self, config: RuleEngineConfig | None = None):
        self.config = config or RuleEngineConfig()
        self.state = RuleEngineState(self.config)
        
        # Initialize rules
        self.rules = [
            PortScanRule(self.config.port_scan),
            BruteForceRule(self.config.brute_force),
            RapidFileModificationRule(self.config.rapid_file_modification),
        ]
        
        logger.info(
            f"Rule Engine initialized with {len(self.rules)} rules. "
            f"Config: dedup_window={self.config.deduplicate_within_seconds}s, "
            f"max_state_age={self.config.max_state_age_seconds}s"
        )
    
    def detect(self, events: list[TelemetryEvent] | list[dict[str, Any]]) -> list[Detection]:
        """
        Run all rules against events and return detections.
        
        Handles:
        - State deduplication (suppress duplicates within window)
        - State tracking (first_seen, last_seen, occurrence_count)
        - State expiration (cleanup old entries)
        - Bounded memory (limit state size)
        
        Args:
            events: List of TelemetryEvent objects or dicts
            
        Returns:
            List of Detection objects (may be empty)
        """
        # Convert dicts to TelemetryEvent objects if needed
        validated_events: list[TelemetryEvent] = []
        for event in events:
            if isinstance(event, dict):
                try:
                    validated_events.append(TelemetryEvent.model_validate(event))
                except Exception as e:
                    logger.warning(f"Skipping malformed event: {e}")
                    continue
            else:
                validated_events.append(event)
        
        if not validated_events:
            return []
        
        all_detections: list[Detection] = []
        
        # Run each rule
        for rule in self.rules:
            try:
                rule_detections = rule.evaluate(validated_events)
                all_detections.extend(rule_detections)
            except Exception as e:
                logger.error(f"Error evaluating rule {rule.get_rule_name()}: {e}", exc_info=True)
        
        # Apply state management to each detection
        final_detections: list[Detection] = []
        for detection in all_detections:
            # Check if duplicate
            if self.state.should_suppress_duplicate(detection):
                logger.debug(f"Suppressing duplicate detection: {detection.rule_name}")
                continue
            
            # Update state
            detection = self.state.update_state(detection)
            final_detections.append(detection)
        
        # Cleanup expired state periodically
        self.state.cleanup_expired_state()
        
        if final_detections:
            logger.info(f"Detected {len(final_detections)} new security events")
        
        return final_detections
    
    def get_state_summary(self) -> dict[str, Any]:
        """Get summary of current state."""
        return {
            "total_tracked_detections": len(self.state.detection_states),
            "max_capacity": self.config.max_detection_state_entries,
            "state_age_limit_seconds": self.config.max_state_age_seconds,
            "deduplication_window_seconds": self.config.deduplicate_within_seconds,
            "rules_active": len(self.rules),
        }

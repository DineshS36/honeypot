"""Detection/Alert output schema for Rule Engine detections."""
from __future__ import annotations

from datetime import datetime, timezone
from enum import Enum
from typing import Any
from uuid import uuid4

from pydantic import BaseModel, ConfigDict, Field


class DetectionSeverity(str, Enum):
    """Severity levels for detections."""
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class DetectionType(str, Enum):
    """Types of detections from Rule Engine."""
    PORT_SCAN = "port_scan"
    BRUTE_FORCE = "brute_force"
    RAPID_FILE_MODIFICATION = "rapid_file_modification"


class MitreMapping(BaseModel):
    """MITRE ATT&CK framework mapping."""
    model_config = ConfigDict(extra="forbid")
    
    technique_id: str = Field(description="MITRE technique ID (e.g., T1046)")
    technique_name: str = Field(description="MITRE technique name")
    tactic: str = Field(description="MITRE tactic (e.g., Reconnaissance, Execution)")


class Detection(BaseModel):
    """Detection alert from Rule Engine."""
    model_config = ConfigDict(extra="forbid", validate_assignment=True)
    
    # Core Identifiers
    detection_id: str = Field(default_factory=lambda: str(uuid4()))
    timestamp: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    
    # Detection Info
    detection_type: DetectionType
    severity: DetectionSeverity
    rule_name: str = Field(description="Human-readable rule name")
    
    # Subject/Context
    source_ip: str | None = Field(default=None, description="Source IP that triggered detection")
    destination_ip: str | None = Field(default=None)
    process_pid: int | None = Field(default=None, ge=0)
    process_name: str | None = Field(default=None)
    file_path: str | None = Field(default=None)
    host_id: str = Field(default="lab-host")
    sensor_id: str | None = Field(default=None)
    
    # Evidence & Thresholds
    message: str = Field(description="Human-readable detection message")
    evidence: dict[str, Any] = Field(
        default_factory=dict,
        description="Evidence supporting the detection (counts, values, triggered_values)"
    )
    
    # Rule State
    first_seen: datetime | None = Field(default=None, description="When this alert was first triggered")
    last_seen: datetime | None = Field(default=None, description="Last time evidence was added")
    occurrence_count: int = Field(default=1, ge=1, description="How many times this detection has fired")
    
    # MITRE Framework
    mitre_mapping: MitreMapping | None = Field(default=None)
    
    # Metadata
    rule_version: str = Field(default="1.0")
    attributes: dict[str, Any] = Field(default_factory=dict, description="Extensible metadata")

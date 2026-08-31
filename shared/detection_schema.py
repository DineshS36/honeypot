from __future__ import annotations

from datetime import datetime, timezone
from enum import Enum
from typing import Any
from uuid import uuid4
from pydantic import BaseModel, ConfigDict, Field


class DetectionType(str, Enum):
    PORT_SCAN = "port_scan"
    BRUTE_FORCE = "brute_force"
    RAPID_FILE_MODIFICATION = "rapid_file_modification"
    ML_ANOMALY = "ml_anomaly"


class DetectionSeverity(str, Enum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class Detection(BaseModel):
    model_config = ConfigDict(extra="forbid", validate_assignment=True)

    detection_id: str = Field(default_factory=lambda: f"det-{uuid4()}")
    detection_type: DetectionType
    timestamp: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))

    source_key: str = Field(description="Target entity (e.g., source IP, process identity)")
    severity: DetectionSeverity
    confidence: float = Field(ge=0.0, le=1.0, description="Confidence score from 0.0 to 1.0")
    score: float = Field(ge=0.0, le=100.0, description="Raw rule score from 0.0 to 100.0")

    mitre_techniques: list[str] = Field(
        default_factory=list,
        description="List of MITRE ATT&CK technique IDs (e.g., ['T1046'])",
    )
    evidence: dict[str, Any] = Field(
        default_factory=dict,
        description="Structured key-value metrics triggering the detection",
    )

    correlation_key: str = Field(
        description="Deduplication and grouping key (e.g., 'port-scan:10.0.0.5')",
    )
    first_seen: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    last_seen: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    occurrence_count: int = Field(default=1, ge=1)


class RiskAssessment(BaseModel):
    model_config = ConfigDict(extra="forbid", validate_assignment=True)

    assessment_id: str = Field(default_factory=lambda: f"risk-{uuid4()}")
    timestamp: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    source_key: str = Field(description="Entity being scored (e.g., source IP)")

    risk_score: float = Field(ge=0.0, le=100.0, description="Normalized risk score from 0 to 100")
    detections: list[str] = Field(
        default_factory=list,
        description="List of detection IDs contributing to this assessment",
    )
    ml_anomaly_score: float = Field(
        default=0.0,
        ge=0.0,
        le=1.0,
        description="Normalized ML anomaly score from 0.0 to 1.0",
    )
    correlation_bonus: float = Field(
        default=0.0,
        ge=0.0,
        le=100.0,
        description="Score boost applied due to multiple correlated signals",
    )
    rationale: list[str] = Field(
        default_factory=list,
        description="Human-readable justification lines explaining the score",
    )

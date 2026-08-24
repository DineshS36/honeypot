from __future__ import annotations

from datetime import datetime
from typing import Any
from pydantic import BaseModel, ConfigDict, Field


class SourceIPFeatures(BaseModel):
    model_config = ConfigDict(extra="forbid")

    key: str  # Source IP Address
    window_start: datetime
    window_end: datetime

    request_count: int = Field(ge=0, description="Total packets observed in window")
    unique_ports: int = Field(ge=0, description="Count of distinct destination ports")
    average_payload_size: float = Field(ge=0.0)
    payload_entropy: float = Field(ge=0.0, le=8.0, description="Shannon entropy 0-8")

    interarrival_mean_ms: float | None = Field(default=None, ge=0.0)
    interarrival_stddev_ms: float | None = Field(default=None, ge=0.0)
    packets_per_second: float = Field(ge=0.0)


class ProcessFeatures(BaseModel):
    model_config = ConfigDict(extra="forbid")

    key: str  # Format: host_id:pid:create_time
    window_start: datetime
    window_end: datetime

    file_modifications: int = Field(ge=0)
    cpu_mean_percent: float = Field(ge=0.0)
    cpu_max_percent: float = Field(ge=0.0)
    network_connections: int = Field(ge=0)
    metadata: dict[str, Any] = Field(default_factory=dict)


class FeatureSnapshot(BaseModel):
    model_config = ConfigDict(extra="forbid")

    feature_id: str
    generated_at: datetime
    window_seconds: int = 60
    source_ip_features: list[SourceIPFeatures] = Field(default_factory=list)
    process_features: list[ProcessFeatures] = Field(default_factory=list)

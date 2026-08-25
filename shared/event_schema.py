from __future__ import annotations

from datetime import datetime, timezone
from enum import Enum
from typing import Any, Literal
from uuid import UUID, uuid4
from pydantic import BaseModel, ConfigDict, Field, IPvAnyAddress, field_validator


class EventSource(str, Enum):
    NETWORK_SENSOR = "network_sensor"
    HOST_SENSOR = "host_sensor"
    DECOY_SERVICE = "decoy_service"
    TEST_GENERATOR = "test_generator"


class EventType(str, Enum):
    NETWORK_ACTIVITY = "network_activity"
    PROCESS_START = "process_start"
    FILE_MODIFICATION = "file_modification"
    COMMAND_EXECUTION = "command_execution"


class TelemetryEvent(BaseModel):
    model_config = ConfigDict(extra="forbid", validate_assignment=True)

    # Core Identifiers
    event_id: str = Field(default_factory=lambda: str(uuid4()))
    timestamp: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    source: EventSource
    event_type: EventType
    sensor_id: str
    host_id: str = "lab-host"

    # Network Telemetry Fields (Optional depending on event_type)
    source_ip: str | None = None
    destination_ip: str | None = None
    source_port: int | None = Field(default=None, ge=0, le=65535)
    destination_port: int | None = Field(default=None, ge=0, le=65535)
    protocol: Literal["TCP", "UDP", "ICMP"] | None = None
    tcp_flags: list[str] = Field(default_factory=list)
    packet_size_bytes: int | None = Field(default=None, ge=0)
    payload_sample_b64: str | None = Field(default=None, max_length=1024)

    # Host Telemetry Fields (Optional depending on event_type)
    process_name: str | None = None
    process_pid: int | None = Field(default=None, ge=0)
    file_path: str | None = None
    command: str | None = None

    # Extensible Metadata Bag
    attributes: dict[str, Any] = Field(default_factory=dict)

    @field_validator("source_ip", "destination_ip", mode="before")
    @classmethod
    def validate_ip(cls, v: str | None) -> str | None:
        if v is None:
            return None
        # Validates valid IPv4/IPv6 string
        return str(IPvAnyAddress(v))
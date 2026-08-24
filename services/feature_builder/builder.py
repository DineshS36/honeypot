from __future__ import annotations

import base64
import math
import statistics
import uuid
from collections import Counter, defaultdict
from datetime import datetime, timezone
from typing import Any

from shared.feature_schema import FeatureSnapshot, ProcessFeatures, SourceIPFeatures


def parse_event_dt(ts_val: Any) -> datetime:
    if isinstance(ts_val, datetime):
        if ts_val.tzinfo is None:
            return ts_val.replace(tzinfo=timezone.utc)
        return ts_val
    if isinstance(ts_val, (int, float)):
        return datetime.fromtimestamp(ts_val, tz=timezone.utc)
    if isinstance(ts_val, str) and ts_val.strip():
        try:
            dt = datetime.fromisoformat(ts_val.strip())
            if dt.tzinfo is None:
                dt = dt.replace(tzinfo=timezone.utc)
            return dt
        except ValueError:
            pass
    return datetime.now(timezone.utc)


def calculate_shannon_entropy(b64_str: str | None) -> float:
    if not b64_str or not isinstance(b64_str, str):
        return 0.0
    try:
        raw_bytes = base64.b64decode(b64_str)
        if not raw_bytes:
            return 0.0
        length = len(raw_bytes)
        counts = Counter(raw_bytes)
        entropy = -sum((c / length) * math.log2(c / length) for c in counts.values())
        return round(min(max(entropy, 0.0), 8.0), 4)
    except Exception:
        return 0.0


def compute_feature_snapshot(
    events: list[dict[str, Any]], window_seconds: int = 60
) -> FeatureSnapshot:
    now = datetime.now(timezone.utc)
    feature_id = f"feat-{uuid.uuid4()}"

    # Grouping events
    ip_events: dict[str, list[dict[str, Any]]] = defaultdict(list)
    process_events: dict[str, list[dict[str, Any]]] = defaultdict(list)

    for event in events:
        src_ip = event.get("source_ip")
        if src_ip:
            ip_events[src_ip].append(event)

        proc_pid = event.get("process_pid")
        proc_name = event.get("process_name")
        host_id = event.get("host_id", "lab-host")

        if proc_pid is not None or proc_name is not None or event.get("event_type") in (
            "process_start",
            "file_modification",
            "command_execution",
        ):
            pid_str = str(proc_pid) if proc_pid is not None else "unknown"
            name_str = proc_name if proc_name else "unknown"
            key = f"{host_id}:{pid_str}:{name_str}"
            process_events[key].append(event)

    # 1. Compute Source IP Features
    source_ip_features: list[SourceIPFeatures] = []
    for ip, ev_list in sorted(ip_events.items()):
        timestamps = sorted([parse_event_dt(e.get("timestamp")) for e in ev_list])
        w_start = timestamps[0] if timestamps else now
        w_end = timestamps[-1] if timestamps else now

        request_count = len(ev_list)

        dest_ports = {
            e.get("destination_port")
            for e in ev_list
            if e.get("destination_port") is not None
        }
        unique_ports = len(dest_ports)

        payload_sizes = [
            e.get("packet_size_bytes")
            for e in ev_list
            if e.get("packet_size_bytes") is not None
        ]
        average_payload_size = float(statistics.mean(payload_sizes)) if payload_sizes else 0.0

        entropies = [
            calculate_shannon_entropy(e.get("payload_sample_b64"))
            for e in ev_list
            if e.get("payload_sample_b64")
        ]
        payload_entropy = float(statistics.mean(entropies)) if entropies else 0.0

        # Interarrival deltas in milliseconds
        interarrival_mean_ms: float | None = None
        interarrival_stddev_ms: float | None = None

        if len(timestamps) >= 2:
            deltas_ms = [
                (timestamps[i] - timestamps[i - 1]).total_seconds() * 1000.0
                for i in range(1, len(timestamps))
            ]
            interarrival_mean_ms = float(statistics.mean(deltas_ms))
            interarrival_stddev_ms = (
                float(statistics.stdev(deltas_ms)) if len(deltas_ms) >= 2 else 0.0
            )

        duration = (w_end - w_start).total_seconds() if len(timestamps) >= 2 else 0.0
        packets_per_second = float(request_count / max(duration, 1.0))

        source_ip_features.append(
            SourceIPFeatures(
                key=ip,
                window_start=w_start,
                window_end=w_end,
                request_count=request_count,
                unique_ports=unique_ports,
                average_payload_size=round(average_payload_size, 2),
                payload_entropy=round(payload_entropy, 4),
                interarrival_mean_ms=round(interarrival_mean_ms, 2)
                if interarrival_mean_ms is not None
                else None,
                interarrival_stddev_ms=round(interarrival_stddev_ms, 2)
                if interarrival_stddev_ms is not None
                else None,
                packets_per_second=round(packets_per_second, 2),
            )
        )

    # 2. Compute Process Features
    process_features: list[ProcessFeatures] = []
    for key, ev_list in sorted(process_events.items()):
        timestamps = sorted([parse_event_dt(e.get("timestamp")) for e in ev_list])
        w_start = timestamps[0] if timestamps else now
        w_end = timestamps[-1] if timestamps else now

        file_mods = sum(
            1 for e in ev_list if e.get("event_type") == "file_modification"
        )
        net_conns = sum(
            1
            for e in ev_list
            if e.get("event_type") == "network_activity"
            or (e.get("attributes") and e["attributes"].get("is_network"))
        )

        cpu_vals: list[float] = []
        commands: list[str] = []
        file_paths: list[str] = []

        for e in ev_list:
            attrs = e.get("attributes", {})
            if isinstance(attrs, dict):
                cpu_val = attrs.get("cpu_percent") or attrs.get("cpu_usage")
                if isinstance(cpu_val, (int, float)):
                    cpu_vals.append(float(cpu_val))

            cmd = e.get("command")
            if cmd:
                commands.append(cmd)
            fp = e.get("file_path")
            if fp:
                file_paths.append(fp)

        cpu_mean = float(statistics.mean(cpu_vals)) if cpu_vals else 0.0
        cpu_max = float(max(cpu_vals)) if cpu_vals else 0.0

        metadata = {
            "event_count": len(ev_list),
            "command_count": len(commands),
            "sample_commands": commands[:5],
            "file_paths": list(set(file_paths))[:5],
        }

        process_features.append(
            ProcessFeatures(
                key=key,
                window_start=w_start,
                window_end=w_end,
                file_modifications=file_mods,
                cpu_mean_percent=round(cpu_mean, 2),
                cpu_max_percent=round(cpu_max, 2),
                network_connections=net_conns,
                metadata=metadata,
            )
        )

    return FeatureSnapshot(
        feature_id=feature_id,
        generated_at=now,
        window_seconds=window_seconds,
        source_ip_features=source_ip_features,
        process_features=process_features,
    )

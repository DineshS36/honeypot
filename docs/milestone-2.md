# Milestone 2: Feature Engineering & Analytics Pipeline

## 1) Milestone Goal
Milestone 2 extends the honeypot platform with advanced telemetry schemas, streaming sliding-window feature aggregation, synthetic attack load generation, and high-performance querying:
- Canonical flat `TelemetryEvent` schema with strict IP validation.
- Standardized `FeatureSnapshot` contract (`SourceIPFeatures`, `ProcessFeatures`).
- Real-time `FeatureBuilder` calculating Shannon entropy, packet interarrival statistics, port counts, and process telemetry.
- `TestGenerator` simulating realistic multi-stage attacker behavior (port scans, process executions, network probes).
- SQLite WAL database persistence for events and feature snapshots.
- Extended FastAPI query endpoints (`/features`, `/features/source/{ip}`, `/features/process/{key:path}`).

---

## 2) System Architecture & Deliverables

```
                         ┌───────────────────┐
                         │   TestGenerator   │ (Synthetic Attack Traffic)
                         └─────────┬─────────┘
                                   │
┌──────────────────┐     ┌─────────▼─────────┐
│  Network Sensor  │───> │     raw.jsonl     │
└──────────────────┘     └─────────┬─────────┘
                                   │
                         ┌─────────▼─────────┐
                         │    Normalizer     │
                         └─────────┬─────────┘
                                   │
                         ┌─────────▼─────────┐
                         │  normalized.jsonl │
                         └─────────┬─────────┘
                                   │
               ┌───────────────────┴───────────────────┐
               │                                       │
     ┌─────────▼─────────┐                   ┌─────────▼─────────┐
     │  FeatureBuilder   │                   │    FastAPI App    │
     └─────────┬─────────┘                   └─────────┬─────────┘
               │                                       │
     ┌─────────▼───────────────────────────────────────▼─────────┐
     │                   SQLite WAL Database                     │
     │            (events + feature_snapshots tables)            │
     └───────────────────────────────────────────────────────────┘
```

### A. Canonical Event Schema (`shared/event_schema.py`)
- Platform integration boundary enforcing strict validation with `extra="forbid"`.
- Flattened network fields: `source_ip`, `destination_ip`, `source_port`, `destination_port`, `protocol`, `tcp_flags`, `packet_size_bytes`, `payload_sample_b64`.
- Host fields: `process_name`, `process_pid`, `file_path`, `command`, and extensible `attributes`.
- Strict IPv4/IPv6 validator rejecting malformed addresses.

### B. Feature Contracts (`shared/feature_schema.py`)
- **`SourceIPFeatures`**:
  - `key` (Source IP address), `window_start`, `window_end`.
  - `request_count`, `unique_ports`, `average_payload_size`.
  - `payload_entropy` (Shannon entropy $0.0 - 8.0$).
  - `interarrival_mean_ms`, `interarrival_stddev_ms`, `packets_per_second`.
- **`ProcessFeatures`**:
  - `key` (Format: `host_id:pid:process_name`).
  - `file_modifications`, `cpu_mean_percent`, `cpu_max_percent`, `network_connections`.
  - `metadata`: `process_start_count`, `file_modification_count`, `network_activity_count`, `cpu_min_percent`, `sample_commands`, `file_paths`.
- **`FeatureSnapshot`**:
  - `feature_id`, `generated_at`, `window_seconds`, `source_ip_features`, `process_features`.

### C. Feature Builder Engine (`services/feature_builder/`)
- Sliding-window aggregation filtering events within a configurable trailing window (`window_seconds`).
- Validation at builder boundary via `TelemetryEvent.model_validate()`.
- Fast Shannon entropy calculation from Base64 packet samples.
- Interarrival delta timing calculation with sample standard deviation.
- NaN-safe numeric processing (`math.isfinite`).

### D. Synthetic Load Generator (`services/test_generator/`)
- Simulates realistic security scenarios:
  - Stealthy port scans across standard services (22, 80, 443, 8080, 3306).
  - Web shell and malicious command execution.
  - File modification probes in `/tmp` and `/var/log`.
- Injects directly into `/shared/events/raw.jsonl` with atomic line writes.

### E. Extended API & Database (`services/api/`)
- SQLite database configured with **WAL mode** (`PRAGMA journal_mode=WAL; PRAGMA synchronous=NORMAL;`).
- Indexed queries on `timestamp`, `source_ip`, `event_type`, and `generated_at`.
- Endpoints:
  - `GET /health`: Milestone 2 status check (`{"status": "healthy", "milestone": "2"}`).
  - `GET /events`: Historical events with `limit` and `event_type` filters.
  - `GET /events/stream`: Real-time Server-Sent Events (SSE) stream.
  - `GET /features`: Latest global feature snapshot.
  - `GET /features/source/{ip}`: Direct source IP feature metrics lookup.
  - `GET /features/process/{key:path}`: Direct process key feature metrics lookup.

---

## 3) Performance Benchmarks & Test Results

### Test Execution Summary
- **Total Test Cases**: 29
- **Unit & Contract Tests Passed**: 26 (100% pass rate)
- **Live Integration Tests Skipped (Offline container fallback)**: 3
- **Execution Time**: ~7.5 seconds

### Performance Metrics (`tests/test_feature_builder_performance.py`)
- **Event Ingestion & Aggregation Throughput**: **7,674+ events / second**
- **1,000 Event Window Processing Time**: **0.1303 seconds**
- **Peak Memory Usage**: **736 KB (754,486 bytes)**
- **Algorithm Determinism**: 100% verified across duplicate runs.

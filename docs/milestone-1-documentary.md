# Milestone 1 Documentary

## 1) Milestone Goal
Milestone 1 delivers a working end-to-end telemetry pipeline for the honeypot platform:
- Capture raw network events.
- Normalize them into a strict canonical schema.
- Ingest and store them in SQLite.
- Expose query and live Server-Sent Events (SSE) stream APIs.

## 2) What Was Built

### A. Shared Canonical Contract
**File:** `shared/event_schema.py`
- Defined a strict `TelemetryEvent` model (Pydantic) used as the platform integration boundary.
- Added enums for `EventSource`, `EventType`, and `Protocol`.
- Added structured network and host metadata fields.
- Enforced `extra="forbid"` so persisted API events remain canonical.

### B. Sensor Service (Raw Producer)
**File:** `services/sensor/main.py`
- Captures packets using Scapy async sniffer on `interface=any`.
- Extracts IP, port, and protocol metadata.
- Creates raw event JSON with IDs, host/sensor identity, and packet hash.
- Appends newline-delimited JSON records directly to `raw.jsonl` with `flush` and `fsync`.

### C. Normalizer Service (Canonicalizer)
**File:** `services/normalizer/main.py`
- Polls `raw.jsonl` incrementally using cursor-based reads.
- Parses raw JSON defensively (blank/malformed/non-object handling).
- Normalizes timestamps, protocols, and maps IDs with fallback chains.
- Preserves unknown top-level fields into `attributes` (no silent data loss).
- Validates output against `TelemetryEvent`.
- Appends validated events to `normalized.jsonl` with `flush` and `fsync`.

### D. API Service (Storage + Access)
**Files:**
- `services/api/main.py`
- `services/api/database.py`

Delivered:
- FastAPI app with health endpoint: `GET /health`.
- Event listing endpoint: `GET /events?limit=`.
- Event-by-id endpoint: `GET /events/{event_id}`.
- Live stream endpoint (SSE): `GET /events/stream`.
- Background ingestion loop from `normalized.jsonl` into SQLite (`events` table).
- Broadcaster for real-time event fan-out to SSE clients.

### E. Containerized Runtime
**File:** `docker-compose.yml`
- Multi-container architecture: `sensor` $\rightarrow$ `normalizer` $\rightarrow$ `api`.
- Shared volume for queue files (`raw.jsonl`, `normalized.jsonl`).
- Persistent volume for SQLite DB data.
- Environment-driven host/sensor/interface configuration.

### F. Tests for Milestone 1
**Files:**
- `tests/test_normalizer.py`
- `tests/test_milestone1.py`

Coverage includes:
- Timestamp and protocol normalization.
- Event ID behavior and attribute preservation.
- Append/write correctness and incremental cursor processing.
- Malformed JSON recovery and incomplete-line buffering.
- Live API endpoint behavior with container availability checks.

## 3) How It Works (Execution Workflow)
1. **Sensor** sniffs network packets and writes one JSON event per line to `raw.jsonl`.
2. **Normalizer** tails `raw.jsonl`, converts raw events to canonical `TelemetryEvent`, and writes to `normalized.jsonl`.
3. **API ingestion loop** tails `normalized.jsonl`, validates each line, inserts into SQLite, and publishes to SSE.
4. **Clients** consume:
   - Latest events via `GET /events`.
   - Specific event via `GET /events/{event_id}`.
   - Live stream via `GET /events/stream`.

## 4) Issues Faced During Milestone 1 and Fixes Applied
1. **Unsafe queue write behavior in sensor**: Direct append to `raw.jsonl` with `flush + fsync` was implemented, replacing unsafe atomic temp-file replace operations that caused log fluctuations.
2. **Missing schema defaults in normalizer**: Added fallbacks to environment defaults (`HOST_ID`, `SENSOR_ID`) during normalization.
3. **API ingestion partial-line risk**: Added explicit incomplete-line detection and cursor rollback to `line_start`.
4. **Inefficient event lookup**: Replaced in-memory top-1000 scan with indexed SQL lookup.
5. **Brittle integration tests**: Replaced hard timeouts with graceful skips when local containers are offline.

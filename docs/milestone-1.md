# Milestone 1: Core Architecture & Data Pipeline Baseline

## Objectives
- Establish modular service layout (`sensor`, `normalizer`, `api`).
- Define unified canonical event schemas (`shared/event_schema.py`).
- Implement basic storage layer and REST/SSE API endpoints.
- Ensure Docker Compose orchestration for local development and integration testing.

## Service Boundaries & Inter-Service Flow
1. **Sensor**: Listens on exposed interfaces/ports, captures packet traffic, and writes raw interaction JSON lines into `/shared/events/raw.jsonl`.
2. **Normalizer**: Incremental cursor-based tailing on `raw.jsonl`, validates and enriches against `TelemetryEvent`, and outputs to `/shared/events/normalized.jsonl`.
3. **API Service**: FastAPI app handling query endpoints (`/health`, `/events`), SQLite persistence, and broadcasting updates via Server-Sent Events (`/events/stream`).

## Deliverables Checklist
- [x] Initial file structure & multi-container Docker Compose setup.
- [x] Canonical event schema definitions.
- [x] Defensive normalizer with incomplete line detection and malformed JSON recovery.
- [x] Automated test suite baseline (`tests/test_milestone1.py`, `tests/test_normalizer.py`).

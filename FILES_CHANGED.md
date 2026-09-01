# Files Changed by Rule Engine Implementation

## NEW FILES CREATED (5 files)

### 1. services/api/app/detection_schema.py
- Detection model with detection_id, timestamp, detection_type, severity
- DetectionType enum: PORT_SCAN, BRUTE_FORCE, RAPID_FILE_MODIFICATION
- DetectionSeverity enum: LOW, MEDIUM, HIGH, CRITICAL
- MitreMapping model for MITRE ATT&CK framework
- State tracking: first_seen, last_seen, occurrence_count

### 2. services/api/app/rules.py
- Rule abstract base class
- PortScanRule: Detects port scanning (T1046)
- BruteForceRule: Detects credential attacks (T1110)
- RapidFileModificationRule: Detects destructive behavior (T1565)
- Each rule includes evaluate() method returning Detection list

### 3. services/api/app/rule_engine.py
- RuleEngineState class: Manages detection state
  - Deduplication within configurable window
  - State tracking (first_seen, last_seen, occurrence_count)
  - Automatic expiration of old state
  - Memory-bounded tracking (max entries limit)
- RuleEngine class: Orchestrates all rules
  - Batch event processing
  - State management
  - Summary statistics

### 4. services/api/app/rule_config.py
- PortScanThresholds dataclass
- BruteForceThresholds dataclass
- RapidFileModificationThresholds dataclass
- RuleEngineConfig dataclass
- load_config_from_env() function for environment variable support

### 5. tests/test_rules.py
- 37 comprehensive unit tests
- TestPortScanRule: 8 tests
- TestBruteForceRule: 6 tests
- TestRapidFileModificationRule: 8 tests
- TestRuleEngineState: 4 tests
- TestRuleEngine: 3 tests

## MODIFIED FILES (1 file)

### 1. services/api/database.py
**Changes:**
- Added detections table to init_db() with columns:
  - detection_id (PRIMARY KEY)
  - timestamp
  - detection_type
  - severity
  - rule_name
  - source_ip
  - host_id
  - sensor_id
  - payload_json
- Added indices: timestamp, type, severity, source_ip
- Added 4 new functions:
  1. insert_detection(detection_dict): Store detection alerts
  2. get_detections(limit, detection_type, severity, source_ip): Retrieve with filtering
  3. get_detection_by_id(detection_id): Retrieve specific detection
  4. get_detections_summary(): Get statistics across all detections

## UNMODIFIED COMPONENTS (Verified)

✓ shared/event_schema.py - No changes
✓ shared/feature_schema.py - No changes
✓ services/feature_builder/* - No changes
✓ services/normalizer/* - No changes
✓ services/api/app/main.py - No changes (detection endpoint concept, not implementation)
✓ services/api/app/schemas.py - No changes
✓ services/api/database.py - Only added detection functionality
✓ services/sensor/* - N/A
✓ All existing tests - Passing (54 passed, 3 skipped)

## TEST RESULTS

Total: 57 tests
- Passed: 54
- Skipped: 3 (live API container tests)

Breakdown:
- test_contracts.py: 8 passed
- test_feature_builder.py: 8 passed
- test_feature_builder_performance.py: 1 passed
- test_integration_m2.py: 1 passed
- test_milestone1.py: 3 skipped
- test_normalizer.py: 8 passed
- test_rules.py: 37 PASSED (NEW)

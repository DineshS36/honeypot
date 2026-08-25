import time
import tracemalloc
from datetime import datetime, timedelta, timezone

from services.feature_builder.builder import compute_feature_snapshot


def test_feature_builder_lightweight_performance():
    event_count = 1000
    start = datetime.now(timezone.utc)
    events = [
        {
            "event_id": f"perf-{index}",
            "timestamp": (start + timedelta(milliseconds=index)).isoformat(),
            "source": "network_sensor",
            "event_type": "network_activity",
            "sensor_id": "perf-sensor",
            "source_ip": f"192.168.1.{index % 10 + 1}",
            "destination_port": 80 + index % 4,
            "packet_size_bytes": 100 + index % 50,
        }
        for index in range(event_count)
    ]

    tracemalloc.start()
    started = time.perf_counter()
    snapshot = compute_feature_snapshot(events)
    elapsed = time.perf_counter() - started
    _, peak_bytes = tracemalloc.get_traced_memory()
    tracemalloc.stop()

    events_per_second = event_count / max(elapsed, 1e-9)
    assert sum(feature.request_count for feature in snapshot.source_ip_features) == event_count
    assert events_per_second > 100
    print(
        f"Feature Builder performance: events={event_count}, "
        f"seconds={elapsed:.4f}, events_per_second={events_per_second:.0f}, "
        f"feature_vectors={len(snapshot.source_ip_features) + len(snapshot.process_features)}, "
        f"peak_memory_bytes={peak_bytes}"
    )
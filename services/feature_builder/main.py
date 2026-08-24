from __future__ import annotations

import logging
import os
import sys
import time

from services.api.database import (
    get_all_events,
    init_db,
    insert_feature_snapshot,
)
from services.feature_builder.builder import compute_feature_snapshot

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(message)s",
    handlers=[logging.StreamHandler(sys.stdout)],
)
logger = logging.getLogger("feature_builder")

POLL_INTERVAL = float(os.getenv("FEATURE_BUILD_INTERVAL", "5.0"))
WINDOW_SECONDS = int(os.getenv("FEATURE_WINDOW_SECONDS", "60"))


def run_feature_builder() -> None:
    logger.info(f"Starting Feature Builder loop (interval={POLL_INTERVAL}s, window={WINDOW_SECONDS}s)...")
    init_db()

    while True:
        try:
            events = get_all_events(limit=1000)
            if events:
                snapshot = compute_feature_snapshot(events, window_seconds=WINDOW_SECONDS)
                snapshot_dict = snapshot.model_dump(mode="json")
                insert_feature_snapshot(snapshot_dict)
                logger.info(
                    f"Generated FeatureSnapshot {snapshot.feature_id}: "
                    f"{len(snapshot.source_ip_features)} IP features, "
                    f"{len(snapshot.process_features)} Process features"
                )
            else:
                logger.debug("No events found in database to compute features.")
        except Exception as exc:
            logger.error(f"Error in feature builder loop: {exc}")

        time.sleep(POLL_INTERVAL)


if __name__ == "__main__":
    run_feature_builder()

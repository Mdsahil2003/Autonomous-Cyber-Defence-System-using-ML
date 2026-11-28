from __future__ import annotations

from collections import Counter
from datetime import datetime, timedelta, timezone
from typing import Dict, List

from .store import DataStore


def _bucket_times(events, buckets: int, minutes: int) -> List[int]:
    now = datetime.now(timezone.utc)
    bucket_span = timedelta(minutes=minutes)
    buckets_counts = [0 for _ in range(buckets)]
    for event in events:
        timestamp = datetime.fromisoformat(event.timestamp)
        delta = now - timestamp
        bucket_index = int(delta.total_seconds() // bucket_span.total_seconds())
        if 0 <= bucket_index < buckets:
            buckets_counts[bucket_index] += 1
    return list(reversed(buckets_counts))


def build_analytics(store: DataStore) -> Dict:
    events = store.list_events(500)
    incidents = store.list_incidents(200)

    attack_distribution = Counter(event.attack_type for event in events)
    severity_distribution = Counter(event.severity for event in events)
    protocol_distribution = Counter(event.protocol or "Unknown" for event in events)

    threat_trend = _bucket_times(events, buckets=8, minutes=5)
    incident_trend = _bucket_times(incidents, buckets=8, minutes=10)

    return {
        "threat_trend": threat_trend,
        "attack_distribution": dict(attack_distribution),
        "severity_distribution": dict(severity_distribution),
        "protocol_distribution": dict(protocol_distribution),
        "incident_trend": incident_trend,
    }

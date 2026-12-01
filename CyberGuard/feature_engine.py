"""Convert persisted event rows into recent, explainable behavior features."""

from datetime import datetime, timedelta, timezone

FEATURE_NAMES = (
    "events_5m", "modified_5m", "deleted_5m", "renamed_5m",
    "created_5m", "alerts_5m", "high_risk_5m", "events_per_minute",
)


def _parse_timestamp(value):
    try:
        parsed = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=timezone.utc)
        return parsed.astimezone(timezone.utc)
    except (TypeError, ValueError):
        return None


def extract_features(events, now=None):
    """Summarize only the last five minutes; stale history cannot look live."""
    now = now or datetime.now(timezone.utc)
    if now.tzinfo is None:
        now = now.replace(tzinfo=timezone.utc)
    cutoff = now.astimezone(timezone.utc) - timedelta(minutes=5)
    recent = []
    for event in events:
        stamp = _parse_timestamp(event[1])
        if stamp and cutoff <= stamp <= now.astimezone(timezone.utc):
            recent.append(event)

    counts = {"MODIFIED": 0, "DELETED": 0, "RENAMED": 0, "CREATED": 0, "SECURITY_ALERT": 0}
    high_risk = 0
    for event in recent:
        kind = str(event[2]).upper()
        if kind in counts:
            counts[kind] += 1
        if str(event[4]).upper() in {"HIGH", "CRITICAL"}:
            high_risk += 1

    total = len(recent)
    return [total, counts["MODIFIED"], counts["DELETED"], counts["RENAMED"],
            counts["CREATED"], counts["SECURITY_ALERT"], high_risk, round(total / 5, 2)]


def extract_training_windows(events, window_minutes=5, minimum_windows=8):
    """Build clean baseline samples from stored ordinary events when enough exist."""
    rows = []
    for event in events:
        stamp = _parse_timestamp(event[1])
        source = str(event[6]).upper() if len(event) > 6 else "HISTORICAL"
        if (not stamp or source == "SIMULATION" or str(event[2]).upper() == "SECURITY_ALERT"
                or str(event[4]).upper() in {"HIGH", "CRITICAL"}):
            continue
        rows.append((stamp, event))
    if not rows:
        return []
    rows.sort(key=lambda item: item[0])
    windows = {}
    for stamp, event in rows:
        bucket = int(stamp.timestamp() // (window_minutes * 60))
        windows.setdefault(bucket, []).append(event)
    vectors = []
    for bucket in sorted(windows):
        start = datetime.fromtimestamp(bucket * window_minutes * 60, tz=timezone.utc)
        vectors.append(extract_features(windows[bucket], now=start + timedelta(minutes=window_minutes)))
    return vectors if len(vectors) >= minimum_windows else []


if __name__ == "__main__":
    from database import get_recent_events
    recent = get_recent_events(1000)
    print(f"Recent five-minute feature vector ({len(recent)} history rows read): {extract_features(recent)}")

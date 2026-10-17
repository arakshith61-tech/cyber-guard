from datetime import datetime

from database import get_recent_events


def extract_features(events):
    """
    Convert CyberGuard events into numerical
    behavioral features for the AI engine.
    """

    total_events = len(events)

    modified = 0
    deleted = 0
    renamed = 0
    created = 0
    security_alerts = 0
    high_risk = 0

    timestamps = []

    for event in events:

        timestamp = event[1]
        event_type = event[2]
        risk_level = event[4]

        try:
            timestamps.append(
                datetime.strptime(
                    timestamp,
                    "%Y-%m-%d %H:%M:%S"
                )
            )
        except ValueError:
            pass

        if event_type == "MODIFIED":
            modified += 1

        elif event_type == "DELETED":
            deleted += 1

        elif event_type == "RENAMED":
            renamed += 1

        elif event_type == "CREATED":
            created += 1

        elif event_type == "SECURITY_ALERT":
            security_alerts += 1

        if risk_level in ("HIGH", "CRITICAL"):
            high_risk += 1

    # Calculate how many events happened per minute.
    activity_rate = 0

    if len(timestamps) >= 2:

        earliest = min(timestamps)
        latest = max(timestamps)

        duration = (
            latest - earliest
        ).total_seconds()

        if duration > 0:
            activity_rate = total_events / (duration / 60)

    return [
        total_events,
        modified,
        deleted,
        renamed,
        created,
        security_alerts,
        high_risk,
        round(activity_rate, 2)
    ]


if __name__ == "__main__":

    events = get_recent_events(100)

    features = extract_features(events)

    print()
    print("🧠 CyberGuard Feature Engine")
    print("----------------------------")
    print(f"Events analyzed : {len(events)}")
    print(f"AI features     : {features}")
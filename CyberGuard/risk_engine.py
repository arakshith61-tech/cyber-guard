"""Recency-weighted risk scoring from real recorded events and AI indicators."""

from datetime import datetime, timedelta, timezone
import hashlib

from database import get_recent_event_records, save_risk_assessment

RISK_VALUES = {"INFO": 0, "LOW": 5, "MEDIUM": 25, "HIGH": 55, "CRITICAL": 85}


def _timestamp(value):
    try:
        result = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
        return result.replace(tzinfo=timezone.utc) if result.tzinfo is None else result.astimezone(timezone.utc)
    except (TypeError, ValueError):
        return None


def get_risk_status(score):
    if score == 0:
        return "NORMAL"
    if score < 20:
        return "LOW"
    if score < 45:
        return "ELEVATED"
    if score < 75:
        return "HIGH"
    return "CRITICAL"


def assess_risk(events, ai_result=None, now=None, persist=True):
    """Score active signals; old history remains visible but cannot imply current danger."""
    now = now or datetime.now(timezone.utc)
    if now.tzinfo is None:
        now = now.replace(tzinfo=timezone.utc)
    now = now.astimezone(timezone.utc)
    window = now - timedelta(hours=1)
    recent = [(e, _timestamp(e[1])) for e in events]
    recent = [(e, t) for e, t in recent if t and window <= t <= now]
    reasons = []
    score = 0

    # The strongest individual recorded severity forms the event-risk floor.
    strongest = max((RISK_VALUES.get(str(e[4]).upper(), 0) for e, _ in recent), default=0)
    if strongest:
        score = strongest
        top = next((e for e, _ in recent if RISK_VALUES.get(str(e[4]).upper(), 0) == strongest), None)
        reasons.append(f"Recent {str(top[2]).replace('_', ' ').lower()} event recorded as {str(top[4]).upper()}")

    file_ops = [(e, t) for e, t in recent if e[2] in {"CREATED", "MODIFIED", "DELETED", "RENAMED"}]
    last_minute_ops = [e for e, t in file_ops if t >= now - timedelta(seconds=60)]
    if len(last_minute_ops) >= 25:
        score = max(score, 65)
        reasons.append(f"{len(last_minute_ops)} file operations in the last minute")
    elif len(last_minute_ops) >= 10:
        score = max(score, 35)
        reasons.append(f"{len(last_minute_ops)} file operations in the last minute")

    if ai_result and ai_result.get("prediction") == -1:
        score = min(100, score + 10)
        reasons.append("AI model marked recent aggregate activity as unusual; this is an indicator, not proof of malware")

    score = max(0, min(100, int(score)))
    result = {"score": score, "status": get_risk_status(score), "reasons": reasons,
              "recent_event_count": len(recent), "window_minutes": 60}
    if persist:
        signature = hashlib.sha256(("|".join(str(e[0]) for e, _ in recent) +
                                    f"|{score}|{bool(ai_result and ai_result.get('prediction') == -1)}").encode()).hexdigest()
        save_risk_assessment(result, signature)
    return result


def calculate_risk(events):
    """Compatibility helper returning the score from the current event set."""
    return assess_risk(events, persist=False)["score"]


def analyze_system(ai_result=None, include_simulation=False):
    records = get_recent_event_records(1000)
    # Demo activity is scored inside its own report and must not masquerade as live risk.
    events = [row[:6] for row in records
              if include_simulation or str(row[6]).upper() != "SIMULATION"]
    result = assess_risk(events, ai_result=ai_result)
    result["event_count"] = result["recent_event_count"]
    return result


if __name__ == "__main__":
    print(analyze_system())

from database import get_recent_events


RISK_VALUES = {
    "LOW": 10,
    "MEDIUM": 30,
    "HIGH": 60,
    "CRITICAL": 100
}


def calculate_risk(events):
    """
    Calculate an overall CyberGuard risk score
    from recent security events.
    """

    if not events:
        return 0

    score = 0

    for event in events:
        risk_level = event[4]

        if risk_level in RISK_VALUES:
            score += RISK_VALUES[risk_level]

    # Keep score between 0 and 100
    return min(score, 100)


def get_risk_status(score):

    if score == 0:
        return "NORMAL"

    if score < 30:
        return "LOW"

    if score < 60:
        return "ELEVATED"

    if score < 80:
        return "HIGH"

    return "CRITICAL"


def analyze_system():

    events = get_recent_events(50)

    score = calculate_risk(events)
    status = get_risk_status(score)

    return {
        "score": score,
        "status": status,
        "event_count": len(events)
    }


if __name__ == "__main__":

    result = analyze_system()

    print()
    print("🤖 CyberGuard Risk Engine")
    print("-------------------------")
    print(f"Risk Score : {result['score']}/100")
    print(f"Status     : {result['status']}")
    print(f"Events     : {result['event_count']}")
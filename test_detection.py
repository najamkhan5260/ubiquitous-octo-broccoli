from datetime import datetime, timezone, timedelta

DETECTION_WINDOW_MINUTES = 5


def test_detection(attempts):
    now = datetime.now(timezone.utc)

    events = [
        {
            "time": (now - timedelta(seconds=i * 10)).isoformat(),
            "source_ip": "192.0.2.100",
            "account": "test_user"
        }
        for i in range(attempts)
    ]

    count = len(events)

    if count < 3:
        severity = "No Alert"
    elif count >= 10:
        severity = "Critical"
    elif count >= 5:
        severity = "High"
    else:
        severity = "Medium"

    return {
        "attempts": count,
        "severity": severity
    }


print("\n===== CYBERSHIELD AI DETECTION TEST =====")

for attempts in [2, 3, 5, 10]:
    result = test_detection(attempts)

    print(
        f"Attempts: {result['attempts']:2} | "
        f"Severity: {result['severity']}"
    )
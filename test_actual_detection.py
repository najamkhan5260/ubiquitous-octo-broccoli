
import app

# Disable database writes during testing.
app.store_alert = lambda alert: None

from datetime import datetime, timezone, timedelta


def create_events(count):
    now = datetime.now(timezone.utc)

    return [
        {
            "time": (now - timedelta(seconds=i * 10)).isoformat(),
            "source_ip": "192.0.2.100",
            "account": "test_user"
        }
        for i in range(count)
    ]


print("\n===== ACTUAL CYBERSHIELD AI DETECTION TEST =====")

for attempts in [2, 3, 5, 10]:
    app.alert_cooldowns.clear()

    result = app.detect_threats(create_events(attempts))

    if result:
        print(
            f"Attempts: {attempts:2} | "
            f"Severity: {result[0]['severity']} | "
            f"Alert generated: YES"
        )
    else:
        print(
            f"Attempts: {attempts:2} | "
            f"Severity: No Alert | "
            f"Alert generated: NO"
        )


print("\n===== COOLDOWN TEST =====")

app.alert_cooldowns.clear()

events = create_events(5)

first_result = app.detect_threats(events)
second_result = app.detect_threats(events)

print(
    "First detection:",
    "Alert generated" if first_result else "No alert"
)

print(
    "Second detection:",
    "Alert generated" if second_result else "No alert"
)

if first_result and not second_result:
    print("COOLDOWN TEST: PASS")
else:
    print("COOLDOWN TEST: FAIL")

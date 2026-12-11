
import app

# Prevent test alerts from being saved to the database.
app.store_alert = lambda alert: None

from datetime import datetime, timezone, timedelta


def create_events(accounts):
    now = datetime.now(timezone.utc)

    return [
        {
            "time": (now - timedelta(seconds=i * 5)).isoformat(),
            "source_ip": "192.0.2.100",
            "account": account
        }
        for i, account in enumerate(accounts)
    ]


def run_test(label, accounts, expected):
    app.alert_cooldowns.clear()

    result = app.detect_threats(create_events(accounts))

    multi_alerts = [
        alert for alert in result
        if alert["type"] == "Multiple Account Login Attempts"
    ]

    actual = multi_alerts[0]["severity"] if multi_alerts else "No Alert"

    status = "PASS" if actual == expected else "FAIL"

    print(
        f"{label:<30} "
        f"Expected: {expected:<10} "
        f"Actual: {actual:<10} "
        f"{status}"
    )


print("\n===== MULTIPLE ACCOUNT DETECTION TEST =====")

run_test(
    "2 unique accounts",
    ["user1", "user2"],
    "No Alert"
)

run_test(
    "3 unique accounts",
    ["user1", "user2", "user3"],
    "Medium"
)

run_test(
    "5 unique accounts",
    ["user1", "user2", "user3", "user4", "user5"],
    "High"
)

run_test(
    "10 unique accounts",
    [f"user{i}" for i in range(1, 11)],
    "Critical"
)

run_test(
    "Duplicate account names",
    ["user1", "user1", "USER1", "user2"],
    "No Alert"
)

run_test(
    "Invalid account names",
    ["-", "Unknown", "N/A"],
    "No Alert"
)


print("\n===== MULTI-ACCOUNT COOLDOWN TEST =====")

app.alert_cooldowns.clear()

events = create_events(["user1", "user2", "user3"])

first_result = app.detect_threats(events)
second_result = app.detect_threats(events)

first_alert = any(
    alert["type"] == "Multiple Account Login Attempts"
    for alert in first_result
)

second_alert = any(
    alert["type"] == "Multiple Account Login Attempts"
    for alert in second_result
)

print("First detection:", "Alert generated" if first_alert else "No alert")
print("Second detection:", "Alert generated" if second_alert else "No alert")

if first_alert and not second_alert:
    print("COOLDOWN TEST: PASS")
else:
    print("COOLDOWN TEST: FAIL")

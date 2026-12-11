
import app

# Prevent test alerts from being saved to SQLite.
app.store_alert = lambda alert: None

from datetime import datetime, timezone, timedelta


def create_events(ips, account="admin"):
    now = datetime.now(timezone.utc)

    return [
        {
            "time": (now - timedelta(seconds=i * 5)).isoformat(),
            "source_ip": ip,
            "account": account
        }
        for i, ip in enumerate(ips)
    ]


def run_test(label, ips, expected, account="admin"):
    app.alert_cooldowns.clear()

    events = create_events(ips, account)
    result = app.detect_threats(events)

    multi_ip_alerts = [
        alert for alert in result
        if alert["type"] == "Multiple IPs Targeting One Account"
    ]

    actual = (
        multi_ip_alerts[0]["severity"]
        if multi_ip_alerts
        else "No Alert"
    )

    status = "PASS" if actual == expected else "FAIL"

    print(
        f"{label:<30} "
        f"Expected: {expected:<10} "
        f"Actual: {actual:<10} "
        f"{status}"
    )


print("\n===== MULTIPLE IP DETECTION TEST =====")

run_test(
    "2 unique IPs",
    ["192.168.1.10", "192.168.1.20"],
    "No Alert"
)

run_test(
    "3 unique IPs",
    ["192.168.1.10", "192.168.1.20", "192.168.1.30"],
    "Medium"
)

run_test(
    "5 unique IPs",
    [f"192.168.1.{i}" for i in range(10, 15)],
    "High"
)

run_test(
    "10 unique IPs",
    [f"192.168.1.{i}" for i in range(10, 20)],
    "Critical"
)

run_test(
    "Duplicate IP addresses",
    [
        "192.168.1.10",
        "192.168.1.10",
        "192.168.1.20",
        "192.168.1.30"
    ],
    "Medium"
)

run_test(
    "Invalid account",
    ["192.168.1.10", "192.168.1.20", "192.168.1.30"],
    "No Alert",
    account="Unknown"
)


print("\n===== MULTI-IP COOLDOWN TEST =====")

app.alert_cooldowns.clear()

events = create_events([
    "192.168.1.10",
    "192.168.1.20",
    "192.168.1.30"
])

first_result = app.detect_threats(events)
second_result = app.detect_threats(events)

first_alert = any(
    alert["type"] == "Multiple IPs Targeting One Account"
    for alert in first_result
)

second_alert = any(
    alert["type"] == "Multiple IPs Targeting One Account"
    for alert in second_result
)

print("First detection:", "Alert generated" if first_alert else "No alert")
print("Second detection:", "Alert generated" if second_alert else "No alert")

if first_alert and not second_alert:
    print("COOLDOWN TEST: PASS")
else:
    print("COOLDOWN TEST: FAIL")

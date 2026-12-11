from datetime import datetime, timezone

import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import app

now = datetime.now(timezone.utc)

events = [
    {
        "account": "CyberShieldTest",
        "source_ip": "127.0.0.1",
        "event_id": 4625,
        "time": now.isoformat()
    }
    for _ in range(3)
]

original_store_alert = app.store_alert
original_cooldowns = app.alert_cooldowns.copy()

saved_alerts = []

try:
    app.store_alert = lambda alert: saved_alerts.append(alert)
    app.alert_cooldowns.clear()

    results = app.detect_threats(events)

    print("Generated alerts:", len(results))
    print("Captured store calls:", len(saved_alerts))

    for alert in results:
        print(
            alert["type"],
            "|", alert["severity"],
            "| Attempts:", alert["attempts"]
        )

    assert len(results) == 1
    assert results[0]["type"] == "Repeated Failed Logins"
    assert results[0]["severity"] == "Medium"
    assert results[0]["attempts"] == 3

    second_results = app.detect_threats(events)
    print("Duplicate alerts on second run:", len(second_results))
    assert len(second_results) == 0
    print("COOLDOWN TEST: PASSED")
    print("\nDETECTION TEST: PASSED")

finally:
    app.store_alert = original_store_alert
    app.alert_cooldowns.clear()
    app.alert_cooldowns.update(original_cooldowns)


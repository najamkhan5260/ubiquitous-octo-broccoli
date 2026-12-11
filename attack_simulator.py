from datetime import datetime, timezone, timedelta
import json


def generate_failed_logins(count, source_ip, account):

    now = datetime.now(timezone.utc)
    events = []

    for i in range(count):
        event = {
            "type": "Failed Login",
            "event_id": 4625,
            "source_ip": source_ip,
            "account": account,
            "time": (
                now - timedelta(seconds=i * 10)
            ).isoformat()
        }

        events.append(event)

    return events


if __name__ == "__main__":

    events = generate_failed_logins(
        count=10,
        source_ip="192.0.2.10",
        account="test_user"
    )

    with open("simulated_events.json", "w", encoding="utf-8") as file:
        json.dump(events, file, indent=4)

    print("CyberShield AI - Attack Simulator")
    print("---------------------------------")
    print("Simulation completed!")
    print("Generated events:", len(events))
    print("Source IP: 192.0.2.10")
    print("Account: test_user")
    print("Real Windows accounts were not affected.")
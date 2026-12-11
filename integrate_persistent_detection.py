from pathlib import Path

path = Path("app.py")
code = path.read_text(encoding="utf-8")

replacements = [
(
'''from database import (
    save_alert,
    get_alert_history,
    get_alert_analytics
)''',
'''from database import (
    save_alert,
    get_alert_history,
    get_alert_analytics,
    save_windows_events,
    get_recent_windows_events,
    is_alert_cooldown_active,
    save_alert_cooldown
)'''
),
(
'''alert_cooldowns = {}

''',
''' '''
),
(
'''def is_cooldown_active(cooldown_key, now):
    """Check whether an alert is still in cooldown."""

    previous_alert = alert_cooldowns.get(cooldown_key)

    if previous_alert is None:
        return False

    elapsed = now - previous_alert

    return elapsed < timedelta(
        minutes=ALERT_COOLDOWN_MINUTES
    )
''',
'''def is_cooldown_active(cooldown_key, now):
    """Check persistent alert cooldown in SQLite."""

    return is_alert_cooldown_active(
        cooldown_key,
        ALERT_COOLDOWN_MINUTES
    )
'''
),
(
'''alert_cooldowns[cooldown_key] = now''',
'''save_alert_cooldown(cooldown_key, now.isoformat())'''
),
(
'''    new_alerts = detect_threats(data["events"])''',
'''    save_windows_events(data["events"])

    recent_events = get_recent_windows_events(
        DETECTION_WINDOW_MINUTES
    )

    new_alerts = detect_threats(recent_events)'''
)
]

for old, new in replacements:
    count = code.count(old)
    expected = 3 if old == 'alert_cooldowns[cooldown_key] = now' else 1

    if count != expected:
        print("UPDATE CANCELLED.")
        print("Expected matches:", expected)
        print("Actual matches:", count)
        print("Problematic section:", old[:100])
        raise SystemExit(1)

for old, new in replacements:
    code = code.replace(old, new)

path.write_text(code, encoding="utf-8")
print("SUCCESS: app.py integration completed.")

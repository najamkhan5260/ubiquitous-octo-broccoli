from database import is_alert_cooldown_active

key = "CYBERSHIELD_RESTART_TEST"

result = is_alert_cooldown_active(key, 5)

print("Fresh process cooldown check:", result)

if result:
    print("PASS: Cooldown survived process restart.")
else:
    print("FAIL: Cooldown was not restored.")

import app
from datetime import datetime, timezone

key = "CYBERSHIELD_RESTART_TEST"

result = app.is_cooldown_active(
    key,
    datetime.now(timezone.utc)
)

print("Flask application cooldown check:", result)

if result:
    print("PASS: Flask detects persisted cooldown.")
else:
    print("FAIL: Flask cooldown verification failed.")

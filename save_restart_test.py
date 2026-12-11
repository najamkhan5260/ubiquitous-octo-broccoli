from datetime import datetime, timezone
from database import save_alert_cooldown

key = "CYBERSHIELD_RESTART_TEST"
timestamp = datetime.now(timezone.utc).isoformat()

save_alert_cooldown(key, timestamp)

print("Test cooldown saved successfully.")
print("Test key:", key)

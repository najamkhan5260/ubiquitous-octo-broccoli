import sqlite3
from datetime import datetime, timezone
from database import save_alert_cooldown, is_alert_cooldown_active

test_key = "CYBERSHIELD_PERSISTENCE_TEST"
now = datetime.now(timezone.utc).isoformat()

save_alert_cooldown(test_key, now)

print("Cooldown saved:", True)
print("Cooldown active:", is_alert_cooldown_active(test_key, 5))

connection = sqlite3.connect("cybershield.db")
saved = connection.execute(
    "SELECT cooldown_key FROM alert_cooldowns WHERE cooldown_key = ?",
    (test_key,)
).fetchone()

print("Cooldown exists in SQLite:", saved is not None)

connection.execute(
    "DELETE FROM alert_cooldowns WHERE cooldown_key = ?",
    (test_key,)
)
connection.commit()
connection.close()

print("Test record cleaned up.")

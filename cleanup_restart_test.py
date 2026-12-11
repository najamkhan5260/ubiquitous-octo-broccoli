import sqlite3

connection = sqlite3.connect("cybershield.db")

cursor = connection.execute(
    "DELETE FROM alert_cooldowns WHERE cooldown_key = ?",
    ("CYBERSHIELD_RESTART_TEST",)
)

connection.commit()

print("Temporary test records removed:", cursor.rowcount)

connection.close()

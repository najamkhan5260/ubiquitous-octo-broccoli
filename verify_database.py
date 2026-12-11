import sqlite3

connection = sqlite3.connect("cybershield.db")

tables = connection.execute(
    "SELECT name FROM sqlite_master "
    "WHERE type='table' ORDER BY name"
).fetchall()

print("Database tables:")
for table in tables:
    print("-", table[0])

connection.close()

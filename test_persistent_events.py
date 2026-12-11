import app
import sqlite3

client = app.app.test_client()

print("First Windows Events Request:")
response1 = client.get("/api/windows-events")
print("HTTP:", response1.status_code)
print("Response:", response1.get_json())

connection = sqlite3.connect("cybershield.db")
count1 = connection.execute(
    "SELECT COUNT(*) FROM windows_events"
).fetchone()[0]

print("\nEvents stored after first request:", count1)

print("\nSecond Windows Events Request:")
response2 = client.get("/api/windows-events")
print("HTTP:", response2.status_code)

count2 = connection.execute(
    "SELECT COUNT(*) FROM windows_events"
).fetchone()[0]

print("Events stored after second request:", count2)
print("Duplicate rows added:", count2 - count1)

connection.close()

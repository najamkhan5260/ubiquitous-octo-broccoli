import app

client = app.app.test_client()

routes = [
    "/api/status",
    "/api/admin-check",
    "/api/windows-events",
    "/api/alerts",
    "/api/analytics",
    "/api/ml-prediction",
]

for route in routes:
    response = client.get(route)
    print("\nRoute:", route)
    print("HTTP:", response.status_code)

    try:
        data = response.get_json()
        print("Status:", data.get("status", "No status field"))
        if response.status_code != 200:
            print("Response:", data)
    except Exception:
        print("Non-JSON response")

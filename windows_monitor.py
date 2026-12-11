import subprocess
import xml.etree.ElementTree as ET


def get_failed_logins(limit=20):
    """Read failed login events from Windows Security Log."""

    command = [
        "wevtutil",
        "qe",
        "Security",
        "/q:*[System[(EventID=4625)]]",
        f"/c:{limit}",
        "/rd:true",
        "/f:xml"
    ]

    try:
        result = subprocess.run(
            command,
            capture_output=True,
            text=True,
            timeout=15
        )

        if result.returncode != 0:
            return {
                "status": "error",
                "message": result.stderr.strip()
            }

        if not result.stdout.strip():
            return {
                "status": "success",
                "total": 0,
                "events": []
            }

        xml_data = "<Events>" + result.stdout + "</Events>"
        root = ET.fromstring(xml_data)

        events = []

        for event in root.findall(".//{*}Event"):
            event_data = {}

            for item in event.findall("./{*}EventData/{*}Data"):
                name = item.attrib.get("Name", "")
                event_data[name] = item.text or ""

            system = event.find("./{*}System")

            event_time = "Unknown"
            record_id = None

            if system is not None:
                time_node = system.find("./{*}TimeCreated")

                if time_node is not None:
                    event_time = time_node.attrib.get(
                        "SystemTime", "Unknown"
                    )

                record_node = system.find("./{*}EventRecordID")

                if record_node is not None and record_node.text:
                    record_id = record_node.text.strip()

            events.append({
                "type": "Failed Login",
                "event_id": 4625,
                "record_id": record_id,
                "source_ip": event_data.get(
                    "IpAddress", "Unknown"
                ),
                "account": event_data.get(
                    "TargetUserName", "Unknown"
                ),
                "time": event_time
            })

        return {
            "status": "success",
            "total": len(events),
            "events": events
        }

    except subprocess.TimeoutExpired:
        return {
            "status": "error",
            "message": "Windows log query timed out."
        }

    except ET.ParseError as error:
        return {
            "status": "error",
            "message": f"XML parsing failed: {error}"
        }

    except Exception as error:
        return {
            "status": "error",
            "message": str(error)
        }


if __name__ == "__main__":
    data = get_failed_logins()

    print("\n===== CYBERSHIELD AI WINDOWS MONITOR =====")
    print("Status:", data["status"])

    if data["status"] == "success":
        print("Failed login events:", data["total"])

        for event in data["events"]:
            print("\n-----------------------------")
            print("Event:", event["type"])
            print("Event ID:", event["event_id"])
            print("Record ID:", event["record_id"])
            print("Source IP:", event["source_ip"])
            print("Account:", event["account"])
            print("Time:", event["time"])

    else:
        print("Error:", data["message"])

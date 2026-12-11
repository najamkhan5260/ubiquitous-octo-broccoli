
from flask import Flask, render_template, jsonify
from datetime import datetime, timezone, timedelta
import subprocess
import sys
import json
import ipaddress

from windows_monitor import get_failed_logins
from ml.predict import predict_login_activity
from database import (
    save_alert,
    get_alert_history,
    get_alert_analytics,
    save_windows_events,
    get_recent_windows_events,
    is_alert_cooldown_active,
    save_alert_cooldown
)

app = Flask(__name__)

# Load previously saved alerts from SQLite
alerts = get_alert_history(100)

DETECTION_WINDOW_MINUTES = 5
ALERT_COOLDOWN_MINUTES = 5

# Detection thresholds
MULTI_ACCOUNT_THRESHOLD = 3
MULTI_IP_THRESHOLD = 3


def calculate_risk_score(alert):
    """Calculate a transparent rule-based risk score from 0 to 100."""

    severity = str(alert.get("severity", "Low")).lower()

    base_scores = {
        "low": 10,
        "medium": 30,
        "high": 55,
        "critical": 75
    }

    score = base_scores.get(severity, 10)

    try:
        attempts = max(0, int(alert.get("attempts") or 0))
    except (TypeError, ValueError):
        attempts = 0

    score += min(attempts * 2, 15)

    alert_type = str(alert.get("type", "")).lower()

    if "multiple account" in alert_type or "multiple ip" in alert_type:
        score += 5

    score = min(100, max(0, score))

    if score >= 75:
        risk_level = "Critical"
    elif score >= 50:
        risk_level = "High"
    elif score >= 25:
        risk_level = "Medium"
    else:
        risk_level = "Low"

    return score, risk_level


def store_alert(alert):
    """Calculate risk, then save the alert in memory and SQLite."""

    risk_score, risk_level = calculate_risk_score(alert)

    alert["risk_score"] = risk_score
    alert["risk_level"] = risk_level

    save_alert(alert)
    alerts.insert(0, alert)

    # Keep only the latest 100 alerts in memory
    del alerts[100:]


def parse_event_time(value):
    try:
        parsed = datetime.fromisoformat(
            value.replace("Z", "+00:00")
        )

        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=timezone.utc)

        return parsed.astimezone(timezone.utc)

    except (ValueError, AttributeError):
        return None


def get_severity(count):
    """Determine alert severity based on activity count."""

    if count >= 10:
        return "Critical"
    elif count >= 5:
        return "High"
    elif count >= 3:
        return "Medium"

    return None


def is_cooldown_active(cooldown_key, now):
    """Check persistent alert cooldown in SQLite."""

    return is_alert_cooldown_active(
        cooldown_key,
        ALERT_COOLDOWN_MINUTES
    )


def detect_threats(events):

    now = datetime.now(timezone.utc)

    cutoff = now - timedelta(
        minutes=DETECTION_WINDOW_MINUTES
    )

    grouped = {}
    ip_accounts = {}
    account_ips = {}

    ignored_accounts = {
        "",
        "-",
        "unknown",
        "none",
        "n/a"
    }

    ignored_ips = {
        "",
        "-",
        "unknown",
        "none",
        "n/a"
    }

    # Filter events to the detection time window.
    for event in events:

        event_time = parse_event_time(
            event.get("time")
        )

        if event_time is None:
            continue

        if event_time < cutoff or event_time > now:
            continue

        source_ip = str(
            event.get("source_ip", "Unknown")
        ).strip()

        account = str(
            event.get("account", "Unknown")
        ).strip()

        normalized_ip = source_ip.lower()
        normalized_account = account.lower()

        # Ignore incomplete identity data before detection.
        if (
            normalized_ip in ignored_ips
            or normalized_account in ignored_accounts
        ):
            continue

        # Existing repeated-login grouping.
        key = (source_ip, account)

        grouped.setdefault(
            key, []
        ).append(event)

        # Detection 2 data:
        # One IP targeting multiple accounts.
        ip_accounts.setdefault(
            source_ip, set()
        ).add(normalized_account)

        # Detection 3 data:
        # Multiple IPs targeting one account.
        account_ips.setdefault(
            normalized_account, set()
        ).add(source_ip)

    generated = []

    # Detection 1:
    # Repeated failed logins on one account.
    for (source_ip, account), matching_events in grouped.items():

        count = len(matching_events)

        severity = get_severity(count)

        if severity is None:
            continue

        cooldown_key = f"{source_ip}|{account}"

        if is_cooldown_active(cooldown_key, now):
            continue

        timestamp = now.isoformat()

        alert = {
            "type": "Repeated Failed Logins",
            "severity": severity,
            "message": (
                f"{count} failed login attempts detected "
                f"within {DETECTION_WINDOW_MINUTES} minutes."
            ),
            "time": timestamp,
            "created_at": timestamp,
            "source": source_ip,
            "account": account,
            "attempts": count
        }

        store_alert(alert)

        save_alert_cooldown(cooldown_key, now.isoformat())

        generated.append(alert)

    # Detection 2:
    # One IP targeting multiple accounts.
    for source_ip, accounts in ip_accounts.items():

        account_count = len(accounts)

        if account_count < MULTI_ACCOUNT_THRESHOLD:
            continue

        severity = get_severity(account_count)

        cooldown_key = f"MULTI_ACCOUNT|{source_ip}"

        if is_cooldown_active(cooldown_key, now):
            continue

        timestamp = now.isoformat()

        alert = {
            "type": "Multiple Account Login Attempts",
            "severity": severity,
            "message": (
                f"Source IP {source_ip} attempted logins "
                f"against {account_count} different accounts "
                f"within {DETECTION_WINDOW_MINUTES} minutes."
            ),
            "time": timestamp,
            "created_at": timestamp,
            "source": source_ip,
            "account": f"{account_count} targeted accounts",
            "attempts": account_count
        }

        store_alert(alert)

        save_alert_cooldown(cooldown_key, now.isoformat())

        generated.append(alert)

    # Detection 3:
    # Multiple IPs targeting one account.
    for account, source_ips in account_ips.items():

        ip_count = len(source_ips)

        if ip_count < MULTI_IP_THRESHOLD:
            continue

        severity = get_severity(ip_count)

        cooldown_key = f"MULTI_IP|{account}"

        if is_cooldown_active(cooldown_key, now):
            continue

        timestamp = now.isoformat()

        alert = {
            "type": "Multiple IPs Targeting One Account",
            "severity": severity,
            "message": (
                f"Account '{account}' was targeted by "
                f"{ip_count} different IP addresses "
                f"within {DETECTION_WINDOW_MINUTES} minutes."
            ),
            "time": timestamp,
            "created_at": timestamp,
            "source": f"{ip_count} different IPs",
            "account": account,
            "attempts": ip_count
        }

        store_alert(alert)

        save_alert_cooldown(cooldown_key, now.isoformat())

        generated.append(alert)

    return generated


@app.route("/")
def dashboard():

    return render_template(
        "index.html",
        alerts=alerts
    )


@app.route("/api/status")
def status():

    return jsonify({
        "system": "CyberShield AI",
        "status": "Online",
        "alerts": len(alerts),
        "time": datetime.now().strftime(
            "%Y-%m-%d %H:%M:%S"
        )
    })


@app.route("/api/test-alert", methods=["POST"])
def test_alert():

    timestamp = datetime.now(timezone.utc).isoformat()

    alert = {
        "type": "Demo Security Alert",
        "severity": "Medium",
        "message": "This is a simulated security event.",
        "time": timestamp,
        "created_at": timestamp,
        "source": "Demo",
        "account": "Demo",
        "attempts": 0
    }

    store_alert(alert)

    return jsonify(alert)


@app.route("/api/windows-events")
def windows_events():

    data = get_failed_logins(limit=20)

    if data["status"] != "success":
        return jsonify({
            "status": "error",
            "message": data["message"]
        }), 500

    save_windows_events(data["events"])

    recent_events = get_recent_windows_events(
        DETECTION_WINDOW_MINUTES
    )

    new_alerts = detect_threats(recent_events)

    return jsonify({
        "status": "success",
        "total": data["total"],
        "events": data["events"],
        "new_threat_alerts": new_alerts
    })


@app.route("/api/alerts")
def alert_history():

    current_alerts = get_alert_history(100)

    return jsonify({
        "status": "success",
        "total": len(current_alerts),
        "alerts": current_alerts
    })


@app.route("/api/analytics")
def analytics():

    try:
        analytics_data = get_alert_analytics()

        return jsonify({
            "status": "success",
            "analytics": analytics_data
        })

    except Exception:
        app.logger.exception("Analytics API error")

        return jsonify({
            "status": "error",
            "message": "Unable to load security analytics."
        }), 500


@app.route("/api/test-detection", methods=["POST"])
def test_detection():

    try:
        with open(
            "simulated_events.json",
            "r",
            encoding="utf-8"
        ) as file:

            events = json.load(file)

        generated = detect_threats(events)

        return jsonify({
            "status": "success",
            "input_events": len(events),
            "detected_alerts": generated
        })

    except FileNotFoundError:

        return jsonify({
            "status": "error",
            "message": "Simulator file not found."
        }), 404

    except Exception as error:

        return jsonify({
            "status": "error",
            "message": str(error)
        }), 500


@app.route("/api/ml-prediction")
def ml_prediction():

    try:
        # Read recent failed login events.
        data = get_failed_logins(limit=100)

        if data["status"] != "success":
            return jsonify({
                "status": "error",
                "message": data["message"]
            }), 500

        now = datetime.now(timezone.utc)
        cutoff = now - timedelta(
            minutes=DETECTION_WINDOW_MINUTES
        )

        recent_events = []

        for event in data["events"]:

            event_time = parse_event_time(
                event.get("time")
            )

            if event_time is None:
                continue

            if cutoff <= event_time <= now:
                recent_events.append(event)

        # No recent events: do not predict Normal.
        if not recent_events:
            return jsonify({
                "status": "success",
                "message": (
                    "No failed login activity detected "
                    "in the last 5 minutes."
                ),
                "events_analyzed": 0,
                "prediction": None,
                "confidence": None
            })

        # Extract valid account names.
        ignored_accounts = {
            "",
            "unknown",
            "-",
            "n/a"
        }

        accounts = {
            str(event.get("account", "")).strip().lower()
            for event in recent_events
            if str(event.get("account", "")).strip().lower()
            not in ignored_accounts
        }

        # Extract valid source IP addresses.
        source_ips = set()

        for event in recent_events:

            raw_ip = str(
                event.get("source_ip", "")
            ).strip()

            try:
                parsed_ip = ipaddress.ip_address(raw_ip)

                if not parsed_ip.is_unspecified:
                    source_ips.add(str(parsed_ip))

            except ValueError:
                continue

        failed_attempts = len(recent_events)

        unique_accounts = len(accounts)
        unique_source_ips = len(source_ips)

        # Avoid division by zero and unreliable predictions.
        if unique_accounts == 0 or unique_source_ips == 0:
            return jsonify({
                "status": "success",
                "message": "Insufficient account or source IP data for ML prediction.",
                "events_analyzed": failed_attempts,
                "prediction": None,
                "confidence": None
            })

        # Build all eight V3 model features.
        features = {
            "failed_attempts": failed_attempts,
            "unique_accounts": unique_accounts,
            "unique_source_ips": unique_source_ips,
            "time_window_minutes": DETECTION_WINDOW_MINUTES,
            "attempts_per_minute": round(
                failed_attempts / DETECTION_WINDOW_MINUTES, 2
            ),
            "attempts_per_account": round(
                failed_attempts / unique_accounts, 2
            ),
            "attempts_per_ip": round(
                failed_attempts / unique_source_ips, 2
            ),
            "accounts_per_ip": round(
                unique_accounts / unique_source_ips, 2
            )
        }

        # Run the ML prediction.
        result = predict_login_activity(features)

        if result["status"] != "success":
            return jsonify({
                "status": "error",
                "message": result.get(
                    "message",
                    "ML prediction failed."
                )
            }), 500

        return jsonify({
            "status": "success",
            "events_analyzed": failed_attempts,
            "time_window_minutes": DETECTION_WINDOW_MINUTES,
            "features": features,
            "prediction": result["prediction"],
            "confidence": result["confidence"],
            "notice": (
                "Experimental ML model trained on synthetic data. "
                "Prediction is advisory only."
            )
        })

    except Exception:
        app.logger.exception("ML prediction API error")

        return jsonify({
            "status": "error",
            "message": "Unable to complete ML prediction."
        }), 500


@app.route("/api/admin-check")
def admin_check():

    result = subprocess.run(
        ["whoami", "/groups"],
        capture_output=True,
        text=True
    )

    return jsonify({
        "python": sys.executable,
        "admin_group": [
            line.strip()
            for line in result.stdout.splitlines()
            if "BUILTIN\\Administrators" in line
        ]
    })


if __name__ == "__main__":

    app.run(
        host="127.0.0.1",
        port=5000,
        debug=False,
        use_reloader=False
    )

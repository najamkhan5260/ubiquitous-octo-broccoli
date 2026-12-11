import sqlite3
from contextlib import contextmanager
from pathlib import Path
from datetime import datetime, timezone, timedelta

DB_PATH = Path(__file__).with_name("cybershield.db")


@contextmanager
def get_connection():
    connection = sqlite3.connect(DB_PATH, timeout=10)
    connection.row_factory = sqlite3.Row

    try:
        yield connection
        connection.commit()
    except Exception:
        connection.rollback()
        raise
    finally:
        connection.close()


def normalize_timestamp(value):
    """Normalize event timestamps to UTC ISO format."""

    if not value or value == "Unknown":
        return None

    try:
        parsed = datetime.fromisoformat(
            str(value).replace("Z", "+00:00")
        )

        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=timezone.utc)

        return parsed.astimezone(timezone.utc).isoformat()

    except (ValueError, TypeError):
        return None


def initialize_database():
    with get_connection() as connection:

        connection.execute("""
            CREATE TABLE IF NOT EXISTS alerts (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                type TEXT NOT NULL,
                severity TEXT NOT NULL,
                message TEXT NOT NULL,
                source TEXT,
                account TEXT,
                attempts INTEGER DEFAULT 0,
                created_at TEXT NOT NULL
            )
        """)

        columns = {
            row["name"]
            for row in connection.execute(
                "PRAGMA table_info(alerts)"
            ).fetchall()
        }

        if "risk_score" not in columns:
            connection.execute("""
                ALTER TABLE alerts
                ADD COLUMN risk_score INTEGER DEFAULT NULL
            """)

        if "risk_level" not in columns:
            connection.execute("""
                ALTER TABLE alerts
                ADD COLUMN risk_level TEXT DEFAULT NULL
            """)

        connection.execute("""
            CREATE TABLE IF NOT EXISTS windows_events (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                record_id TEXT NOT NULL,
                event_id INTEGER NOT NULL,
                source_ip TEXT,
                account TEXT,
                event_time TEXT NOT NULL,
                UNIQUE(record_id, event_time)
            )
        """)

        connection.execute("""
            CREATE INDEX IF NOT EXISTS idx_windows_event_time
            ON windows_events(event_time)
        """)

        connection.execute("""
            CREATE TABLE IF NOT EXISTS alert_cooldowns (
                cooldown_key TEXT PRIMARY KEY,
                last_alert_at TEXT NOT NULL
            )
        """)


def save_alert(alert):
    timestamp = (
        alert.get("created_at")
        or alert.get("time")
        or datetime.now(timezone.utc).isoformat()
    )

    with get_connection() as connection:
        connection.execute("""
            INSERT INTO alerts (
                type, severity, message,
                source, account, attempts, created_at,
                risk_score, risk_level
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
        """, (
            alert.get("type", "Security Alert"),
            alert.get("severity", "Medium"),
            alert.get("message", ""),
            alert.get("source", ""),
            alert.get("account", ""),
            alert.get("attempts", 0),
            timestamp,
            alert.get("risk_score"),
            alert.get("risk_level")
        ))


def save_windows_events(events):
    """Persist unique Windows events without duplicating records."""

    saved = 0
    now = datetime.now(timezone.utc)
    retention_cutoff = (
        now - timedelta(days=1)
    ).isoformat()

    with get_connection() as connection:

        for event in events:
            record_id = event.get("record_id")
            event_time = normalize_timestamp(
                event.get("time")
            )

            if record_id is None or event_time is None:
                continue

            cursor = connection.execute("""
                INSERT OR IGNORE INTO windows_events (
                    record_id, event_id, source_ip,
                    account, event_time
                )
                VALUES (?, ?, ?, ?, ?)
            """, (
                str(record_id),
                int(event.get("event_id", 4625)),
                event.get("source_ip", "Unknown"),
                event.get("account", "Unknown"),
                event_time
            ))

            saved += cursor.rowcount

        connection.execute("""
            DELETE FROM windows_events
            WHERE event_time < ?
        """, (retention_cutoff,))

    return saved


def get_recent_windows_events(minutes=5):
    """Return unique Windows events within the detection window."""

    cutoff = (
        datetime.now(timezone.utc)
        - timedelta(minutes=minutes)
    ).isoformat()

    now = datetime.now(timezone.utc).isoformat()

    with get_connection() as connection:
        rows = connection.execute("""
            SELECT record_id, event_id, source_ip,
                   account, event_time
            FROM windows_events
            WHERE event_time >= ?
              AND event_time <= ?
            ORDER BY event_time DESC
        """, (cutoff, now)).fetchall()

    return [
        {
            "record_id": row["record_id"],
            "event_id": row["event_id"],
            "source_ip": row["source_ip"],
            "account": row["account"],
            "time": row["event_time"]
        }
        for row in rows
    ]


def is_alert_cooldown_active(cooldown_key, minutes=5):
    """Check persistent alert cooldown."""

    cutoff = (
        datetime.now(timezone.utc)
        - timedelta(minutes=minutes)
    ).isoformat()

    with get_connection() as connection:
        row = connection.execute("""
            SELECT last_alert_at
            FROM alert_cooldowns
            WHERE cooldown_key = ?
        """, (cooldown_key,)).fetchone()

    if row is None:
        return False

    last_alert = normalize_timestamp(row["last_alert_at"])

    return last_alert is not None and last_alert >= cutoff


def save_alert_cooldown(cooldown_key, timestamp):
    """Persist the last alert time for a detection key."""

    with get_connection() as connection:
        connection.execute("""
            INSERT INTO alert_cooldowns (
                cooldown_key, last_alert_at
            )
            VALUES (?, ?)
            ON CONFLICT(cooldown_key)
            DO UPDATE SET last_alert_at = excluded.last_alert_at
        """, (
            cooldown_key,
            normalize_timestamp(timestamp)
        ))


def get_alert_history(limit=100):
    with get_connection() as connection:
        rows = connection.execute("""
            SELECT * FROM alerts
            ORDER BY id DESC
            LIMIT ?
        """, (limit,)).fetchall()

        results = []

        for row in rows:
            alert = dict(row)
            alert["time"] = alert["created_at"]
            results.append(alert)

        return results


def get_alert_analytics():
    with get_connection() as connection:

        total = connection.execute("""
            SELECT COUNT(*) FROM alerts
        """).fetchone()[0]

        severity_rows = connection.execute("""
            SELECT severity, COUNT(*) AS count
            FROM alerts
            GROUP BY severity
        """).fetchall()

        daily_rows = connection.execute("""
            SELECT substr(created_at, 1, 10) AS day,
                   COUNT(*) AS count
            FROM alerts
            WHERE length(created_at) >= 10
              AND substr(created_at, 1, 10) GLOB
                  '[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]'
            GROUP BY day
            ORDER BY day ASC
            LIMIT 30
        """).fetchall()

        source_rows = connection.execute("""
            SELECT source, COUNT(*) AS count
            FROM alerts
            WHERE source IS NOT NULL
              AND source != ''
            GROUP BY source
            ORDER BY count DESC
            LIMIT 5
        """).fetchall()

        risk_rows = connection.execute("""
            SELECT risk_level, COUNT(*) AS count
            FROM alerts
            WHERE risk_score IS NOT NULL
              AND risk_level IS NOT NULL
            GROUP BY risk_level
        """).fetchall()

        risk_stats = connection.execute("""
            SELECT
                COUNT(*) AS scored_alerts,
                AVG(risk_score) AS average_risk_score
            FROM alerts
            WHERE risk_score IS NOT NULL
        """).fetchone()

        risk_distribution = {
            "Critical": 0,
            "High": 0,
            "Medium": 0,
            "Low": 0
        }

        for row in risk_rows:
            level = row["risk_level"]

            if level in risk_distribution:
                risk_distribution[level] = row["count"]

        average_score = risk_stats["average_risk_score"]

        return {
            "total_alerts": total,
            "severity": {
                row["severity"]: row["count"]
                for row in severity_rows
            },
            "daily_trends": [
                {
                    "date": row["day"],
                    "count": row["count"]
                }
                for row in daily_rows
            ],
            "top_sources": [
                {
                    "source": row["source"],
                    "count": row["count"]
                }
                for row in source_rows
            ],
            "risk_analytics": {
                "average_risk_score": round(
                    average_score, 2
                ) if average_score is not None else 0,
                "scored_alerts": risk_stats["scored_alerts"],
                "risk_distribution": risk_distribution
            }
        }


initialize_database()

"""SQLite alert correlation layer for Part C.

Stores IDS alerts, malware sample verdicts, and correlated incidents with
a combined risk score. Provides simple query helpers for trend charts.
"""

from __future__ import annotations

import json
import sqlite3
from datetime import datetime, timedelta
from pathlib import Path
from typing import Iterable, Optional

DB_DEFAULT = "output/alerts.db"


def _resolve(path) -> Path:
    p = Path(path)
    if not p.is_absolute():
        p = Path(__file__).resolve().parents[1] / p
    return p


def connect(db_path: str | Path = DB_DEFAULT) -> sqlite3.Connection:
    p = _resolve(db_path)
    p.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(p))
    conn.row_factory = sqlite3.Row
    _create_schema(conn)
    return conn


def _create_schema(conn: sqlite3.Connection) -> None:
    conn.executescript("""
    CREATE TABLE IF NOT EXISTS ids_alerts (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        ts TEXT NOT NULL,
        src TEXT,
        dst TEXT,
        protocol TEXT,
        service TEXT,
        flag TEXT,
        prediction TEXT,
        score REAL,
        stage TEXT,
        severity TEXT,
        created_at TEXT NOT NULL
    );
    CREATE TABLE IF NOT EXISTS malware_samples (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        sample_id TEXT,
        prediction TEXT,
        probability REAL,
        created_at TEXT NOT NULL
    );
    CREATE TABLE IF NOT EXISTS correlated_incidents (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        alert_id INTEGER,
        malware_id INTEGER,
        risk_score REAL,
        note TEXT,
        created_at TEXT NOT NULL,
        FOREIGN KEY(alert_id) REFERENCES ids_alerts(id),
        FOREIGN KEY(malware_id) REFERENCES malware_samples(id)
    );
    """)
    conn.commit()


def insert_alert(conn, ts, prediction, score=None, stage="Unknown", severity="info",
                 src=None, dst=None, protocol=None, service=None, flag=None) -> int:
    cur = conn.execute(
        """INSERT INTO ids_alerts (ts, src, dst, protocol, service, flag, prediction,
                                    score, stage, severity, created_at)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
        (ts, src, dst, protocol, service, flag, prediction, score, stage, severity,
         datetime.utcnow().isoformat()))
    conn.commit()
    return cur.lastrowid


def insert_malware(conn, sample_id, prediction, probability=None) -> int:
    cur = conn.execute(
        """INSERT INTO malware_samples (sample_id, prediction, probability, created_at)
           VALUES (?, ?, ?, ?)""",
        (sample_id, prediction, probability, datetime.utcnow().isoformat()))
    conn.commit()
    return cur.lastrowid


def correlate(conn, alert_id, malware_id=None, risk_score=0.0, note=None) -> int:
    cur = conn.execute(
        """INSERT INTO correlated_incidents (alert_id, malware_id, risk_score, note, created_at)
           VALUES (?, ?, ?, ?, ?)""",
        (alert_id, malware_id, risk_score, note, datetime.utcnow().isoformat()))
    conn.commit()
    return cur.lastrowid


def alerts_by_stage(conn) -> list[dict]:
    rows = conn.execute(
        "SELECT stage, COUNT(*) AS n FROM ids_alerts GROUP BY stage ORDER BY n DESC").fetchall()
    return [dict(r) for r in rows]


def alerts_over_time(conn, bucket="hour") -> list[dict]:
    # ts is ISO-ish; group by first 13 chars (YYYY-MM-DD HH) for hour buckets
    rows = conn.execute(
        "SELECT substr(ts,1,13) AS bucket, COUNT(*) AS n FROM ids_alerts GROUP BY bucket ORDER BY bucket").fetchall()
    return [dict(r) for r in rows]


def top_risk_incidents(conn, limit=10) -> list[dict]:
    rows = conn.execute(
        """SELECT ci.id, ci.risk_score, ci.note, a.stage, a.severity, a.prediction
           FROM correlated_incidents ci LEFT JOIN ids_alerts a ON a.id=ci.alert_id
           ORDER BY ci.risk_score DESC LIMIT ?""", (limit,)).fetchall()
    return [dict(r) for r in rows]


def reset(conn) -> None:
    conn.executescript("DELETE FROM correlated_incidents; DELETE FROM ids_alerts; DELETE FROM malware_samples;")
    conn.commit()


def seed_synthetic_time(n: int, start: Optional[datetime] = None) -> list[str]:
    """Return n ISO timestamps spaced one minute apart for trend demos."""
    if start is None:
        start = datetime(2026, 1, 1, 0, 0, 0)
    return [(start + timedelta(minutes=i)).isoformat() for i in range(n)]

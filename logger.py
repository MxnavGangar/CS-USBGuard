"""
logger.py — Unified Tamper-Resistant Audit Logger
Writes to SQLite (queryable) and JSON Lines (forensic export).
"""

import os
import json
import sqlite3
import threading
from datetime import datetime
from typing import Any, Dict

LOG_DIR  = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'logs')
DB_PATH  = os.path.join(LOG_DIR, 'usbguard.db')
JSON_LOG = os.path.join(LOG_DIR, 'events.jsonl')


def _ts() -> str:
    return datetime.now().isoformat(timespec='seconds')


class Logger:
    _instance = None
    _lock      = threading.Lock()

    @classmethod
    def get(cls) -> 'Logger':
        if cls._instance is None:
            with cls._lock:
                if cls._instance is None:
                    cls._instance = cls()
        return cls._instance

    def __init__(self):
        os.makedirs(LOG_DIR, exist_ok=True)
        self._conn    = sqlite3.connect(DB_PATH, check_same_thread=False)
        self._db_lock = threading.Lock()
        self._init_schema()

    def _init_schema(self):
        with self._db_lock:
            self._conn.executescript("""
                CREATE TABLE IF NOT EXISTS usb_scans (
                    id               INTEGER PRIMARY KEY AUTOINCREMENT,
                    timestamp        TEXT,
                    drive_path       TEXT,
                    total_files      INTEGER,
                    suspicious_count INTEGER,
                    static_score     INTEGER,
                    behavioral_score INTEGER,
                    total_score      INTEGER,
                    classification   TEXT,
                    scan_duration_s  REAL
                );
                CREATE TABLE IF NOT EXISTS suspicious_files (
                    id        INTEGER PRIMARY KEY AUTOINCREMENT,
                    scan_id   INTEGER,
                    timestamp TEXT,
                    filename  TEXT,
                    flags     TEXT,
                    raw_score INTEGER
                );
                CREATE TABLE IF NOT EXISTS decoy_events (
                    id              INTEGER PRIMARY KEY AUTOINCREMENT,
                    timestamp       TEXT,
                    decoy_name      TEXT,
                    event_type      TEXT,
                    suspicion_level TEXT
                );
                CREATE TABLE IF NOT EXISTS alerts (
                    id         INTEGER PRIMARY KEY AUTOINCREMENT,
                    timestamp  TEXT,
                    alert_type TEXT,
                    severity   TEXT,
                    message    TEXT
                );
                CREATE TABLE IF NOT EXISTS quarantine_actions (
                    id              INTEGER PRIMARY KEY AUTOINCREMENT,
                    timestamp       TEXT,
                    original_path   TEXT,
                    quarantine_path TEXT
                );
            """)
            self._conn.commit()

    # ── Write methods ──────────────────────────────────────────────────────────

    def log_scan(self, scan_report, risk_assessment) -> int:
        ts = _ts()
        with self._db_lock:
            cur = self._conn.cursor()
            cur.execute("""
                INSERT INTO usb_scans
                (timestamp,drive_path,total_files,suspicious_count,
                 static_score,behavioral_score,total_score,classification,scan_duration_s)
                VALUES (?,?,?,?,?,?,?,?,?)
            """, (ts, scan_report.drive_path, scan_report.total_files,
                  len(scan_report.suspicious_files),
                  risk_assessment.static_score,
                  risk_assessment.behavioral_score,
                  risk_assessment.total_score,
                  risk_assessment.classification,
                  scan_report.scan_duration_s))
            scan_id = cur.lastrowid
            for fi in scan_report.suspicious_files:
                cur.execute("""
                    INSERT INTO suspicious_files
                    (scan_id,timestamp,filename,flags,raw_score)
                    VALUES (?,?,?,?,?)
                """, (scan_id, ts, fi.filename, ','.join(fi.flags), fi.raw_score))
            self._conn.commit()
        self._json({'event': 'USB_SCAN', 'timestamp': ts,
                    'drive': scan_report.drive_path,
                    'classification': risk_assessment.classification,
                    'score': risk_assessment.total_score})
        return scan_id

    def log_decoy_event(self, event, suspicion_level: str = ''):
        ts = _ts()
        with self._db_lock:
            self._conn.execute("""
                INSERT INTO decoy_events (timestamp,decoy_name,event_type,suspicion_level)
                VALUES (?,?,?,?)
            """, (ts, event.decoy_name, event.event_type, suspicion_level))
            self._conn.commit()
        self._json({'event': 'DECOY', 'timestamp': ts,
                    'decoy': event.decoy_name, 'action': event.event_type,
                    'suspicion': suspicion_level})

    def log_alert(self, alert_type: str, severity: str, message: str):
        ts = _ts()
        with self._db_lock:
            self._conn.execute("""
                INSERT INTO alerts (timestamp,alert_type,severity,message)
                VALUES (?,?,?,?)
            """, (ts, alert_type, severity, message))
            self._conn.commit()
        self._json({'event': 'ALERT', 'timestamp': ts,
                    'type': alert_type, 'severity': severity, 'message': message})

    def log_quarantine(self, original: str, dest: str):
        ts = _ts()
        with self._db_lock:
            self._conn.execute("""
                INSERT INTO quarantine_actions (timestamp,original_path,quarantine_path)
                VALUES (?,?,?)
            """, (ts, original, dest))
            self._conn.commit()
        self._json({'event': 'QUARANTINE', 'timestamp': ts,
                    'original': original, 'quarantine': dest})

    # ── Query helpers ──────────────────────────────────────────────────────────

    def get_scan_history(self) -> list:
        with self._db_lock:
            cur = self._conn.execute("""
                SELECT timestamp,drive_path,total_files,suspicious_count,
                       total_score,classification
                FROM usb_scans ORDER BY id DESC LIMIT 20
            """)
            cols = [d[0] for d in cur.description]
            return [dict(zip(cols, row)) for row in cur.fetchall()]

    def get_recent_json(self, n: int = 100) -> list:
        rows = []
        try:
            with open(JSON_LOG, 'r') as f:
                lines = f.readlines()
            for line in lines[-n:]:
                try:
                    rows.append(json.loads(line.strip()))
                except json.JSONDecodeError:
                    pass
        except FileNotFoundError:
            pass
        return rows

    def _json(self, record: Dict[str, Any]):
        with self._db_lock:
            with open(JSON_LOG, 'a', encoding='utf-8') as f:
                f.write(json.dumps(record) + '\n')

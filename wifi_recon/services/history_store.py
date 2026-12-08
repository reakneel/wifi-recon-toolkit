"""Local SQLite history for authorized wireless inventory and defensive audits."""
from __future__ import annotations

import json
import os
import sqlite3
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from uuid import uuid4

from wifi_recon.core.audit import classify_security


def default_database_path() -> Path:
    root = os.environ.get("LOCALAPPDATA")
    if root:
        return Path(root) / "WiFiReconToolkit" / "history.sqlite3"
    return Path.home() / ".wifi-recon-toolkit" / "history.sqlite3"


class HistoryStore:
    """Small, local-only SQLite store. No network sync or credential storage."""

    def __init__(self, path: str | Path | None = None):
        self.path = Path(path) if path else default_database_path()
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._initialize()

    @contextmanager
    def _connect(self):
        """Yield a configured connection and always close its Windows file handle."""
        connection = sqlite3.connect(self.path, timeout=10)
        connection.row_factory = sqlite3.Row
        try:
            connection.execute("PRAGMA foreign_keys = ON")
            yield connection
            connection.commit()
        except Exception:
            connection.rollback()
            raise
        finally:
            connection.close()

    def _initialize(self):
        with self._connect() as db:
            db.executescript("""
                CREATE TABLE IF NOT EXISTS schema_meta (
                    version INTEGER NOT NULL
                );
                INSERT INTO schema_meta(version)
                SELECT 1 WHERE NOT EXISTS (SELECT 1 FROM schema_meta);
                CREATE TABLE IF NOT EXISTS scan_sessions (
                    id TEXT PRIMARY KEY,
                    started_at TEXT NOT NULL,
                    source TEXT NOT NULL,
                    ap_count INTEGER NOT NULL DEFAULT 0
                );
                CREATE TABLE IF NOT EXISTS access_points (
                    bssid TEXT PRIMARY KEY,
                    ssid TEXT NOT NULL DEFAULT '',
                    band TEXT NOT NULL DEFAULT '未知',
                    channel_num INTEGER,
                    authentication TEXT NOT NULL DEFAULT '',
                    encryption TEXT NOT NULL DEFAULT '',
                    first_seen TEXT NOT NULL,
                    last_seen TEXT NOT NULL,
                    scan_count INTEGER NOT NULL DEFAULT 0
                );
                CREATE TABLE IF NOT EXISTS scan_observations (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    session_id TEXT NOT NULL REFERENCES scan_sessions(id) ON DELETE CASCADE,
                    ssid TEXT NOT NULL DEFAULT '',
                    bssid TEXT,
                    signal_pct INTEGER,
                    channel_num INTEGER,
                    band TEXT NOT NULL DEFAULT '未知',
                    authentication TEXT NOT NULL DEFAULT '',
                    encryption TEXT NOT NULL DEFAULT ''
                );
                CREATE INDEX IF NOT EXISTS idx_observations_session
                    ON scan_observations(session_id);
                CREATE INDEX IF NOT EXISTS idx_observations_bssid
                    ON scan_observations(bssid);
                CREATE TABLE IF NOT EXISTS audit_findings (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    session_id TEXT NOT NULL REFERENCES scan_sessions(id) ON DELETE CASCADE,
                    bssid TEXT,
                    severity TEXT NOT NULL,
                    label TEXT NOT NULL,
                    advice TEXT NOT NULL,
                    created_at TEXT NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_findings_session
                    ON audit_findings(session_id);
                CREATE TABLE IF NOT EXISTS geo_observations (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    session_id TEXT NOT NULL REFERENCES scan_sessions(id) ON DELETE CASCADE,
                    observed_at TEXT NOT NULL,
                    latitude REAL NOT NULL,
                    longitude REAL NOT NULL,
                    properties_json TEXT NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_geo_session ON geo_observations(session_id);
            """)

    def record_scan(self, rows: list[dict], source: str = "windows-wlan") -> str:
        timestamp = datetime.now(timezone.utc).isoformat(timespec="seconds")
        session_id = str(uuid4())
        stable_count = sum(1 for row in rows if row.get("bssid"))
        with self._connect() as db:
            db.execute(
                "INSERT INTO scan_sessions(id, started_at, source, ap_count) VALUES (?, ?, ?, ?)",
                (session_id, timestamp, source, len(rows)),
            )
            for row in rows:
                bssid = (row.get("bssid") or "").strip().lower().replace("-", ":") or None
                ssid = str(row.get("ssid") or "")
                channel = row.get("channel_num")
                signal = row.get("signal_pct")
                band = str(row.get("band") or "未知")
                auth = str(row.get("authentication") or "")
                encryption = str(row.get("encryption") or "")
                db.execute(
                    """INSERT INTO scan_observations
                       (session_id, ssid, bssid, signal_pct, channel_num, band, authentication, encryption)
                       VALUES (?, ?, ?, ?, ?, ?, ?, ?)""",
                    (session_id, ssid, bssid, signal, channel, band, auth, encryption),
                )
                if bssid:
                    db.execute(
                        """INSERT INTO access_points
                           (bssid, ssid, band, channel_num, authentication, encryption,
                            first_seen, last_seen, scan_count)
                           VALUES (?, ?, ?, ?, ?, ?, ?, ?, 1)
                           ON CONFLICT(bssid) DO UPDATE SET
                             ssid=excluded.ssid, band=excluded.band,
                             channel_num=excluded.channel_num,
                             authentication=excluded.authentication,
                             encryption=excluded.encryption,
                             last_seen=excluded.last_seen,
                             scan_count=access_points.scan_count+1""",
                        (bssid, ssid, band, channel, auth, encryption, timestamp, timestamp),
                    )
                finding = classify_security(auth, encryption)
                if finding["level"] in {"CRITICAL", "HIGH", "MEDIUM"}:
                    db.execute(
                        """INSERT INTO audit_findings
                           (session_id, bssid, severity, label, advice, created_at)
                           VALUES (?, ?, ?, ?, ?, ?)""",
                        (session_id, bssid, finding["level"], finding["label"],
                         finding["advice"], timestamp),
                    )
        return session_id

    def record_geolocated_scan(self, rows: list[dict], gps_fix: dict, bluetooth_devices: list[dict] | None = None, session_id: str | None = None) -> str:
        """Explicitly associate the supplied AP scan with one imported GPS fix."""
        latitude = float(gps_fix["latitude"])
        longitude = float(gps_fix["longitude"])
        if not -90 <= latitude <= 90 or not -180 <= longitude <= 180:
            raise ValueError("GPS 坐标超出有效范围。")
        if session_id is None:
            session_id = self.record_scan(rows, source="windows-wlan+user-associated-gps")
        else:
            with self._connect() as db:
                exists = db.execute("SELECT 1 FROM scan_sessions WHERE id = ?", (session_id,)).fetchone()
                if not exists:
                    raise ValueError("指定的扫描会话不存在，无法关联 GPS。")
        observed_at = str(gps_fix.get("observed_at") or datetime.now(timezone.utc).isoformat())
        with self._connect() as db:
            # Re-association replaces the previous coordinates for this scan
            # instead of duplicating GeoJSON points or AP scan counts.
            db.execute("DELETE FROM geo_observations WHERE session_id = ?", (session_id,))
            for row in rows:
                properties = {
                    "feature_type": "wifi_ap",
                    "ssid": str(row.get("ssid") or ""),
                    "bssid": str(row.get("bssid") or ""),
                    "signal_pct": row.get("signal_pct"),
                    "channel_num": row.get("channel_num"),
                    "band": str(row.get("band") or "未知"),
                    "authentication": str(row.get("authentication") or ""),
                    "encryption": str(row.get("encryption") or ""),
                    "gps_source": str(gps_fix.get("source") or "user-imported NMEA"),
                }
                db.execute(
                    """INSERT INTO geo_observations
                       (session_id, observed_at, latitude, longitude, properties_json)
                       VALUES (?, ?, ?, ?, ?)""",
                    (session_id, observed_at, latitude, longitude,
                     json.dumps(properties, ensure_ascii=False)),
                )
            for device in bluetooth_devices or []:
                properties = {
                    "feature_type": "bluetooth_device",
                    "device_name": str(device.get("name") or ""),
                    "status": str(device.get("status") or "Unknown"),
                    "device_id_suffix": str(device.get("device_id_suffix") or ""),
                    "gps_source": str(gps_fix.get("source") or "user-imported NMEA"),
                }
                db.execute(
                    """INSERT INTO geo_observations
                       (session_id, observed_at, latitude, longitude, properties_json)
                       VALUES (?, ?, ?, ?, ?)""",
                    (session_id, observed_at, latitude, longitude,
                     json.dumps(properties, ensure_ascii=False)),
                )
        return session_id

    def list_geo_observations(self, limit: int = 5000) -> list[dict]:
        if not 1 <= int(limit) <= 20000:
            raise ValueError("limit must be between 1 and 20000")
        with self._connect() as db:
            rows = db.execute(
                """SELECT observed_at, latitude, longitude, properties_json
                   FROM geo_observations ORDER BY id LIMIT ?""",
                (int(limit),),
            ).fetchall()
        result = []
        for row in rows:
            item = dict(row)
            properties = json.loads(item.pop("properties_json"))
            result.append({**item, **properties})
        return result

    def list_access_points(self, limit: int = 500) -> list[dict]:
        if not 1 <= int(limit) <= 5000:
            raise ValueError("limit must be between 1 and 5000")
        with self._connect() as db:
            rows = db.execute(
                """SELECT bssid, ssid, band, channel_num, authentication, encryption,
                          first_seen, last_seen, scan_count
                   FROM access_points ORDER BY last_seen DESC LIMIT ?""",
                (int(limit),),
            ).fetchall()
        return [dict(row) for row in rows]

    def list_sessions(self, limit: int = 100) -> list[dict]:
        if not 1 <= int(limit) <= 1000:
            raise ValueError("limit must be between 1 and 1000")
        with self._connect() as db:
            rows = db.execute(
                "SELECT id, started_at, source, ap_count FROM scan_sessions ORDER BY started_at DESC LIMIT ?",
                (int(limit),),
            ).fetchall()
        return [dict(row) for row in rows]

    def list_findings(self, session_id: str | None = None, limit: int = 500) -> list[dict]:
        if not 1 <= int(limit) <= 5000:
            raise ValueError("limit must be between 1 and 5000")
        query = "SELECT bssid, severity, label, advice, created_at FROM audit_findings"
        params = []
        if session_id:
            query += " WHERE session_id = ?"
            params.append(session_id)
        query += " ORDER BY created_at DESC LIMIT ?"
        params.append(int(limit))
        with self._connect() as db:
            rows = db.execute(query, params).fetchall()
        return [dict(row) for row in rows]

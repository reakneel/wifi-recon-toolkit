"""Local SQLite history for observed APs and defensive audit findings."""
from __future__ import annotations

import json
import math
import os
import re
import sqlite3
import uuid
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path


def default_history_path() -> Path:
    root = os.environ.get("LOCALAPPDATA")
    if root:
        base = Path(root)
    else:
        base = Path.home() / "AppData" / "Local"
    return base / "WiFiReconToolkit" / "history.sqlite3"


def _timestamp() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _normal_bssid(value: str | None) -> str:
    text = str(value or "").strip()
    if re.fullmatch(r"(?:[0-9a-fA-F]{2}[:-]){5}[0-9a-fA-F]{2}", text):
        return text.replace("-", ":").lower()
    if re.fullmatch(r"[0-9a-fA-F]{12}", text):
        compact = text.lower()
        return ":".join(compact[index:index + 2] for index in range(0, 12, 2))
    return ""


def _normalize_observed_at(value, fallback: str) -> str:
    if not value:
        return fallback
    try:
        parsed = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=timezone.utc)
        return parsed.astimezone(timezone.utc).isoformat(timespec="milliseconds")
    except (TypeError, ValueError, OverflowError):
        return fallback


def _integer(value):
    try:
        return int(value) if value not in (None, "") else None
    except (TypeError, ValueError):
        return None


class HistoryStore:
    def __init__(self, path: str | Path | None = None):
        self.path = Path(path) if path is not None else default_history_path()
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._initialize()

    @contextmanager
    def _connect(self):
        connection = sqlite3.connect(self.path, timeout=15)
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
                CREATE TABLE IF NOT EXISTS scan_sessions (
                    id TEXT PRIMARY KEY,
                    started_at TEXT NOT NULL,
                    source TEXT NOT NULL,
                    adapter_name TEXT NOT NULL DEFAULT '',
                    interface_guid TEXT NOT NULL DEFAULT '',
                    ap_count INTEGER NOT NULL DEFAULT 0
                );
                CREATE TABLE IF NOT EXISTS access_points (
                    bssid TEXT PRIMARY KEY,
                    ssid TEXT NOT NULL DEFAULT '',
                    first_seen TEXT NOT NULL,
                    last_seen TEXT NOT NULL,
                    scan_count INTEGER NOT NULL DEFAULT 0,
                    last_signal_dbm INTEGER,
                    last_link_quality_pct INTEGER,
                    last_channel_num INTEGER,
                    band TEXT NOT NULL DEFAULT '未知',
                    authentication TEXT NOT NULL DEFAULT 'Unknown',
                    encryption TEXT NOT NULL DEFAULT 'Unknown',
                    last_session_id TEXT,
                    FOREIGN KEY(last_session_id) REFERENCES scan_sessions(id)
                );
                CREATE TABLE IF NOT EXISTS scan_observations (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    session_id TEXT NOT NULL,
                    bssid TEXT NOT NULL,
                    observed_at TEXT NOT NULL,
                    signal_dbm INTEGER,
                    link_quality_pct INTEGER,
                    channel_num INTEGER,
                    band TEXT NOT NULL DEFAULT '未知',
                    authentication TEXT NOT NULL DEFAULT 'Unknown',
                    encryption TEXT NOT NULL DEFAULT 'Unknown',
                    scan_backend TEXT NOT NULL DEFAULT '',
                    scan_freshness TEXT NOT NULL DEFAULT '',
                    FOREIGN KEY(session_id) REFERENCES scan_sessions(id) ON DELETE CASCADE
                );
                CREATE TABLE IF NOT EXISTS audit_findings (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    session_id TEXT NOT NULL,
                    bssid TEXT NOT NULL,
                    severity TEXT NOT NULL,
                    label TEXT NOT NULL,
                    advice TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    FOREIGN KEY(session_id) REFERENCES scan_sessions(id) ON DELETE CASCADE
                );
                CREATE TABLE IF NOT EXISTS geo_observations (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    session_id TEXT NOT NULL,
                    observed_at TEXT NOT NULL,
                    latitude REAL NOT NULL,
                    longitude REAL NOT NULL,
                    properties_json TEXT NOT NULL,
                    FOREIGN KEY(session_id) REFERENCES scan_sessions(id) ON DELETE CASCADE
                );
                CREATE INDEX IF NOT EXISTS idx_scan_observations_session
                    ON scan_observations(session_id);
                CREATE INDEX IF NOT EXISTS idx_audit_findings_created
                    ON audit_findings(created_at DESC);
                CREATE INDEX IF NOT EXISTS idx_geo_observations_session
                    ON geo_observations(session_id);
            """)
            # Existing users may have a database created by an earlier build.
            # CREATE TABLE IF NOT EXISTS does not add columns to old tables.
            migrations = {
                "scan_sessions": {
                    "adapter_name": "TEXT NOT NULL DEFAULT ''",
                    "interface_guid": "TEXT NOT NULL DEFAULT ''",
                    "ap_count": "INTEGER NOT NULL DEFAULT 0",
                },
                "access_points": {
                    "last_link_quality_pct": "INTEGER",
                    "last_session_id": "TEXT",
                },
                "scan_observations": {
                    "link_quality_pct": "INTEGER",
                    "scan_backend": "TEXT NOT NULL DEFAULT ''",
                    "scan_freshness": "TEXT NOT NULL DEFAULT ''",
                },
            }
            for table, columns in migrations.items():
                existing = {
                    row[1] for row in db.execute(f"PRAGMA table_info({table})").fetchall()
                }
                for column, definition in columns.items():
                    if column not in existing:
                        db.execute(f"ALTER TABLE {table} ADD COLUMN {column} {definition}")

    def record_scan(
        self,
        rows: list[dict],
        source: str = "unknown",
        adapter_name: str = "",
        interface_guid: str = "",
    ) -> str:
        from wifi_recon.core.audit import classify_security

        session_recorded_at = _timestamp()
        session_id = uuid.uuid4().hex
        unique: dict[str, dict] = {}
        for source_row in rows or []:
            bssid = _normal_bssid(source_row.get("bssid"))
            if not bssid:
                continue
            candidate = dict(source_row)
            candidate["bssid"] = bssid
            candidate["observed_at"] = _normalize_observed_at(
                candidate.get("observed_at"), session_recorded_at
            )
            candidate["_first_observed_at"] = candidate["observed_at"]
            old = unique.get(bssid)
            if old is None:
                unique[bssid] = candidate
                continue
            old["_first_observed_at"] = min(
                old.get("_first_observed_at", old["observed_at"]), candidate["observed_at"]
            )
            old_signal = _integer(old.get("signal_dbm"))
            candidate_signal = _integer(candidate.get("signal_dbm"))
            candidate_is_newer = candidate["observed_at"] > old["observed_at"]
            timestamps_equal = candidate["observed_at"] == old["observed_at"]
            if candidate_is_newer:
                for field in (
                    "ssid", "channel", "channel_num", "band", "frequency_mhz",
                    "authentication", "encryption", "scan_backend",
                    "signal_dbm", "signal", "signal_pct", "link_quality_pct",
                    "observed_at", "scan_freshness",
                ):
                    if candidate.get(field) not in (None, ""):
                        old[field] = candidate[field]
            elif timestamps_equal and candidate_signal is not None and (
                old_signal is None or candidate_signal > old_signal
            ):
                for field in ("signal_dbm", "signal", "signal_pct", "link_quality_pct"):
                    if field in candidate:
                        old[field] = candidate[field]

        with self._connect() as db:
            db.execute(
                """INSERT INTO scan_sessions
                   (id, started_at, source, adapter_name, interface_guid, ap_count)
                   VALUES (?, ?, ?, ?, ?, ?)""",
                (session_id, session_recorded_at, str(source), str(adapter_name), str(interface_guid), len(unique)),
            )
            for bssid, row in unique.items():
                ssid = str(row.get("ssid") or "")
                signal_dbm = _integer(row.get("signal_dbm"))
                if signal_dbm is None:
                    signal_text = str(row.get("signal") or "")
                    match = re.search(r"(-?\d+)\s*dBm\b", signal_text, re.IGNORECASE)
                    signal_dbm = int(match.group(1)) if match else None
                link_quality_value = row.get("link_quality_pct")
                if link_quality_value is None:
                    link_quality_value = row.get("signal_pct")
                link_quality = _integer(link_quality_value)
                channel = _integer(row.get("channel_num"))
                band = str(row.get("band") or "未知")
                authentication = str(row.get("authentication") or "Unknown")
                encryption = str(row.get("encryption") or "Unknown")
                backend = str(row.get("scan_backend") or source)
                observed_at = _normalize_observed_at(row.get("observed_at"), session_recorded_at)
                scan_freshness = str(row.get("scan_freshness") or "timestamp-unavailable")

                db.execute(
                    """INSERT INTO access_points
                       (bssid, ssid, first_seen, last_seen, scan_count, last_signal_dbm,
                        last_link_quality_pct, last_channel_num, band, authentication,
                        encryption, last_session_id)
                       VALUES (?, ?, ?, ?, 1, ?, ?, ?, ?, ?, ?, ?)
                       ON CONFLICT(bssid) DO UPDATE SET
                         ssid=CASE
                           WHEN excluded.ssid <> ''
                             AND excluded.ssid NOT IN ('<隐藏 SSID>', '(隐藏 SSID)')
                           THEN excluded.ssid ELSE access_points.ssid END,
                         first_seen=MIN(access_points.first_seen, excluded.first_seen),
                         last_seen=MAX(access_points.last_seen, excluded.last_seen),
                         scan_count=access_points.scan_count + 1,
                         last_signal_dbm=CASE WHEN excluded.last_seen >= access_points.last_seen
                           THEN excluded.last_signal_dbm ELSE access_points.last_signal_dbm END,
                         last_link_quality_pct=CASE WHEN excluded.last_seen >= access_points.last_seen
                           THEN excluded.last_link_quality_pct ELSE access_points.last_link_quality_pct END,
                         last_channel_num=CASE WHEN excluded.last_seen >= access_points.last_seen
                           THEN excluded.last_channel_num ELSE access_points.last_channel_num END,
                         band=CASE WHEN excluded.last_seen >= access_points.last_seen
                           THEN excluded.band ELSE access_points.band END,
                         authentication=CASE WHEN excluded.last_seen >= access_points.last_seen
                           THEN excluded.authentication ELSE access_points.authentication END,
                         encryption=CASE WHEN excluded.last_seen >= access_points.last_seen
                           THEN excluded.encryption ELSE access_points.encryption END,
                         last_session_id=CASE WHEN excluded.last_seen >= access_points.last_seen
                           THEN excluded.last_session_id ELSE access_points.last_session_id END""",
                    (bssid, ssid, row.get("_first_observed_at", observed_at), observed_at, signal_dbm, link_quality,
                     channel, band, authentication, encryption, session_id),
                )
                db.execute(
                    """INSERT INTO scan_observations
                       (session_id, bssid, observed_at, signal_dbm, link_quality_pct,
                        channel_num, band, authentication, encryption, scan_backend, scan_freshness)
                       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                    (session_id, bssid, observed_at, signal_dbm, link_quality, channel,
                     band, authentication, encryption, backend, scan_freshness),
                )
                finding = classify_security(authentication, encryption)
                if finding["level"] in {"CRITICAL", "HIGH", "MEDIUM"}:
                    db.execute(
                        """INSERT INTO audit_findings
                           (session_id, bssid, severity, label, advice, created_at)
                           VALUES (?, ?, ?, ?, ?, ?)""",
                        (session_id, bssid, finding["level"], finding["label"],
                         finding["advice"], observed_at),
                    )
        return session_id

    def list_access_points(self, limit: int = 1000) -> list[dict]:
        limit = max(1, min(int(limit), 10000))
        with self._connect() as db:
            rows = db.execute(
                """SELECT bssid, ssid, first_seen, last_seen, scan_count,
                          last_signal_dbm, last_link_quality_pct, last_channel_num,
                          band, authentication, encryption, last_session_id
                   FROM access_points ORDER BY last_seen DESC LIMIT ?""",
                (limit,),
            ).fetchall()
        return [dict(row) for row in rows]

    def list_findings(self, limit: int = 1000) -> list[dict]:
        limit = max(1, min(int(limit), 10000))
        with self._connect() as db:
            rows = db.execute(
                """SELECT f.id, f.session_id, f.bssid, f.severity, f.label, f.advice,
                          f.created_at, a.ssid
                   FROM audit_findings f
                   LEFT JOIN access_points a ON a.bssid = f.bssid
                   ORDER BY f.created_at DESC LIMIT ?""",
                (limit,),
            ).fetchall()
        return [dict(row) for row in rows]

    def list_sessions(self, limit: int = 100) -> list[dict]:
        limit = max(1, min(int(limit), 10000))
        with self._connect() as db:
            rows = db.execute(
                """SELECT id, started_at, source, adapter_name, interface_guid, ap_count
                   FROM scan_sessions ORDER BY started_at DESC LIMIT ?""",
                (limit,),
            ).fetchall()
        return [dict(row) for row in rows]

    def list_observations(self, session_id: str | None = None, limit: int = 2000) -> list[dict]:
        limit = max(1, min(int(limit), 20000))
        with self._connect() as db:
            if session_id:
                rows = db.execute(
                    """SELECT * FROM scan_observations WHERE session_id = ?
                       ORDER BY observed_at DESC LIMIT ?""",
                    (session_id, limit),
                ).fetchall()
            else:
                rows = db.execute(
                    "SELECT * FROM scan_observations ORDER BY observed_at DESC LIMIT ?",
                    (limit,),
                ).fetchall()
        return [dict(row) for row in rows]

    def record_geolocated_scan(
        self,
        rows: list[dict],
        gps_fix: dict,
        bluetooth_devices: list[dict] | None = None,
        session_id: str | None = None,
    ) -> str:
        latitude = float(gps_fix["latitude"])
        longitude = float(gps_fix["longitude"])
        if not math.isfinite(latitude) or not math.isfinite(longitude) or not -90 <= latitude <= 90 or not -180 <= longitude <= 180:
            raise ValueError("GPS 坐标超出有效范围。")
        if session_id is None:
            session_id = self.record_scan(rows, source="gps-associated")
        gps_observed_at = str(gps_fix.get("observed_at") or _timestamp())
        with self._connect() as db:
            session = db.execute(
                "SELECT started_at FROM scan_sessions WHERE id = ?", (session_id,)
            ).fetchone()
            if not session:
                raise ValueError("指定的扫描会话不存在，无法关联 GPS。")
            scan_observed_at = str(session["started_at"] or gps_observed_at)
            db.execute("DELETE FROM geo_observations WHERE session_id = ?", (session_id,))
            for row in rows or []:
                properties = {
                    "feature_type": "wifi_ap",
                    "ssid": str(row.get("ssid") or ""),
                    "bssid": _normal_bssid(row.get("bssid")),
                    "signal_dbm": _integer(row.get("signal_dbm")),
                    "channel_num": _integer(row.get("channel_num")),
                    "band": str(row.get("band") or "未知"),
                    "authentication": str(row.get("authentication") or "Unknown"),
                    "encryption": str(row.get("encryption") or "Unknown"),
                    "gps_source": str(gps_fix.get("source") or "user-imported NMEA"),
                    "gps_fix_observed_at": gps_observed_at,
                }
                if not properties["bssid"]:
                    continue
                db.execute(
                    """INSERT INTO geo_observations
                       (session_id, observed_at, latitude, longitude, properties_json)
                       VALUES (?, ?, ?, ?, ?)""",
                    (session_id, str(row.get("observed_at") or scan_observed_at), latitude, longitude,
                     json.dumps(properties, ensure_ascii=False)),
                )
            for device in bluetooth_devices or []:
                properties = {
                    "feature_type": "bluetooth_le_device",
                    "name": str(device.get("name") or ""),
                    "address": str(device.get("address") or ""),
                    "rssi": _integer(device.get("rssi")),
                    "service_uuids": list(device.get("service_uuids") or []),
                    "manufacturer_data": {
                        str(key): str(value)
                        for key, value in (device.get("manufacturer_data") or {}).items()
                    },
                    "tx_power": _integer(device.get("tx_power")),
                    "scan_mode": str(device.get("scan_mode") or "unknown"),
                    "gps_source": str(gps_fix.get("source") or "user-imported NMEA"),
                    "gps_fix_observed_at": gps_observed_at,
                }
                db.execute(
                    """INSERT INTO geo_observations
                       (session_id, observed_at, latitude, longitude, properties_json)
                       VALUES (?, ?, ?, ?, ?)""",
                    (session_id, str(device.get("observed_at") or gps_observed_at), latitude, longitude,
                     json.dumps(properties, ensure_ascii=False)),
                )
        return session_id

    def list_geo_observations(self, session_id: str | None = None) -> list[dict]:
        with self._connect() as db:
            if session_id:
                rows = db.execute(
                    "SELECT * FROM geo_observations WHERE session_id = ? ORDER BY observed_at",
                    (session_id,),
                ).fetchall()
            else:
                rows = db.execute(
                    "SELECT * FROM geo_observations ORDER BY observed_at"
                ).fetchall()
        result = []
        for row in rows:
            item = dict(row)
            item["properties"] = json.loads(item.pop("properties_json"))
            result.append(item)
        return result

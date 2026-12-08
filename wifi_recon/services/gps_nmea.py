"""Parse user-supplied NMEA GPS logs; no automatic location access."""
from __future__ import annotations

from datetime import datetime, timezone


def _checksum_ok(sentence: str):
    if "*" not in sentence:
        return None
    body, checksum = sentence.rsplit("*", 1)
    if len(checksum) < 2:
        return False
    value = 0
    for char in body.lstrip("$"):
        value ^= ord(char)
    try:
        return value == int(checksum[:2], 16)
    except ValueError:
        return False


def _coordinate(value: str, hemisphere: str, degree_digits: int):
    if not value or hemisphere not in {"N", "S", "E", "W"}:
        return None
    try:
        degrees = int(value[:degree_digits])
        minutes = float(value[degree_digits:])
    except (ValueError, IndexError):
        return None
    if not 0 <= minutes < 60:
        return None
    result = degrees + minutes / 60.0
    if hemisphere in {"S", "W"}:
        result = -result
    if (hemisphere in {"N", "S"} and abs(result) > 90) or (
        hemisphere in {"E", "W"} and abs(result) > 180
    ):
        return None
    return round(result, 7)


def parse_nmea_text(text: str) -> list[dict]:
    """Parse valid-fix RMC sentences and return UTC timestamped coordinates."""
    fixes = []
    for raw in text.splitlines():
        sentence = raw.strip()
        if not sentence.startswith("$") or "*" in sentence and _checksum_ok(sentence) is False:
            continue
        fields = sentence.split("*", 1)[0].split(",")
        if not fields or fields[0][-3:] != "RMC" or len(fields) < 10:
            continue
        if fields[2] != "A":
            continue
        latitude = _coordinate(fields[3], fields[4], 2)
        longitude = _coordinate(fields[5], fields[6], 3)
        if latitude is None or longitude is None:
            continue
        try:
            time_part = fields[1].split(".")[0]
            date_part = fields[9]
            timestamp = datetime.strptime(date_part + time_part, "%d%m%y%H%M%S")
            timestamp = timestamp.replace(tzinfo=timezone.utc)
        except ValueError:
            continue
        try:
            speed_knots = float(fields[7]) if fields[7] else None
        except ValueError:
            speed_knots = None
        fixes.append({
            "observed_at": timestamp.isoformat(timespec="seconds"),
            "latitude": latitude,
            "longitude": longitude,
            "speed_knots": speed_knots,
            "source": "NMEA RMC import",
            "checksum_valid": _checksum_ok(sentence),
        })
    return fixes

"""Strict NMEA RMC parser for user-imported GPS logs (no OS location access)."""
from __future__ import annotations

from datetime import datetime, time, timezone
import math
from pathlib import Path


def _checksum_valid(sentence: str) -> bool:
    if not sentence.startswith("$") or "*" not in sentence:
        return False
    payload, checksum = sentence[1:].rsplit("*", 1)
    checksum = checksum[:2]
    if len(checksum) != 2:
        return False
    try:
        expected = int(checksum, 16)
    except ValueError:
        return False
    actual = 0
    for char in payload:
        actual ^= ord(char)
    return actual == expected


def _coordinate(value: str, hemisphere: str, degree_digits: int, maximum: float) -> float:
    if not value or len(value) <= degree_digits:
        raise ValueError("NMEA 坐标字段缺失。")
    degrees = int(value[:degree_digits])
    try:
        minutes = float(value[degree_digits:])
    except ValueError as exc:
        raise ValueError("NMEA 坐标分钟字段无效。") from exc
    if not math.isfinite(minutes) or not 0 <= minutes < 60:
        raise ValueError("NMEA 坐标分钟字段超出范围。")
    hemisphere = hemisphere.upper()
    allowed = {"N", "S"} if degree_digits == 2 else {"E", "W"}
    if hemisphere not in allowed:
        raise ValueError("NMEA 半球标记与坐标轴不匹配。")
    if degrees > maximum or (degrees == maximum and minutes != 0):
        raise ValueError("NMEA 坐标超出地理范围。")
    coordinate = degrees + minutes / 60.0
    if hemisphere in {"S", "W"}:
        coordinate = -coordinate
    return coordinate


def _nmea_time(value: str) -> time:
    if len(value) < 6:
        raise ValueError("NMEA UTC 时间字段无效。")
    base = datetime.strptime(value[:6], "%H%M%S")
    fraction = value.split(".", 1)[1] if "." in value else ""
    microsecond = int((fraction + "000000")[:6]) if fraction else 0
    return base.time().replace(microsecond=microsecond)


def parse_nmea_line(line: str) -> dict | None:
    """Parse one checksummed active RMC sentence; non-RMC sentences return None."""
    sentence = str(line or "").strip()
    if not sentence.startswith("$") or "*" not in sentence:
        raise ValueError("NMEA 语句缺少起始符或校验和。")
    if not _checksum_valid(sentence):
        raise ValueError("NMEA 校验和不匹配。")
    body = sentence[1:sentence.rfind("*")]
    fields = body.split(",")
    sentence_type = fields[0][-3:].upper()
    if sentence_type != "RMC":
        return None
    if len(fields) < 10:
        raise ValueError("RMC 字段数量不足。")
    if fields[2].upper() != "A":
        raise ValueError("RMC 状态不是有效定位（A）。")
    latitude = _coordinate(fields[3], fields[4], 2, 90)
    longitude = _coordinate(fields[5], fields[6], 3, 180)
    fix_date = datetime.strptime(fields[9], "%d%m%y").date()
    fix_time = _nmea_time(fields[1])
    observed = datetime.combine(fix_date, fix_time, tzinfo=timezone.utc)
    speed = float(fields[7]) if fields[7] else None
    course = float(fields[8]) if fields[8] else None
    if speed is not None and (not math.isfinite(speed) or speed < 0):
        raise ValueError("RMC 地面速度字段无效。")
    if course is not None and (not math.isfinite(course) or not 0 <= course <= 360):
        raise ValueError("RMC 航向字段超出 0–360 度范围。")
    return {
        "latitude": latitude,
        "longitude": longitude,
        "observed_at": observed.isoformat(timespec="milliseconds"),
        "source": "user-imported NMEA RMC",
        "sentence_type": fields[0],
        "status": "A",
        "speed_knots": speed,
        "course_deg": course,
    }


def parse_nmea_text(text: str) -> dict:
    fixes = []
    rejected = []
    lines_read = 0
    for line_number, line in enumerate(str(text or "").splitlines(), start=1):
        sentence = line.strip()
        if not sentence.startswith("$"):
            continue
        lines_read += 1
        try:
            fix = parse_nmea_line(sentence)
            if fix is not None:
                fix["line_number"] = line_number
                fixes.append(fix)
        except (ValueError, TypeError) as exc:
            rejected.append({"line_number": line_number, "reason": str(exc)})
    fixes.sort(key=lambda item: item["observed_at"])
    return {
        "fixes": fixes,
        "latest": fixes[-1] if fixes else None,
        "lines_read": lines_read,
        "rejected_count": len(rejected),
        "rejected": rejected,
    }


def parse_nmea_file(path: str | Path) -> dict:
    source = Path(path)
    report = parse_nmea_text(source.read_text(encoding="utf-8-sig", errors="replace"))
    report["source_file"] = str(source)
    return report

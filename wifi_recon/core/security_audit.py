"""Parse 802.11 security information elements and apply defensive-only rules."""
from __future__ import annotations

import re
import struct


CIPHER_NAMES = {
    1: "WEP40",
    2: "TKIP",
    4: "CCMP",
    5: "WEP104",
    8: "GCMP",
    9: "GCMP-256",
    10: "CCMP-256",
}
AKM_NAMES = {
    1: "802.1X",
    2: "PSK",
    3: "FT-802.1X",
    4: "FT-PSK",
    5: "802.1X-SHA256",
    6: "PSK-SHA256",
    8: "SAE",
    9: "FT-SAE",
    11: "Suite-B",
    12: "Suite-B-192",
    11: "Suite-B",
    12: "Suite-B-192",
    18: "OWE",
}


def _suite_type(value: bytes, expected_oui: bytes) -> int | None:
    if len(value) != 4 or value[:3] != expected_oui:
        return None
    return value[3]


def _parse_security_body(body: bytes, protocol: str) -> dict | None:
    """Decode the common WPA/RSN suite-count layout with strict bounds checks."""
    if len(body) < 8:
        return None
    offset = 0
    version = struct.unpack_from("<H", body, offset)[0]
    offset += 2
    oui = b"\x00\x0f\xac" if protocol == "RSN" else b"\x00\x50\xf2"
    group = _suite_type(body[offset:offset + 4], oui)
    offset += 4
    if offset + 2 > len(body):
        return None
    pairwise_count = struct.unpack_from("<H", body, offset)[0]
    offset += 2
    if pairwise_count > 64 or offset + pairwise_count * 4 + 2 > len(body):
        return None
    pairwise = []
    for _ in range(pairwise_count):
        suite = _suite_type(body[offset:offset + 4], oui)
        if suite is not None:
            pairwise.append(suite)
        offset += 4
    akm_count = struct.unpack_from("<H", body, offset)[0]
    offset += 2
    if akm_count > 64 or offset + akm_count * 4 > len(body):
        return None
    akms = []
    for _ in range(akm_count):
        suite = _suite_type(body[offset:offset + 4], oui)
        if suite is not None:
            akms.append(suite)
        offset += 4
    return {
        "protocol": protocol,
        "version": version,
        "group_cipher": group,
        "pairwise_ciphers": pairwise,
        "akm_suites": akms,
    }


def parse_security_information_elements(
    information_elements: bytes | bytearray | memoryview,
    privacy_enabled: bool | None = None,
) -> dict:
    """Parse RSN (WPA2/WPA3) and WPA vendor IEs; unknown data stays unknown."""
    data = bytes(information_elements or b"")
    protocols: list[str] = []
    parsed: list[dict] = []
    offset = 0
    while offset + 2 <= len(data):
        element_id = data[offset]
        length = data[offset + 1]
        start = offset + 2
        end = start + length
        if end > len(data):
            break
        body = data[start:end]
        if element_id == 48:
            result = _parse_security_body(body, "RSN")
            if result:
                protocols.append("RSN")
                parsed.append(result)
        elif element_id == 221 and len(body) >= 4 and body[:4] == b"\x00\x50\xf2\x01":
            result = _parse_security_body(body[4:], "WPA")
            if result:
                protocols.append("WPA")
                parsed.append(result)
        offset = end

    akm_values = {value for item in parsed for value in item["akm_suites"]}
    cipher_values = {
        value
        for item in parsed
        for value in ([item["group_cipher"]] + item["pairwise_ciphers"])
        if value is not None
    }
    cipher_names = sorted({CIPHER_NAMES.get(value, f"Cipher-{value}") for value in cipher_values})
    akm_names = sorted({AKM_NAMES.get(value, f"AKM-{value}") for value in akm_values})

    if "SAE" in akm_names and "PSK" in akm_names:
        authentication = "WPA2/WPA3 Transition"
    elif "SAE" in akm_names or "FT-SAE" in akm_names:
        authentication = "WPA3-Personal"
    elif "OWE" in akm_names:
        authentication = "OWE"
    elif "PSK" in akm_names or "PSK-SHA256" in akm_names or "FT-PSK" in akm_names:
        authentication = "WPA2-Personal" if "RSN" in protocols else "WPA-Personal"
    elif "Suite-B-192" in akm_names:
        authentication = "WPA3-Enterprise-192"
    elif "Suite-B" in akm_names:
        authentication = "WPA3-Enterprise"
    elif any("802.1X" in name for name in akm_names):
        authentication = "WPA2-Enterprise" if "RSN" in protocols else "WPA-Enterprise"
    elif protocols:
        authentication = f"{'/'.join(sorted(set(protocols)))} (AKM unknown)"
    elif privacy_enabled is False:
        authentication = "Open"
    elif privacy_enabled is True:
        authentication = "Legacy Privacy"
    else:
        authentication = "Unknown"

    if cipher_names:
        encryption = "/".join(cipher_names)
    elif authentication == "Open":
        encryption = "None"
    elif authentication == "Legacy Privacy":
        encryption = "Unknown"
    else:
        encryption = "Unknown"

    return {
        "authentication": authentication,
        "encryption": encryption,
        "security_protocols": sorted(set(protocols)),
        "akm_suites": akm_names,
        "cipher_suites": cipher_names,
        "privacy_enabled": privacy_enabled,
        "security_ie_present": bool(protocols),
    }


def _parse_integer_values(value) -> set[int]:
    values: set[int] = set()
    names = {
        "WEP40": 1, "TKIP": 2, "CCMP": 4, "CCMP-128": 4,
        "WEP104": 5, "GCMP": 8, "GCMP-128": 8, "GCMP-256": 9,
        "CCMP-256": 10, "802.1X": 1, "8021X": 1, "PSK": 2,
        "FT-802.1X": 3, "FT-PSK": 4, "802.1X-SHA256": 5,
        "PSK-SHA256": 6, "SAE": 8, "FT-SAE": 9, "OWE": 18,
    }
    for item in str(value or "").replace(";", ",").split(","):
        token = item.strip()
        if not token:
            continue
        if token.upper() in names:
            values.add(names[token.upper()])
            continue
        try:
            values.add(int(token, 0))
        except ValueError:
            try:
                values.add(int(token, 10))
            except ValueError:
                continue
    return values


def _suite_type_values(value, names: dict[int, str] | None = None) -> set[int]:
    result = _parse_integer_values(value)
    if result:
        return {item & 0xFF for item in result}
    text = str(value or "").casefold()
    if names:
        result = {
            number for number, label in names.items()
            if re.search(
                r"(?<![a-z0-9-])" + re.escape(label.casefold()) + r"(?![a-z0-9-])",
                text,
            )
        }
        if result:
            return result
    # Some TShark versions render a vendor suite as 00:50:f2:04.
    parts = re.findall(r"[0-9a-fA-F]{2}", str(value or ""))
    return {int(parts[-1], 16)} if len(parts) >= 4 else set()


def parse_tshark_security_fields(
    privacy_value="",
    rsn_akm_value="",
    rsn_pairwise_value="",
    rsn_group_value="",
    wpa_akm_value="",
    wpa_pairwise_value="",
    wpa_group_value="",
    rsn_version_value="",
) -> dict:
    """Interpret TShark-decoded Beacon/Probe Response security fields."""
    privacy = None
    if str(privacy_value).strip() in {"0", "False", "false"}:
        privacy = False
    elif str(privacy_value).strip() in {"1", "True", "true"}:
        privacy = True

    rsn_akms = _suite_type_values(rsn_akm_value, AKM_NAMES)
    wpa_akms = _suite_type_values(wpa_akm_value, AKM_NAMES)
    rsn_ciphers = (
        _suite_type_values(rsn_pairwise_value, CIPHER_NAMES)
        | _suite_type_values(rsn_group_value, CIPHER_NAMES)
    )
    wpa_ciphers = (
        _suite_type_values(wpa_pairwise_value, CIPHER_NAMES)
        | _suite_type_values(wpa_group_value, CIPHER_NAMES)
    )
    ciphers = rsn_ciphers | wpa_ciphers
    rsn_present = bool(
        rsn_akms or rsn_ciphers or str(rsn_akm_value or "").strip()
        or str(rsn_version_value or "").strip()
    )
    wpa_present = bool(wpa_akms or wpa_ciphers or str(wpa_akm_value or "").strip())
    cipher_names = sorted({CIPHER_NAMES.get(value, f"Cipher-{value}") for value in ciphers})

    if 8 in rsn_akms or 9 in rsn_akms:
        authentication = "WPA2/WPA3 Transition" if 2 in rsn_akms else "WPA3-Personal"
    elif 18 in rsn_akms:
        authentication = "OWE"
    elif rsn_akms & {2, 4, 6}:
        authentication = "WPA2-Personal"
    elif 12 in rsn_akms:
        authentication = "WPA3-Enterprise-192"
    elif 11 in rsn_akms:
        authentication = "WPA3-Enterprise"
    elif rsn_akms & {1, 3, 5}:
        authentication = "WPA2-Enterprise"
    elif wpa_akms & {2, 4}:
        authentication = "WPA-Personal"
    elif wpa_akms & {1, 3}:
        authentication = "WPA-Enterprise"
    elif rsn_present or wpa_present:
        protocols_unknown = []
        if rsn_present:
            protocols_unknown.append("RSN")
        if wpa_present:
            protocols_unknown.append("WPA")
        authentication = f"{'/'.join(protocols_unknown)} (AKM unknown)"
    elif rsn_present:
        authentication = "RSN (AKM unknown)"
    elif privacy is False:
        authentication = "Open"
    elif privacy is True:
        authentication = "Legacy Privacy"
    else:
        authentication = "Unknown"

    if cipher_names:
        encryption = "/".join(cipher_names)
    elif authentication == "Open":
        encryption = "None"
    else:
        encryption = "Unknown"
    protocols = []
    if rsn_present:
        protocols.append("RSN")
    if wpa_present:
        protocols.append("WPA")
    return {
        "authentication": authentication,
        "encryption": encryption,
        "security_protocols": protocols,
        "akm_suites": sorted(rsn_akms | wpa_akms),
        "cipher_suites": cipher_names,
        "privacy_enabled": privacy,
        "security_ie_present": bool(protocols),
    }


def audit_security(authentication: str, encryption: str) -> dict:
    """Return conservative defensive findings; unknown metadata is never treated as open."""
    auth = str(authentication or "").casefold()
    cipher = str(encryption or "").casefold()
    if "open" in auth or cipher in {"none", "open"}:
        return {
            "level": "HIGH", "label": "开放网络",
            "advice": "该 AP 未声明链路加密。避免在此网络上传输敏感信息；优先使用可信的加密网络。",
        }
    if "wep" in auth or "wep" in cipher:
        return {
            "level": "CRITICAL", "label": "WEP / 不安全加密",
            "advice": "WEP 已不安全，应升级到 WPA2-AES 或 WPA3。",
        }
    if "legacy privacy" in auth:
        return {
            "level": "MEDIUM", "label": "旧式隐私保护标记",
            "advice": "Beacon 设置了 Privacy bit，但未观察到 WPA/RSN IE；可能是 WEP 或驱动未提供完整 IE，需进一步核验，不能仅凭此断言为 WEP。",
        }
    if "tkip" in cipher:
        return {
            "level": "HIGH", "label": "TKIP 兼容加密",
            "advice": "TKIP 属于旧式加密套件；建议配置 WPA2-AES/CCMP 或 WPA3。",
        }
    if "rsn" in auth and "akm unknown" in auth:
        return {
            "level": "UNKNOWN", "label": "RSN 认证套件未完整解码",
            "advice": "观察到 RSN 信息元素，但认证套件字段不完整；不能据此断言具体 WPA2/WPA3 模式或风险等级。",
        }
    if "transition" in auth:
        return {
            "level": "MEDIUM", "label": "WPA2/WPA3 过渡模式",
            "advice": "该网络同时提供 WPA2-PSK 与 WPA3-SAE 兼容模式；旧客户端可能回退到 WPA2。条件允许时优先使用 WPA3-only 配置。",
        }
    if "wpa3" in auth or auth == "owe":
        return {
            "level": "LOW", "label": "现代无线安全配置",
            "advice": "观察到 WPA3/OWE 安全套件；仍应保持固件更新并使用强凭据。",
        }
    if "wpa" in auth and "wpa2" not in auth and "wpa3" not in auth:
        return {
            "level": "HIGH", "label": "旧版 WPA",
            "advice": "观察到旧版 WPA；建议升级到 WPA2-AES 或 WPA3。",
        }
    if "wpa2" in auth or "rsn" in auth:
        return {
            "level": "MEDIUM", "label": "WPA2/RSN 加密",
            "advice": "观察到 WPA2/RSN；优先使用 AES/CCMP，禁用 TKIP，并使用强密码。",
        }
    return {
        "level": "UNKNOWN", "label": "安全信息不足",
        "advice": "当前捕获没有足够的认证/加密信息；不要推断该网络是开放网络或已安全。",
    }

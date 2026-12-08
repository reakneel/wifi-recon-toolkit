def classify_security(authentication: str, encryption: str = "") -> dict:
    auth = (authentication or "").upper()
    enc = (encryption or "").upper()
    combined = f"{auth} {enc}"
    if "WEP" in combined:
        return {"level": "CRITICAL", "label": "WEP", "advice": "淘汰 WEP，迁移到 WPA2-AES 或 WPA3。"}
    if any(x in combined for x in ("OPEN", "开放", "NONE")) and not any(x in combined for x in ("WPA", "WEP")):
        return {"level": "HIGH", "label": "开放网络", "advice": "避免传输敏感信息；企业网络应启用强认证与加密。"}
    if "TKIP" in combined or auth.strip() == "WPA":
        return {"level": "HIGH", "label": "旧式 WPA/TKIP", "advice": "升级到 WPA2-AES 或 WPA3，并更新 AP 固件。"}
    if "WPA3" in combined:
        return {"level": "LOW", "label": "WPA3", "advice": "保持 AP 与客户端固件更新，并检查管理面安全。"}
    if "WPA2" in combined:
        return {"level": "MEDIUM", "label": "WPA2", "advice": "确认使用 AES/CCMP、强口令及最新固件。"}
    if "WPA" in combined:
        return {"level": "HIGH", "label": "WPA", "advice": "评估升级至 WPA2-AES 或 WPA3。"}
    return {"level": "UNKNOWN", "label": "未知", "advice": "无法识别安全类型，请人工核验 AP 配置。"}

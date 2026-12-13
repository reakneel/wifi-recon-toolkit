from wifi_recon.core.security_audit import audit_security


def classify_security(authentication: str, encryption: str = "") -> dict:
    """Compatibility entry point for the unified defensive 802.11 audit rules."""
    return audit_security(authentication, encryption)

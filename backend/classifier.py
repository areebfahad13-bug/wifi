"""Normalise raw authentication strings."""
WEIGHTS = {"OPEN": 0, "WEP": 20, "WPA_WPA2_PSK": 70, "WPA2_ENTERPRISE": 85, "WPA3_SAE": 100, "UNKNOWN": 50}

def classify(raw):
    s = raw.upper()
    if "WEP" in s:
        cat = "WEP"
    elif "OWE" in s:
        cat = "UNKNOWN"
    elif any(k in s for k in ("802.1X", "802_1X", "ENTERPRISE", "EAP")):
        cat = "WPA2_ENTERPRISE"
    elif "SAE" in s or "WPA3" in s:
        mixed = any(k in s for k in ("WPA2", "WPA1", "PSK"))
        cat = "WPA_WPA2_PSK" if mixed else "WPA3_SAE"
    elif "WPA" in s or "PSK" in s:
        cat = "WPA_WPA2_PSK"
    elif s.startswith("OPEN"):
        cat = "OPEN"
    else:
        cat = "UNKNOWN"
    return {"category": cat, "weight": WEIGHTS[cat], "tkip": "TKIP" in s}

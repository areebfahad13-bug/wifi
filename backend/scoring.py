"""Rule-based risk scoring."""
import re
from collections import defaultdict

DEFAULT_SSID = re.compile(r"^(tp-?link|netgear|linksys|d-?link|asus|belkin|tenda|jiofiber|airtel|default)"
                          r"([-_ ]?[0-9a-f]{2,6})?([-_ ]?(2\.4g|5g))?$", re.I)
BASE_ISSUES = {
    "OPEN": ("Open network: traffic is not encrypted by Wi-Fi.", "Enable WPA3-SAE, or WPA2-AES with a long passphrase."),
    "WEP": ("WEP is deprecated and can be broken quickly.", "Replace WEP with WPA3 or WPA2-AES. Retire devices that need WEP."),
    "WPA_WPA2_PSK": ("Pre-shared key mode allows offline guessing of weak passphrases.", "Use a long random passphrase and move to WPA3-SAE."),
    "WPA2_ENTERPRISE": ("Enterprise security depends on clients validating the server certificate.", "Enforce certificate validation on all clients."),
    "UNKNOWN": ("Security type could not be determined.", "Check the router configuration directly."),
}

def grade(score):
    return "A" if score >= 90 else "B" if score >= 75 else "C" if score >= 55 else "D" if score >= 35 else "F"

def score_all(aps, congestion):
    names = defaultdict(set)
    for a in aps:
        names[a["ssid"]].add(a["bssid"])
    for a in aps:
        items = []
        def add(points, issue, fix):
            items.append({"points": points, "issue": issue, "fix": fix})
        if a["category"] in BASE_ISSUES:
            add(100 - a["weight"], *BASE_ISSUES[a["category"]])
        total = a["weight"]
        def deduct(points, issue, fix):
            nonlocal total
            total -= points
            add(points, issue, fix)
        if a["tkip"]:
            deduct(10, "TKIP cipher is enabled and weaker than AES-CCMP.", "Disable TKIP and allow AES-CCMP only.")
        band = congestion.get("band24" if a["band"] == "2.4" else "band5", {}) if a["band"] != "6" else {}
        if band.get(a["channel"], 0) > 3.0:
            rec = congestion["recommended24" if a["band"] == "2.4" else "recommended5"]
            deduct(10, "Heavy channel congestion.", f"Move the access point to channel {rec}.")
        if DEFAULT_SSID.match(a["ssid"]):
            deduct(5, "SSID looks like a factory default.", "Rename the network and verify the admin password was changed.")
        if a["ssid"] != "[Hidden Network]" and len(names[a["ssid"]]) > 1:
            deduct(25, "Duplicate SSID on another BSSID (potential Evil Twin; mesh and dual-band routers also do this).",
                   "Confirm every BSSID belongs to your equipment.")
        a["score"] = max(0, total)
        a["grade"] = grade(a["score"])
        a["findings"] = items
    return aps

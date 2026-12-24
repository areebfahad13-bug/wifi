"""Enumerate access points with OS utilities. English-language OS output is assumed."""
import platform, re, shutil, subprocess

HIDDEN = "[Hidden Network]"

class ScanError(Exception):
    pass

def _run(cmd):
    if not shutil.which(cmd[0]):
        raise ScanError(f"Required utility '{cmd[0]}' was not found.")
    try:
        p = subprocess.run(cmd, capture_output=True, text=True, errors="replace", timeout=30)
    except (subprocess.TimeoutExpired, OSError) as exc:
        raise ScanError(f"{cmd[0]} failed: {exc}")
    if p.returncode != 0:
        msg = (p.stderr or p.stdout).strip()[:300]
        raise ScanError(f"Wireless scan failed. Check that the adapter is enabled. {msg}")
    return p.stdout

def _ap(ssid, bssid, channel, signal, auth, band=None):
    if band is None:
        band = "2.4" if channel <= 14 else "5"
    return {"ssid": ssid if ssid.strip("\x00 ") else HIDDEN, "bssid": bssid.upper(), "channel": channel,
            "band": band, "signal": signal, "rssi": int(signal / 2 - 100), "auth": auth.strip() or "Open"}

def parse_netsh(out):
    aps, ssid, auth, cipher, cur = [], "", "", "", None
    for line in out.splitlines():
        key, sep, val = line.partition(":")
        if not sep:
            continue
        key, val = key.strip(), val.strip()
        if re.match(r"SSID \d+$", key):
            ssid, auth, cipher, cur = val, "", "", None
        elif key == "Authentication":
            auth = val
        elif key == "Encryption":
            cipher = val
        elif re.match(r"BSSID \d+$", key):
            cur = {"bssid": val, "signal": 0, "channel": 0, "band": None, "ssid": ssid, "auth": f"{auth} {cipher}"}
            aps.append(cur)
        elif cur and key == "Signal":
            cur["signal"] = int(val.rstrip("%") or 0)
        elif cur and key == "Channel":
            cur["channel"] = int(val)
        elif cur and key == "Band":
            cur["band"] = val.split()[0]
    return [_ap(**a) for a in aps]

def parse_nmcli(out):
    aps = []
    for line in out.splitlines():
        f = [re.sub(r"\\(.)", r"\1", x) for x in re.split(r"(?<!\\):", line)]
        if len(f) < 8:
            continue
        ssid, bssid, chan, freq, sig, sec, wpa, rsn = f[:8]
        mhz = int(freq.split()[0])
        band = "2.4" if mhz < 3000 else "5" if mhz < 5925 else "6"
        aps.append(_ap(ssid, bssid, int(chan), int(sig), f"{sec} {wpa} {rsn}".replace("(none)", ""), band))
    return aps

def parse_iw(out):
    aps = []
    for block in re.split(r"(?m)^BSS ", out)[1:]:
        def get(pat, default=""):
            m = re.search(pat, block)
            return m.group(1) if m else default
        mhz = int(float(get(r"freq: ([\d.]+)", "0")))
        chan = 14 if mhz == 2484 else (mhz - 2407) // 5 if mhz < 3000 else (mhz - 5000) // 5 if mhz < 5925 else (mhz - 5950) // 5
        rssi = float(get(r"signal: (-?[\d.]+)", "-100"))
        parts = [p for p, tag in (("WPA2", "RSN:"), ("WPA", "WPA:")) if tag in block]
        parts += re.findall(r"(?:Authentication suites|ciphers): (.+)", block)
        if not parts:
            parts = ["WEP" if "Privacy" in block else "Open"]
        ap = _ap(get(r"SSID: (.*)"), block[:17], chan, max(0, min(100, int((rssi + 100) * 2))), " ".join(parts),
                 "2.4" if mhz < 3000 else "5" if mhz < 5925 else "6")
        ap["rssi"] = int(rssi)
        aps.append(ap)
    return aps

def scan():
    system = platform.system()
    if system == "Windows":
        return parse_netsh(_run(["netsh", "wlan", "show", "networks", "mode=bssid"]))
    if system != "Linux":
        raise ScanError(f"{system} is not supported. Use Windows or Linux.")
    if shutil.which("nmcli"):
        return parse_nmcli(_run(["nmcli", "-t", "-f", "SSID,BSSID,CHAN,FREQ,SIGNAL,SECURITY,WPA-FLAGS,RSN-FLAGS",
                                 "device", "wifi", "list", "--rescan", "yes"]))
    ifaces = re.findall(r"Interface (\S+)", _run(["iw", "dev"]))
    if not ifaces:
        raise ScanError("No wireless adapter was found.")
    return parse_iw(_run(["iw", "dev", ifaces[0], "scan"]))

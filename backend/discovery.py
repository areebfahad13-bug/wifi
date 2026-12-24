"""ARP host discovery on the local /24. Run only on networks you are authorised to test."""
import csv, ctypes, ipaddress, os, platform, socket
from pathlib import Path

OUI = Path(__file__).resolve().parent.parent / "oui_lookup.csv"

def is_privileged():
    try:
        if platform.system() == "Windows":
            return bool(ctypes.windll.shell32.IsUserAnAdmin())
        return os.geteuid() == 0
    except (AttributeError, OSError):
        return False

def vendor(mac, table):
    if int(mac[:2], 16) & 2:
        return "Unknown / Randomised MAC"
    return table.get(mac.upper()[:8], "Unknown vendor")

def discover():
    if not is_privileged():
        return {"status": "unprivileged", "message": "Host discovery is disabled without elevated privileges.", "hosts": []}
    try:
        from scapy.all import ARP, Ether, conf, srp
        table = {}
        if OUI.exists():
            with OUI.open(newline="", encoding="utf-8") as f:
                table = {r["prefix"].upper(): r["vendor"] for r in csv.DictReader(f)}
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.connect(("8.8.8.8", 80))  # selects the default route; sends no packet
            ip = s.getsockname()[0]
        net = str(ipaddress.ip_network(f"{ip}/24", strict=False))
        iface = conf.route.route("8.8.8.8")[0]
        answered, _ = srp(Ether(dst="ff:ff:ff:ff:ff:ff") / ARP(pdst=net), timeout=3, iface=iface, verbose=False)
        hosts = [{"ip": r.psrc, "mac": r.hwsrc.upper(), "vendor": vendor(r.hwsrc, table),
                  "latency_ms": round(max(0, float(r.time - q.sent_time)) * 1000, 1) if q.sent_time else None}
                 for q, r in answered]
        hosts.sort(key=lambda h: ipaddress.ip_address(h["ip"]))
        return {"status": "ok", "message": f"Scanned {net}", "hosts": hosts}
    except Exception as exc:
        return {"status": "error", "message": f"Host discovery unavailable: {exc}. On Windows, install Npcap.", "hosts": []}

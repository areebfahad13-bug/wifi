"""CSV, TXT and printable HTML reports."""
import csv, io
from html import escape
from tabulate import tabulate

def safe(v):
    """Neutralise spreadsheet formulas and control characters (SSIDs are attacker-controlled)."""
    s = "".join(c if c.isprintable() else "?" for c in str(v))
    return "'" + s if s.startswith(("=", "+", "-", "@")) and not isinstance(v, (int, float)) else s

def sections(r):
    nets = r["networks"]
    dist = [[g, sum(n["grade"] == g for n in nets)] for g in "ABCDF"]
    cong = r["congestion"]
    summary = [["Scan time", r["timestamp"]], ["Access points", len(nets)],
               ["High risk (D/F)", sum(n["grade"] in "DF" for n in nets)],
               ["Recommended 2.4 GHz channel", cong["recommended24"]],
               ["Recommended 5 GHz channel", cong["recommended5"]],
               ["Scan error", r["error"] or "None"], ["Host discovery", r["discovery"]["message"]]]
    return [
        ("Executive summary", ["Item", "Value"], summary),
        ("Risk distribution", ["Grade", "Networks"], dist),
        ("Networks", ["SSID", "BSSID", "Band", "Channel", "dBm", "Security", "Score", "Grade"],
         [[n[k] for k in ("ssid", "bssid", "band", "channel", "rssi", "category", "score", "grade")] for n in nets]),
        ("Flagged issues", ["SSID", "BSSID", "Issue", "Remediation"],
         [[n["ssid"], n["bssid"], f["issue"], f["fix"]] for n in nets for f in n["findings"]]),
        ("Channel congestion", ["Band", "Channel", "Score"],
         [[b, c, v] for b, key in (("2.4", "band24"), ("5", "band5")) for c, v in cong[key].items() if v]),
        ("Local hosts", ["IP", "MAC", "Vendor", "Latency ms"],
         [[h[k] for k in ("ip", "mac", "vendor", "latency_ms")] for h in r["devices"]]),
    ]

def to_csv(r):
    out = io.StringIO()
    w = csv.writer(out)
    for title, head, rows in sections(r):
        w.writerows([[title], head, *[[safe(c) for c in row] for row in rows], []])
    return out.getvalue()

def to_txt(r):
    return "\n\n".join(f"{t.upper()}\n" + (tabulate([[safe(c) for c in x] for x in rows], head, disable_numparse=True)
                       if rows else "No data.") for t, head, rows in sections(r))

def to_html(r):
    body = ""
    for t, head, rows in sections(r):
        cells = "".join("<tr>" + "".join(f"<td>{escape(str(c))}</td>" for c in x) + "</tr>" for x in rows)
        body += f"<h2>{t}</h2><table><tr>{''.join(f'<th>{h}</th>' for h in head)}</tr>{cells}</table>"
    return ("<!doctype html><meta charset=utf-8><title>Wi-Fi security report</title><style>"
            "body{font:12px Inter,Arial,sans-serif;color:#0f172a;margin:24px}table{width:100%;border-collapse:collapse}"
            "td,th{border:1px solid #cbd5e1;padding:4px 6px;text-align:left;overflow-wrap:anywhere}</style>"
            f"<h1>Wi-Fi Security Report</h1><p>Use the browser Print command to save as PDF.</p>{body}")

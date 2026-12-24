# Wi-Fi Security Scanner & Network Analyzer

## Run
- Windows: `run.bat` (run as administrator for host discovery; install Npcap first).
- Linux: `./run.sh`, or `sudo ./run.sh` for host discovery. Needs `nmcli` or `iw` (`iw` scanning needs root).

Open http://127.0.0.1:8000. Requires Python 3.10+. The server listens on localhost only.

Use host discovery only on networks you own or have written permission to test.

## Limits
- `netsh` parsing assumes English Windows. Recent Windows versions may require Location services.
- Windows may report WPA2/WPA3 transitional networks as a single type.
- Host discovery scans the /24 of the default-route interface.
- 5 GHz congestion ignores channel width. 6 GHz networks are listed but not charted.
- Evil Twin flags are heuristic: mesh and dual-band routers share an SSID too.
- `oui_lookup.csv` is a starter table. Extend it from the IEEE OUI registry.
- Fonts, Chart.js and Lucide load from CDNs; charts and icons need internet access.

## API
`POST /api/scan`, `GET /api/status`, `GET /api/export/{csv|txt|html}`

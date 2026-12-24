import platform, threading
from datetime import datetime
from pathlib import Path
from fastapi import FastAPI, HTTPException
from fastapi.responses import FileResponse, HTMLResponse, Response
from fastapi.staticfiles import StaticFiles
from starlette.middleware.trustedhost import TrustedHostMiddleware
from . import classifier, congestion, discovery, reporter, scanner, scoring

FRONT = Path(__file__).resolve().parent.parent / "frontend"
app = FastAPI(title="Wi-Fi Security Scanner & Network Analyzer")
app.add_middleware(TrustedHostMiddleware, allowed_hosts=["127.0.0.1", "localhost"])
state = {"report": None}
lock = threading.Lock()

def privilege():
    return {"os": platform.system(), "elevated": discovery.is_privileged()}

@app.get("/api/status")
def status():
    return {"privilege": privilege(), "report": state["report"]}

@app.post("/api/scan")
def scan():
    with lock:
        error, aps = None, []
        try:
            aps = scanner.scan()
        except scanner.ScanError as exc:
            error = str(exc)
        except Exception as exc:
            error = f"Could not read scan output: {exc}"
        for a in aps:
            a.update(classifier.classify(a["auth"]))
        cong = congestion.analyze(aps)
        scoring.score_all(aps, cong)
        found = discovery.discover()
        state["report"] = {"timestamp": datetime.now().astimezone().isoformat(timespec="seconds"),
                           "privilege": privilege(), "error": error, "networks": aps, "congestion": cong,
                           "recommended_channel": cong["recommended"], "discovery": found, "devices": found["hosts"]}
        return state["report"]

@app.get("/api/export/{kind}")
def export(kind: str):
    r = state["report"]
    if not r:
        raise HTTPException(404, "Run a scan before exporting.")
    if kind == "html":
        return HTMLResponse(reporter.to_html(r))
    if kind not in ("csv", "txt"):
        raise HTTPException(404, "Unknown format.")
    data = reporter.to_csv(r) if kind == "csv" else reporter.to_txt(r)
    return Response(data, media_type="text/csv" if kind == "csv" else "text/plain",
                    headers={"Content-Disposition": f'attachment; filename="wifi-report.{kind}"'})

app.mount("/static", StaticFiles(directory=FRONT), name="static")

@app.get("/")
def index():
    return FileResponse(FRONT / "index.html")

if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host="127.0.0.1", port=8000)

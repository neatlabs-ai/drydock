"""DRYDOCK — Full-Hull Repository Auditor for the Defense Industrial Base.

Security 360, LLC DBA NEATLABS(TM)
Powered by the MANIFEST (dependency exposure) and GANTRY (pipeline security)
engines. Drop a lockfile, a workflow, an SBOM, or an entire repo zip.

Zero-Custody: files are parsed in memory per-request and never written to
disk or logged. In online mode only package name/version tuples leave the
host (dependency engine); the pipeline engine makes no network calls.

Run:  python app.py    (or: uvicorn app:app --host 127.0.0.1 --port 8470)
"""
from __future__ import annotations

import sys

if sys.version_info < (3, 10):
    sys.exit("DRYDOCK requires Python 3.10 or newer. "
             f"You are running {sys.version.split()[0]}.")

import time
from collections import defaultdict, deque
from pathlib import Path

from fastapi import FastAPI, File, Form, UploadFile, HTTPException, Request
from fastapi.responses import HTMLResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel

from starlette.middleware.trustedhost import TrustedHostMiddleware

from router import scan_payload, RouteError
from report import render_report
from engines.manifest import scanner as dep_scanner, corpus
from engines.gantry import checks as wf_checks

ROOT = Path(__file__).resolve().parent
MAX_BYTES = 64 * 1024 * 1024
RATE_WINDOW, RATE_MAX = 60.0, 30

__version__ = "1.1.0"

app = FastAPI(title="DRYDOCK", docs_url=None, redoc_url=None)

# DNS-rebinding protection: a malicious site can point its own DNS at
# 127.0.0.1 and read responses same-origin unless the Host header is checked.
app.add_middleware(TrustedHostMiddleware,
                   allowed_hosts=["127.0.0.1", "localhost", "testserver"])


@app.middleware("http")
async def security_headers(request: Request, call_next):
    resp = await call_next(request)
    resp.headers["X-Content-Type-Options"] = "nosniff"
    resp.headers["X-Frame-Options"] = "DENY"
    resp.headers["Referrer-Policy"] = "no-referrer"
    resp.headers["Content-Security-Policy"] = (
        "default-src 'self'; style-src 'self' 'unsafe-inline'; "
        "img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'")
    return resp

_hits: dict[str, deque] = defaultdict(deque)


def _rate_limit(request: Request):
    ip = request.client.host if request.client else "unknown"
    now = time.monotonic()
    q = _hits[ip]
    while q and now - q[0] > RATE_WINDOW:
        q.popleft()
    if len(q) >= RATE_MAX:
        raise HTTPException(429, "Rate limit: 30 scans per minute. Pause briefly and retry.")
    q.append(now)
    if len(_hits) > 1024:  # bound tracker memory
        _hits.clear()


@app.post("/api/scan")
async def api_scan(
    request: Request,
    file: UploadFile | None = File(default=None),
    text: str | None = Form(default=None),
    filename: str | None = Form(default=None),
    online: bool = Form(default=True),
):
    _rate_limit(request)

    if file is not None:
        payload = await file.read()
        name = file.filename or ""
    elif text:
        payload = text.encode()
        name = filename or ""
    else:
        raise HTTPException(400, "Provide a file, a repo zip, or pasted content")
    if len(payload) > MAX_BYTES:
        raise HTTPException(413, "Input exceeds 64 MB limit")

    try:
        result = await scan_payload(name, payload, online=online)
    except RouteError as e:
        raise HTTPException(422, str(e))
    except Exception as e:
        raise HTTPException(422, f"Could not process input: {type(e).__name__}: {e}")

    result["source_name"] = name or "(pasted content)"
    return JSONResponse(result)


class ReportRequest(BaseModel):
    report: dict


@app.post("/api/report", response_class=HTMLResponse)
async def api_report(body: ReportRequest):
    r = body.report
    required = ("verdict", "controls", "scanned_at", "mode", "forward_reference")
    if not all(k in r for k in required) or not (r.get("dependencies") or r.get("pipeline")):
        raise HTTPException(422, "Not a DRYDOCK scan result")
    r.setdefault("source_name", "(unspecified)")
    r.setdefault("watch_context", [])
    return HTMLResponse(render_report(r))


@app.get("/api/health")
async def health():
    from datetime import date
    cm = corpus.meta()
    stale_days = None
    try:
        compiled = date.fromisoformat(cm.get("compiled", ""))
        stale_days = (date.today() - compiled).days
    except ValueError:
        pass
    return {
        "ok": True,
        "version": __version__,
        "corpus_age_days": stale_days,
        "corpus_stale": bool(stale_days and stale_days > 60),
        "engines": {
            "manifest": {"seed_version": dep_scanner.IOC["meta"]["version"],
                         "corpus_packages": cm.get("packages", 0),
                         "corpus_compiled": cm.get("compiled", "")},
            "gantry": {"ioc_version": wf_checks.IOC["meta"]["version"],
                       "checks": len(wf_checks.CMMC["finding_map"])},
        },
    }


app.mount("/", StaticFiles(directory=ROOT / "static", html=True), name="static")


if __name__ == "__main__":
    import webbrowser
    import uvicorn

    host, port = "127.0.0.1", 8470
    print()
    print("  DRYDOCK — Full-Hull Repository Auditor for the DIB")
    print("  MANIFEST engine (dependencies) + GANTRY engine (pipeline)")
    print("  Security 360, LLC DBA NEATLABS(TM)")
    print(f"  Open:  http://{host}:{port}   (Ctrl+C to stop)")
    print()
    try:
        webbrowser.open(f"http://{host}:{port}")
    except Exception:
        pass
    uvicorn.run(app, host=host, port=port, log_level="warning")

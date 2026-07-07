"""DRYDOCK test suite. Engine internals are covered by their own suites;
this covers routing, result combination, the API, and the combined report."""
import io
import json
import zipfile

import pytest
from fastapi.testclient import TestClient

from router import scan_payload, RouteError, _combined_verdict
from app import app

client = TestClient(app)

VULN_WF = open("samples/vulnerable-workflow.yml", "rb").read()
HARD_WF = open("samples/hardened-workflow.yml", "rb").read()
VULN_LOCK = open("samples/demo-package-lock.json", "rb").read()


def make_zip(entries: dict) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        for name, data in entries.items():
            z.writestr(name, data)
    return buf.getvalue()


# ---------------------------------------------------------------- routing

@pytest.mark.asyncio
async def test_route_lockfile():
    r = await scan_payload("requirements.txt", b"ctx==0.1.2\n", online=False)
    assert r["mode"] == "dependencies" and r["pipeline"] is None
    assert r["verdict"]["code"] == "EXPOSURE"


@pytest.mark.asyncio
async def test_route_workflow():
    r = await scan_payload("ci.yml", VULN_WF, online=False)
    assert r["mode"] == "pipeline" and r["dependencies"] is None
    assert r["verdict"]["code"] == "EXPOSURE"


@pytest.mark.asyncio
async def test_route_workflow_by_content_without_yml_name():
    r = await scan_payload("pasted", VULN_WF, online=False)
    assert r["mode"] == "pipeline"


@pytest.mark.asyncio
async def test_route_sbom_to_dependencies():
    sbom = json.dumps({"bomFormat": "CycloneDX", "components": [
        {"name": "lodash", "purl": "pkg:npm/lodash@4.17.21"}]}).encode()
    r = await scan_payload("bom.json", sbom, online=False)
    assert r["mode"] == "dependencies"
    assert r["verdict"]["code"] == "CLEAR"


@pytest.mark.asyncio
async def test_route_garbage_raises():
    with pytest.raises(RouteError):
        await scan_payload("mystery.txt", b"certainly not scannable", online=False)


# ---------------------------------------------------------------- zip / combined

@pytest.mark.asyncio
async def test_repo_zip_combined():
    payload = make_zip({
        "repo/package-lock.json": VULN_LOCK,
        "repo/.github/workflows/ci.yml": VULN_WF,
    })
    r = await scan_payload("repo.zip", payload, online=False)
    assert r["mode"] == "combined"
    assert r["verdict"]["code"] == "EXPOSURE"
    assert "MALICIOUS PACKAGE" in r["verdict"]["label"]
    assert "COMPROMISED ACTION" in r["verdict"]["label"]
    ids = {c["id"] for c in r["controls"]}
    assert "IA.L2-3.5.10" in ids and "RA.L2-3.11.2" in ids  # from both engines
    campaigns = [w["campaign"] for w in r["watch_context"]]
    assert len(campaigns) == len(set(campaigns))  # deduped


@pytest.mark.asyncio
async def test_zip_workflows_only():
    payload = make_zip({".github/workflows/ci.yml": HARD_WF})
    r = await scan_payload("repo.zip", payload, online=False)
    assert r["mode"] == "pipeline" and r["verdict"]["code"] == "CLEAR"


@pytest.mark.asyncio
async def test_zip_lockfiles_merged_across_files():
    payload = make_zip({
        "a/requirements.txt": b"ctx==0.1.2\n",
        "b/requirements.txt": b"requests==2.31.0\n",
    })
    r = await scan_payload("repo.zip", payload, online=False)
    assert r["mode"] == "dependencies"
    assert r["dependencies"]["dependency_count"] == 2
    srcs = {f["source"] for f in r["dependencies"]["findings"]}
    assert "a/requirements.txt" in srcs


@pytest.mark.asyncio
async def test_zip_skips_node_modules():
    payload = make_zip({
        "node_modules/evil/package-lock.json": VULN_LOCK,
        ".github/workflows/ci.yml": HARD_WF,
    })
    r = await scan_payload("repo.zip", payload, online=False)
    assert r["mode"] == "pipeline"  # vendored lockfile ignored


@pytest.mark.asyncio
async def test_zip_empty_raises():
    with pytest.raises(RouteError):
        await scan_payload("repo.zip", make_zip({"README.md": b"hi"}), online=False)


@pytest.mark.asyncio
async def test_clean_repo_clear():
    payload = make_zip({
        "requirements.txt": b"requests==2.31.0\npandas==2.1.4\n",
        ".github/workflows/ci.yml": HARD_WF,
    })
    r = await scan_payload("repo.zip", payload, online=False)
    assert r["mode"] == "combined"
    assert r["verdict"]["code"] == "CLEAR"
    assert "DEPENDENCIES AND PIPELINE CLEAR" in r["verdict"]["label"]


def test_combined_verdict_escalation():
    dep = {"verdict": {"code": "REVIEW"}, "findings": [], "osv": {"online": True}}
    pipe = {"verdict": {"code": "ELEVATED"}, "findings": []}
    v = _combined_verdict(dep, pipe)
    assert v["code"] == "ELEVATED"


# ---------------------------------------------------------------- API

def test_api_health_engines():
    r = client.get("/api/health").json()
    assert r["engines"]["manifest"]["corpus_packages"] > 100000
    assert r["engines"]["gantry"]["checks"] >= 10


def test_api_scan_repo_zip():
    payload = make_zip({
        "package-lock.json": VULN_LOCK,
        ".github/workflows/ci.yml": VULN_WF,
    })
    r = client.post("/api/scan", files={"file": ("repo.zip", payload)},
                    data={"online": "false"})
    assert r.status_code == 200
    body = r.json()
    assert body["mode"] == "combined" and body["verdict"]["code"] == "EXPOSURE"


def test_api_scan_paste_workflow():
    r = client.post("/api/scan", data={"text": VULN_WF.decode(), "online": "false"})
    assert r.status_code == 200 and r.json()["mode"] == "pipeline"


def test_api_rejects_garbage():
    r = client.post("/api/scan", data={"text": "nope", "online": "false"})
    assert r.status_code == 422


def test_api_combined_report_roundtrip():
    payload = make_zip({
        "package-lock.json": VULN_LOCK,
        ".github/workflows/ci.yml": VULN_WF,
    })
    scan = client.post("/api/scan", files={"file": ("repo.zip", payload)},
                       data={"online": "false"}).json()
    r = client.post("/api/report", json={"report": scan})
    assert r.status_code == 200
    for marker in ("REPOSITORY EXPOSURE", "MANIFEST ENGINE", "GANTRY ENGINE",
                   "ASSESSOR PERSPECTIVE", "tj-actions/changed-files"):
        assert marker in r.text, marker
    assert "<script" not in r.text.lower()


def test_api_report_rejects_non_report():
    r = client.post("/api/report", json={"report": {"foo": 1}})
    assert r.status_code == 422


@pytest.mark.asyncio
async def test_fixture_paths_annotated():
    payload = make_zip({
        "samples/demo-requirements.txt": b"ctx==0.1.2\n",
        "requirements.txt": b"requests==2.31.0\n",
    })
    r = await scan_payload("repo.zip", payload, online=False)
    fixture = [f for f in r["dependencies"]["findings"] if f.get("fixture_hint")]
    assert fixture and all("samples/" in f["source"] for f in fixture)
    assert "sample/fixture paths" in r["dependencies"]["verdict"]["guidance"]
    assert "sample/fixture paths" in r["verdict"]["guidance"] or r["mode"] != "combined"


@pytest.mark.asyncio
async def test_production_paths_not_annotated():
    payload = make_zip({"requirements.txt": b"ctx==0.1.2\n"})
    r = await scan_payload("repo.zip", payload, online=False)
    assert not any(f.get("fixture_hint") for f in r["dependencies"]["findings"])


# ---------------------------------------------------------------- hardening

@pytest.mark.asyncio
async def test_zip_bomb_entry_rejected():
    # 30 MB of zeros compresses to ~30 KB; per-entry cap must skip it
    bomb = make_zip({"requirements.txt": b"\x00" * (30 * 1024 * 1024),
                     ".github/workflows/ci.yml": HARD_WF})
    r = await scan_payload("repo.zip", bomb, online=False)
    assert r["mode"] == "pipeline"  # oversized lockfile skipped, workflow scanned


@pytest.mark.asyncio
async def test_zip_bomb_total_budget():
    entries = {f"dir{i}/requirements.txt": b"\x00" * (20 * 1024 * 1024)
               for i in range(20)}  # 400 MB decompressed total
    with pytest.raises(RouteError):
        await scan_payload("repo.zip", make_zip(entries), online=False)


def test_report_escapes_hostile_verdict_label():
    scan = client.post("/api/scan",
                       data={"text": "ctx==0.1.2", "online": "false"}).json()
    scan["dependencies"]["verdict"]["label"] = "<script>alert(1)</script>"
    scan["verdict"]["label"] = "<img src=x onerror=alert(1)>"
    r = client.post("/api/report", json={"report": scan})
    assert r.status_code == 200
    assert "<script>alert(1)</script>" not in r.text
    assert "<img src=x" not in r.text
    assert "&lt;script&gt;" in r.text


def test_dns_rebinding_host_rejected():
    r = client.get("/api/health", headers={"host": "evil.example.com"})
    assert r.status_code == 400


def test_security_headers_present():
    r = client.get("/api/health")
    assert r.headers.get("X-Content-Type-Options") == "nosniff"
    assert "default-src 'self'" in r.headers.get("Content-Security-Policy", "")


def test_ci_workflow_passes_own_audit():
    from engines.gantry import parsers as wfp, checks as wfc
    wfs = wfp.parse_input(".github/workflows/ci.yml",
                          open(".github/workflows/ci.yml", "rb").read())
    r = wfc.scan(wfs)
    bad = [f for f in r["findings"] if f["severity"] not in ("INFO", "LOW")]
    assert not bad, [f["title"] for f in bad]


def test_no_external_urls_in_ui():
    html = open("static/index.html").read()
    js = open("static/app.js").read()
    css = open("static/styles.css").read()
    for blob, name in ((html, "index.html"), (js, "app.js"), (css, "styles.css")):
        assert "https://fonts" not in blob and "http://" not in blob, name
        assert "cdn." not in blob, name


# ---------------------------------------------------------------- FP calibration
# (field-driven: scapy flagged as scipy squat on a real repo, 2026-07-07)

@pytest.mark.asyncio
async def test_scapy_not_flagged_as_scipy_squat():
    r = await scan_payload("requirements.txt", b"scapy==2.5.0\nscipy==1.11.4\n",
                           online=False)
    assert not any(f["type"] == "TYPOSQUAT_SUSPECT"
                   for f in r["dependencies"]["findings"])


@pytest.mark.asyncio
async def test_real_squats_still_flagged_after_exemptions():
    lock = json.dumps({"lockfileVersion": 3, "packages": {
        "node_modules/loadsh": {"version": "0.0.4",
            "resolved": "https://registry.npmjs.org/loadsh/-/loadsh-0.0.4.tgz",
            "integrity": "sha512-x"}}}).encode()
    r = await scan_payload("package-lock.json", lock, online=False)
    assert any(f["type"] == "TYPOSQUAT_SUSPECT" and f["package"] == "loadsh"
               for f in r["dependencies"]["findings"])


def test_known_list_loaded_and_sane():
    from engines.manifest.scanner import KNOWN
    assert len(KNOWN.get("PyPI", ())) > 10000
    assert len(KNOWN.get("npm", ())) > 10000
    assert "scapy" in KNOWN["PyPI"]
    assert "loadsh" not in KNOWN["npm"]        # real squat must stay flaggable
    assert "easy-day-js" not in KNOWN["npm"]   # DPRK squat must stay flaggable

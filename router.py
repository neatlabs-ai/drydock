"""DRYDOCK unified layer: classifies input, routes to the MANIFEST
(dependencies) and GANTRY (pipeline) engines, and combines results into a
single repository verdict.
"""
from __future__ import annotations

import io
import re
import zipfile
from datetime import datetime, timezone

from engines.manifest import parsers as dep_parsers
from engines.manifest import scanner as dep_scanner
from engines.gantry import parsers as wf_parsers
from engines.gantry import checks as wf_checks


class RouteError(Exception):
    pass


MAX_ENTRY_UNCOMPRESSED = 24 * 1024 * 1024    # per-file decompressed cap
MAX_TOTAL_UNCOMPRESSED = 256 * 1024 * 1024   # whole-archive decompressed budget


LOCKFILE_TOKENS = ("package-lock.json", "npm-shrinkwrap.json", "yarn.lock",
                   "pnpm-lock", "requirements", "poetry.lock", "pipfile.lock",
                   "go.sum", "go.mod", "composer.lock", "gemfile.lock",
                   "cargo.lock", "packages.lock.json", "bom.json", "cyclonedx",
                   ".cdx.json", "spdx")
WF_PATH = re.compile(r"(^|/)\.github/workflows/[^/]+\.ya?ml$", re.I)
SKIP_DIRS = ("node_modules/", "vendor/", ".git/", "dist/", "build/",
             "venv/", ".venv/", "site-packages/")
FIXTURE_PATH = re.compile(
    r"(^|/)(samples?|fixtures?|testdata|test[-_]?data|demos?|examples?|__tests__|mocks?)/", re.I)


def _is_lockfile(name: str) -> bool:
    base = name.rsplit("/", 1)[-1].lower()
    return any(t in base for t in LOCKFILE_TOKENS)


def _skip(name: str) -> bool:
    low = name.lower()
    return any(s in low for s in SKIP_DIRS)


# ---------------------------------------------------------------- dependency merge

def _merge_dependency_results(results: list[tuple[str, dict]]) -> dict:
    """Merge per-lockfile MANIFEST scans into one dependency-side result.
    results: [(source_filename, scan_result), ...]"""
    if len(results) == 1:
        src, r = results[0]
        for f in r["findings"]:
            f["source"] = src
        r["sources"] = [src]
        return r

    findings, ecosystems, sources = [], set(), []
    dep_count = 0
    online = False
    base = results[0][1]
    for src, r in results:
        for f in r["findings"]:
            f["source"] = src
        findings += r["findings"]
        ecosystems |= set(r["ecosystems"])
        dep_count += r["dependency_count"]
        online = online or r["osv"]["online"]
        sources.append(src)

    findings.sort(key=lambda f: (-dep_scanner.SEVERITY_RANK.get(f["severity"], 0),
                                 f["package"]))
    control_hits: dict[str, dict] = {}
    for f in findings:
        if f["severity"] == "INFO":
            continue
        for c in f["controls"]:
            slot = control_hits.setdefault(
                c, {"count": 0, **dep_scanner.CMMC["controls"][c], "id": c})
            slot["count"] += 1

    merged = dict(base)
    merged.update({
        "format": f"{len(results)} manifests",
        "dependency_count": dep_count,
        "ecosystems": sorted(ecosystems),
        "osv": {"online": online, "error": None if online else base["osv"]["error"]},
        "verdict": dep_scanner.compute_verdict(findings, online),
        "findings": findings,
        "controls": sorted(control_hits.values(), key=lambda c: c["id"]),
        "sources": sources,
    })
    return merged


# ---------------------------------------------------------------- combined verdict

def _combined_verdict(dep: dict | None, pipe: dict | None) -> dict:
    order = {"CLEAR": 0, "REVIEW": 1, "ELEVATED": 2, "EXPOSURE": 3}
    dv = dep["verdict"] if dep else None
    pv = pipe["verdict"] if pipe else None
    if dep and not pipe:
        return dv
    if pipe and not dep:
        return pv

    code = dv["code"] if order[dv["code"]] >= order[pv["code"]] else pv["code"]

    parts = []
    n_mal = sum(1 for f in dep["findings"] if f["type"] == "MALICIOUS_PACKAGE")
    n_comp = sum(1 for f in pipe["findings"] if f["type"] == "COMPROMISED_ACTION")
    n_cred = sum(1 for f in pipe["findings"] if f["type"] == "HARDCODED_SECRET")
    if n_mal:
        parts.append(f"{n_mal} MALICIOUS PACKAGE{'S' if n_mal != 1 else ''}")
    if n_comp:
        parts.append(f"{n_comp} COMPROMISED ACTION{'S' if n_comp != 1 else ''}")
    if n_cred:
        parts.append(f"{n_cred} EXPOSED CREDENTIAL{'S' if n_cred != 1 else ''}")

    if code == "EXPOSURE":
        label = "REPOSITORY EXPOSURE — " + " · ".join(parts)
        guidance = ("Confirmed compromise indicators on both sides of the build. Treat the "
                    "repository and its build environment as compromised: rotate every "
                    "reachable credential from a clean host, invoke incident response, then "
                    "remediate." if (n_mal and (n_comp or n_cred)) else
                    "Confirmed compromise indicators present. Rotate reachable credentials, "
                    "invoke incident response, then remediate.")
    elif code == "ELEVATED":
        label = "ELEVATED REPOSITORY RISK — HIGH-SEVERITY FINDINGS ACROSS THE BUILD"
        guidance = ("No confirmed compromise, but high-severity findings require "
                    "verification or remediation on a documented timeline.")
    elif code == "REVIEW":
        label = "FINDINGS FOR REVIEW — NO CONFIRMED EXPOSURE"
        guidance = "Address hygiene findings to strengthen configuration-management evidence."
    else:
        label = "NO KNOWN EXPOSURE — DEPENDENCIES AND PIPELINE CLEAR"
        guidance = ("Both engines report clean against the advisory corpora and checks "
                    "in scope.")

    dep_note = "" if dep["osv"]["online"] else \
        " Dependency scan ran offline (corpus + seed set); re-run online for CVE coverage."
    m = re.search(r" Note: \d+ finding.*?production dependencies\.",
                  dep["verdict"].get("guidance", ""))
    fixture_note = m.group(0) if m else ""
    return {"code": code, "label": label, "guidance": guidance + dep_note + fixture_note}


def _merged_controls(dep: dict | None, pipe: dict | None) -> list[dict]:
    merged: dict[str, dict] = {}
    for side in (dep, pipe):
        if not side:
            continue
        for c in side["controls"]:
            slot = merged.setdefault(c["id"], dict(c))
            if slot is not merged[c["id"]] or slot.get("_seen"):
                pass
            if "_seen" in slot:
                slot["count"] += c["count"]
            else:
                slot["_seen"] = True
    out = []
    for c in merged.values():
        c.pop("_seen", None)
        out.append(c)
    return sorted(out, key=lambda c: c["id"])


def _merged_watch(dep: dict | None, pipe: dict | None) -> list[dict]:
    seen, out = set(), []
    for side in (dep, pipe):
        if not side:
            continue
        for w in side.get("watch_context", []):
            if w["campaign"] not in seen:
                seen.add(w["campaign"])
                out.append(w)
    return out


# ---------------------------------------------------------------- entry

async def scan_payload(filename: str, payload: bytes, online: bool = True) -> dict:
    """Classify input and run the appropriate engine(s)."""
    fn = (filename or "").lower()
    dep_result = None
    pipe_result = None

    if fn.endswith(".zip") or payload[:4] == b"PK\x03\x04":
        dep_jobs, wf_files, errors = [], [], []
        budget = MAX_TOTAL_UNCOMPRESSED
        with zipfile.ZipFile(io.BytesIO(payload)) as zf:
            for info in zf.infolist():
                name = info.filename
                if name.endswith("/") or _skip(name):
                    continue
                if not (WF_PATH.search(name) or _is_lockfile(name)):
                    continue
                if info.file_size > MAX_ENTRY_UNCOMPRESSED:
                    errors.append(f"{name}: skipped ({info.file_size // 1048576} MB "
                                  f"exceeds {MAX_ENTRY_UNCOMPRESSED // 1048576} MB entry limit)")
                    continue
                budget -= info.file_size
                if budget < 0:
                    raise RouteError(
                        "Zip decompressed size exceeds the "
                        f"{MAX_TOTAL_UNCOMPRESSED // 1048576} MB safety budget. "
                        "Zip only the relevant folders (.github/workflows plus lockfiles).")
                if WF_PATH.search(name):
                    wf_files.append((name, zf.read(name)))
                elif _is_lockfile(name):
                    try:
                        text = zf.read(name).decode("utf-8", errors="replace")
                        fmt, deps = dep_parsers.detect_and_parse(name, text)
                        dep_jobs.append((name, fmt, deps))
                    except Exception as e:
                        errors.append(f"{name}: {e}")
        if not dep_jobs and not wf_files:
            raise RouteError(
                "Zip contains no recognizable manifests (lockfiles/SBOMs) or "
                ".github/workflows files." + (" Parse notes: " + "; ".join(errors[:3])
                                              if errors else ""))
        if dep_jobs:
            results = []
            for name, fmt, deps in dep_jobs[:50]:
                r = await dep_scanner.scan(fmt, deps, use_osv=online)
                r["source_name"] = name
                results.append((name, r))
            dep_result = _merge_dependency_results(results)
            # annotate findings whose source sits under a sample/fixture path
            fixture_srcs = set()
            for f in dep_result["findings"]:
                if FIXTURE_PATH.search(f.get("source", "")):
                    f["fixture_hint"] = True
                    fixture_srcs.add(f["source"])
            if fixture_srcs:
                n = sum(1 for f in dep_result["findings"] if f.get("fixture_hint"))
                dep_result["verdict"]["guidance"] += (
                    f" Note: {n} finding{'s' if n != 1 else ''} originate from "
                    f"sample/fixture paths ({', '.join(sorted(fixture_srcs)[:3])}"
                    f"{'…' if len(fixture_srcs) > 3 else ''}) — verify whether these are "
                    "intentional test artifacts rather than production dependencies.")
        if wf_files:
            workflows = []
            for name, blob in wf_files[:200]:
                try:
                    workflows += wf_parsers.parse_input(name, blob)
                except wf_parsers.ParseError as e:
                    errors.append(str(e))
            if workflows:
                pipe_result = wf_checks.scan(workflows)
        mode = "combined" if (dep_result and pipe_result) else \
               ("dependencies" if dep_result else "pipeline")

    else:
        text = payload.decode("utf-8", errors="replace")
        # workflow first (jobs+on is unambiguous), then lockfile
        is_workflow = bool(re.search(r"^\s*jobs\s*:", text, re.M)) and \
            (bool(re.search(r"^\s*(on|'on'|\"on\")\s*:", text, re.M)) or "runs:" in text)
        if fn.endswith((".yml", ".yaml")) and is_workflow or \
                (is_workflow and not _is_lockfile(fn)):
            pipe_result = wf_checks.scan(wf_parsers.parse_input(filename, payload))
            mode = "pipeline"
        else:
            try:
                fmt, deps = dep_parsers.detect_and_parse(filename, text)
            except dep_parsers.ParseError as dep_err:
                # last chance: maybe it IS a workflow without obvious markers
                try:
                    pipe_result = wf_checks.scan(wf_parsers.parse_input(filename, payload))
                    mode = "pipeline"
                except Exception:
                    raise RouteError(
                        f"Not recognized as a dependency manifest ({dep_err}) "
                        "or a GitHub Actions workflow.")
            else:
                r = await dep_scanner.scan(fmt, deps, use_osv=online)
                r["source_name"] = filename or "(pasted content)"
                for f in r["findings"]:
                    f["source"] = r["source_name"]
                r["sources"] = [r["source_name"]]
                dep_result = r
                mode = "dependencies"

    return {
        "scanned_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "mode": mode,
        "dependencies": dep_result,
        "pipeline": pipe_result,
        "verdict": _combined_verdict(dep_result, pipe_result),
        "controls": _merged_controls(dep_result, pipe_result),
        "watch_context": _merged_watch(dep_result, pipe_result),
        "forward_reference": (dep_result or pipe_result)["forward_reference"],
    }

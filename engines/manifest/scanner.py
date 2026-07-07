"""Scan orchestration: seed IOC matching, heuristics, optional OSV enrichment,
CMMC control mapping, verdict computation.
"""
from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path

from .parsers import Dependency
from . import osv as osv_client
from . import corpus
from . import cvss

DATA = Path(__file__).resolve().parent / "data"
IOC = json.loads((DATA / "ioc_seed.json").read_text())
TOP = json.loads((DATA / "top_packages.json").read_text())
CMMC = json.loads((DATA / "cmmc_map.json").read_text())

# local extension file for user-added IOCs (optional, gitignore-able)
_LOCAL = DATA / "ioc_local.json"
if _LOCAL.exists():
    try:
        IOC["indicators"] += json.loads(_LOCAL.read_text()).get("indicators", [])
    except Exception:
        pass

SEVERITY_RANK = {"CRITICAL": 5, "HIGH": 4, "MODERATE": 3, "MEDIUM": 3, "LOW": 2, "INFO": 1, "": 0}


# ---------------------------------------------------------------- helpers

def _ioc_index():
    idx = {}
    for entry in IOC["indicators"]:
        idx.setdefault((entry["ecosystem"], entry["name"].lower()), []).append(entry)
    return idx


IOC_INDEX = _ioc_index()


def _edit_distance_leq1(a: str, b: str) -> bool:
    """True if Damerau-Levenshtein(a,b) <= 1, a != b.
    Covers substitution, insertion, deletion, and adjacent transposition
    (the pattern behind squats like loadsh -> lodash)."""
    if a == b:
        return False
    la, lb = len(a), len(b)
    if abs(la - lb) > 1:
        return False
    if la == lb:
        # substitution: exactly one differing position
        diffs = [i for i in range(la) if a[i] != b[i]]
        if len(diffs) == 1:
            return True
        # adjacent transposition: two neighboring positions swapped
        if len(diffs) == 2 and diffs[1] == diffs[0] + 1:
            i = diffs[0]
            return a[i] == b[i + 1] and a[i + 1] == b[i]
        return False
    # insertion/deletion: one skip allowed in the longer string
    if la > lb:
        a, b, la, lb = b, a, lb, la
    i = j = diffs = 0
    while i < la and j < lb:
        if a[i] == b[j]:
            i += 1
            j += 1
        else:
            diffs += 1
            if diffs > 1:
                return False
            j += 1
    return True


def _normalize_squat(name: str) -> str:
    return name.lower().replace("-", "").replace("_", "").replace(".", "")


def _load_known() -> dict:
    """Exemption list: established high-download packages are never squat
    suspects. Compiled from public download rankings; refreshed alongside
    the corpus. Missing file degrades to curated-list-only behavior."""
    import gzip
    path = DATA / "known_packages.json.gz"
    if path.exists():
        try:
            data = json.loads(gzip.open(path, "rt", encoding="utf-8").read())
            return {eco: set(names) for eco, names in data["known"].items()}
        except Exception:
            pass
    return {}


KNOWN = _load_known()


def check_typosquat(dep: Dependency) -> str | None:
    """Returns the impersonated package name, or None."""
    top = TOP.get(dep.ecosystem, [])
    name = dep.name.lower()
    if name in (t.lower() for t in top):
        return None
    if name in KNOWN.get(dep.ecosystem, ()):  # established package: never a suspect
        return None
    norm = _normalize_squat(name)
    for t in top:
        tl = t.lower()
        if _edit_distance_leq1(name, tl):
            return t
        # separator-stuffing / separator-stripping squats (e.g. easy-day-js vs dayjs)
        tn = _normalize_squat(tl)
        if norm == tn:
            return t
        if tn in norm and norm != tn and len(tn) >= 5:
            affix = norm.replace(tn, "", 1)
            if affix in ("js", "node", "npm", "py", "python", "lib", "official",
                         "easy", "simple", "new", "v2", "v3", "secure", "api"):
                return t
    return None


# ---------------------------------------------------------------- findings

def _mk_finding(ftype: str, dep: Dependency, title: str, detail: str,
                severity: str, reference: str = "", advisory_id: str = "") -> dict:
    mapping = CMMC["finding_map"][ftype]
    return {
        "type": ftype,
        "severity": severity,
        "package": dep.name,
        "version": dep.version,
        "ecosystem": dep.ecosystem,
        "dev_dependency": dep.dev,
        "title": title,
        "detail": detail,
        "reference": reference,
        "advisory_id": advisory_id,
        "controls": mapping["controls"],
        "assessor_note": mapping["assessor_note"],
        "poam_seed": mapping["poam_seed"],
    }


def seed_ioc_findings(deps: list[Dependency]) -> list[dict]:
    out = []
    for d in deps:
        for entry in IOC_INDEX.get((d.ecosystem, d.name.lower()), []):
            versions = entry["versions"]
            hit = versions == "*" or d.version in versions
            if hit:
                adv = f"seed:{entry['campaign']} ({entry['date']})"
                cross = corpus.lookup(d.ecosystem, d.name, d.version)
                if cross:
                    adv = f"{cross[0]} · {adv}"
                out.append(_mk_finding(
                    "MALICIOUS_PACKAGE", d,
                    f"{d.name}@{d.version} matches a documented compromise: {entry['campaign']}",
                    entry["summary"], "CRITICAL",
                    reference=entry["reference"],
                    advisory_id=adv,
                ))
    return out


def corpus_findings(deps: list[Dependency], already: set) -> list[dict]:
    """Offline malicious-package corpus (OpenSSF dataset, 200k+ packages)."""
    out = []
    for d in deps:
        if (d.name.lower(), d.version, "MALICIOUS_PACKAGE") in already:
            continue
        hit = corpus.lookup(d.ecosystem, d.name, d.version)
        if hit:
            mal_id, date = hit
            out.append(_mk_finding(
                "MALICIOUS_PACKAGE", d,
                f"{d.name}@{d.version} is in the OpenSSF malicious-packages corpus ({mal_id})",
                f"Flagged malicious in the OSV/OpenSSF dataset (advisory updated {date}). "
                "This lookup ran against the bundled offline corpus snapshot.",
                "CRITICAL",
                reference=f"https://osv.dev/vulnerability/{mal_id}",
                advisory_id=mal_id,
            ))
    return out


def heuristic_findings(deps: list[Dependency], fmt: str, malicious_pkgs: set) -> list[dict]:
    out = []
    integrity_expected = fmt in ("npm package-lock.json", "npm shrinkwrap", "yarn.lock",
                                 "yarn.lock (berry)", "pnpm-lock.yaml", "Pipfile.lock",
                                 "NuGet packages.lock.json")
    for d in deps:
        flagged_malicious = (d.name.lower(), d.version) in malicious_pkgs
        if not flagged_malicious:  # squat flag is redundant noise once confirmed malicious
            squat = check_typosquat(d)
            if squat:
                out.append(_mk_finding(
                    "TYPOSQUAT_SUSPECT", d,
                    f"{d.name} is one edit away from high-download package '{squat}'",
                    f"Confirm this is the intended package and not an impersonation of {squat}. "
                    "Name-proximity squatting is the primary delivery pattern in recent DPRK campaigns.",
                    "HIGH",
                ))
        if d.source in ("git", "url"):
            out.append(_mk_finding(
                "NON_REGISTRY_SOURCE", d,
                f"{d.name}@{d.version} resolves outside the package registry ({d.source})",
                f"Resolution: {d.resolved or 'direct ' + d.source + ' reference'}. "
                "Non-registry dependencies bypass registry integrity checks and must be "
                "documented in the software baseline.",
                "MEDIUM",
            ))
        if d.install_script and not flagged_malicious:
            out.append(_mk_finding(
                "INSTALL_SCRIPT", d,
                f"{d.name}@{d.version} declares an install-time script",
                "Install scripts execute arbitrary code during `npm install` on developer "
                "workstations and CI/CD runners - the execution vector used by every recent "
                "npm supply chain payload. Legitimate for native-build packages; the software "
                "baseline should record which packages are permitted to run them.",
                "INFO",
            ))
        if integrity_expected and not d.integrity:
            out.append(_mk_finding(
                "MISSING_INTEGRITY", d,
                f"{d.name}@{d.version} has no integrity hash in the lockfile",
                "The install cannot be cryptographically verified against the lockfile.",
                "LOW",
            ))
        if d.version == "unpinned":
            out.append(_mk_finding(
                "UNPINNED_VERSION", d,
                f"{d.name} is not pinned to an exact version",
                "The installed baseline is not deterministic; advisory matching for this "
                "package is also unavailable without a resolved version.",
                "LOW",
            ))
    return out


def osv_findings(deps: list[Dependency], osv_result: dict, already: set) -> list[dict]:
    out = []
    for dep_i, advisories in osv_result.get("results", {}).items():
        d = deps[dep_i]
        for adv in advisories:
            if adv["malicious"]:
                if (d.name.lower(), d.version, "MALICIOUS_PACKAGE") in already:
                    continue  # local corpus/seed already flagged it
                out.append(_mk_finding(
                    "MALICIOUS_PACKAGE", d,
                    f"{d.name}@{d.version} is flagged malicious in the OSV corpus ({adv['id']})",
                    adv["summary"] or "OpenSSF malicious-packages advisory.",
                    "CRITICAL", reference=adv["reference"], advisory_id=adv["id"],
                ))
            else:
                sev = cvss.classify(adv["severity"]) or "MEDIUM"
                score = cvss.base_score(adv["severity"])
                cves = [a for a in adv["aliases"] if a.startswith("CVE")]
                out.append(_mk_finding(
                    "KNOWN_VULNERABILITY", d,
                    f"{d.name}@{d.version}: {adv['id']}" + (f" ({', '.join(cves)})" if cves else ""),
                    (adv["summary"] or "See advisory for details.")
                    + (f" CVSS base score {score}." if score else ""),
                    sev, reference=adv["reference"], advisory_id=adv["id"],
                ))
    return out


# ---------------------------------------------------------------- verdict

def compute_verdict(findings: list[dict], online: bool) -> dict:
    n_mal = sum(1 for f in findings if f["type"] == "MALICIOUS_PACKAGE")
    actionable = [f for f in findings if f["severity"] != "INFO"]
    if n_mal:
        code, label = "EXPOSURE", f"EXPOSURE CONFIRMED — {n_mal} MALICIOUS PACKAGE{'S' if n_mal != 1 else ''} IN DEPENDENCY TREE"
        guidance = ("Treat the build environment as potentially compromised. Remediate from a "
                    "clean machine, rotate registry/CI/CD/cloud credentials, and invoke the "
                    "incident response process.")
    elif any(f["severity"] in ("CRITICAL", "HIGH") for f in actionable):
        code, label = "ELEVATED", "ELEVATED RISK — HIGH-SEVERITY FINDINGS REQUIRE REVIEW"
        guidance = "No confirmed malicious code, but high-severity items need verification or remediation on a documented timeline."
    elif actionable:
        code, label = "REVIEW", "FINDINGS FOR REVIEW — NO CONFIRMED EXPOSURE"
        guidance = "Address hygiene findings to strengthen configuration-management evidence."
    else:
        code, label = "CLEAR", "NO KNOWN EXPOSURE IN SCANNED MANIFEST"
        guidance = "No matches against the advisory corpus in scope for this scan."
    if not online:
        label += " · OFFLINE CORPUS SCAN"
        guidance += (" This scan ran against the bundled malicious-package corpus and seed set. "
                     "OSV.dev was unreachable; re-run online to add CVE coverage and "
                     "advisories newer than the corpus snapshot.")
    return {"code": code, "label": label, "guidance": guidance}


# ---------------------------------------------------------------- orchestration

MAX_DEPS = 40000


async def scan(fmt: str, deps: list[Dependency], use_osv: bool = True) -> dict:
    deps = deps[:MAX_DEPS]

    findings = seed_ioc_findings(deps)
    already = {(f["package"].lower(), f["version"], f["type"]) for f in findings}
    findings += corpus_findings(deps, already)

    malicious_pkgs = {(f["package"].lower(), f["version"]) for f in findings
                      if f["type"] == "MALICIOUS_PACKAGE"}
    findings += heuristic_findings(deps, fmt, malicious_pkgs)

    osv_result = {"online": False, "results": {}, "error": "online lookup disabled"}
    if use_osv:
        osv_result = await osv_client.query_osv(deps)
        already = {(f["package"].lower(), f["version"], f["type"]) for f in findings}
        findings += osv_findings(deps, osv_result, already)

    findings.sort(key=lambda f: (-SEVERITY_RANK.get(f["severity"], 0), f["package"]))

    # aggregate the control picture (INFO findings inform, they don't implicate)
    control_hits: dict[str, dict] = {}
    for f in findings:
        if f["severity"] == "INFO":
            continue
        for c in f["controls"]:
            slot = control_hits.setdefault(c, {"count": 0, **CMMC["controls"][c], "id": c})
            slot["count"] += 1

    verdict = compute_verdict(findings, osv_result["online"])
    if not use_osv:
        verdict["label"] = verdict["label"].replace(
            " · OFFLINE CORPUS SCAN", " · CORPUS SCAN (ONLINE LOOKUP OFF)")
        verdict["guidance"] = verdict["guidance"].replace(
            "OSV.dev was unreachable; re-run online",
            "Online lookup was disabled; enable it")

    cm = corpus.meta()
    return {
        "scanned_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "format": fmt,
        "dependency_count": len(deps),
        "ecosystems": sorted({d.ecosystem for d in deps}),
        "osv": {"online": osv_result["online"], "error": osv_result["error"]},
        "corpus": {"packages": cm.get("packages", 0), "compiled": cm.get("compiled", ""),
                   "source": cm.get("source", "")},
        "verdict": verdict,
        "findings": findings,
        "controls": sorted(control_hits.values(), key=lambda c: c["id"]),
        "watch_context": IOC.get("watch_context", []),
        "forward_reference": CMMC["forward_reference"],
        "seed_meta": IOC["meta"],
    }

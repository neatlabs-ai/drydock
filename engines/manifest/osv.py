"""OSV.dev client. Batch-queries dependencies for advisories, then hydrates
details for matched IDs. Malicious-package advisories carry the MAL- prefix
(OpenSSF malicious-packages corpus); everything else is treated as a
vulnerability. Fully optional - the scanner degrades to offline mode when
the API is unreachable.
"""
from __future__ import annotations

import asyncio
import httpx

OSV_BATCH = "https://api.osv.dev/v1/querybatch"
OSV_VULN = "https://api.osv.dev/v1/vulns/{id}"
BATCH_LIMIT = 900          # OSV caps querybatch at 1000 queries
DETAIL_LIMIT = 60          # cap detail hydration per scan to stay responsive
TIMEOUT = httpx.Timeout(20.0, connect=8.0)


def _severity_from_detail(detail: dict) -> str:
    sev = ""
    for s in detail.get("severity", []) or []:
        if s.get("type") in ("CVSS_V3", "CVSS_V4"):
            sev = s.get("score", "")
    db = detail.get("database_specific", {}) or {}
    return db.get("severity", "") or sev


async def query_osv(deps: list) -> dict:
    """Returns {"online": bool, "results": {dep_index: [advisory,...]}, "error": str|None}

    advisory = {id, aliases, summary, severity, malicious, fixed, reference}
    """
    queries, index_map = [], []
    for i, d in enumerate(deps):
        if d.version in ("", "unpinned"):
            continue
        queries.append({"package": {"name": d.name, "ecosystem": d.ecosystem},
                        "version": d.version})
        index_map.append(i)

    if not queries:
        return {"online": True, "results": {}, "error": None}

    results: dict[int, list] = {}
    try:
        async with httpx.AsyncClient(timeout=TIMEOUT) as client:
            hits: list[tuple[int, str]] = []  # (dep_index, osv_id)
            for start in range(0, len(queries), BATCH_LIMIT):
                chunk = queries[start:start + BATCH_LIMIT]
                resp = await client.post(OSV_BATCH, json={"queries": chunk})
                resp.raise_for_status()
                body = resp.json()
                for offset, entry in enumerate(body.get("results", [])):
                    dep_i = index_map[start + offset]
                    for v in entry.get("vulns", []) or []:
                        hits.append((dep_i, v["id"]))

            # hydrate details - malicious advisories first, then the rest, capped
            mal_first = sorted(set(hits), key=lambda t: (not t[1].startswith("MAL-"), t[1]))
            detail_cache: dict[str, dict] = {}

            async def fetch(osv_id: str):
                if osv_id in detail_cache:
                    return
                r = await client.get(OSV_VULN.format(id=osv_id))
                if r.status_code == 200:
                    detail_cache[osv_id] = r.json()

            unique_ids = []
            seen = set()
            for _, osv_id in mal_first:
                if osv_id not in seen:
                    seen.add(osv_id)
                    unique_ids.append(osv_id)
            await asyncio.gather(*(fetch(i) for i in unique_ids[:DETAIL_LIMIT]))

            for dep_i, osv_id in hits:
                detail = detail_cache.get(osv_id, {})
                aliases = detail.get("aliases", []) or []
                refs = detail.get("references", []) or []
                advisory = {
                    "id": osv_id,
                    "aliases": aliases,
                    "summary": detail.get("summary", "") or detail.get("details", "")[:200],
                    "severity": _severity_from_detail(detail),
                    "malicious": osv_id.startswith("MAL-") or any(a.startswith("MAL-") for a in aliases),
                    "reference": refs[0]["url"] if refs else f"https://osv.dev/vulnerability/{osv_id}",
                }
                results.setdefault(dep_i, []).append(advisory)
        return {"online": True, "results": results, "error": None}
    except Exception as e:  # network unavailable, DNS, timeout, etc.
        return {"online": False, "results": {}, "error": f"{type(e).__name__}: {e}"}

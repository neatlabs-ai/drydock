#!/usr/bin/env python3
"""Refresh the offline malicious-package corpus from the OpenSSF
malicious-packages repository (the dataset behind OSV MAL- advisories).

Usage:  python3 tools/sync_malicious.py
Downloads ~300 MB, compiles to a ~3.5 MB gzipped index, replaces
data/malicious_corpus.json.gz. Run monthly, or after any major campaign
disclosure.
"""
from __future__ import annotations

import gzip
import io
import json
import sys
import urllib.request
import zipfile
from datetime import date
from pathlib import Path

URL = "https://codeload.github.com/ossf/malicious-packages/zip/refs/heads/main"
OUT = Path(__file__).resolve().parent.parent / "engines" / "manifest" / "data" / "malicious_corpus.json.gz"


def main() -> int:
    print(f"Downloading OpenSSF malicious-packages corpus…\n  {URL}")
    with urllib.request.urlopen(URL, timeout=600) as resp:
        payload = resp.read()
    print(f"  {len(payload) / 1e6:.0f} MB downloaded, compiling…")

    index: dict = {}
    count = 0
    with zipfile.ZipFile(io.BytesIO(payload)) as zf:
        for info in zf.infolist():
            name = info.filename
            if "/osv/malicious/" not in name or not name.endswith(".json"):
                continue
            try:
                data = json.loads(zf.read(info))
            except Exception:
                continue
            if data.get("withdrawn"):
                continue
            mal_id = data.get("id", "")
            d = (data.get("modified") or data.get("published") or "")[:10]
            for aff in data.get("affected", []) or []:
                pkg = aff.get("package", {}) or {}
                eco, pname = pkg.get("ecosystem", ""), (pkg.get("name") or "").lower()
                if not eco or not pname:
                    continue
                slot = index.setdefault(eco, {}).setdefault(pname, {"v": set(), "id": mal_id, "d": d})
                if mal_id > slot["id"]:
                    slot["id"], slot["d"] = mal_id, d
                versions = aff.get("versions") or []
                if versions and slot["v"] != "*":
                    slot["v"].update(versions)
                else:
                    slot["v"] = "*"
            count += 1

    out = {}
    for eco, names in index.items():
        out[eco] = {}
        for pname, slot in names.items():
            v = "*" if slot["v"] == "*" else sorted(slot["v"])
            if v != "*" and len(v) > 50:
                v = "*"
            out[eco][pname] = [v, slot["id"], slot["d"]]

    meta = {"source": "github.com/ossf/malicious-packages (OpenSSF)",
            "compiled": date.today().isoformat(),
            "advisories": count,
            "packages": sum(len(n) for n in out.values()),
            "ecosystems": {e: len(n) for e, n in sorted(out.items())}}
    blob = json.dumps({"meta": meta, "index": out}, separators=(",", ":"))
    with gzip.open(OUT, "wt", encoding="utf-8") as f:
        f.write(blob)
    print(json.dumps(meta, indent=1))
    print(f"Written: {OUT} ({OUT.stat().st_size // 1024} KB). Restart MANIFEST to load it.")
    return 0


if __name__ == "__main__":
    sys.exit(main())

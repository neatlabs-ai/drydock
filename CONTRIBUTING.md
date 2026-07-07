# Contributing

Contributions welcome — especially IOC entries, parser coverage, and check
tuning informed by real-world scans.

Ground rules:

1. **No IOC entry without a public reference.** Every indicator in
   `engines/*/data/*_iocs.json` / `ioc_seed.json` must cite a publicly
   verifiable source. PRs adding unreferenced indicators will not be merged.
2. **False-positive reports are first-class contributions.** The typosquat
   exemption list lives at `engines/manifest/data/known_packages.json.gz`;
   the first field-reported FP (scapy/scipy) was fixed by exactly this
   mechanism.
   If a clean
   project trips a heuristic, open an issue with the (sanitized) trigger —
   tuning the noise floor is how this tool stays trusted.
3. **Tests required.** `pytest -q` must pass; new checks and parsers need
   accompanying tests, including a negative case (what should NOT be
   flagged).
4. **Control mappings are data.** Framework changes go in
   `engines/*/data/cmmc_map.json`, not code.
5. Run `python tools/sync_malicious.py` before submitting corpus refreshes,
   and commit the regenerated `.json.gz` only (never the raw dataset).

"""Offline malicious-package corpus: a compiled index of the OpenSSF
malicious-packages dataset (the corpus behind OSV's MAL- advisories).
Loaded once at startup from data/malicious_corpus.json.gz.

Refresh with tools/sync_malicious.py.
"""
from __future__ import annotations

import gzip
import json
from pathlib import Path

DATA = Path(__file__).resolve().parent / "data"
_CORPUS_PATH = DATA / "malicious_corpus.json.gz"

_corpus: dict | None = None


def load() -> dict:
    global _corpus
    if _corpus is None:
        if _CORPUS_PATH.exists():
            _corpus = json.loads(gzip.open(_CORPUS_PATH, "rt", encoding="utf-8").read())
        else:
            _corpus = {"meta": {"packages": 0, "compiled": "unavailable",
                                "source": "corpus file missing"}, "index": {}}
    return _corpus


def meta() -> dict:
    return load()["meta"]


def lookup(ecosystem: str, name: str, version: str):
    """Return (mal_id, date) when the package/version is in the malicious
    corpus, else None. An entry with versions == "*" flags every version."""
    entry = load()["index"].get(ecosystem, {}).get(name.lower())
    if not entry:
        return None
    versions, mal_id, date = entry
    if versions == "*" or version in versions:
        return mal_id, date
    return None

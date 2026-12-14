"""
Tiny file-backed cache for threat-intel lookups.

Why: NVD/EPSS have rate limits (Key Risk #1 in the strategy doc), and
during the demo we want at most 1-2 *live* calls with everything else
served from a pre-fetched cache. This also gives us "graceful
degradation" for free: if a live call fails, we fall back to whatever
is in the cache (possibly stale, and we mark it as such) instead of
crashing the pipeline.
"""
import json
import os
import time

CACHE_DIR = os.path.join(os.path.dirname(__file__), "..", "..", "cache")


class JsonCache:
    def __init__(self, name: str, ttl_seconds: int = 24 * 3600):
        os.makedirs(CACHE_DIR, exist_ok=True)
        self.path = os.path.join(CACHE_DIR, f"{name}.json")
        self.ttl = ttl_seconds
        self._data = self._load()

    def _load(self) -> dict:
        if os.path.exists(self.path):
            with open(self.path, "r") as f:
                try:
                    return json.load(f)
                except json.JSONDecodeError:
                    return {}
        return {}

    def get(self, key: str):
        entry = self._data.get(key)
        if not entry:
            return None, False  # (value, is_stale)
        is_stale = (time.time() - entry["ts"]) > self.ttl
        return entry["value"], is_stale

    def set(self, key: str, value):
        self._data[key] = {"value": value, "ts": time.time()}
        self._flush()

    def _flush(self):
        with open(self.path, "w") as f:
            json.dump(self._data, f, indent=2)

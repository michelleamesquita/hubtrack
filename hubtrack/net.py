"""HTTP with retries and a SQLite cache for immutable or short-lived responses."""
from __future__ import annotations

import json
import sqlite3
import threading
import time
from pathlib import Path

import requests
from requests.adapters import HTTPAdapter
from urllib3.util.retry import Retry

from . import __version__

TIMEOUT = 30


class Http:
    def __init__(self, cache_path: Path | str = ":memory:"):
        self.session = requests.Session()
        self.session.headers["User-Agent"] = f"hubtrack/{__version__}"
        retry = Retry(
            total=4,
            backoff_factor=0.6,
            status_forcelist=(429, 500, 502, 503, 504),
            allowed_methods=("GET", "POST"),
        )
        self.session.mount("https://", HTTPAdapter(max_retries=retry, pool_maxsize=16))
        self._lock = threading.Lock()
        self._db = sqlite3.connect(str(cache_path), check_same_thread=False)
        self._db.execute(
            "CREATE TABLE IF NOT EXISTS cache (key TEXT PRIMARY KEY, saved REAL, body TEXT)"
        )

    def cached(self, key: str, max_age: float | None):
        with self._lock:
            row = self._db.execute("SELECT saved, body FROM cache WHERE key = ?", (key,)).fetchone()
        if row and (max_age is None or time.time() - row[0] < max_age):
            return json.loads(row[1])
        return None

    def save(self, key: str, value) -> None:
        with self._lock:
            self._db.execute(
                "INSERT OR REPLACE INTO cache VALUES (?, ?, ?)", (key, time.time(), json.dumps(value))
            )
            self._db.commit()

    def get_json(self, url: str, *, key: str | None = None, max_age: float | None = None, trim=None, headers=None):
        """Cached GET. Returns None on 404. `trim` shrinks the response before it is stored."""
        key = key or url
        hit = self.cached(key, max_age)
        if hit is not None:
            return hit
        response = self.session.get(url, timeout=TIMEOUT, headers=headers)
        if response.status_code == 404:
            return None
        response.raise_for_status()
        data = response.json()
        if trim:
            data = trim(data)
        self.save(key, data)
        return data

    def get_file(self, url: str, *, key: str, max_age: float, parse):
        """Cached GET of a whole file, stored as `parse` returns it. If the download fails, an older copy will do."""
        hit = self.cached(key, max_age)
        if hit is not None:
            return hit
        try:
            response = self.session.get(url, timeout=TIMEOUT)
            response.raise_for_status()
            data = parse(response.content)
        except Exception:
            old = self.cached(key, None)
            if old is None:
                raise
            return old
        self.save(key, data)
        return data

    def post_json(self, url: str, payload):
        response = self.session.post(url, json=payload, timeout=60)
        response.raise_for_status()
        return response.json()

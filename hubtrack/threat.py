"""How likely each vulnerability is to be exploited: CISA's KEV list and FIRST's EPSS scores.

Both lists are downloaded whole and matched here, so neither service learns which libraries or
vulnerabilities a project has. They only change the order, so a failed download never fails the scan.
"""
from __future__ import annotations

import csv
import gzip
import json
import os
import zlib

import requests

from .net import Http

KEV_URL = os.environ.get("HUBTRACK_KEV_URL", "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json")
EPSS_URL = os.environ.get("HUBTRACK_EPSS_URL", "https://epss.empiricalsecurity.com/epss_scores-current.csv.gz")
MAX_AGE = 24 * 3600  # EPSS is published once a day


def percent(epss: float) -> str:
    """The published score as it is: EPSS has five decimals, so 0.99982 is 99.982%, never 100%."""
    return f"{epss * 100:.3f}".rstrip("0").rstrip(".") + "%"


def read_kev(blob: bytes) -> list[str]:
    return [item["cveID"] for item in json.loads(blob)["vulnerabilities"]]


def read_epss(blob: bytes) -> dict[str, float]:
    """{CVE: probability of exploitation in the next 30 days}."""
    if blob[:2] == b"\x1f\x8b":
        blob = gzip.decompress(blob)
    lines = (line for line in blob.decode("utf-8").splitlines() if not line.startswith("#"))
    scores = {row["cve"]: float(row["epss"]) for row in csv.DictReader(lines)}
    if not scores:
        raise ValueError("empty EPSS file")
    return scores


class Threats:
    def __init__(self, http: Http):
        self.http = http
        self.missing: list[str] = []

    def _load(self, name: str, url: str, parse):
        try:
            return self.http.get_file(url, key=f"threat:{url}", max_age=MAX_AGE, parse=parse)
        except (requests.RequestException, ValueError, KeyError, TypeError, OSError, EOFError, zlib.error):
            self.missing.append(name)
            return {}

    def mark(self, groups: list[dict]) -> None:
        """Adds `kev` and `epss` to each vulnerability. `epss` is None when there is no score for it."""
        cves = [[a for a in g["aliases"] if a.startswith("CVE-")] for g in groups]
        needed = any(cves)
        kev = set(self._load("KEV", KEV_URL, read_kev)) if needed else set()
        epss = self._load("EPSS", EPSS_URL, read_epss) if needed else {}
        for item, names in zip(groups, cves):
            item["kev"] = any(c in kev for c in names)
            item["epss"] = max((epss[c] for c in names if c in epss), default=None)

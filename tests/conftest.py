"""Fake network: in-memory PyPI and OSV, so the tests run offline."""
import gzip
import json
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).parents[1]))

from hubtrack.versions import compare


def advisory(ident, package, events, ecosystem="PyPI", **extra):
    return {
        "id": ident, "aliases": extra.pop("aliases", []), "summary": ident, "published": extra.pop("published", "2026-04-24T00:00:00Z"),
        "database_specific": {"severity": extra.pop("severity", "HIGH"), "cwe_ids": extra.pop("cwes", [])},
        "affected": [{"package": {"ecosystem": ecosystem, "name": package}, "ranges": [{"type": "ECOSYSTEM", "events": events}],
                      "versions": extra.pop("versions", [])}],
        **extra,
    }


class FakeHttp:
    """`packages`: {name: {version: [requirements]}}. `advisories`: records in OSV format."""

    def __init__(self, packages, advisories=(), npm=None, kev=(), epss=None):
        self.kev, self.epss, self.files = kev, epss or {}, []
        self.npm = npm or {}  # {name: {version: {dependency: constraint}}}
        self.packages, self.advisories = packages, {a["id"]: a for a in advisories}
        self.fail = False

    def get_json(self, url, *, key=None, max_age=None, trim=None, headers=None):
        parts = url.split("/")
        if "registry.npmjs.org" in url:
            self.asked = [*getattr(self, "asked", []), parts[-1]]
            found = self.npm.get(parts[-1].replace("%2F", "/"))
            return found and trim({"versions": {v: {"dependencies": d} for v, d in found.items()}})
        if "/v1/vulns/" in url:
            return self.advisories[parts[-1]]
        name, version = (parts[-3], parts[-2]) if "/pypi/" in url and parts[-3] != "pypi" else (parts[-2], None)
        if name not in self.packages or (version and version not in self.packages[name]):
            return None
        if version is None:
            data = {"releases": {v: [{"yanked": False, "requires_python": None}] for v in self.packages[name]}}
        else:
            data = {"info": {"requires_dist": self.packages[name][version], "classifiers": []}}
        return trim(data) if trim else data

    def get_file(self, url, *, key, max_age, parse):
        self.files.append(url)
        if "known_exploited" in url:
            return parse(json.dumps({"vulnerabilities": [{"cveID": c} for c in self.kev]}).encode())
        rows = "".join(f"{c},{p},0.5\n" for c, p in {"CVE-0000-0000": 0, **self.epss}.items())
        return parse(gzip.compress(f"#model_version:x,score_date:y\ncve,epss,percentile\n{rows}".encode()))

    def post_json(self, url, payload):
        if self.fail:
            import requests
            raise requests.ConnectionError()
        results = []
        for query in payload["queries"]:
            eco, name, version = query["package"]["ecosystem"], query["package"]["name"], query["version"]
            hits = []
            for record in self.advisories.values():
                entry = record["affected"][0]
                if (entry["package"]["ecosystem"], entry["package"]["name"]) != (eco, name):
                    continue
                if version in entry["versions"] or self._inside(eco, version, entry["ranges"][0]["events"]):
                    hits.append({"id": record["id"], "modified": "x"})
            results.append({"vulns": hits} if hits else {})
        return {"results": results}

    @staticmethod
    def _inside(eco, version, events):
        on = False
        for event in events:
            if "introduced" in event:
                on = event["introduced"] == "0" or compare(eco, version, event["introduced"]) >= 0
            elif "fixed" in event:
                if on and compare(eco, version, event["fixed"]) < 0:
                    return True
                on = False
            elif "last_affected" in event:
                if on and compare(eco, version, event["last_affected"]) <= 0:
                    return True
                on = False
        return on


@pytest.fixture
def make_http():
    return FakeHttp

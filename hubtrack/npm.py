"""npm registry metadata: which version of a parent accepts a fixed library, and stable releases of a fix."""
from __future__ import annotations

import os
from functools import cmp_to_key

import requests

from .internal import Internal
from .net import Http
from .versions import allows, compare

# Any registry that answers without a login works, such as an internal mirror.
API = os.environ.get("HUBTRACK_NPM_URL", "https://registry.npmjs.org").rstrip("/")
INDEX_AGE = 6 * 3600
SHORT = {"Accept": "application/vnd.npm.install-v1+json"}  # the full document can be tens of MB
_order = cmp_to_key(lambda a, b: compare("npm", a, b))


def _trim_index(data: dict) -> dict:
    """Stable versions that were not deprecated, each with what it requires."""
    return {
        version: {**(info.get("peerDependencies") or {}), **(info.get("optionalDependencies") or {}), **(info.get("dependencies") or {})}
        for version, info in (data.get("versions") or {}).items()
        if "-" not in version.split("+")[0] and not info.get("deprecated")
    }


class Npm:
    def __init__(self, http: Http, internal: Internal | None = None):
        self.http = http
        self.internal = internal or Internal()
        self.down = False
        self._known: dict[str, dict] = {}

    def index(self, name: str) -> dict[str, dict]:
        """{version: {dependency: constraint}}. Empty if unknown: this only improves the advice, so it never fails the scan."""
        if self.down or self.internal("npm", name):
            return {}
        if name not in self._known:
            try:
                self._known[name] = self.http.get_json(
                    f"{API}/{name.replace('/', '%2F')}", key=f"npm-index:{name}", max_age=INDEX_AGE, trim=_trim_index, headers=SHORT
                ) or {}
            except (requests.RequestException, ValueError):
                self.down = True
                return {}
        return self._known[name]

    def accepts(self, parent: str, version: str, child: str, wanted: str) -> bool:
        """With the parent at `version`, does `child` end up at `wanted` or newer, or go away?"""
        requires = self.index(parent).get(version)
        if requires is None:
            return False
        if child not in requires:
            return True
        spec = requires[child] or "*"
        if allows("npm", spec, wanted):
            return True
        # An exact pin on something newer than the fix also resolves it.
        got = [v for v in self.index(child) if allows("npm", spec, v)]
        return bool(got) and compare("npm", max(got, key=_order), wanted) >= 0

    def stable(self, name: str, need: str) -> str | None:
        """Lowest stable version at or above `need`."""
        return min((v for v in self.index(name) if compare("npm", v, need) >= 0), key=_order, default=None)

    def unlock(self, parent: str, version: str, child: str, wanted: str) -> str | None:
        """Lowest version of `parent` above `version` that lets `child` reach `wanted`."""
        newer = sorted((v for v in self.index(parent) if compare("npm", v, version) > 0), key=_order)
        return next((v for v in newer if self.accepts(parent, v, child, wanted)), None)

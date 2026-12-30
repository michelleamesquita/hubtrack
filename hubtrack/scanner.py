"""Pipeline: import -> query OSV -> suggest fixes -> compute metrics."""
from __future__ import annotations

import re
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from urllib.parse import urlsplit

import requests
from packaging.specifiers import InvalidSpecifier, SpecifierSet
from packaging.utils import canonicalize_name

from . import ai, network
from .importers import build_project
from .internal import Internal
from .model import ROOT, Project
from .net import Http
from .npm import Npm
from .osv import LEVELS, OSV, ScanFailure, group
from .pypi import API as PYPI
from .pypi import PyPI
from .threat import Threats
from .versions import allows, compare, highest, jump, prerelease

FIX_ROUNDS = 5


def scan(files: dict[str, bytes], http: Http, python: str | None = None, progress=lambda text: None, internal=()) -> dict:
    try:
        return _scan(files, http, python, progress, Internal(internal))
    except requests.RequestException as exc:  # OSV failures already arrive as ScanFailure
        raise ScanFailure(
            f"Could not reach PyPI at {urlsplit(PYPI).netloc} ({type(exc).__name__}). "
            "Check your connection, proxy or firewall, then run the scan again."
        ) from exc


def _scan(files: dict[str, bytes], http: Http, python: str | None, progress, internal: Internal) -> dict:
    pypi = PyPI(http, python, internal)
    osv = OSV(http)
    npm = Npm(http, internal)
    project = build_project(files, pypi, progress)
    _fill_missing_specs(project, pypi)

    libs = [b for b in project.libs.values() if not internal(b.ecosystem, b.name)]
    hidden = len(project.libs) - len(libs)
    if hidden:
        project.warn(f"{hidden} internal {'library was' if hidden == 1 else 'libraries were'} not looked up on PyPI or OSV, so nothing is known about {'its' if hidden == 1 else 'their'} vulnerabilities.")
    progress(f"Querying OSV: {len(libs)} libraries")
    found = _lookup(osv, [(b.ecosystem, b.name, b.version) for b in libs])
    vulns = {b.id: v for b, v in zip(libs, found) if v}

    if vulns:
        progress("Checking which vulnerabilities are being exploited")
        threats = Threats(http)
        threats.mark([v for groups in vulns.values() for v in groups])
        if threats.missing:
            project.warn(f"Could not download {' and '.join(threats.missing)}, so the order does not take {'it' if len(threats.missing) == 1 else 'them'} into account.")

    progress(f"Looking for fixed versions of {len(vulns)} libraries")
    fixes = _suggest(project, vulns, osv, pypi, npm)
    _explain_blocks(project, fixes, pypi, npm)
    if npm.down:
        project.warn("Could not reach the npm registry, so some stable versions and the versions that unblock some upgrades are missing.")

    progress("Computing network metrics")
    return _assemble(project, vulns, fixes, pypi)


def _lookup(osv: OSV, packages: list[tuple[str, str, str]]) -> list[list[dict]]:
    hits = osv.query(packages)
    records = osv.details({item for row in hits for item in row})
    return [
        group([records[i] for i, _ in row if i in records], *package) if row else []
        for package, row in zip(packages, hits)
    ]


# ------------------------------------------------------------------ fixes
def _suggest(project: Project, vulns: dict[str, list[dict]], osv: OSV, pypi: PyPI, npm: Npm) -> dict[str, dict]:
    """Lowest version that resolves everything fixable, checked against OSV again."""
    fixes: dict[str, dict] = {}
    pending = {}
    for node, groups in vulns.items():
        lib = project.libs[node]
        version = _next_try(lib, lib.version, groups, pypi, npm)
        if version:
            pending[node] = version

    for _ in range(FIX_ROUNDS):
        if not pending:
            break
        nodes = list(pending)
        again = _lookup(osv, [(project.libs[n].ecosystem, project.libs[n].name, pending[n]) for n in nodes])
        nxt = {}
        for node, left in zip(nodes, again):
            lib, version = project.libs[node], pending[node]
            fixes[node] = {"version": version, "remaining": [g["id"] for g in left]}
            better = _next_try(lib, version, left, pypi, npm)
            if better:
                nxt[node] = better
            elif any(g["malicious"] for g in left):
                del fixes[node]  # no clean version to suggest
        pending = nxt

    for node, fix in fixes.items():
        lib = project.libs[node]
        fix["prerelease"] = prerelease(lib.ecosystem, fix["version"])
        fix["jump"] = jump(lib.ecosystem, lib.version, fix["version"])
        if lib.ecosystem == "PyPI":
            need = pypi.index(lib.name).get(fix["version"], {}).get("python")
            fix["python"] = need if need and not _python_ok(need, pypi.python) else None
    return fixes


def _next_try(lib, version: str, groups: list[dict], pypi: PyPI, npm: Npm) -> str | None:
    """Lowest published version that satisfies every record offering a way out."""
    options = []
    for g in groups:
        if g["fixed"] and compare(lib.ecosystem, g["fixed"], version) > 0:
            options.append(_published(lib.ecosystem, lib.name, g["fixed"], pypi, npm))
        elif lib.ecosystem == "PyPI" and (g["after"] or g["malicious"]):
            # Only the last affected version is known (or this one was compromised): try the next.
            options.append(_published(lib.ecosystem, lib.name, g["after"] or version, pypi, npm, above=True))
    best = highest(lib.ecosystem, options)
    return best if best and compare(lib.ecosystem, best, version) > 0 else None


def _python_ok(spec: str, python: str) -> bool:
    try:
        return SpecifierSet(spec).contains(f"{python}.0", prereleases=True)
    except InvalidSpecifier:
        return True


def _published(ecosystem: str, name: str, need: str, pypi: PyPI, npm: Npm, above: bool = False) -> str | None:
    """On PyPI, the lowest stable version >= need that exists and was not yanked. On npm, the same when `need` is a pre-release."""
    if ecosystem == "npm" and prerelease("npm", need):
        return npm.stable(name, need) or need
    if ecosystem != "PyPI":
        return need
    options = [
        v for v, info in pypi.index(name).items()
        if not info["yanked"] and not re.search(r"(a|b|rc|dev)\d*$", v)
        and compare("PyPI", v, need) >= (1 if above else 0)
    ]
    if not options:
        return None
    best = options[0]
    for option in options[1:]:
        if compare("PyPI", option, best) < 0:
            best = option
    return best


# ------------------------------------------------------------------ parent constraints
def _requirement_on(pypi: PyPI, parent: str, version: str, child: str) -> str | None:
    """What `parent==version` requires of `child`. None if it does not depend on it."""
    specs = [str(r.specifier) for r in pypi.dependencies(parent, version) if canonicalize_name(r.name) == child]
    return ",".join(s for s in specs if s) if specs else None


def _fill_missing_specs(project: Project, pypi: PyPI) -> None:
    """uv.lock and SBOMs do not store the constraint declared by the parent: fetch it from PyPI."""
    missing = [
        (p, c) for (p, c), spec in project.deps.items()
        if not spec and p != ROOT and project.libs[p].ecosystem == "PyPI"
    ]
    parents = {p for p, _ in missing}
    if not parents:
        return
    with ThreadPoolExecutor(8) as pool:
        list(pool.map(lambda p: pypi.requires(project.libs[p].name, project.libs[p].version), parents))
    for parent, child in missing:
        lib = project.libs[parent]
        project.deps[(parent, child)] = (
            _requirement_on(pypi, lib.name, lib.version, project.libs[child].name) or ""
        )


def _explain_blocks(project: Project, fixes: dict[str, dict], pypi: PyPI, npm: Npm) -> None:
    """Who blocks the upgrade, and whether upgrading that parent unblocks it."""
    for node, fix in fixes.items():
        lib = project.libs[node]
        fix["blocked"] = []
        for (parent, child), spec in project.deps.items():
            if child != node or parent == ROOT:
                continue
            if allows(lib.ecosystem, spec, fix["version"]) is not False:
                continue
            owner = project.libs[parent]
            entry = {"id": parent, "name": owner.name, "version": owner.version, "spec": spec,
                     "unlock": None, "own_fix": False, "checked": owner.ecosystem == "PyPI"}
            if owner.ecosystem == "PyPI":
                own = fixes.get(parent)
                if own and _accepts(pypi, owner.name, own["version"], lib.name, fix["version"]):
                    entry.update(unlock=own["version"], own_fix=True)
                else:
                    latest = pypi.latest(owner.name)
                    if latest and _accepts(pypi, owner.name, latest, lib.name, fix["version"]):
                        entry["unlock"] = latest
            elif owner.ecosystem == "npm":
                own = fixes.get(parent)
                if own and npm.accepts(owner.name, own["version"], lib.name, fix["version"]):
                    entry.update(unlock=own["version"], own_fix=True)
                else:
                    entry["unlock"] = npm.unlock(owner.name, owner.version, lib.name, fix["version"])
                entry["checked"] = bool(npm.index(owner.name)) and not npm.down
            fix["blocked"].append(entry)


def _accepts(pypi: PyPI, parent: str, version: str, child: str, wanted: str) -> bool:
    """With the parent at `version`, does `child` end up at `wanted` or newer?"""
    spec = _requirement_on(pypi, parent, version, child)
    if spec is None or allows("PyPI", spec, wanted) is not False:
        return True
    got = pypi.latest(child, SpecifierSet(spec))
    return bool(got) and compare("PyPI", got, wanted) >= 0


# ------------------------------------------------------------------ final result
def _assemble(project: Project, vulns, fixes, pypi: PyPI) -> dict:
    graph = network.spread_graph(project)
    stats = network.metrics(graph)
    groups = network.communities(graph)
    where = {node: i + 1 for i, members in enumerate(groups) if len(members) > 1 for node in members}
    direct = {c for p, c in project.deps if p == ROOT}

    python_libs = [b for b in project.libs.values() if b.ecosystem == "PyPI"]
    with ThreadPoolExecutor(8) as pool:
        said = dict(zip((b.id for b in python_libs), pool.map(lambda b: pypi.says_ai(b.name, b.version), python_libs)))
        gone = dict(zip((b.id for b in python_libs), pool.map(lambda b: pypi.vanished(b.name, b.version), python_libs)))

    nodes = []
    for node, lib in project.libs.items():
        found = vulns.get(node, [])
        fix = fixes.get(node)
        if not found:
            action = None
        elif fix is None:
            action = "replace"
        elif node in direct:
            action = "edit"
        else:
            action = "parent" if fix["blocked"] else "pin"
        nodes.append({
            "id": node, "name": lib.name, "version": lib.version, "ecosystem": lib.ecosystem,
            "exact": lib.exact, "dev": lib.dev, "direct": node in direct, "files": sorted(lib.files),
            "community": where.get(node), **stats[node],
            "ai": ai.category(lib.ecosystem, lib.name, said.get(node, False)),
            "malicious": any(v["malicious"] for v in found),
            "removed": gone.get(node, False),
            "internal": pypi.internal(lib.ecosystem, lib.name),
            "level": max((v["level"] for v in found), key=LEVELS.index, default=None),
            "score": max((v["score"] or 0 for v in found), default=0),
            **network.threat(found, stats[node]["dependents"]),
            "vulns": found, "fix": fix, "action": action,
        })
    nodes.sort(key=lambda n: n["name"])
    vulnerable = [n for n in nodes if n["vulns"]]
    affected = network.exposed(graph, [n["id"] for n in vulnerable]) - {ROOT}
    levels = {level: 0 for level in LEVELS}
    for n in vulnerable:
        for v in n["vulns"]:
            levels[v["level"]] += 1

    named = []
    for i, members in enumerate(groups):
        if len(members) > 1:
            center = max(members, key=lambda m: (graph.degree(m), m))
            named.append({"id": i + 1, "size": len(members), "label": project.libs[center].name,
                          "vulnerable": sum(1 for m in members if m in vulns)})
    return {
        "created": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "python": pypi.python,
        "manifests": project.manifests,
        "warnings": project.warnings,
        "nodes": nodes,
        "edges": [[child, parent, spec] for (parent, child), spec in project.deps.items()],
        "communities": named,
        "cwe": network.cwe_table(vulnerable),
        "threshold": network.threshold(network.libraries(graph)),
        "metrics": network.METRICS,
        "summary": {
            "libs": len(nodes), "vulnerable": len(vulnerable), "exposed": len(affected),
            "vulns": sum(levels.values()), "levels": levels,
            "malicious": sum(n["malicious"] for n in nodes),
            "exploited": sum(n["exploited"] for n in nodes),
            "removed": sum(n["removed"] for n in nodes),
            "internal": sum(n["internal"] for n in nodes),
            "ai": sum(1 for n in nodes if n["ai"]),
            "ai_vulnerable": sum(1 for n in vulnerable if n["ai"]),
        },
    }

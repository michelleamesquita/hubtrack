"""Turns the chosen libraries into a plan: Markdown, patched requirements or npm overrides."""
from __future__ import annotations

import json
import posixpath
import re

from packaging.utils import canonicalize_name

from .network import DEFAULT, rank
from .threat import percent


def pick(scan: dict, ids: list[str]) -> list[dict]:
    index = {n["id"]: n for n in scan["nodes"]}
    return [index[i] for i in ids if i in index and index[i]["vulns"]]


def queue(scan: dict, by: str = DEFAULT, ai: bool = False, year: int | None = None, level: str | None = None) -> list[dict]:
    """Vulnerable libraries in fixing order. The filters must all match the same vulnerability."""
    def keep(node):
        return (node["ai"] or not ai) and any(
            (not year or v["published"].startswith(str(year))) and (not level or v["level"] == level) for v in node["vulns"])

    return rank([n for n in scan["nodes"] if keep(n)], by)


def blockers(node: dict, chosen: set[str]) -> list[dict]:
    """Parents that still block the upgrade, minus those the plan itself upgrades."""
    if not node["fix"]:
        return []
    return [b for b in node["fix"]["blocked"] if not (b["own_fix"] and b["id"] in chosen)]


def command(node: dict, kinds: set[str]) -> str | None:
    if not node["fix"]:
        return None
    name, version = node["name"], node["fix"]["version"]
    kinds = " ".join(kinds)
    if node["ecosystem"] == "npm":
        return f"npm install {name}@{version}" if node["direct"] else None
    if node["ecosystem"] != "PyPI":
        return None
    if "uv" in kinds:
        return f'uv add "{name}>={version}"' if node["direct"] else f'uv lock --upgrade-package "{name}=={version}"'
    if "Poetry" in kinds:
        return f'poetry add "{name}@>={version}"' if node["direct"] else f"poetry update {name}"
    if "PDM" in kinds:
        return f'pdm add "{name}>={version}"' if node["direct"] else f"pdm update {name}"
    if "Pipenv" in kinds:
        return f'pipenv install "{name}>={version}"' if node["direct"] else f'pipenv upgrade "{name}>={version}"'
    return f'pip install "{name}=={version}"'


# Generated file -> the one people edit. Keep in step with EDIT in static/core.js.
EDIT = {"package-lock.json": "package.json", "npm-shrinkwrap.json": "package.json", "pubspec.lock": "pubspec.yaml", "Pipfile.lock": "Pipfile",
        "uv.lock": "pyproject.toml", "poetry.lock": "pyproject.toml", "pdm.lock": "pyproject.toml"}


def where(node: dict) -> str:
    """Files to change to upgrade a direct dependency."""
    names = []
    for path in node["files"]:
        folder, base = posixpath.split(path)
        if base in EDIT:
            names.append(posixpath.join(folder, EDIT[base]))
        else:
            names.append(f"the project that generated {path}" if base.lower().endswith(".json") else path)
    return ", ".join(dict.fromkeys(names)) or "your manifest"


def advice(node: dict, chosen: set[str]) -> str:
    fix = node["fix"]
    note = f" {fix['version']} is a pre-release: test it before using it in production." if fix and fix.get("prerelease") else ""
    return _advice(node, chosen) + note


def _advice(node: dict, chosen: set[str]) -> str:
    fix = node["fix"]
    if any(v["malicious"] for v in node["vulns"]):
        clean = f" Then upgrade to {fix['version']}." if fix else " No clean version to suggest."
        return ("Compromised release: remove it now and rotate every secret in the environments where it ran "
                "(tokens, API keys, SSH, cloud)." + clean)
    if not fix:
        return "No fixed version published. Replace the library or mitigate the listed CWE in your code."
    stuck = blockers(node, chosen)
    if stuck:
        parts = []
        for b in stuck:
            unlock = f"; {b['name']} {b['unlock']} resolves it" if b["unlock"] else f"; no stable version of {b['name']} accepts the fix yet" if b.get("checked") else ""
            parts.append(f"{b['name']} {b['version']} requires {b['spec']}{unlock}")
        return "Blocked: " + "; ".join(parts) + "."
    if node["direct"]:
        return f"Upgrade to {fix['version']} in {where(node)}."
    if node["ecosystem"] == "Pub":  # pubspec.lock has no constraints to check
        return f"Transitive: run `dart pub upgrade {node['name']}` and check that it reaches {fix['version']}."
    return f"Transitive: pin {fix['version']}. Every parent accepts it."


def markdown(scan: dict, name: str, ids: list[str]) -> str:
    nodes = pick(scan, ids)
    chosen = {n["id"] for n in nodes}
    kinds = {m["kind"] for m in scan["manifests"]}
    total = sum(len(n["vulns"]) for n in nodes)
    out = [
        f"# Remediation plan: {name}", "",
        f"Scanned on {scan['created'][:10]}. {len(nodes)} libraries, {total} vulnerabilities, in execution order.", "",
    ]
    for i, node in enumerate(nodes, 1):
        fix = node["fix"]
        target = f" to {fix['version']} ({fix['jump']})" if fix else ""
        out.append(f"## {i}. {node['name']} {node['version']}{target}")
        out.append("")
        out.append(f"- [ ] {advice(node, chosen)}")
        cmd = command(node, kinds)
        if cmd and not blockers(node, chosen):
            out.append(f"- Command: `{cmd}`")
        if fix and fix.get("python"):
            out.append(f"- Note: this version requires Python {fix['python']} and the scan assumed {scan['python']}.")
        out.append(
            f"- Network position: {node['dependents']} total dependents, "
            f"k_in {node['k_in']}, k_out {node['k_out']}, k_in × k_out {node['hub']}"
        )
        out.append("- Vulnerabilities:")
        for v in node["vulns"]:
            score = f", CVSS {v['score']}" if v["score"] else ""
            cwes = f", {', '.join(v['cwes'])}" if v["cwes"] else ""
            threat = ", known to be exploited" if v.get("kev") else ""
            threat += f", EPSS {percent(v['epss'])}" if v.get("epss") is not None else ""
            text = re.sub(r"[\r\n`<>|]", " ", v["summary"])
            out.append(f"  - [{v['id']}](https://osv.dev/vulnerability/{v['osv']}) ({'unrated' if v['level'] == 'unknown' else v['level']}{score}{threat}{cwes}) {text}")
        if fix and fix["remaining"]:
            out.append(f"- Still open after the upgrade: {', '.join(fix['remaining'])}")
        out.append("")
    out.append("After applying it, import the project again to confirm the result.")
    return "\n".join(out) + "\n"


def patched_requirements(scan: dict, files: dict[str, bytes], ids: list[str]) -> dict[str, str]:
    """Copies of requirements*.txt with the planned versions. Files using --hash are left alone."""
    from .importers import decode

    nodes = [n for n in pick(scan, ids) if n["ecosystem"] == "PyPI" and n["fix"]]
    chosen = {n["id"] for n in nodes}
    result = {}
    for manifest in scan["manifests"]:
        path = manifest["file"]
        if manifest["kind"] != "requirements" or path not in files:
            continue
        text = decode(files[path])
        if "--hash" in text:
            continue
        wanted = {n["name"]: n for n in nodes}
        done, lines = set(), []
        for line in text.splitlines():
            match = re.match(r"\s*([A-Za-z0-9][\w.-]*)(\[[^\]]*\])?\s*([^;#]*)(.*)$", line)
            node = wanted.get(canonicalize_name(match.group(1))) if match else None
            if not node:
                lines.append(line)
                continue
            done.add(node["name"])
            stuck = blockers(node, chosen)
            if stuck:
                lines.append(f"# {node['name']}: {advice(node, chosen)}")
                lines.append(line)
                continue
            operator = "==" if "==" in match.group(3) else ">="
            tail = f"  {match.group(4)}" if match.group(4) else ""
            lines.append(f"{match.group(1)}{match.group(2) or ''}{operator}{node['fix']['version']}{tail}")
        extra = [n for n in nodes if n["name"] not in done and not n["direct"]]
        if extra:
            lines += ["", "# Transitive dependencies pinned for security"]
            for node in extra:
                if blockers(node, chosen):
                    lines.append(f"# {node['name']}: {advice(node, chosen)}")
                else:
                    lines.append(f"{node['name']}>={node['fix']['version']}")
        result[path] = "\n".join(lines) + "\n"
    return result


def npm_overrides(scan: dict, ids: list[str]) -> str:
    """The package.json `overrides` block for transitive dependencies."""
    nodes = [n for n in pick(scan, ids) if n["ecosystem"] == "npm" and n["fix"]]
    copies: dict[str, int] = {}
    for n in scan["nodes"]:
        if n["ecosystem"] == "npm":
            copies[n["name"]] = copies.get(n["name"], 0) + 1
    overrides = {}
    chosen = {n["id"] for n in nodes}
    for n in nodes:
        if not n["direct"] and not blockers(n, chosen):
            key = f"{n['name']}@{n['version']}" if copies[n["name"]] > 1 else n["name"]
            overrides[key] = n["fix"]["version"]
    return json.dumps({"overrides": overrides}, indent=2, ensure_ascii=False) + "\n"


def filename(path: str) -> str:
    return posixpath.basename(path)

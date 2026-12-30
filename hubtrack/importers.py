"""Reads manifests, lockfiles and SBOMs into a Project (libraries plus dependencies).

Nothing is extracted to disk or executed: files are read in memory.
"""
from __future__ import annotations

import configparser
import io
import json
import posixpath
import re
import zipfile
from urllib.parse import unquote

from packaging.requirements import InvalidRequirement, Requirement
from packaging.specifiers import SpecifierSet
from packaging.utils import canonicalize_name

try:
    import tomllib
except ModuleNotFoundError:  # Python 3.10
    import tomli as tomllib

from .model import ROOT, ImportFailure, Lib, Project
from .pypi import PyPI

MAX_FILE = 30 * 1024 * 1024
MAX_ZIP_ENTRIES = 200_000
MAX_DOWNLOAD = 200 * 1024 * 1024
SKIP_DIRS = {
    "node_modules", ".git", ".venv", "venv", "env", "site-packages", "__pycache__",
    "dist", "build", ".tox", "vendor", "_vendor", "__MACOSX", "fixtures", "__fixtures__", "testdata",
}

# purl type -> OSV ecosystem
PURL_ECOSYSTEM = {
    "pypi": "PyPI", "npm": "npm", "maven": "Maven", "golang": "Go", "cargo": "crates.io",
    "gem": "RubyGems", "nuget": "NuGet", "composer": "Packagist", "hex": "Hex", "pub": "Pub",
}

# Within a folder the first match wins: a lockfile is exact, a manifest is not.
PYTHON_PRIORITY = [
    "uv.lock", "poetry.lock", "pdm.lock", "Pipfile.lock", "requirements", "pyproject.toml", "setup.cfg",
]

HINTS = {
    "package.json": "no package-lock.json next to it. Run `npm install --package-lock-only` and import again.",
    "yarn.lock": "yarn is not read directly yet. Generate an SBOM with `npx @cyclonedx/cdxgen -o bom.json`.",
    "pnpm-lock.yaml": "pnpm is not read directly yet. Generate an SBOM with `npx @cyclonedx/cdxgen -o bom.json`.",
    "pom.xml": "for Maven, generate the SBOM with `mvn org.cyclonedx:cyclonedx-maven-plugin:makeAggregateBom` and import target/bom.json.",
    "build.gradle": "for Gradle, generate a CycloneDX SBOM (JSON) and import the file.",
    "build.gradle.kts": "for Gradle, generate a CycloneDX SBOM (JSON) and import the file.",
    "go.mod": "for Go, generate an SBOM with `npx @cyclonedx/cdxgen -o bom.json`.",
    "Cargo.lock": "for Rust, generate an SBOM with `npx @cyclonedx/cdxgen -o bom.json`.",
    "pubspec.yaml": "no pubspec.lock next to it. Run `dart pub get` (or `flutter pub get`) and import again.",
    "setup.py": "setup.py is not read because that would require running its code. Use requirements.txt or pyproject.toml.",
}


def _is_requirements(base: str) -> bool:
    return bool(re.fullmatch(r"(.*[-_.])?requirements([-_.].*)?\.(txt|in)", base, re.I))


def _is_sbom_name(base: str) -> bool:
    low = base.lower()
    return low.endswith(".json") and ("bom" in low or "cyclonedx" in low or low.endswith(".cdx.json"))


def is_manifest(path: str) -> bool:
    base = posixpath.basename(path)
    return (
        base in PYTHON_PRIORITY or _is_requirements(base) or _is_sbom_name(base)
        or base in ("package-lock.json", "npm-shrinkwrap.json", "Pipfile", "pubspec.lock") or base in HINTS
    )


def _skipped(path: str) -> bool:
    return any(part in SKIP_DIRS for part in path.split("/")[:-1])


# ------------------------------------------------------------------ file sources
def read_zip(blob: bytes) -> dict[str, bytes]:
    try:
        archive = zipfile.ZipFile(io.BytesIO(blob))
    except zipfile.BadZipFile as exc:
        raise ImportFailure("The .zip file is corrupted or is not a zip.") from exc
    entries = archive.infolist()
    if len(entries) > MAX_ZIP_ENTRIES:
        raise ImportFailure("Zip too large. Upload only the project manifests.")
    files, total = {}, 0
    for info in entries:
        if info.is_dir() or not is_manifest(info.filename) or _skipped(info.filename):
            continue
        if info.file_size > MAX_FILE:
            continue
        with archive.open(info) as handle:
            data = handle.read(MAX_FILE + 1)  # do not trust the size declared in the zip
        total += len(data)
        if len(data) > MAX_FILE or total > MAX_DOWNLOAD:
            raise ImportFailure("Zip too large. Upload only the project manifests.")
        files[info.filename] = data
    return files


def decode(blob: bytes) -> str:
    # `pip freeze > requirements.txt` in PowerShell writes UTF-16.
    if blob[:2] in (b"\xff\xfe", b"\xfe\xff"):
        return blob.decode("utf-16")
    return blob.decode("utf-8-sig", errors="replace")


# ------------------------------------------------------------------ requirements.txt
def parse_requirements(path: str, files: dict[str, bytes], warn, _seen=None):
    """Returns [(Requirement, direct?)]. `direct?` is None when the file does not say."""
    seen = _seen if _seen is not None else set()
    if path in seen or path not in files:
        return []
    seen.add(path)
    text = re.sub(r"\\\r?\n", " ", decode(files[path]))
    items: list[list] = []
    for raw in text.splitlines():
        stripped = raw.strip()
        if stripped.startswith("#"):
            _read_via(stripped.lstrip("# "), raw, items)
            continue
        line, _, comment = raw.partition(" #")
        line = line.strip()
        if not line:
            continue
        include = re.match(r"(?:-r|--requirement|-c|--constraint)[ =]*(\S+)", line)
        if include:
            if line.startswith(("-r", "--requirement")):
                other = posixpath.normpath(posixpath.join(posixpath.dirname(path), include.group(1)))
                items += [list(i) for i in parse_requirements(other, files, warn, seen)]
            else:
                warn(f"{path}: constraints file {include.group(1)} is not applied during resolution.")
            continue
        if line.startswith("-"):
            if line.startswith(("-e", "--editable")):
                warn(f"{path}: editable install skipped ({line}).")
            continue
        line = re.split(r"\s--(?:hash|config-settings|global-option)", line)[0].strip()
        try:
            req = Requirement(line)
        except InvalidRequirement:
            warn(f"{path}: line skipped, not a PyPI requirement: {line[:80]}")
            continue
        if req.url:
            warn(f"{path}: {req.name} comes from a URL, so its version cannot be looked up.")
            continue
        items.append([req, None])
        if comment.strip().startswith("via"):
            _read_via(comment.strip(), "    #", items)
    return [tuple(i) for i in items]


def _read_via(comment: str, raw: str, items: list[list]) -> None:
    """pip-compile and uv write `# via` notes: '-r file' or 'file.in' marks a direct dependency."""
    if not items or not raw[:1].isspace():
        return
    current = items[-1]
    if comment.startswith("via"):
        current[1] = bool(current[1])
        comment = comment[3:].strip()
    if current[1] is None or not comment:
        return
    if re.search(r"(^|\s)-r\s|\.in\b|pyproject\.toml|setup\.(py|cfg)", comment):
        current[1] = True


# ------------------------------------------------------------------ pyproject / setup.cfg
def _poetry_spec(value: str) -> str:
    """Converts Poetry ^ and ~ into PyPI specifiers."""
    parts = []
    for piece in value.split(","):
        piece = piece.strip()
        if piece in ("", "*"):
            continue
        if piece[0] in "^~" and not piece.startswith("~="):
            numbers = [int(n) for n in re.findall(r"\d+", piece.split("-")[0])[:3]]
            if not numbers:
                continue
            if piece[0] == "^":
                index = next((i for i, n in enumerate(numbers) if n), len(numbers) - 1)
            else:
                index = min(1, len(numbers) - 1)
            upper = numbers[:index] + [numbers[index] + 1]
            parts += [f">={piece[1:].strip()}", "<" + ".".join(map(str, upper))]
        elif piece[0].isdigit():
            parts.append(f"=={piece}")
        else:
            parts.append(piece)
    return ",".join(parts)


def _poetry_requirements(table: dict, env_ok) -> list[Requirement]:
    result = []
    for name, value in table.items():
        if name.lower() == "python":
            continue
        for option in value if isinstance(value, list) else [value]:
            option = {"version": option} if isinstance(option, str) else option
            if option.get("optional") or "version" not in option:
                continue
            if option.get("markers") and not env_ok(option["markers"]):
                continue
            extras = f"[{','.join(option['extras'])}]" if option.get("extras") else ""
            try:
                result.append(Requirement(f"{name}{extras}{_poetry_spec(option['version'])}"))
            except InvalidRequirement:
                continue
            break
    return result


def pyproject_direct(data: dict, pypi: PyPI) -> list[Requirement]:
    texts = data.get("project", {}).get("dependencies", [])
    reqs = []
    for text in texts:
        try:
            reqs.append(Requirement(text))
        except InvalidRequirement:
            continue
    poetry = data.get("tool", {}).get("poetry", {})

    def env_ok(marker: str) -> bool:
        try:
            return pypi.active(Requirement(f"x; {marker}").marker, set())
        except InvalidRequirement:
            return True

    reqs += _poetry_requirements(poetry.get("dependencies", {}), env_ok)
    return [r for r in reqs if not r.url]


def _poetry_dev_names(data: dict) -> set[str]:
    poetry = data.get("tool", {}).get("poetry", {})
    names = set(poetry.get("dev-dependencies", {}))
    for group in poetry.get("group", {}).values():
        names |= set(group.get("dependencies", {}))
    return {canonicalize_name(n) for n in names}


# ------------------------------------------------------------------ Python importers
def _add_resolved(project: Project, pypi: PyPI, path: str, items, progress) -> int:
    """Resolves requirements (pinned or not) against PyPI."""
    items = [(r, direct) for r, direct in items if pypi.active(r.marker, set())]
    if not items:
        return 0
    chosen, edges = pypi.resolve([r for r, _ in items], project.warn, progress)
    pinned = {
        canonicalize_name(r.name)
        for r, _ in items
        if any(s.operator in ("==", "===") and "*" not in s.version for s in r.specifier)
    }
    direct = {canonicalize_name(r.name): d for r, d in items}
    ids = {}
    for name, version in chosen.items():
        lib = project.add_lib(Lib("PyPI", name, version, exact=name in pinned))
        if name in direct:
            lib.files.add(path)
        ids[name] = lib.id
    has_parent = {c for p, c in edges if p is not None}
    for (parent, child), spec in edges.items():
        if parent is None:
            # `# via` says it is transitive: the edge from the project does not really exist.
            if direct.get(child) is False and child in has_parent:
                continue
            project.add_dep(ROOT, ids[child], spec)
        else:
            project.add_dep(ids[parent], ids[child], spec)
    guessed = len(chosen) - len(pinned & set(chosen))
    if guessed:
        project.warn(
            f"{path}: {guessed} versions were estimated (no lockfile, assuming Python {pypi.python}). "
            "Import a lockfile for exact results."
        )
    return len(chosen)


def _locked_python(project: Project, path: str, packages: list[dict], direct: set[str] | None, dev_direct=frozenset()):
    """packages: [{name, version, deps: [(name, constraint, version or None)]}]"""
    by_name: dict[str, list[Lib]] = {}
    for item in packages:
        lib = project.add_lib(Lib("PyPI", item["name"], item["version"], files={path}))
        by_name.setdefault(item["name"], []).append(lib)
    has_parent = set()
    for item in packages:
        parent = f"PyPI/{item['name']}@{item['version']}"
        for child, spec, version in item["deps"]:
            options = by_name.get(child, [])
            if version:
                options = [o for o in options if o.version == version] or options
            elif spec and len(options) > 1:
                options = [o for o in options if SpecifierSet(spec).contains(o.version, True)] or options
            if options:
                project.add_dep(parent, options[0].id, spec)
                has_parent.add(child)
    tops = {n for n in by_name if n not in has_parent} if direct is None else direct | set(dev_direct)
    for name in tops:
        for lib in by_name.get(name, []):
            project.add_dep(ROOT, lib.id)
    return len(packages)


def _clean_spec(text: str) -> str:
    try:
        return str(SpecifierSet(_poetry_spec(text)))
    except Exception:
        return ""


def import_poetry(project, pypi, path, files):
    data = tomllib.loads(decode(files[path]))
    packages = []
    for item in data.get("package", []):
        deps = []
        for name, value in item.get("dependencies", {}).items():
            option = value[0] if isinstance(value, list) else value
            option = {"version": option} if isinstance(option, str) else option
            if not option.get("optional"):
                deps.append((canonicalize_name(name), _clean_spec(option.get("version", "")), None))
        packages.append({"name": canonicalize_name(item["name"]), "version": item["version"], "deps": deps})
    direct, dev = None, set()
    sibling = posixpath.join(posixpath.dirname(path), "pyproject.toml")
    if sibling in files:
        meta = tomllib.loads(decode(files[sibling]))
        direct = {canonicalize_name(r.name) for r in pyproject_direct(meta, pypi)} or None
        dev = _poetry_dev_names(meta)
    return _locked_python(project, path, packages, direct, dev)


def import_uv(project, pypi, path, files):
    data = tomllib.loads(decode(files[path]))
    packages, direct = [], set()
    for item in data.get("package", []):
        source = item.get("source", {})
        deps = []
        groups = [item.get("dependencies", [])]
        local = "virtual" in source or "editable" in source or "directory" in source
        if local:
            groups += list(item.get("dev-dependencies", {}).values())
            groups += list(item.get("optional-dependencies", {}).values())
        for dep in (d for group in groups for d in group):
            if dep.get("marker"):
                try:
                    if not pypi.active(Requirement(f"x; {dep['marker']}").marker, set()):
                        continue
                except InvalidRequirement:
                    pass
            deps.append((canonicalize_name(dep["name"]), "", dep.get("version")))
        if local:  # the project itself (or a workspace member)
            direct |= {d[0] for d in deps}
        elif "version" in item:
            packages.append({"name": canonicalize_name(item["name"]), "version": item["version"], "deps": deps})
    return _locked_python(project, path, packages, direct or None)


def import_pdm(project, pypi, path, files):
    data = tomllib.loads(decode(files[path]))
    packages = []
    for item in data.get("package", []):
        deps = []
        for text in item.get("dependencies", []):
            try:
                req = Requirement(text)
            except InvalidRequirement:
                continue
            if pypi.active(req.marker, set()):
                deps.append((canonicalize_name(req.name), str(req.specifier), None))
        packages.append({"name": canonicalize_name(item["name"]), "version": item["version"], "deps": deps})
    direct = None
    sibling = posixpath.join(posixpath.dirname(path), "pyproject.toml")
    if sibling in files:
        meta = tomllib.loads(decode(files[sibling]))
        direct = {canonicalize_name(r.name) for r in pyproject_direct(meta, pypi)} or None
    return _locked_python(project, path, packages, direct)


def import_pipfile(project, pypi, path, files, progress):
    data = json.loads(decode(files[path]))
    direct = None
    sibling = posixpath.join(posixpath.dirname(path), "Pipfile")
    if sibling in files:
        meta = tomllib.loads(decode(files[sibling]))
        direct = {canonicalize_name(n) for key in ("packages", "dev-packages") for n in meta.get(key, {})}
    items = []
    for section in ("default", "develop"):
        for name, value in data.get(section, {}).items():
            if "version" not in value:
                project.warn(f"{path}: {name} does not come from PyPI and was skipped.")
                continue
            marker = f" ; {value['markers']}" if value.get("markers") else ""
            flag = None if direct is None else canonicalize_name(name) in direct
            items.append((Requirement(f"{name}{value['version']}{marker}"), flag))
    return _add_resolved(project, pypi, path, items, progress)


def import_setup_cfg(project, pypi, path, files, progress):
    parser = configparser.ConfigParser(interpolation=None)
    try:
        parser.read_string(decode(files[path]))
    except configparser.Error:
        return 0
    lines = parser.get("options", "install_requires", fallback="").splitlines()
    fake = {path: "\n".join(lines).encode()}
    return _add_resolved(project, pypi, path, parse_requirements(path, fake, project.warn), progress)


# ------------------------------------------------------------------ npm
def import_npm(project: Project, path: str, files) -> int:
    data = json.loads(decode(files[path]))
    if "packages" in data:
        return _npm_v2(project, path, data["packages"])
    return _npm_v1(project, path, data, files)


def _npm_v2(project: Project, path: str, packages: dict) -> int:
    ids: dict[str, str] = {}
    local = {""}
    for key, info in packages.items():
        if "node_modules/" not in key and key != "":
            local.add(key)  # workspace
            continue
        if key == "" or info.get("link") or "version" not in info:
            continue
        name = info.get("name") or key.rsplit("node_modules/", 1)[-1]
        lib = project.add_lib(
            Lib("npm", name, info["version"], dev=bool(info.get("dev")), files={path})
        )
        ids[key] = lib.id

    def locate(start: str, name: str) -> str | None:
        """Same lookup as Node: walk up until node_modules/<name> is found."""
        base = start
        while True:
            key = f"{base}/node_modules/{name}" if base else f"node_modules/{name}"
            if key in packages:
                return packages[key].get("resolved") if packages[key].get("link") else key
            if not base:
                return None
            if "/node_modules/" in base:
                base = base.rsplit("/node_modules/", 1)[0]
            else:
                base = ""

    for key, info in packages.items():
        parent = ROOT if key in local else ids.get(key)
        if parent is None:
            continue
        wanted = {**info.get("peerDependencies", {}), **info.get("optionalDependencies", {}), **info.get("dependencies", {})}
        if key in local:
            wanted.update(info.get("devDependencies", {}))
        for name, spec in wanted.items():
            target = locate(key, name)
            if target in ids:
                project.add_dep(parent, ids[target], spec)
    return len(ids)


def _npm_v1(project: Project, path: str, data: dict, files) -> int:
    count = 0

    def walk(tree: dict, scopes: list[dict]):
        nonlocal count
        level = {}
        for name, info in tree.items():
            lib = project.add_lib(Lib("npm", name, info["version"], dev=bool(info.get("dev")), files={path}))
            level[name] = lib.id
            count += 1
        chain = [level, *scopes]
        for name, info in tree.items():
            inner = walk(info["dependencies"], chain) if info.get("dependencies") else {}
            for child, spec in (info.get("requires") or {}).items():
                target = next((s[child] for s in [inner, *chain] if child in s), None)
                if target:
                    project.add_dep(level[name], target, spec)
        return level

    top = walk(data.get("dependencies", {}), [])
    sibling = posixpath.join(posixpath.dirname(path), "package.json")
    if sibling in files:
        meta = json.loads(decode(files[sibling]))
        wanted = {**meta.get("devDependencies", {}), **meta.get("dependencies", {})}
    else:
        used = {child for (_, child) in project.deps}
        wanted = {name: "" for name, node in top.items() if node not in used}
        project.warn(f"{path}: no package.json next to it, so direct dependencies were inferred.")
    for name, spec in wanted.items():
        if name in top:
            project.add_dep(ROOT, top[name], spec)
    return count


# ------------------------------------------------------------------ Dart and Flutter
def import_pubspec(project: Project, path: str, files) -> int:
    """pubspec.lock is YAML that pub always writes in the same shape: two spaces per level, one scalar per line."""
    packages: dict[str, dict] = {}
    section = current = None
    for line in decode(files[path]).splitlines():
        match = re.fullmatch(r"( *)([^\s#][^:]*):(?: +(.*))?", line.rstrip())
        if not match:
            continue
        depth, key, value = len(match.group(1)), match.group(2).strip("\"'"), (match.group(3) or "").strip("\"'")
        if depth == 0:
            section = key
        elif section == "packages" and depth == 2:
            current = packages.setdefault(key, {})
        elif section == "packages" and depth == 4 and current is not None:
            current[key] = value
    count = skipped = 0
    for name, info in packages.items():
        if info.get("source") != "hosted" or not info.get("version"):
            skipped += 1  # Flutter SDK, git or a local folder
            continue
        kind = info.get("dependency", "")
        lib = project.add_lib(Lib("Pub", name, info["version"], dev=kind == "direct dev", files={path}))
        if kind.startswith("direct"):
            project.add_dep(ROOT, lib.id)
        count += 1
    if skipped:
        project.warn(f"{path}: {skipped} packages from the SDK, git or a local folder were skipped.")
    if count:
        project.warn(f"{path}: pubspec.lock does not say which package requires which, so the graph has no links between libraries.")
    return count


# ------------------------------------------------------------------ CycloneDX
def parse_purl(purl: str) -> tuple[str, str, str] | None:
    match = re.fullmatch(r"pkg:([\w.+-]+)/([^@?#]+)@([^?#]+)(?:[?#].*)?", purl or "")
    if not match:
        return None
    kind, name, version = match.group(1).lower(), unquote(match.group(2)), unquote(match.group(3))
    ecosystem = PURL_ECOSYSTEM.get(kind)
    if not ecosystem:
        return None
    if ecosystem == "Maven":
        name = name.replace("/", ":")
    elif ecosystem == "PyPI":
        name = canonicalize_name(name)
    return ecosystem, name, version


def import_cyclonedx(project: Project, path: str, data: dict) -> int:
    refs: dict[str, str] = {}
    ignored = 0

    def walk(components):
        nonlocal ignored
        for item in components or []:
            parsed = parse_purl(item.get("purl", ""))
            if parsed:
                lib = project.add_lib(Lib(*parsed, files={path}))
                refs[item.get("bom-ref") or item["purl"]] = lib.id
            elif item.get("type") == "library":
                ignored += 1
            walk(item.get("components"))

    walk(data.get("components"))
    if ignored:
        project.warn(f"{path}: {ignored} components without a supported purl were skipped.")
    main = (data.get("metadata", {}).get("component") or {}).get("bom-ref")
    has_parent, root_deps = set(), set()
    for item in data.get("dependencies", []):
        for target in item.get("dependsOn", []):
            if target not in refs:
                continue
            if item["ref"] in refs:
                project.add_dep(refs[item["ref"]], refs[target])
                has_parent.add(refs[target])
            elif item["ref"] == main or item["ref"] not in refs:
                root_deps.add(refs[target])
    if not data.get("dependencies"):
        project.warn(f"{path}: the SBOM has no relations between components, so the graph has no links.")
    for node in root_deps or (set(refs.values()) - has_parent):
        project.add_dep(ROOT, node)
    return len(set(refs.values()))


# ------------------------------------------------------------------ project name
def declared_name(path: str, blob: bytes) -> str:
    """The name written inside an npm lockfile or a CycloneDX SBOM, or "" if there is none."""
    if not path.lower().endswith(".json"):
        return ""
    try:
        data = json.loads(decode(blob))
        if data.get("bomFormat") == "CycloneDX":
            name = data["metadata"]["component"]["name"]
        elif posixpath.basename(path) in ("package-lock.json", "npm-shrinkwrap.json"):
            name = data["name"]
        else:
            return ""
    except (ValueError, KeyError, TypeError, AttributeError):
        return ""
    return name.strip()[:80] if isinstance(name, str) else ""


# ------------------------------------------------------------------ entry point
def build_project(files: dict[str, bytes], pypi: PyPI, progress=lambda text: None) -> Project:
    files = {posixpath.normpath(p.replace("\\", "/").lstrip("/")): b for p, b in files.items()}
    files = {p: b for p, b in files.items() if not _skipped(p)}
    project = Project()
    found = False
    folders: dict[str, list[str]] = {}
    for path in sorted(files):
        folders.setdefault(posixpath.dirname(path), []).append(path)

    def run(path: str, kind: str, importer) -> None:
        nonlocal found
        progress(f"Reading {path}")
        try:
            count = importer()
        except (KeyError, TypeError, ValueError, AttributeError, InvalidRequirement) as exc:
            if isinstance(exc, ImportFailure):
                raise
            project.warn(f"{path}: could not read the file ({type(exc).__name__}). It was left out of the scan.")
            return
        if count:
            found = True
            project.manifests.append({"file": path, "kind": kind, "libs": count})
        else:
            project.warn(f"{path}: no dependencies found.")

    for paths in folders.values():
        names = {posixpath.basename(p): p for p in paths}

        # SBOM: recognized by content, not just by name.
        for path in paths:
            if path.endswith(".json") and posixpath.basename(path) not in ("package.json", "package-lock.json", "npm-shrinkwrap.json"):
                try:
                    data = json.loads(decode(files[path]))
                except ValueError:
                    continue
                if isinstance(data, dict) and data.get("bomFormat") == "CycloneDX":
                    run(path, "CycloneDX SBOM", lambda p=path, d=data: import_cyclonedx(project, p, d))

        lock = names.get("package-lock.json") or names.get("npm-shrinkwrap.json")
        if lock:
            run(lock, "npm lockfile", lambda: import_npm(project, lock, files))

        pub = names.get("pubspec.lock")
        if pub:
            run(pub, "pub lockfile", lambda: import_pubspec(project, pub, files))

        chosen = None
        for kind in PYTHON_PRIORITY:
            options = [p for b, p in names.items() if (_is_requirements(b) if kind == "requirements" else b == kind)]
            if not options:
                continue
            if chosen:
                if kind not in ("pyproject.toml", "setup.cfg"):
                    project.warn(f"{', '.join(options)}: skipped because {chosen} in the same folder is more accurate.")
                continue
            before = found
            if kind == "requirements":
                # .in is the source of the compiled .txt; it only counts when alone.
                texts = [p for p in options if p.endswith(".txt")] or options
                for path in texts:
                    run(path, "requirements", lambda p=path: _add_resolved(
                        project, pypi, p, parse_requirements(p, files, project.warn), progress))
            else:
                path = options[0]
                run(path, *{
                    "uv.lock": ("uv lockfile", lambda: import_uv(project, pypi, path, files)),
                    "poetry.lock": ("Poetry lockfile", lambda: import_poetry(project, pypi, path, files)),
                    "pdm.lock": ("PDM lockfile", lambda: import_pdm(project, pypi, path, files)),
                    "Pipfile.lock": ("Pipenv lockfile", lambda: import_pipfile(project, pypi, path, files, progress)),
                    "pyproject.toml": ("pyproject", lambda: _add_resolved(
                        project, pypi, path,
                        [(r, True) for r in pyproject_direct(tomllib.loads(decode(files[path])), pypi)], progress)),
                    "setup.cfg": ("setup.cfg", lambda: import_setup_cfg(project, pypi, path, files, progress)),
                }[kind])
            if project.manifests and (found and not before or project.manifests[-1]["file"] in options):
                chosen = options[0]

        for base, hint in HINTS.items():
            if base in names and not (base == "package.json" and lock) and not (base == "pubspec.yaml" and pub) and not (base == "setup.py" and chosen):
                project.warn(f"{names[base]}: {hint}")

    if not found:
        detail = " ".join(project.warnings[:3])
        raise ImportFailure(
            "No dependencies found to analyze. " + (detail or
            "Upload requirements.txt, pyproject.toml, a lockfile (uv, Poetry, PDM, Pipenv, npm, pub) or a CycloneDX SBOM in JSON.")
        )
    return project

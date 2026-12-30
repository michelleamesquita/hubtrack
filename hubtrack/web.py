"""Local server: versioned JSON API, its documentation at /docs, and the interface."""
from __future__ import annotations

import hmac
import io
import logging
import mimetypes
import os
import threading
import uuid
import zipfile
from functools import lru_cache
from pathlib import Path
from urllib.parse import urlsplit

from flask import Flask, Response, jsonify, request, send_from_directory
from werkzeug.exceptions import HTTPException

from . import __version__, internal, network, plan, sis, sources
from .importers import declared_name, is_manifest, read_zip
from .model import ROOT, ImportFailure
from .net import Http
from .openapi import document
from .osv import LEVELS, ScanFailure
from .pypi import default_python
from .scanner import scan
from .store import Store

HERE = Path(__file__).parent
SAMPLE = HERE / "sample"
API = "/api/v1"
PYTHONS = ["3.8", "3.9", "3.10", "3.11", "3.12", "3.13", "3.14"]
log = logging.getLogger("hubtrack")
# Windows may map .js to text/plain in the registry, which `nosniff` would then block.
for suffix, kind in ((".js", "text/javascript"), (".css", "text/css"), (".svg", "image/svg+xml"), (".woff2", "font/woff2")):
    mimetypes.add_type(kind, suffix)


class Problem(Exception):
    """An error with a message for the caller."""

    def __init__(self, message: str, status: int = 400):
        super().__init__(message)
        self.status = status


def create_app(data_dir: Path, *, local_only: bool = True, token: str | None = None) -> Flask:
    data_dir.mkdir(parents=True, exist_ok=True)
    store = Store(data_dir / "hubtrack.db")
    http = Http(data_dir / "cache.db")
    token = (token if token is not None else os.environ.get("HUBTRACK_API_TOKEN", "")).strip()
    jobs: dict[str, dict] = {}
    app = Flask(__name__, static_folder=None)
    app.config["MAX_CONTENT_LENGTH"] = 220 * 1024 * 1024

    # ------------------------------------------------------------ protection
    @app.before_request
    def guard():
        # DNS rebinding: a site that resolves to 127.0.0.1 still arrives with its own name.
        host = request.host.rsplit(":", 1)[0].strip("[]")
        if local_only and host not in ("127.0.0.1", "localhost", "::1"):
            raise Problem("Address not allowed.", 403)
        # CSRF: browsers always say when a write comes from another site; curl and CI send neither header.
        if request.method not in ("GET", "HEAD", "OPTIONS"):
            origin = request.headers.get("Origin")
            if request.headers.get("Sec-Fetch-Site", "none") not in ("none", "same-origin") or (
                    origin and urlsplit(origin).netloc != request.host):
                raise Problem("Requests from other sites are not allowed.", 403)
        if token and request.path.startswith("/api/"):
            scheme, _, sent = request.headers.get("Authorization", "").partition(" ")
            if scheme.lower() != "bearer" or not hmac.compare_digest(sent.strip().encode(), token.encode()):
                raise Problem("Send the HubTrack API token as Authorization: Bearer.", 401)

    @app.after_request
    def headers(response):
        response.headers["Content-Security-Policy"] = (
            "default-src 'none'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data: blob:; "
            "font-src 'self'; connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'"
        )
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["Referrer-Policy"] = "no-referrer"
        if response.status_code == 401:
            response.headers["WWW-Authenticate"] = 'Bearer realm="HubTrack"'
        return response

    @app.errorhandler(Problem)
    def problem(exc):
        return jsonify(error=str(exc)), exc.status

    @app.errorhandler(HTTPException)
    def refused(exc):
        text = "Upload larger than 220 MB. Upload only the project manifests." if exc.code == 413 else exc.description
        return jsonify(error=text), exc.code

    # ------------------------------------------------------------ pages
    @app.get("/")
    def index():
        return send_from_directory(HERE / "static", "index.html")

    @app.get("/docs")
    def docs():
        return send_from_directory(HERE / "static", "docs.html")

    @app.get("/openapi.json")
    def openapi():
        return jsonify(document(bool(token)))

    @app.get("/favicon.ico")
    def favicon():
        return send_from_directory(HERE / "static", "bat-tab.png")

    @app.get("/static/<path:name>")
    def static_file(name):
        return send_from_directory(HERE / "static", name)

    # ------------------------------------------------------------ inputs
    def body() -> dict:
        data = request.get_json(silent=True)
        if not isinstance(data, dict):
            raise Problem("Send a JSON object.")
        return data

    def text(data, key: str, limit: int = 500) -> str:
        value = data.get(key)
        if value is None:
            return ""
        if not isinstance(value, str) or len(value) > limit:
            raise Problem(f"{key} must be text with at most {limit} characters.")
        return value.strip()

    def python_of(data) -> str | None:
        value = text(data, "python", 10)
        if value and value not in PYTHONS:
            raise Problem(f"python must be one of {', '.join(PYTHONS)}.")
        return value or None

    def target_of(data) -> int | None:
        """An existing project that should receive the new scan."""
        value = data.get("project")
        if value in (None, ""):
            return None
        try:
            ident = int(value)
        except (TypeError, ValueError):
            raise Problem("project must be a number.") from None
        found(ident)
        return ident

    def found(ident: int) -> dict:
        project = store.project(ident)
        if not project:
            raise Problem("Project not found.", 404)
        network.refresh(project["scan"])
        return project

    def hidden_names() -> list[str]:
        return [*internal.from_environment(), *store.setting("internal", [])]

    # ------------------------------------------------------------ jobs
    def start(name: str, python: str | None, load, project: int | None = None, source: dict | None = None):
        """Runs `load` then the scan in the background. `load` returns (files, extra warnings)."""
        ident = uuid.uuid4().hex
        job = jobs[ident] = {"status": "running", "message": "Preparing", "project": None}

        def progress(message):
            job["message"] = message

        def work():
            try:
                files, extra = load(progress)
                data = scan(files, http, python, progress, hidden_names())
                data["warnings"] = [*extra, *data["warnings"]]
                job["project"] = store.save_scan(name, python, files, data, project, source)
                job.update(status="done", message="Done")
            except (ImportFailure, ScanFailure) as exc:
                job.update(status="error", message=str(exc))
            except Exception as exc:
                log.exception("scan failed")
                job.update(status="error", message=f"The scan failed ({type(exc).__name__}). See the terminal, or desktop.log in the HubTrack data folder.")

        threading.Thread(target=work, daemon=True).start()
        return jsonify(job=ident), 202

    @app.get(f"{API}/jobs/<ident>")
    def job_status(ident):
        if ident not in jobs:
            raise Problem("Scan not found.", 404)
        return jsonify(jobs[ident])

    # ------------------------------------------------------------ settings
    @app.get(f"{API}/settings")
    def settings():
        return jsonify(
            version=__version__, python=default_python(), pythons=PYTHONS, internal=store.setting("internal", []),
            internal_from_environment=internal.from_environment(),
            cloud_tokens={p: bool(os.environ.get(f"HUBTRACK_{p.upper()}_TOKEN")) for p in sources.CLOUD},
            servers=[{**c, "token": bool(c["token"])} for c in sources.configured()], local=local_only,
        )

    @app.put(f"{API}/settings")
    def save_settings():
        patterns = body().get("internal")
        if not isinstance(patterns, list) or len(patterns) > 500 or not all(
                isinstance(p, str) and 0 < len(p) <= 200 and not any(c.isspace() for c in p) for p in patterns):
            raise Problem("internal must be a list of package names or patterns, such as acme-*.")
        if any(not p.strip("*?") for p in patterns):
            raise Problem("A pattern that matches every package would hide all vulnerabilities.")
        store.set_setting("internal", list(dict.fromkeys(patterns)))
        return settings()

    # ------------------------------------------------------------ projects
    @app.get(f"{API}/projects")
    def projects():
        return jsonify(projects=store.projects())

    @app.post(f"{API}/projects")
    def create():
        form = request.form
        name, python, target = text(form, "name", 80), python_of(form), target_of(form)
        files: dict[str, bytes] = {}
        fallback = ""
        uploads = request.files.getlist("files")
        try:
            for item in uploads:
                path = item.filename or ""
                if path.lower().endswith(".zip"):
                    files.update(read_zip(item.read()))
                    fallback = fallback or Path(path).stem
                elif is_manifest(path) or path.lower().endswith(".json"):
                    files[path] = item.read()
                    fallback = fallback or (path.split("/")[0] if "/" in path else declared_name(path, files[path]) or Path(path).stem)
        except ImportFailure as exc:
            raise Problem(str(exc)) from exc
        if not files:
            raise Problem("No supported manifest found. Upload requirements.txt, pyproject.toml, "
                          "a lockfile, a CycloneDX SBOM in JSON, or the project .zip.")
        return start(name or fallback, python, lambda progress: (files, []), target)

    @app.post(f"{API}/projects/repository")
    def from_repository():
        data = body()
        try:
            repo = sources.parse(text(data, "repository"), text(data, "provider", 20) or None,
                                 text(data, "server") or None, text(data, "ref", 250) or None)
        except ImportFailure as exc:
            raise Problem(str(exc)) from exc
        # On a shared server, callers may not point HubTrack at arbitrary internal addresses.
        if not local_only and not repo.cloud and repo.server not in {c["server"] for c in sources.configured()}:
            raise Problem(f"{repo.server} is not configured on this HubTrack server.", 403)
        secret = text(data, "token", 1000)

        def load(progress):
            progress(f"Downloading {repo.path} from {sources.LABEL[repo.provider]}")
            return sources.fetch(repo, secret), []

        return start(text(data, "name", 80) or repo.name, python_of(data), load, target_of(data), repo.stored())

    @app.post(f"{API}/projects/sample")
    def sample():
        files = {p.name: p.read_bytes() for p in SAMPLE.iterdir() if p.is_file()}
        return start("Sample: GenAI API", "3.10", lambda progress: (files, []))

    @app.get(f"{API}/projects/<int:ident>")
    def show(ident):
        return jsonify({k: v for k, v in found(ident).items() if k != "files"})

    @app.delete(f"{API}/projects/<int:ident>")
    def remove(ident):
        found(ident)
        store.delete(ident)
        return "", 204

    @app.post(f"{API}/projects/<int:ident>/rescan")
    def rescan(ident):
        project = found(ident)

        def load(progress):
            if not project["source"]:
                return project["files"], []
            repo = sources.Repo(**project["source"])
            progress(f"Downloading {repo.path} from {sources.LABEL[repo.provider]}")
            try:
                return sources.fetch(repo), []
            except ImportFailure as exc:
                return project["files"], [f"Used the files from the previous import, because the repository could not be refreshed: {exc}"]

        return start(project["name"], project["python"], load, ident)

    @app.get(f"{API}/projects/<int:ident>/queue")
    def fix_queue(ident):
        data, args = found(ident)["scan"], request.args
        by, level = args.get("by", network.DEFAULT), args.get("level")
        if by not in network.STRATEGIES:
            raise Problem(f"by must be one of {', '.join(network.STRATEGIES)}.")
        if level and level not in LEVELS:
            raise Problem(f"level must be one of {', '.join(LEVELS)}.")
        try:
            year, limit = int(args.get("year") or 0) or None, max(1, min(1000, int(args.get("limit") or 50)))
        except ValueError:
            raise Problem("year and limit must be numbers.") from None
        rows = plan.queue(data, by, args.get("ai") in ("1", "true"), year, level)
        return jsonify(total=len(rows), items=[{
            "position": i, **{k: n[k] for k in ("id", "name", "version", "ecosystem", "direct", "malicious", "exploited", "level", "score", "epss",
                                                "dependents", "k_in", "k_out", "hub")},
            "betweenness": n["between"], "ai": n["ai"], "vulnerabilities": [v["id"] for v in n["vulns"]],
            "fix_version": n["fix"]["version"] if n["fix"] else None, "blocked_by": [b["name"] for b in (n["fix"] or {}).get("blocked", [])],
            "advice": plan.advice(n, set()),
        } for i, n in enumerate(rows[:limit], 1)])

    @app.put(f"{API}/projects/<int:ident>/plan")
    def save_plan(ident):
        found(ident)
        ids = body().get("ids")
        if not isinstance(ids, list) or not all(isinstance(i, str) for i in ids) or len(ids) > 5000:
            raise Problem("ids must be a list of library ids.")
        store.set_plan(ident, ids)
        return "", 204

    @lru_cache(maxsize=16)
    def simulate(ident: int, scan_id: int, blocks: bool):
        data = found(ident)["scan"]
        graph = network.nx.DiGraph()
        graph.add_nodes_from(n["id"] for n in data["nodes"])
        graph.add_edges_from((a, b) for a, b, _ in data["edges"] if b != ROOT)
        return sis.compare_strategies(graph, [n for n in data["nodes"] if n["vulns"]], blocks)

    @app.get(f"{API}/projects/<int:ident>/strategies")
    def strategies(ident):
        project = found(ident)
        if not project["scan"]["summary"]["vulnerable"]:
            raise Problem("No vulnerable libraries, so there is nothing to compare.")
        return jsonify(simulate(ident, project["scan_id"], request.args.get("blocks", "1") in ("1", "true")))

    @app.get(f"{API}/projects/<int:ident>/export/<kind>")
    def export(ident, kind):
        project = found(ident)
        ids, data = project["plan"], project["scan"]
        if kind not in ("plan.md", "requirements", "overrides"):
            raise Problem("Unknown format.", 404)
        if not plan.pick(data, ids):
            raise Problem("The plan is empty.")
        if kind == "plan.md":
            return _download(plan.markdown(data, project["name"], ids), "remediation-plan.md", "text/markdown")
        if kind == "overrides":
            return _download(plan.npm_overrides(data, ids), "overrides.json", "application/json")
        fixed = plan.patched_requirements(data, project["files"], ids)
        if not fixed:
            raise Problem("This project has no hash-free requirements.txt to patch.")
        if len(fixed) == 1:
            path, content = next(iter(fixed.items()))
            return _download(content, plan.filename(path), "text/plain")
        buffer = io.BytesIO()
        with zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED) as archive:
            for path, content in fixed.items():
                archive.writestr(path, content)
        return _download(buffer.getvalue(), "patched-requirements.zip", "application/zip")

    return app


def bind(app: Flask, host: str, port: int):
    """(server, port) on the first free port of ten, because another copy may already be running."""
    from waitress import create_server

    for candidate in range(port, port + 10):
        try:
            return create_server(app, host=host, port=candidate, threads=8, max_request_body_size=230 * 1024 * 1024), candidate
        except OSError:
            continue
    return None, None


def _download(content, name: str, kind: str) -> Response:
    return Response(content, content_type=f"{kind}; charset=utf-8",
                    headers={"Content-Disposition": f'attachment; filename="{name}"'})

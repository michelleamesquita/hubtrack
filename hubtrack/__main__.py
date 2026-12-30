"""HubTrack: which vulnerable dependency to fix first. Run without arguments to open the interface."""
from __future__ import annotations

import argparse
import json
import os
import re
import sys
import threading
import webbrowser
from pathlib import Path

try:  # use the system's certificates, so corporate TLS-inspecting proxies work
    import truststore

    truststore.inject_into_ssl()
except ImportError:
    pass

from . import __version__, internal, plan, sources
from .importers import SKIP_DIRS, is_manifest, read_zip
from .model import ImportFailure
from .net import Http
from .network import DEFAULT, STRATEGIES
from .osv import LEVELS, ScanFailure
from .scanner import scan
from .threat import percent

HOME = Path(os.environ.get("HUBTRACK_HOME", Path.home() / ".hubtrack"))


def read_path(target: Path) -> dict[str, bytes]:
    if target.is_file():
        return read_zip(target.read_bytes()) if target.suffix == ".zip" else {target.name: target.read_bytes()}
    if not target.is_dir():
        raise ImportFailure(f"{target} does not exist.")
    files = {}
    for folder, dirs, names in os.walk(target):
        dirs[:] = [d for d in dirs if d not in SKIP_DIRS]
        for name in names:
            path = Path(folder) / name
            if is_manifest(name):
                files[path.relative_to(target).as_posix()] = path.read_bytes()
    return files


def cmd_scan(args) -> int:
    HOME.mkdir(parents=True, exist_ok=True)
    try:
        if re.match(r"https?://|git@|ssh://", args.path):
            files = sources.fetch(sources.parse(args.path, args.provider, None, args.ref))
        else:
            files = read_path(Path(args.path))
        data = scan(files, Http(HOME / "cache.db"), args.python, lambda text: print(text, file=sys.stderr),
                    [*internal.from_environment(), *internal.split(args.internal)])
    except (ImportFailure, ScanFailure) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2
    if args.json:
        Path(args.json).write_text(json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8")
    s = data["summary"]
    print(f"{s['libs']} libraries, {s['vulnerable']} vulnerable, {s['vulns']} vulnerabilities, "
          f"{s['exposed']} exposed libraries")
    removed = [n for n in data["nodes"] if n["removed"]]
    for n in removed:
        print(f"ALERT: {n['name']} {n['version']} was removed from PyPI. It may have been compromised: "
              "confirm why before using it, even with no OSV record.")
    for text in data["warnings"]:
        print(f"Warning: {text}")
    order = plan.queue(data, args.by, args.ai, args.year)
    if order:
        print(f"\nFix first ({STRATEGIES[args.by]}):")
        print(f"{'#':>3}  {'library':<38} {'dependents':>11} {'kin×kout':>8} {'CVSS':>5} {'EPSS':>8}  fix version")
        for i, n in enumerate(order[: args.top], 1):
            fix = n["fix"]["version"] if n["fix"] else "no fix"
            if n["fix"] and n["fix"]["blocked"]:
                fix += f" (blocked by {', '.join(b['name'] for b in n['fix']['blocked'])})"
            label = f"{n['name']} {n['version']}" + (" [MALWARE]" if n["malicious"] else " [EXPLOITED]" if n["exploited"] else "")
            epss = "-" if n["epss"] is None else percent(n["epss"])
            print(f"{i:>3}  {label:<38} {n['dependents']:>11} {n['hub']:>8} {n['score'] or '-':>5} {epss:>8}  {fix}")
    if args.fail_on:
        limit = LEVELS.index(args.fail_on)
        bad = sum(count for level, count in s["levels"].items()
                  if level != "unknown" and LEVELS.index(level) >= limit)
        if bad:
            print(f"\nFailed: {bad} vulnerabilities with severity {args.fail_on} or higher.")
            return 1
        if removed:
            print("\nFailed: a pinned version was removed from PyPI.")
            return 1
    return 0


def cmd_serve(args) -> int:
    from .web import bind, create_app

    local = args.host in ("127.0.0.1", "localhost", "::1")
    token = os.environ.get("HUBTRACK_API_TOKEN", "").strip()
    if not local and len(token) < 20:
        print("Error: to accept connections from other computers, set HUBTRACK_API_TOKEN to a secret with at least 20 characters.\n"
              "Put a proxy with HTTPS in front of it, because the token travels in every request.", file=sys.stderr)
        return 2
    app = create_app(HOME, local_only=local, token=token)
    server, port = bind(app, args.host, args.port)
    if server is None:
        print(f"Error: ports {args.port} to {args.port + 9} are all in use. Choose another with --port.", file=sys.stderr)
        return 2
    url = f"http://{'127.0.0.1' if local else args.host}:{port}"
    print(f"HubTrack {__version__} running at {url}  (Ctrl+C to quit)", flush=True)
    if not args.no_browser:
        threading.Timer(0.5, webbrowser.open, [url]).start()
    try:
        server.run()
    except KeyboardInterrupt:
        pass
    return 0


def cmd_desktop(args) -> int:
    from .desktop import run

    return run(HOME)


def main() -> int:
    parser = argparse.ArgumentParser(prog="hubtrack", description=__doc__)
    commands = parser.add_subparsers(dest="command")
    serve = commands.add_parser("serve", help="open the web interface (default)")
    commands.add_parser("desktop", help="open the interface in its own window")
    ci = commands.add_parser("scan", help="scan from the terminal, for CI")
    for p in (parser, serve):
        p.add_argument("--host", default="127.0.0.1")
        p.add_argument("--port", type=int, default=8765)
        p.add_argument("--no-browser", action="store_true")
    ci.add_argument("path", help="folder, .zip, manifest, lockfile, SBOM or repository address")
    ci.add_argument("--provider", choices=list(sources.CLOUD), help="what a self-hosted repository server runs")
    ci.add_argument("--ref", help="branch, tag or commit of the repository")
    ci.add_argument("--internal", default="", help="packages never looked up outside, e.g. 'acme-*,@acme/*'")
    ci.add_argument("--by", choices=list(STRATEGIES), default=DEFAULT, help="queue order")
    ci.add_argument("--top", type=int, default=15)
    ci.add_argument("--python", help="the project's Python version, e.g. 3.11")
    ci.add_argument("--ai", action="store_true", help="list only AI libraries")
    ci.add_argument("--year", type=int, help="list only libraries with a vulnerability published this year")
    ci.add_argument("--fail-on", choices=LEVELS[1:], help="exit with code 1 at this severity or higher")
    ci.add_argument("--json", help="write the full result to this file")
    parser.add_argument("--version", action="version", version=f"hubtrack {__version__}")
    args = parser.parse_args()
    return {"scan": cmd_scan, "desktop": cmd_desktop}.get(args.command, cmd_serve)(args)


if __name__ == "__main__":
    sys.exit(main())

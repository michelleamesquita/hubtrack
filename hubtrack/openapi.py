"""OpenAPI description of the API, shown by Swagger UI at /docs."""
from __future__ import annotations

from . import __version__
from .network import DEFAULT, STRATEGIES
from .osv import LEVELS

INTRO = """
Import a project, wait for the scan, then read what to fix first.

```bash
BASE=http://127.0.0.1:8765/api/v1
JOB=$(curl -s -F "files=@requirements.txt" $BASE/projects | jq -r .job)
curl -s $BASE/jobs/$JOB                      # until status is "done"; then it has the project number
curl -s "$BASE/projects/1/queue?limit=10"
```

Scans run in the background: every import answers **202** with a `job`. Errors are always `{"error": "message"}`.

%s
"""
OPEN = "**Authentication:** none. This server only accepts connections from this computer. Set `HUBTRACK_API_TOKEN` to require a token."
CLOSED = "**Authentication:** this server requires a token. Select **Authorize** and paste the value of `HUBTRACK_API_TOKEN`."


def _ref(name):
    return {"$ref": f"#/components/schemas/{name}"}


def _array(items):
    return {"type": "array", "items": items}


def _object(required=None, **properties):
    return {"type": "object", "properties": properties, **({"required": required} if required else {})}


def _json(schema, description, example=None):
    return {"description": description, "content": {"application/json": {"schema": schema, **({"example": example} if example else {})}}}


TEXT, NUMBER, WHOLE, FLAG = {"type": "string"}, {"type": "number"}, {"type": "integer"}, {"type": "boolean"}
MAYBE_TEXT = {"type": "string", "nullable": True}


def _with(schema, description, **more):
    return {**schema, "description": description, **more}


def _query(name, schema, description):
    return {"name": name, "in": "query", "schema": schema, "description": description}


def _operation(tag, summary, ok, *, status="200", description="", body=None, parameters=(), errors=("400",)):
    said = {"400": "The request is not valid", "403": "Not allowed on this server", "404": "Not found", "413": "Upload too large"}
    return {
        "tags": [tag], "summary": summary, **({"description": description} if description else {}),
        **({"parameters": list(parameters)} if parameters else {}), **({"requestBody": body} if body else {}),
        "responses": {status: ok, **{e: _json(_ref("Error"), said[e]) for e in errors}, "401": _json(_ref("Error"), "Missing or wrong API token")},
    }


STARTED = _json(_ref("Started"), "Scan started")
PROJECT = {"name": "id", "in": "path", "required": True, "schema": WHOLE, "description": "Project number"}
REPO_FIELDS = dict(
    repository=_with(TEXT, "Web or clone address (HTTPS or SSH). With `server`, the path alone also works.", example="https://gitlab.com/group/project"),
    provider=_with({"type": "string", "enum": ["github", "gitlab"]}, "Needed for self-hosted servers. Recognized from the address for github.com and gitlab.com."),
    server=_with(TEXT, "Self-hosted server address, when it is not clear from `repository` or the instance lives under a path.", example="https://gitlab.company.com"),
    ref=_with(TEXT, "Branch, tag or commit. Default: the repository's default branch."),
    token=_with({"type": "string", "format": "password"}, "Access token for a private repository. Used for this download and never stored. GitHub: Contents read. GitLab: `read_api`."),
)
SCAN_FIELDS = dict(
    name=_with(TEXT, "Project name. Default: taken from the file or repository.", maxLength=80),
    python=_with(TEXT, "Python version used to resolve dependencies when there is no lockfile.", example="3.12"),
    project=_with(WHOLE, "Number of an existing project that should receive this scan, instead of creating a new one."),
)

EXPLOITED = _with(FLAG, "Has a vulnerability known to be exploited (CISA KEV)")
EPSS = {"type": "number", "nullable": True, "description": "Probability of exploitation in the next 30 days, from 0 to 1. Null when there is no score"}
SCHEMAS = {
    "Error": _object(["error"], error=TEXT),
    "Started": _object(["job"], job=_with(TEXT, "Use it in GET /jobs/{job}")),
    "Job": _object(["status", "message", "project"], status={"type": "string", "enum": ["running", "done", "error"]}, message=TEXT,
                   project=_with({"type": "integer", "nullable": True}, "Project number, once done")),
    "Source": {**_object(["provider", "server", "path"], provider=TEXT, server=TEXT, path=TEXT, ref=MAYBE_TEXT), "nullable": True, "description": "Where the project came from. Null for uploads."},
    "Summary": _object(["libs", "vulnerable", "exposed", "vulns", "levels"], libs=WHOLE, vulnerable=WHOLE,
                       exposed=_with(WHOLE, "Libraries that are vulnerable or depend on one that is"), vulns=WHOLE,
                       levels=_object(LEVELS, **{level: WHOLE for level in LEVELS}), malicious=WHOLE, exploited=_with(WHOLE, "Libraries with a vulnerability known to be exploited"),
                       removed=_with(WHOLE, "Pinned versions that disappeared from PyPI"), internal=_with(WHOLE, "Internal libraries, never looked up"),
                       ai=WHOLE, ai_vulnerable=WHOLE),
    "ProjectItem": _object(["id", "name", "created", "summary", "source"], id=WHOLE, name=TEXT, created=_with(NUMBER, "Unix time of the last scan"), summary=_ref("Summary"), source=_ref("Source")),
    "Vulnerability": _object(["id", "osv", "aliases", "level", "cwes", "published", "fixed"], id=_with(TEXT, "CVE when there is one"), osv=TEXT, aliases=_array(TEXT), summary=TEXT,
                             level={"type": "string", "enum": LEVELS}, score={"type": "number", "nullable": True}, malicious=FLAG, kev=_with(FLAG, "In CISA's list of known exploited vulnerabilities"), epss=EPSS, cwes=_array(TEXT), published=TEXT, fixed=MAYBE_TEXT),
    "Library": _object(["id", "name", "version", "ecosystem", "direct", "dependents", "k_in", "k_out", "vulns"], id=TEXT, name=TEXT, version=TEXT, ecosystem=TEXT,
                       exact=_with(FLAG, "False when the version was estimated"), dev=FLAG, direct=FLAG, internal=FLAG, malicious=FLAG, removed=FLAG,
                       dependents=_with(WHOLE, "Libraries that use this one, directly or not"), k_in=_with(WHOLE, "Direct dependencies"), k_out=_with(WHOLE, "Direct dependents. The project itself does not count"),
                       hub=_with(WHOLE, "k_in × k_out"), between=NUMBER, community={"type": "integer", "nullable": True}, ai=MAYBE_TEXT, level=MAYBE_TEXT, score=NUMBER, exploited=EXPLOITED, epss=EPSS, threat=_with(NUMBER, "epss × (1 + dependents)"),
                       vulns=_array(_ref("Vulnerability")), fix={"type": "object", "nullable": True, "description": "Suggested version, what remains after it, and what blocks it"}),
    "Project": _object(["id", "name", "plan", "scan", "source"], id=WHOLE, name=TEXT, python=MAYBE_TEXT, source=_ref("Source"), plan=_with(_array(TEXT), "Library ids, in execution order"),
                       scan=_object(["created", "nodes", "edges", "summary", "warnings"], created=TEXT, python=TEXT, summary=_ref("Summary"), nodes=_array(_ref("Library")),
                                    edges=_with(_array(_array(TEXT)), "[library, who uses it, constraint]: the direction in which risk spreads"),
                                    warnings=_array(TEXT), manifests=_array({"type": "object"}), communities=_array({"type": "object"}), threshold={"type": "number", "nullable": True})),
    "QueueItem": _object(["position", "id", "name", "version", "dependents", "vulnerabilities", "fix_version", "advice"], position=WHOLE, id=TEXT, name=TEXT, version=TEXT, ecosystem=TEXT, direct=FLAG,
                         malicious=FLAG, exploited=EXPLOITED, epss=EPSS, level=TEXT, score=NUMBER, dependents=WHOLE, k_in=WHOLE, k_out=WHOLE, hub=WHOLE, betweenness=NUMBER, ai=MAYBE_TEXT, vulnerabilities=_array(TEXT),
                         fix_version=MAYBE_TEXT, blocked_by=_array(TEXT), advice=TEXT),
    "Settings": _object(["version", "pythons", "internal", "servers"], version=TEXT, python=TEXT, pythons=_array(TEXT), internal=_with(_array(TEXT), "Editable patterns"),
                        internal_from_environment=_with(_array(TEXT), "Patterns from HUBTRACK_INTERNAL"), cloud_tokens=_object(github=FLAG, gitlab=FLAG),
                        servers=_with(_array(_object(["provider", "server", "token"], provider=TEXT, server=TEXT, token=_with(FLAG, "Whether a token is configured"))), "Self-hosted servers configured in the environment"), local=FLAG),
}


def document(closed: bool) -> dict:
    json_body = lambda schema, example=None: {"required": True, "content": {"application/json": {"schema": schema, **({"examples": example} if example else {})}}}  # noqa: E731
    paths = {
        "/projects": {
            "get": _operation("Projects", "List projects", _json(_object(["projects"], projects=_array(_ref("ProjectItem"))), "Projects, most recent scan first"), errors=()),
            "post": _operation("Import", "Import files", STARTED, status="202", errors=("400", "404", "413"),
                               description="Manifests, lockfiles, a CycloneDX SBOM in JSON or a .zip. Only dependency manifests are read from the .zip.",
                               body={"required": True, "content": {"multipart/form-data": {"schema": _object(["files"], files=_array({"type": "string", "format": "binary"}), **SCAN_FIELDS)}}}),
        },
        "/projects/repository": {"post": _operation(
            "Import", "Import from GitHub or GitLab", STARTED, status="202", errors=("400", "403", "404"),
            description="Works with github.com, gitlab.com, GitHub Enterprise Server and self-hosted GitLab. Download problems show up in the job.\n\n"
                        "Without `token`, HubTrack uses the one configured in the environment for that server, if any.",
            body=json_body(_object(["repository"], **REPO_FIELDS, **SCAN_FIELDS), {
                "cloud": {"summary": "Public, in the cloud", "value": {"repository": "https://github.com/pallets/flask"}},
                "private": {"summary": "Private, in the cloud", "value": {"repository": "https://gitlab.com/group/project", "token": "glpat-..."}},
                "gitlab": {"summary": "Self-hosted GitLab", "value": {"provider": "gitlab", "server": "https://gitlab.company.com", "repository": "team/project", "ref": "main", "token": "glpat-..."}},
                "github": {"summary": "GitHub Enterprise Server", "value": {"provider": "github", "server": "https://github.company.com", "repository": "team/project", "token": "github_pat_..."}},
            }))},
        "/projects/sample": {"post": _operation("Import", "Import the sample project", STARTED, status="202", errors=())},
        "/jobs/{job}": {"get": _operation("Import", "Follow a scan", _json(_ref("Job"), "Current state"), errors=("404",), description="Jobs are kept until the server stops.",
                                          parameters=[{"name": "job", "in": "path", "required": True, "schema": TEXT}])},
        "/projects/{id}": {
            "parameters": [PROJECT],
            "get": _operation("Projects", "Get the full result", _json(_ref("Project"), "Graph, metrics, vulnerabilities and fixes"), errors=("404",)),
            "delete": _operation("Projects", "Delete a project", {"description": "Deleted"}, status="204", errors=("404",)),
        },
        "/projects/{id}/rescan": {"parameters": [PROJECT], "post": _operation(
            "Import", "Scan again", STARTED, status="202", errors=("404",),
            description="Repositories are downloaded again. Private ones need a token in the environment; otherwise the files from the last import are used and a warning says so.")},
        "/projects/{id}/queue": {"parameters": [PROJECT], "get": _operation(
            "Fixing", "What to fix first", _json(_object(["total", "items"], total=WHOLE, items=_array(_ref("QueueItem"))), "Vulnerable libraries in fixing order"), errors=("400", "404"),
            description="Compromised releases always come first, in any order.",
            parameters=[_query("by", {"type": "string", "enum": list(STRATEGIES), "default": DEFAULT}, "; ".join(f"`{k}`: {v}" for k, v in STRATEGIES.items())),
                        _query("ai", FLAG, "Only AI libraries"), _query("year", WHOLE, "Only libraries with a vulnerability published in this year"),
                        _query("level", {"type": "string", "enum": LEVELS}, "Only libraries with a vulnerability of this severity"), _query("limit", {"type": "integer", "default": 50, "minimum": 1, "maximum": 1000}, "Maximum items")])},
        "/projects/{id}/plan": {"parameters": [PROJECT], "put": _operation("Fixing", "Save the remediation plan", {"description": "Saved"}, status="204", errors=("400", "404"),
                                                                          body=json_body(_object(["ids"], ids=_with(_array(TEXT), "Library ids, in execution order", example=["PyPI/requests@2.22.0"]))))},
        "/projects/{id}/export/{format}": {"parameters": [PROJECT, {"name": "format", "in": "path", "required": True, "schema": {"type": "string", "enum": ["plan.md", "requirements", "overrides"]}}],
                                           "get": _operation("Fixing", "Download the saved plan", {"description": "Markdown plan, patched requirements.txt or npm overrides", "content": {"application/octet-stream": {"schema": {"type": "string", "format": "binary"}}}}, errors=("400", "404"))},
        "/projects/{id}/strategies": {"parameters": [PROJECT], "get": _operation("Fixing", "Compare fixing orders", _json({"type": "object"}, "Remaining risk as more libraries are fixed: the paper's four strategies and the other orders"), errors=("400", "404"),
                                                                                description="SIS simulation. Takes a few seconds the first time.", parameters=[_query("blocks", FLAG, "true (default): a fixed library leaves the network, as in the paper. false: it only stops being a source")])},
        "/settings": {
            "get": _operation("Settings", "Read settings", _json(_ref("Settings"), "Settings. Tokens are never shown"), errors=()),
            "put": _operation("Settings", "Set internal packages", _json(_ref("Settings"), "Saved"), description="Names or `*` patterns that are never sent to PyPI, npm or OSV.",
                              body=json_body(_object(["internal"], internal=_with(_array(TEXT), "Patterns", example=["acme-*", "@acme/*", "com.acme:*"])))),
        },
    }
    return {
        "openapi": "3.0.3",
        "info": {"title": "HubTrack API", "version": __version__, "description": INTRO % (CLOSED if closed else OPEN)},
        "servers": [{"url": "/api/v1"}],
        "tags": [{"name": "Import"}, {"name": "Projects"}, {"name": "Fixing"}, {"name": "Settings"}],
        "paths": paths,
        "components": {"schemas": SCHEMAS, **({"securitySchemes": {"token": {"type": "http", "scheme": "bearer", "description": "The value of HUBTRACK_API_TOKEN"}}} if closed else {})},
        "security": [{"token": []}] if closed else [],
    }

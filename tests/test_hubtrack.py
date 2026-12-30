import io
import json
import zipfile

import networkx as nx
import pytest
from conftest import FakeHttp, advisory
from packaging.requirements import Requirement

from hubtrack import ai, network, plan, sis
from hubtrack.importers import build_project, parse_purl, parse_requirements, read_zip
from hubtrack.model import ImportFailure
from hubtrack.osv import ScanFailure, fixed_version, group
from hubtrack.pypi import PyPI
from hubtrack.scanner import scan
from hubtrack.versions import allows, compare, jump, prerelease


# ------------------------------------------------------------------ versions
@pytest.mark.parametrize("eco,a,b,want", [
    ("PyPI", "1.10", "1.9", 1), ("PyPI", "2.0rc1", "2.0", -1), ("PyPI", "1.0", "1.0.0", 0),
    ("npm", "1.0.0-beta.2", "1.0.0", -1), ("npm", "4.17.21", "4.17.3", 1),
    ("Maven", "5.3.18.RELEASE", "5.3.18", 0), ("Maven", "2.17.0-rc1", "2.17.0", -1), ("Go", "v1.2.0", "1.10.0", -1),
])
def test_compare(eco, a, b, want):
    assert compare(eco, a, b) == want


def test_allows_and_jump():
    assert allows("PyPI", "<1.26,>=1.21", "1.26.5") is False
    assert allows("npm", "^4.17.0", "4.17.21") is True
    assert allows("npm", "^4.17.0", "5.0.0") is False
    assert allows("npm", "github:a/b", "1.0.0") is None
    assert [jump("PyPI", "1.2.3", v) for v in ("1.2.4", "1.3.0", "2.0")] == ["patch", "minor", "major"]


@pytest.mark.parametrize("eco,version,want", [
    ("npm", "9.0.0-beta.2", True), ("npm", "9.0.0+build-1", False), ("NuGet", "8.0.0-preview.1", True), ("PyPI", "2.0rc1", True),
    ("Maven", "32.0.0-jre", False), ("Maven", "2.17.0-rc1", True), ("Go", "v0.0.0-20220314234659-1baeb1ce4c0b", False), ("Go", "v1.2.0-rc.1", True),
])
def test_prerelease(eco, version, want):
    assert prerelease(eco, version) is want


# ------------------------------------------------------------------ import
def test_requirements_parsing():
    text = b"""# comment
Flask[async]==2.0 ; python_version > "3"
urllib3==1.26.0 \\
    --hash=sha256:abc
    # via requests
requests==2.0
    # via -r requirements.in
git+https://x.y/z.git
-r extra.txt
"""
    warnings = []
    items = parse_requirements("requirements.txt", {"requirements.txt": text, "extra.txt": "jinja2>=3".encode("utf-16")}, warnings.append)
    assert [(r.name, d) for r, d in items] == [("Flask", None), ("urllib3", False), ("requests", True), ("jinja2", None)]
    assert len(warnings) == 1


def test_resolver_backtracks_instead_of_hiding_old_version():
    """docker 2 wants a new urllib3; with an old requests pip picks an older docker. Taking urllib3 2 would hide CVEs."""
    http = FakeHttp({
        "requests": {"2.22": ["urllib3<1.26"]}, "docker": {"1.0": ["urllib3"], "2.0": ["urllib3>=1.26"]},
        "urllib3": {"1.25": [], "2.8": []},
    })
    warnings = []
    chosen, edges = PyPI(http, "3.12").resolve([Requirement("requests==2.22"), Requirement("docker")], warnings.append)
    assert chosen == {"requests": "2.22", "docker": "1.0", "urllib3": "1.25"}
    assert edges[("requests", "urllib3")] == "<1.26" and not warnings


def test_impossible_set_keeps_the_oldest_and_warns():
    http = FakeHttp({"a": {"1": ["c<2"]}, "b": {"1": ["c>=2"]}, "c": {"1": [], "2": []}})
    warnings = []
    chosen, _ = PyPI(http, "3.12").resolve([Requirement("a"), Requirement("b")], warnings.append)
    assert chosen["c"] == "1" and "not compatible" in warnings[0]


def test_extras_are_followed():
    http = FakeHttp({"app": {"1": ['x; extra == "all"', 'app[more]; extra == "all"', 'y; extra == "more"']}, "x": {"1": []}, "y": {"1": []}})
    chosen, _ = PyPI(http, "3.12").resolve([Requirement("app[all]")], lambda w: None)
    assert set(chosen) == {"app", "x", "y"}


def test_npm_lock_resolves_nested_versions():
    lock = {"lockfileVersion": 3, "packages": {
        "": {"dependencies": {"a": "^1.0.0", "b": "^2.0.0"}},
        "node_modules/a": {"version": "1.0.0", "dependencies": {"b": "^1.0.0"}},
        "node_modules/a/node_modules/b": {"version": "1.5.0"},
        "node_modules/b": {"version": "2.0.0", "dev": True},
    }}
    p = build_project({"package-lock.json": json.dumps(lock).encode()}, PyPI(FakeHttp({})))
    assert ("npm/a@1.0.0", "npm/b@1.5.0") in p.deps and ("root", "npm/b@2.0.0") in p.deps
    assert ("npm/a@1.0.0", "npm/b@2.0.0") not in p.deps


def test_npm_lock_v1():
    lock = {"dependencies": {"a": {"version": "1.0.0", "requires": {"b": "^1"}, "dependencies": {"b": {"version": "1.5.0"}}}, "b": {"version": "2.0.0"}}}
    p = build_project({"package-lock.json": json.dumps(lock).encode(), "package.json": b'{"dependencies":{"a":"1"}}'}, PyPI(FakeHttp({})))
    assert ("npm/a@1.0.0", "npm/b@1.5.0") in p.deps and ("root", "npm/a@1.0.0") in p.deps


def test_uv_and_poetry_locks():
    uv = b"""[[package]]
name = "app"
source = { virtual = "." }
dependencies = [{ name = "a" }]
[[package]]
name = "a"
version = "1"
dependencies = [{ name = "b" }]
[[package]]
name = "b"
version = "2"
"""
    p = build_project({"uv.lock": uv}, PyPI(FakeHttp({})))
    assert set(p.deps) == {("root", "PyPI/a@1"), ("PyPI/a@1", "PyPI/b@2")}
    poetry = b"""[[package]]
name = "a"
version = "1"
[package.dependencies]
b = ">=1,<3"
[[package]]
name = "b"
version = "2"
"""
    p = build_project({"poetry.lock": poetry, "requirements.txt": b"zzz==1"}, PyPI(FakeHttp({})))
    assert ("PyPI/a@1", "PyPI/b@2") in p.deps and any("skipped because" in w for w in p.warnings)


def test_cyclonedx_maven():
    bom = {"bomFormat": "CycloneDX", "metadata": {"component": {"bom-ref": "app"}},
           "components": [{"bom-ref": "s", "purl": "pkg:maven/org.springframework/spring-beans@5.3.17?type=jar"},
                          {"bom-ref": "c", "purl": "pkg:maven/org.springframework/spring-core@5.3.17"}],
           "dependencies": [{"ref": "app", "dependsOn": ["s"]}, {"ref": "s", "dependsOn": ["c"]}]}
    p = build_project({"bom.json": json.dumps(bom).encode()}, PyPI(FakeHttp({})))
    s, c = "Maven/org.springframework:spring-beans@5.3.17", "Maven/org.springframework:spring-core@5.3.17"
    assert set(p.deps) == {("root", s), (s, c)}
    assert parse_purl("pkg:npm/%40scope/x@1.0.0") == ("npm", "@scope/x", "1.0.0")


def test_zip_ignores_node_modules_and_bad_zip():
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as z:
        z.writestr("app/requirements.txt", "a")
        z.writestr("app/node_modules/x/package-lock.json", "{}")
        z.writestr("app/main.py", "secret")
    assert list(read_zip(buffer.getvalue())) == ["app/requirements.txt"]
    with pytest.raises(ImportFailure):
        read_zip(b"nope")


PUBSPEC = b"""# Generated by pub
packages:
  flutter:
    dependency: "direct main"
    description: flutter
    source: sdk
    version: "0.0.0"
  http:
    dependency: "direct main"
    description:
      name: http
      url: "https://pub.dev"
    source: hosted
    version: "0.13.0"
  lints:
    dependency: "direct dev"
    description:
      name: lints
    source: hosted
    version: "3.0.0"
  path:
    dependency: transitive
    description:
      name: path
    source: hosted
    version: "1.8.0+1"
sdks:
  dart: ">=3.0.0 <4.0.0"
"""


def test_pubspec_lock():
    http = FakeHttp({}, [advisory("GHSA-p", "path", [{"introduced": "0"}, {"fixed": "1.9.0"}], ecosystem="Pub")])
    data = scan({"pubspec.lock": PUBSPEC, "pubspec.yaml": b"name: app"}, http, "3.12")
    nodes = {n["name"]: n for n in data["nodes"]}
    assert {k: (n["version"], n["direct"], n["dev"]) for k, n in nodes.items()} == {
        "http": ("0.13.0", True, False), "lints": ("3.0.0", True, True), "path": ("1.8.0+1", False, False)}
    assert nodes["path"]["fix"]["version"] == "1.9.0" and "dart pub upgrade path" in plan.advice(nodes["path"], set())
    assert len(data["warnings"]) == 2 and any("no links" in w for w in data["warnings"])


def test_pom_gives_direction():
    with pytest.raises(ImportFailure, match="cyclonedx-maven-plugin"):
        build_project({"pom.xml": b"<project/>"}, PyPI(FakeHttp({})))


# ------------------------------------------------------------------ vulnerabilities
def test_fixed_version_uses_the_right_branch():
    record = advisory("GHSA-1", "u", [{"introduced": "0"}, {"fixed": "1.26.17"}, {"introduced": "2.0"}, {"fixed": "2.0.6"}])
    assert fixed_version(record, "PyPI", "u", "1.25") == "1.26.17"
    assert fixed_version(record, "PyPI", "u", "2.0.1") == "2.0.6"


def test_aliases_become_one():
    ev = [{"introduced": "0"}, {"fixed": "2"}]
    rows = group([advisory("GHSA-1", "u", ev, aliases=["CVE-1"], severity="CRITICAL"), advisory("PYSEC-1", "u", ev, aliases=["CVE-1"])], "PyPI", "u", "1")
    assert len(rows) == 1 and rows[0]["id"] == "CVE-1" and rows[0]["level"] == "critical"


LITELLM = [
    advisory("GHSA-5mg7", "litellm", [{"introduced": "1.82.7"}, {"last_affected": "1.82.8"}], severity="CRITICAL", cwes=["CWE-506"]),
    advisory("GHSA-sqli", "litellm", [{"introduced": "1.81.16"}, {"fixed": "1.83.7"}], severity="CRITICAL", cwes=["CWE-89"]),
]


def test_removed_malicious_pin_is_scanned_and_comes_first():
    http = FakeHttp({"litellm": {"1.82.6": [], "1.83.0": [], "1.83.7": []}, "a": {"1": ["b==1"]}, "b": {"1": [], "2": []}},
                    [*LITELLM, advisory("GHSA-b", "b", [{"introduced": "0"}, {"fixed": "2"}])])
    data = scan({"requirements.txt": b"litellm==1.82.8\na==1"}, http, "3.12")
    bad = next(n for n in data["nodes"] if n["name"] == "litellm")
    assert bad["malicious"] and bad["fix"]["version"] == "1.83.7" and bad["ai"] == "llm"
    assert bad["removed"]
    for strategy in network.STRATEGIES:
        assert network.rank([n for n in data["nodes"] if n["vulns"]], strategy)[0] is bad


def test_removed_version_without_advisory_is_flagged_in_lockfiles_too():
    http = FakeHttp({"litellm": {"1.106.2": []}})
    lock = b'[[package]]\nname = "litellm"\nversion = "1.107.0"\n[[package]]\nname = "internal"\nversion = "1"\n'
    for files in ({"poetry.lock": lock}, {"requirements.txt": b"litellm==1.107.0"}):
        nodes = {n["name"]: n for n in scan(files, http, "3.12")["nodes"]}
        assert nodes["litellm"]["removed"] and not nodes.get("internal", {}).get("removed")


def test_malware_without_clean_version_has_no_suggestion():
    http = FakeHttp({"evil": {"1": [], "2": []}}, [advisory("MAL-2026-1", "evil", [{"introduced": "0"}])])
    node = scan({"requirements.txt": b"evil==1"}, http, "3.12")["nodes"][0]
    assert node["malicious"] and node["fix"] is None and node["action"] == "replace"


def test_last_affected_suggests_next_release():
    http = FakeHttp({"x": {"1": [], "2": [], "3": []}}, [advisory("GHSA-x", "x", [{"introduced": "0"}, {"last_affected": "2"}])])
    assert scan({"requirements.txt": b"x==1"}, http, "3.12")["nodes"][0]["fix"]["version"] == "3"


def test_suggestion_is_rechecked():
    """2.0 fixes the first flaw but introduced another, only fixed in 2.1."""
    http = FakeHttp({"x": {"1.0": [], "2.0": [], "2.1": []}}, [
        advisory("GHSA-1", "x", [{"introduced": "0"}, {"fixed": "2.0"}]), advisory("GHSA-2", "x", [{"introduced": "2.0"}, {"fixed": "2.1"}])])
    fix = scan({"requirements.txt": b"x==1.0"}, http, "3.12")["nodes"][0]["fix"]
    assert fix["version"] == "2.1" and fix["remaining"] == []


def test_osv_down_is_an_error_not_zero():
    http = FakeHttp({"x": {"1": []}})
    http.fail = True
    with pytest.raises(ScanFailure):
        scan({"requirements.txt": b"x==1"}, http, "3.12")


def test_pypi_down_is_a_clear_error():
    import requests

    class Offline(FakeHttp):
        def get_json(self, *args, **kwargs):
            raise requests.ConnectionError()

    with pytest.raises(ScanFailure, match="PyPI"):
        scan({"requirements.txt": b"x==1"}, Offline({}), "3.12")


# ------------------------------------------------------------------ plan
def chain():
    return FakeHttp({"requests": {"2.22": ["urllib3<1.26"], "2.33": ["urllib3>=1.26"]}, "urllib3": {"1.25": [], "2.8": []}}, [
        advisory("GHSA-u", "urllib3", [{"introduced": "0"}, {"fixed": "2.8"}]), advisory("GHSA-r", "requests", [{"introduced": "0"}, {"fixed": "2.33"}])])


def test_blocked_until_parent_is_in_the_plan():
    http, files = chain(), {"requirements.txt": b"requests==2.22  # http\n"}
    data = scan(files, http, "3.12")
    u, r = "PyPI/urllib3@1.25", "PyPI/requests@2.22"
    alone = plan.patched_requirements(data, files, [u])["requirements.txt"]
    assert "requests==2.22" in alone and "# urllib3: Blocked" in alone and "\nurllib3" not in alone
    both = plan.patched_requirements(data, files, [u, r])["requirements.txt"]
    assert "requests==2.33" in both and "\nurllib3>=2.8" in both
    again = scan({"requirements.txt": both.encode()}, http, "3.12")
    assert again["summary"]["vulns"] == 0
    assert "2.33" in plan.markdown(data, "x", [u, r])


def npm_blocked(npm, internal=(), advisories=(), cls=FakeHttp):
    lock = {"lockfileVersion": 3, "packages": {
        "": {"dependencies": {"@x/build": "^1.0.0"}},
        "node_modules/@x/build": {"version": "1.0.0", "dependencies": {"vite": "8.0.0"}},
        "node_modules/vite": {"version": "8.0.0"}}}
    http = cls({}, [advisory("GHSA-v", "vite", [{"introduced": "0"}, {"fixed": "8.0.5"}], ecosystem="npm"), *advisories], npm)
    data = scan({"package-lock.json": json.dumps(lock).encode()}, http, "3.12", internal=internal)
    return http, data, next(n for n in data["nodes"] if n["name"] == "vite")


def test_npm_suggests_the_lowest_parent_that_unblocks():
    # 1.2.0 pins something newer than the fix, which is as good as accepting it.
    npm = {"@x/build": {"0.9.0": {}, "1.0.0": {"vite": "8.0.0"}, "1.10.0": {"vite": "^8.0.5"}, "1.1.0": {"vite": "8.0.1"},
                        "1.2.0-rc.1": {"vite": "8.0.8"}, "1.2.0": {"vite": "8.0.8"}},
           "vite": {"8.0.1": {}, "8.0.5": {}, "8.0.8": {}}}
    _, _, vite = npm_blocked(npm)
    assert vite["fix"]["blocked"][0]["unlock"] == "1.2.0" and not vite["fix"]["blocked"][0]["own_fix"]
    assert "@x/build 1.2.0 resolves it" in plan.advice(vite, set())
    assert npm_blocked({"@x/build": {"1.1.0": {"vite": "8.0.1"}}, "vite": npm["vite"]})[2]["fix"]["blocked"][0]["unlock"] is None


@pytest.mark.parametrize("path,want", [
    ("web/package-lock.json", "web/package.json"), ("pubspec.lock", "pubspec.yaml"), ("Pipfile.lock", "Pipfile"), ("uv.lock", "pyproject.toml"),
    ("bom.json", "the project that generated bom.json"), ("requirements.txt", "requirements.txt")])
def test_advice_names_the_file_people_edit(path, want):
    assert plan.where({"files": [path]}) == want


@pytest.mark.parametrize("published,want,beta", [
    ({"9.0.0": {}, "9.1.0": {}, "8.0.0": {}}, "9.0.0", False), ({"8.0.0": {}}, "9.0.0-beta.2", True), ({}, "9.0.0-beta.2", True)])
def test_npm_prefers_a_stable_fix_and_flags_a_prerelease(published, want, beta):
    lock = {"packages": {"": {"dependencies": {"a": "1"}}, "node_modules/a": {"version": "1.0.0"}}}
    http = FakeHttp({}, [advisory("GHSA-a", "a", [{"introduced": "0"}, {"fixed": "9.0.0-beta.2"}], ecosystem="npm")], {"a": published})
    node = scan({"package-lock.json": json.dumps(lock).encode()}, http, "3.12")["nodes"][0]
    assert (node["fix"]["version"], node["fix"]["prerelease"]) == (want, beta)
    assert ("pre-release" in plan.advice(node, set())) is beta


def test_npm_says_when_no_stable_parent_accepts_the_fix():
    _, _, vite = npm_blocked({"@x/build": {"1.0.0": {"vite": "8.0.0"}, "2.0.0-beta.1": {"vite": "^8.0.5"}}, "vite": {"8.0.5": {}}})
    assert vite["fix"]["blocked"][0]["unlock"] is None and "no stable version of @x/build accepts the fix yet" in plan.advice(vite, set())
    _, _, vite = npm_blocked({})  # unknown package: nothing was checked, so nothing is claimed
    assert "no stable version" not in plan.advice(vite, set())


def test_npm_parent_with_its_own_fix_unblocks_from_the_plan():
    npm = {"@x/build": {"1.1.0": {"vite": "^8.0.5"}}}
    _, _, vite = npm_blocked(npm, advisories=[advisory("GHSA-b", "@x/build", [{"introduced": "0"}, {"fixed": "1.1.0"}], ecosystem="npm")])
    assert vite["fix"]["blocked"][0]["own_fix"] and not plan.blockers(vite, {"npm/@x/build@1.0.0"})


def test_npm_internal_names_stay_and_registry_down_is_a_warning():
    import requests

    class Offline(FakeHttp):
        def get_json(self, url, **kwargs):
            if "registry.npmjs.org" in url:
                raise requests.ConnectionError()
            return super().get_json(url, **kwargs)

    http, _, vite = npm_blocked({}, internal=["@x/*"])
    assert not getattr(http, "asked", []) and vite["fix"]["blocked"][0]["unlock"] is None
    _, data, vite = npm_blocked({}, cls=Offline)
    assert vite["fix"]["blocked"][0]["unlock"] is None and any("npm registry" in w for w in data["warnings"])


# ------------------------------------------------------------------ network
def test_direction_matches_the_article():
    data = scan({"requirements.txt": b"requests==2.22"}, chain(), "3.12")
    u = next(n for n in data["nodes"] if n["name"] == "urllib3")
    r = next(n for n in data["nodes"] if n["name"] == "requests")
    assert (u["k_in"], u["k_out"], u["hub"], u["dependents"]) == (0, 1, 0, 1)
    assert (r["k_in"], r["k_out"], r["hub"]) == (1, 0, 0)  # every node is a library: the project does not count


def test_default_order_is_the_papers_and_ties_go_to_most_dependents():
    def node(name, hub, dependents, **more):
        return {"name": name, "hub": hub, "dependents": dependents, "score": 5, "between": 0, "malicious": False, **more}
    nodes = [node("leaf", 0, 9), node("top", 0, 0, score=10), node("hub", 12, 3), node("bad", 0, 0, malicious=True)]
    assert [n["name"] for n in network.rank(nodes)] == ["bad", "hub", "leaf", "top"]


def threats(cls=FakeHttp, **lists):
    """`hub` is used and uses; `leaf` is alone. Both are vulnerable."""
    events = [{"introduced": "0"}, {"fixed": "2"}]
    http = cls({"app": {"1": ["hub==1"]}, "hub": {"1": ["low"], "2": []}, "low": {"1": []}, "leaf": {"1": [], "2": []}},
               [advisory("GHSA-h", "hub", events, aliases=["CVE-2026-1"]), advisory("GHSA-l", "leaf", events, aliases=["CVE-2026-2"])], **lists)
    data = scan({"requirements.txt": b"app==1\nleaf==1"}, http, "3.12")
    return http, data, {n["name"]: n for n in data["nodes"]}


def test_known_exploited_leaf_comes_before_a_hub_in_any_order():
    _, data, nodes = threats()
    assert [n["name"] for n in plan.queue(data)] == ["hub", "leaf"]
    _, data, nodes = threats(kev=["CVE-2026-2"])
    assert nodes["leaf"]["exploited"] and not nodes["hub"]["exploited"] and data["summary"]["exploited"] == 1
    for strategy in network.STRATEGIES:
        assert plan.queue(data, strategy)[0]["name"] == "leaf"
    assert "known to be exploited" in plan.markdown(data, "x", ["PyPI/leaf@1"])


def test_epss_order_weighs_the_dependents_and_leaves_the_default_alone():
    _, data, nodes = threats(epss={"CVE-2026-1": 0.2, "CVE-2026-2": 0.3})
    assert (nodes["hub"]["threat"], nodes["leaf"]["threat"]) == (0.4, 0.3)
    assert [n["name"] for n in plan.queue(data, "threat")] == ["hub", "leaf"]
    _, data, nodes = threats(epss={"CVE-2026-2": 0.9})
    assert [n["name"] for n in plan.queue(data, "threat")] == ["leaf", "hub"] and nodes["hub"]["epss"] is None
    assert [n["name"] for n in plan.queue(data)] == ["hub", "leaf"]


@pytest.mark.parametrize("epss,want", [(0.99982, "99.982%"), (0.99999, "99.999%"), (0.2, "20%"), (0.02974, "2.974%"), (0.00001, "0.001%"), (0.0, "0%"), (1.0, "100%")])
def test_epss_is_shown_as_published(epss, want):
    from hubtrack.threat import percent
    assert percent(epss) == want


def test_threat_lists_are_optional_and_not_downloaded_for_nothing():
    import requests

    class Offline(FakeHttp):
        def get_file(self, *args, **kwargs):
            raise requests.ConnectionError()

    _, data, _ = threats(cls=Offline)
    assert any("KEV and EPSS" in w for w in data["warnings"]) and data["summary"]["vulnerable"] == 2
    clean = FakeHttp({"x": {"1": []}})
    scan({"requirements.txt": b"x==1"}, clean, "3.12")
    assert not clean.files


def test_downloaded_file_falls_back_to_the_last_copy():
    import requests

    from hubtrack.net import Http

    http = Http()
    http.save("k", [1])
    http.session.get = lambda *a, **k: (_ for _ in ()).throw(requests.ConnectionError())
    assert http.get_file("https://x.test", key="k", max_age=-1, parse=json.loads) == [1]
    with pytest.raises(requests.ConnectionError):
        http.get_file("https://x.test", key="other", max_age=-1, parse=json.loads)


def test_scans_from_before_kev_and_epss_still_open():
    data = threats()[1]
    for n in data["nodes"]:
        for key in ("exploited", "epss", "threat"):
            n.pop(key)
        for v in n["vulns"]:
            v.pop("kev"), v.pop("epss")
    assert [n["name"] for n in plan.queue(network.refresh(data), "threat")] == ["hub", "leaf"]


def test_old_scans_get_the_new_metrics():
    data = scan({"requirements.txt": b"requests==2.22"}, chain(), "3.12")
    want = json.loads(json.dumps(data))
    data.pop("metrics"), data.update(threshold=9)
    for n in data["nodes"]:
        n.update(k_out=99, hub=99, between=9)
    assert network.refresh(data) == want


def test_combined_and_acquaintance_strategies():
    import numpy as np
    # `h` is the only one high on both sides; `far` has no neighbors, so it is never anyone's acquaintance.
    g = nx.DiGraph([*((f"d{i}", "h") for i in range(9)), *(("h", f"u{i}") for i in range(9))])
    g.add_node("far")
    ids = ["d1", "far", "h", "u2"]
    for seed in range(5):
        rng = np.random.default_rng(seed)
        assert sis.combined_order(g, ids, rng)[0] == "h"
        assert sis.acquaintance_order(g, ["far", "h"], rng) == ["h", "far"]
        assert sorted(sis.acquaintance_order(g, ids, rng)) == sorted(ids)


def test_threshold_formula():
    g = nx.DiGraph([("a", "b"), ("b", "c"), ("b", "d")])
    assert network.threshold(g) == pytest.approx((3 / 4) / (2 / 4))


def test_sis_source_and_immunization_modes():
    import numpy as np
    g, rng = nx.DiGraph([("u", "r"), ("r", "root")]), np.random.default_rng(1)
    base = sis.prevalence(g, ["u", "r"], [], 0.3, False, rng)
    passes = sis.prevalence(g, ["u", "r"], ["r"], 0.3, False, rng)
    blocks = sis.prevalence(g, ["u", "r"], ["r"], 0.3, True, rng)
    assert sis.prevalence(g, ["u", "r"], ["u", "r"], 0.3, False, rng) == 0
    assert blocks == pytest.approx(1 / 3) and blocks < passes < base <= 1


def test_ai_categories():
    assert ai.category("PyPI", "litellm") == "llm" and ai.category("PyPI", "langchain-core") == "llm"
    assert ai.category("npm", "@langchain/openai") == "llm" and ai.category("PyPI", "vllm") == "serve"
    assert ai.category("PyPI", "requests") is None and ai.category("PyPI", "numpy", True) is None
    assert ai.category("PyPI", "newthing", True) == "other"


# ------------------------------------------------------------------ server

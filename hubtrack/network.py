"""Network metrics from the paper, applied to a single project's graph.

Convention (same as the paper, DG_spread = DG.reverse): an edge points the way risk spreads,
from a library to whoever uses it. So:
  k_out = direct dependents (who uses the library)
  k_in  = direct dependencies (what the library consumes)

As in the paper, every node of the network is a library. The project itself is kept in the graph only
to draw it and to measure depth, so it never counts as a dependent.
"""
from __future__ import annotations

from collections import Counter

import networkx as nx

from .model import ROOT, Project

EXACT_BETWEENNESS_LIMIT = 1500
METRICS = 2  # version of the metrics stored with each scan


def spread_graph(project: Project) -> nx.DiGraph:
    graph = nx.DiGraph()
    graph.add_node(ROOT)
    graph.add_nodes_from(project.libs)
    graph.add_edges_from((child, parent) for parent, child in project.deps)
    return graph


def libraries(graph: nx.DiGraph) -> nx.DiGraph:
    return graph.subgraph([n for n in graph if n != ROOT]).copy()


def threshold(graph: nx.DiGraph) -> float | None:
    """λc = <l>/<kl> (Jia et al., 2020), with l = k_out and k = k_in."""
    n = graph.number_of_nodes()
    if not n:
        return None
    mean_out = sum(d for _, d in graph.out_degree()) / n
    mean_product = sum(graph.in_degree(v) * graph.out_degree(v) for v in graph) / n
    return mean_out / mean_product if mean_product else None


def metrics(graph: nx.DiGraph) -> dict[str, dict]:
    depth = nx.single_source_shortest_path_length(graph.reverse(copy=False), ROOT) if ROOT in graph else {}
    graph = libraries(graph)
    sample = None if graph.number_of_nodes() <= EXACT_BETWEENNESS_LIMIT else 400
    between = nx.betweenness_centrality(graph, k=sample, seed=7)
    result = {}
    for node in graph:
        reach = nx.descendants(graph, node)
        k_in, k_out = graph.in_degree(node), graph.out_degree(node)
        result[node] = {
            "k_in": k_in,
            "k_out": k_out,
            "hub": k_in * k_out,
            "dependents": len(reach),
            "between": between[node],
            "depth": depth.get(node),
        }
    return result


def threat(vulns: list[dict], dependents: int) -> dict:
    """`threat` is the highest EPSS times how many libraries the risk reaches, this one included, so a leaf is not zero."""
    epss = max((v["epss"] for v in vulns if v.get("epss") is not None), default=None)
    return {"exploited": any(v.get("kev") for v in vulns), "epss": epss, "threat": round((epss or 0) * (1 + dependents), 5)}


def refresh(scan: dict) -> dict:
    """Scans saved before 0.5 counted the project as a dependent. Their edges are enough to redo the metrics."""
    if scan.get("metrics") != METRICS:
        graph = nx.DiGraph()
        graph.add_nodes_from([ROOT, *(n["id"] for n in scan["nodes"])])
        graph.add_edges_from((a, b) for a, b, _ in scan["edges"])
        found = metrics(graph)
        for node in scan["nodes"]:
            node.update(found[node["id"]])
        scan.update(metrics=METRICS, threshold=threshold(libraries(graph)))
    for node in scan["nodes"]:  # scans saved before KEV and EPSS: unknown until the next scan
        if "threat" not in node:
            node.update(threat(node["vulns"], node["dependents"]))
    return scan


def communities(graph: nx.DiGraph) -> list[set[str]]:
    """Greedy Modularity Maximization, without the project node (it would connect everything)."""
    plain = nx.Graph(graph.subgraph([n for n in graph if n != ROOT]))
    if not plain.number_of_edges():
        return [{n} for n in plain]
    linked = plain.subgraph([n for n in plain if plain.degree(n)])
    found = [set(c) for c in nx.community.greedy_modularity_communities(linked)]
    return sorted(found, key=lambda c: (-len(c), min(c)))


def exposed(graph: nx.DiGraph, sources) -> set[str]:
    """Everything that depends, directly or not, on a library in `sources` (sources included)."""
    seen, queue = set(sources), list(sources)
    while queue:
        for nxt in graph.successors(queue.pop()):
            if nxt not in seen:
                seen.add(nxt)
                queue.append(nxt)
    return seen


STRATEGIES = {
    "hub": "Super-hub (k_in × k_out)",
    "between": "Bridge (betweenness)",
    "dependents": "Most dependents",
    "score": "Severity (CVSS)",
    "threat": "Likely exploited (EPSS × reach)",
}
DEFAULT = "hub"


def rank(nodes: list[dict], strategy: str = DEFAULT) -> list[dict]:
    """Orders vulnerable libraries. A compromised release (malware) always comes before any metric,
    and then what is known to be exploited (KEV).
    The paper does not say how to break ties, and k_in × k_out ties often at zero in a single project:
    here they go to the library with most dependents, then to the most severe."""
    return sorted(
        nodes, key=lambda n: (not n["malicious"], not n.get("exploited"), -(n[strategy] or 0), -n["dependents"], -(n["score"] or 0), n["name"])
    )


def cwe_table(nodes: list[dict], limit: int = 12) -> dict:
    counts = Counter((n["community"], c) for n in nodes for v in n["vulns"] for c in v["cwes"])
    totals = Counter()
    for (_, cwe), value in counts.items():
        totals[cwe] += value
    columns = [c for c, _ in totals.most_common(limit)]
    rows = sorted({c for c, _ in counts}, key=lambda c: (c is None, c))
    return {
        "columns": columns,
        "rows": [{"community": r, "values": [counts[(r, c)] for c in columns]} for r in rows],
    }

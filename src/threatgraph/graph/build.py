"""Build the graph from the files that the earlier steps wrote.

The graph is always rebuilt from scratch, which takes seconds. So adding or changing a report never
leaves old or duplicate data behind.
"""

import re
from collections import Counter
from pathlib import Path

import networkx as nx

from ..extraction.extract import current_results
from ..files import name_key, read_json, write_json
from ..prompts import fingerprint
from ..resolution.names import FAMILIES, NameResolver
from ..resolution.techniques import TechniqueMapper

_NOT_XML = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\ufffe\uffff]")


def _page(starts: list[int], chunk: dict, offset: int) -> int | None:
    return max((n for n, s in enumerate(starts, 1) if s <= offset), default=None) or chunk["page"]


def add_mitre(graph: nx.MultiDiGraph, mitre: dict) -> None:
    for node in mitre["nodes"]:
        graph.add_node(node["id"], **{k: v for k, v in node.items() if k != "id"})
    for edge in mitre["edges"]:
        props = {k: v for k, v in edge.items() if k not in ("source_id", "target_id")}
        graph.add_edge(edge["source_id"], edge["target_id"], key=edge["type"], **props)


def add_report(graph: nx.MultiDiGraph, data: dict, results: list[tuple[dict, dict]]) -> None:
    """Add a report, its chunks, and everything found in them."""
    report = data["report"]
    rid = f"report:{report['id']}"
    graph.add_node(rid, type="Report", name=report["title"], origin="report", **_rest(report))
    for chunk in data["chunks"]:
        cid = f"chunk:{chunk['id']}"
        props = {
            k: chunk[k] for k in ("text", "index", "start", "end", "page", "page_end", "section")
        }
        graph.add_node(
            cid, type="Chunk", name=cid, origin="report", report_id=report["id"], **props
        )
        graph.add_edge(cid, rid, key="PART_OF", type="PART_OF", origin="report")
        for found in chunk["indicators"]:
            kind, value = found["kind"], found["value"]
            # The value is the identity, so every report shares one node.
            node = value if kind == "cve" else f"ioc:{kind}:{value}"
            kind_props = {} if kind == "cve" else {"ioc_type": kind}
            label = "Vulnerability" if kind == "cve" else "IOC"
            graph.add_node(node, type=label, name=value, origin="report", **kind_props)
            _observe(graph, node, cid)

    for chunk, result in results:
        cid = f"chunk:{chunk['id']}"
        made = {"model": result["model"], "extracted_at": result["extracted_at"]}
        for entity in result["entities"]:
            node = entity_id(report["id"], entity["type"], entity["name"])
            if node not in graph:
                graph.add_node(
                    node,
                    type=entity["type"],
                    name=entity["name"],
                    aliases=[],
                    origin="report",
                    report_id=report["id"],
                )
            old = graph.nodes[node]
            others = [*old.get("aliases", []), *entity["aliases"]]
            old["aliases"] = [
                a for a in dict.fromkeys(others) if name_key(a) != name_key(old["name"])
            ]
            _observe(graph, node, cid)
        for relation in result["relationships"]:
            source = entity_id(report["id"], *relation["source"])
            target = entity_id(report["id"], *relation["target"])
            kind, evidence = relation["type"], relation["evidence"]
            graph.add_edge(
                source,
                target,
                key=f"{kind}:{fingerprint(chunk['id'], evidence)}",
                type=kind,
                origin="report",
                evidence=evidence,
                background=relation["background"],
                implied=relation["implied"],
                report_id=report["id"],
                chunk_id=cid,
                page=_page(report.get("page_starts") or [], chunk, relation["start"]),
                **made,
            )


def _rest(report: dict) -> dict:
    return {k: v for k, v in report.items() if k not in ("id", "title", "chunking", "page_starts")}


def _observe(graph: nx.MultiDiGraph, node: str, chunk: str) -> None:
    graph.add_edge(node, chunk, key="OBSERVED_IN", type="OBSERVED_IN", origin="report")


def entity_id(report_id: str, kind: str, name: str) -> str:
    return name if kind == "Vulnerability" else f"{report_id}/{kind}/{name_key(name)}"


def link_names(graph: nx.MultiDiGraph, resolver: NameResolver) -> Counter:
    """Add SAME_AS between report entities and ATT&CK, and between reports."""
    counts: Counter = Counter()
    unmatched: dict[tuple[str, str], str] = {}
    for node, props in list(graph.nodes(data=True)):
        if props["origin"] != "report" or props["type"] not in (*FAMILIES, "Organization"):
            continue
        links = resolver.resolve(props["type"], props["name"], props["aliases"])
        for link in links:
            _same(graph, node, link.target, link.method, link.confidence, link.needs_review)
            counts[link.method] += 1
        if any(not link.needs_review for link in links):
            continue
        # Not in ATT&CK: link the same name across reports, and a name to its alias.
        family = FAMILIES.get(props["type"], "organization")
        for name in (props["name"], *props["aliases"]):
            first = unmatched.setdefault((family, name_key(name)), node)
            if first != node and not graph.has_edge(node, first, "SAME_AS"):
                _same(graph, node, first, "same_name", 0.9, False)
                counts["same_name"] += 1
    return counts


def _same(graph, source, target, method, confidence, needs_review) -> None:
    graph.add_edge(
        source,
        target,
        key="SAME_AS",
        type="SAME_AS",
        origin="resolution",
        method=method,
        confidence=confidence,
        needs_review=needs_review,
    )


def map_techniques(graph: nx.MultiDiGraph, mapper: TechniqueMapper, progress=iter) -> Counter:
    """Add MAPS_TO from each behaviour in a report to an ATT&CK technique."""
    counts: Counter = Counter()
    behaviours = [
        (node, props["name"])
        for node, props in graph.nodes(data=True)
        if props["origin"] == "report" and props["type"] == "Technique"
    ]
    try:
        for node, name in progress(behaviours):
            evidence = next(p["evidence"] for *_, p in graph.in_edges(node, data=True))
            link = mapper.resolve(name, evidence)
            counts[link.method if link else "not mapped"] += 1
            if link:
                graph.add_edge(
                    node,
                    link.target,
                    key="MAPS_TO",
                    type="MAPS_TO",
                    origin="resolution",
                    method=link.method,
                    confidence=link.confidence,
                    needs_review=link.needs_review,
                )
    finally:
        mapper.save()
    return counts


def build(
    mitre: dict, reports: list[dict], extractions: Path, mapper: TechniqueMapper, progress=iter
) -> tuple[nx.MultiDiGraph, Counter]:
    graph = nx.MultiDiGraph(attack_version=mitre["version"])
    add_mitre(graph, mitre)
    for data in reports:
        add_report(graph, data, current_results(data, extractions))
    counts = link_names(graph, NameResolver(mitre))
    counts += map_techniques(graph, mapper, progress)
    return graph, counts


def save(graph: nx.MultiDiGraph, path: Path) -> None:
    write_json(path, nx.node_link_data(graph, edges="edges"))


def load(path: Path) -> nx.MultiDiGraph:
    return nx.node_link_graph(read_json(path), edges="edges")


def save_graphml(graph: nx.MultiDiGraph, path: Path) -> None:
    """Write GraphML, which allows only plain values, so lists become text."""
    plain = nx.MultiDiGraph()
    for node, props in graph.nodes(data=True):
        plain.add_node(node, **_plain(props))
    for source, target, key, props in graph.edges(keys=True, data=True):
        plain.add_edge(source, target, key=key, **_plain(props))
    nx.write_graphml(plain, path)


def _plain(props: dict) -> dict:
    return {
        k: v if isinstance(v, int | float) else _NOT_XML.sub("", str(v))
        for k, v in props.items()
        if v is not None and v != []
    }

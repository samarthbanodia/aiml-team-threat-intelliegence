"""Copy the finished graph into Neo4j, for its browser and for Cypher queries. Optional."""

import networkx as nx

from ..config import Settings
from ..schema import NodeType, RelationType

BATCH = 1000


def _flat(props: dict) -> dict:
    """Neo4j cannot store lists of objects, so keep only the links from external references."""
    flat = {}
    for key, value in props.items():
        if isinstance(value, list) and value and isinstance(value[0], dict):
            flat[f"{key}_urls"] = [v["url"] for v in value if v.get("url")]
        elif value is not None:
            flat[key] = value
    return flat


def export(graph: nx.MultiDiGraph, settings: Settings) -> tuple[int, int]:
    """Replace what an earlier export wrote. Other data in the database is left alone."""
    from neo4j import GraphDatabase

    nodes: dict[str, list] = {}
    for node, props in graph.nodes(data=True):
        row = {"id": node, "props": _flat(props) | {"id": node}}
        nodes.setdefault(NodeType(props["type"]).value, []).append(row)
    edges: dict[str, list] = {}
    for source, target, key, props in graph.edges(keys=True, data=True):
        row = {"source": source, "target": target, "props": _flat(props) | {"key": key}}
        edges.setdefault(RelationType(props["type"]).value, []).append(row)

    auth = (settings.neo4j_user, settings.neo4j_password)
    with GraphDatabase.driver(settings.neo4j_uri, auth=auth) as driver, driver.session() as session:
        session.run(
            "CREATE CONSTRAINT threatgraph_id IF NOT EXISTS "
            "FOR (n:ThreatGraph) REQUIRE n.id IS UNIQUE"
        ).consume()
        session.run(
            "MATCH (n:ThreatGraph) CALL (n) { DETACH DELETE n } IN TRANSACTIONS OF 1000 ROWS"
        ).consume()
        # Labels and types cannot be parameters. They come from our enums, never from a report.
        for label, rows in nodes.items():
            query = f"UNWIND $rows AS row CREATE (n:ThreatGraph:{label}) SET n = row.props"
            _write(session, query, rows)
        for kind, rows in edges.items():
            query = (
                "UNWIND $rows AS row MATCH (a:ThreatGraph {id: row.source}) "
                f"MATCH (b:ThreatGraph {{id: row.target}}) CREATE (a)-[r:{kind}]->(b) "
                "SET r = row.props"
            )
            _write(session, query, rows)
    return graph.number_of_nodes(), graph.number_of_edges()


def _write(session, query: str, rows: list[dict]) -> None:
    for start in range(0, len(rows), BATCH):
        session.run(query, rows=rows[start : start + BATCH]).consume()

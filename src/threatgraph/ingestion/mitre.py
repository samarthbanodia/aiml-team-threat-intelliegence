"""Turn MITRE ATT&CK into nodes and edges in the project's schema. No LLM is involved."""

import hashlib
import re
import urllib.request
from pathlib import Path

from ..files import read_json, write_json

VERSION = "20.2"
SHA256 = "3c1241303e9bac247574e1754c37cb0c21358b322fa95e6475c454c279b0a577"
URL = (
    "https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/"
    f"enterprise-attack/enterprise-attack-{VERSION}.json"
)

NODE_TYPES = {
    "intrusion-set": "ThreatActor",
    "malware": "Malware",
    "tool": "Tool",
    "campaign": "Campaign",
    "attack-pattern": "Technique",
    "x-mitre-tactic": "Tactic",
    "course-of-action": "Mitigation",
    "x-mitre-data-component": "DataComponent",
}
EDGE_TYPES = {
    "uses": "USES",
    "mitigates": "MITIGATES",
    "attributed-to": "ATTRIBUTED_TO",
    "subtechnique-of": "SUBTECHNIQUE_OF",
    "revoked-by": "REVOKED_BY",
}


def download(folder: Path) -> Path:
    """Fetch the pinned ATT&CK file once, and check it is the one we tested with."""
    path = folder / f"enterprise-attack-{VERSION}.json"
    if not path.exists():
        folder.mkdir(parents=True, exist_ok=True)
        partial = path.with_suffix(".part")
        urllib.request.urlretrieve(URL, partial)
        partial.rename(path)
    if hashlib.sha256(path.read_bytes()).hexdigest() != SHA256:
        raise ValueError(f"{path} does not match the expected ATT&CK {VERSION} file. Delete it.")
    return path


def _status(obj: dict) -> str:
    if obj.get("revoked"):
        return "revoked"
    return "deprecated" if obj.get("x_mitre_deprecated") else "active"


def _clean(text: str) -> str:
    """Drop MITRE's "(Citation: ...)" markers and keep only the words of Markdown links."""
    text = re.sub(r"\s*\(Citation:[^)]*\)", "", text)
    return re.sub(r"\[([^\]]+)\]\([^)]+\)", r"\1", text).strip()


def _references(obj: dict) -> list[dict]:
    return [
        {"name": r["source_name"], "url": r["url"]}
        for r in obj.get("external_references", [])
        if r.get("url") and r["source_name"] != "mitre-attack"
    ]


def parse(bundle: dict) -> dict:
    """Return {"version", "nodes", "edges"} from a STIX bundle."""
    objects = bundle["objects"]
    version = next(o["x_mitre_version"] for o in objects if o["type"] == "x-mitre-collection")
    nodes: dict[str, dict] = {}
    ids: dict[str, str] = {}  # STIX id -> ATT&CK id
    tactics: dict[str, str] = {}  # "initial-access" -> "TA0001"
    phases: list[tuple[str, str]] = []

    for obj in objects:
        kind = NODE_TYPES.get(obj["type"])
        # Deprecated mitigations reuse the ID of the technique they were written for.
        if not kind or (kind == "Mitigation" and _status(obj) != "active"):
            continue
        ref = next(r for r in obj["external_references"] if r["source_name"] == "mitre-attack")
        node_id = ref["external_id"]
        if node_id in nodes:
            raise ValueError(f"ATT&CK ID {node_id} appears twice")
        ids[obj["id"]] = node_id
        names = [obj["name"], *obj.get("aliases", []), *obj.get("x_mitre_aliases", [])]
        nodes[node_id] = {
            "id": node_id,
            "type": kind,
            "name": obj["name"],
            "aliases": list(dict.fromkeys(names))[1:],
            "description": _clean(obj.get("description", "")),
            "url": ref.get("url"),
            "external_references": _references(obj),
            "stix_id": obj["id"],
            "status": _status(obj),
            "origin": "mitre",
            "attack_version": version,
        }
        if kind == "Technique":
            nodes[node_id]["is_subtechnique"] = bool(obj.get("x_mitre_is_subtechnique"))
            phases += [
                (node_id, p["phase_name"])
                for p in obj.get("kill_chain_phases", [])
                if p["kill_chain_name"] == "mitre-attack"
            ]
        if kind == "Tactic":
            tactics[obj["x_mitre_shortname"]] = node_id

    def active(node_id: str | None) -> bool:
        return node_id in nodes and nodes[node_id]["status"] == "active"

    def edge(source: str, target: str, kind: str, **props) -> dict:
        base = {"source_id": source, "target_id": target, "type": kind, "origin": "mitre"}
        return base | props

    # Revoked techniques can name tactics that no longer exist.
    edges = [edge(t, tactics[p], "IN_TACTIC") for t, p in phases if active(t)]
    for obj in objects:
        kind = EDGE_TYPES.get(obj.get("relationship_type", ""))
        if not kind or _status(obj) != "active":
            continue
        source, target = ids.get(obj["source_ref"]), ids.get(obj["target_ref"])
        if kind == "REVOKED_BY":
            usable = source in nodes and target in nodes
        else:
            usable = active(source) and active(target)
        if usable:
            text, refs = _clean(obj.get("description", "")), _references(obj)
            edges.append(edge(source, target, kind, evidence=text, references=refs))
    edges += [edge(s, t, "DETECTS") for s, t in _detections(objects, ids) if active(s)]
    for e in edges:
        if e["type"] == "SUBTECHNIQUE_OF":
            # Many sub-techniques mean little alone: "Credentials", "Server", "Tool".
            child, parent = nodes[e["source_id"]], nodes[e["target_id"]]
            child["full_name"] = f"{parent['name']}: {child['name']}"
    return {"version": version, "nodes": list(nodes.values()), "edges": edges}


def _detections(objects: list[dict], ids: dict[str, str]) -> list[tuple[str, str]]:
    """Link data components to techniques.

    Since v18, ATT&CK does this in steps: strategy -> analytic -> data component. We keep only the
    two ends, which is what questions are about.
    """
    by_id = {o["id"]: o for o in objects}
    pairs = set()
    for rel in objects:
        if rel.get("relationship_type") != "detects" or _status(rel) != "active":
            continue
        strategy = by_id.get(rel["source_ref"], {})
        for analytic in strategy.get("x_mitre_analytic_refs", []):
            sources = by_id.get(analytic, {}).get("x_mitre_log_source_references", [])
            for source in sources:
                component = ids.get(source.get("x_mitre_data_component_ref"))
                technique = ids.get(rel["target_ref"])
                if component and technique:
                    pairs.add((component, technique))
    return sorted(pairs)


def ingest(cache: Path, output: Path) -> dict:
    data = parse(read_json(download(cache)))
    write_json(output, data)
    return data

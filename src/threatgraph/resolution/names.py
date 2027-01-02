"""Link names found in reports to the MITRE ATT&CK entry for the same thing."""

import re
from dataclasses import dataclass

from rapidfuzz import fuzz, process

from ..files import name_key, name_keys

FUZZY_MINIMUM = 88

# Reports often call a tool malware, or the other way round.
FAMILIES = {
    "ThreatActor": "actor",
    "Malware": "software",
    "Tool": "software",
    "Campaign": "campaign",
}


@dataclass(frozen=True)
class Link:
    target: str
    method: str  # exact, alias, ambiguous_alias or fuzzy
    confidence: float  # a fixed score for each method, not a measured probability
    needs_review: bool = False


def current_id(node_id: str, replaced_by: dict[str, str]) -> str:
    """Follow MITRE's "revoked by" links to the entry in use today."""
    seen = set()
    while node_id in replaced_by and node_id not in seen:
        seen.add(node_id)
        node_id = replaced_by[node_id]
    return node_id


def replacements(mitre: dict) -> dict[str, str]:
    return {e["source_id"]: e["target_id"] for e in mitre["edges"] if e["type"] == "REVOKED_BY"}


class NameResolver:
    def __init__(self, mitre: dict):
        replaced_by = replacements(mitre)
        nodes = {n["id"]: n for n in mitre["nodes"]}
        self.names: dict[tuple[str, str], set[str]] = {}
        self.aliases: dict[tuple[str, str], set[str]] = {}
        for node in nodes.values():
            family = FAMILIES.get(node["type"])
            target = current_id(node["id"], replaced_by)
            if not family or nodes[target]["status"] != "active":
                continue
            self.names.setdefault((family, name_key(node["name"])), set()).add(target)
            self.names.setdefault((family, name_key(node["id"])), set()).add(target)
            for alias in (node["name"], *node["aliases"]):
                for key in name_keys(alias):
                    self.aliases.setdefault((family, key), set()).add(target)
        self.known: dict[str, list[str]] = {}
        for family, key in {**self.names, **self.aliases}:
            self.known.setdefault(family, []).append(key)

    def resolve(self, kind: str, name: str, aliases: list[str] = ()) -> list[Link]:
        """Return the matching entries: one when it is clear, several when a person must choose."""
        family, key = FAMILIES.get(kind), name_key(name)
        if not family or not key:
            return []
        exact = self.names.get((family, key), set())
        alias = self.aliases.get((family, key), set())
        if len(exact) == 1:
            return [Link(next(iter(exact)), "exact", 1.0)]
        for short in name_keys(name):  # "Lazarus APT group"
            alias = alias | self.aliases.get((family, short), set())
        if found := exact | alias:
            return _links(found, "alias", 0.95)
        # The other names that the report itself gives. An LLM listed them, so trust them less.
        given = set()
        for other in aliases:
            pair = (family, name_key(other))
            given |= self.names.get(pair) or self.aliases.get(pair, set())
        if given:
            return _links(given, "report_alias", 0.9)
        return self._fuzzy(family, key)

    def _fuzzy(self, family: str, key: str) -> list[Link]:
        if len(key) < 6:
            return []
        digits = re.findall(r"\d+", key)
        matches = process.extract(
            key, self.known[family], scorer=fuzz.ratio, score_cutoff=FUZZY_MINIMUM, limit=5
        )
        for match, score, _ in matches:
            # APT28 and APT29 are 80% alike and completely different.
            if re.findall(r"\d+", match) == digits:
                found = self.names.get((family, match)) or self.aliases[family, match]
                return [
                    Link(t, "fuzzy", round(score / 100, 2), needs_review=True)
                    for t in sorted(found)
                ]
        return []


def _links(targets: set[str], method: str, confidence: float) -> list[Link]:
    if len(targets) == 1:
        return [Link(next(iter(targets)), method, confidence)]
    return [Link(t, f"ambiguous_{method}", 0.5, needs_review=True) for t in sorted(targets)]

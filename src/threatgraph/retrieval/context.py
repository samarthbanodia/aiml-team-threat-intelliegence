"""Find the evidence for a question: entities, their part of the graph, and report passages."""

import re
from collections import Counter
from dataclasses import asdict, dataclass, field

import networkx as nx
from rapidfuzz import fuzz, process

from ..files import name_key, name_keys
from ..search import Index, terms

ENTITY_TYPES = {
    "ThreatActor", "Malware", "Tool", "Campaign", "Technique", "Tactic", "Mitigation",
    "DataComponent", "Vulnerability", "IOC", "Organization",
}  # fmt: skip
STATEMENTS = {
    "USES", "EXPLOITS", "ATTRIBUTED_TO", "TARGETS", "MITIGATES", "DETECTS", "IN_TACTIC",
}  # fmt: skip
VERBS = {
    "USES": "uses",
    "EXPLOITS": "exploits",
    "ATTRIBUTED_TO": "is attributed to",
    "TARGETS": "targets",
    "MITIGATES": "mitigates",
    "DETECTS": "helps detect",
    "IN_TACTIC": "belongs to the tactic",
}
# Words in a question that say which relationships, or which kind of thing, it is about.
RELATION_HINTS = {
    "MITIGATES": r"mitigat|prevent|defen[cds]|protect|stop",
    "DETECTS": r"detect|monitor|log source",
    "EXPLOITS": r"exploit|vulnerabilit|\bcves?\b",
    "TARGETS": r"target|victim|sector|industr|countr",
    "ATTRIBUTED_TO": r"attribut|behind|responsible",
    "IN_TACTIC": r"\btactics?\b",
}
TYPE_HINTS = {
    "Technique": r"techniques?\b|\bttps?\b|behaviou?r",
    "Malware": r"malware|backdoor|trojan|ransomware|software",
    "Tool": r"\btools?\b|software",
    "ThreatActor": r"\bgroups?\b|\bactors?\b|attackers?\b|\bwho\b|\bapts?\b",
    "Campaign": r"campaigns?\b|operations?\b",
}
# ATT&CK also has techniques with these names. In a question they are ordinary words.
EVERYDAY = {
    "malware", "tools", "server", "servers", "domains", "software", "exploits", "credentials",
    "vulnerabilities", "route",
}  # fmt: skip
PLURALS = {
    "Technique": "techniques",
    "Malware": "malware",
    "Tool": "tools",
    "ThreatActor": "threat actors",
    "Campaign": "campaigns",
    "Tactic": "tactics",
    "Mitigation": "mitigations",
    "DataComponent": "data components",
    "Vulnerability": "vulnerabilities",
    "Organization": "targets",
}
# For things in common: "techniques it uses" becomes "techniques they all use".
MANY = {
    "it is attributed": "they are all attributed",
    "it belongs": "they all belong",
    "it uses": "they all use",
    "it exploits": "they all exploit",
    "it targets": "they all target",
    "it mitigates": "they all mitigate",
    "it helps": "they all help",
    " it": " all of them",
}
CHARS_PER_TOKEN = 3.5  # a careful estimate: IDs and hashes need more tokens than plain English


@dataclass
class Evidence:
    """One numbered piece of evidence that an answer can cite."""

    id: str
    text: str
    title: str
    url: str | None = None
    page: int | None = None
    quote: str | None = None
    nodes: list[str] = field(default_factory=list)


@dataclass
class Context:
    question: str
    entities: list[str]
    evidence: list[Evidence]
    notes: list[str]

    def as_prompt(self) -> str:
        return "\n\n".join(f"[{e.id}] {e.text}" for e in self.evidence)

    def as_dict(self) -> dict:
        return asdict(self)


class Retriever:
    def __init__(self, graph: nx.MultiDiGraph):
        self.graph = graph
        self.names: dict[str, set[str]] = {}
        chunks = {}
        for node, props in graph.nodes(data=True):
            if props["type"] == "Chunk":
                chunks[node] = props["text"]
            elif props["type"] in ENTITY_TYPES and props.get("status") != "deprecated":
                for name in (node, props["name"], *props.get("aliases", [])):
                    for key in name_keys(name):
                        self.names.setdefault(key, set()).add(node)
        self.chunks = Index(chunks)

    # Step 1: which entities does the question name?

    def find_entities(self, question: str) -> tuple[list[set[str]], list[str]]:
        """Return one set of graph nodes for each thing named, and notes about doubtful ones."""
        words = [w.strip(".,;:!?\"'()") for w in question.split()]
        words = [re.sub(r"['\u2019]s$", "", w) for w in words]
        groups, notes, used = [], [], set()
        for size in range(6, 0, -1):
            for start in range(len(words) - size + 1):
                span = range(start, start + size)
                phrase = " ".join(words[start : start + size])
                found = self.names.get(name_key(phrase), set())
                if found and not used & set(span) and self._is_name(phrase, found, start):
                    used |= set(span)
                    groups += self._group(phrase, found, notes)
        for position, word in enumerate(words):
            # A typing mistake such as "Lazurus". Only words that look like a name are tried.
            if position in used or position == 0 or len(word) < 5 or not word[0].isupper():
                continue
            match = process.extractOne(
                name_key(word), self.names.keys(), scorer=fuzz.ratio, score_cutoff=85
            )
            if match and re.findall(r"\d+", match[0]) == re.findall(r"\d+", word):
                found = self.names[match[0]]
                name = self.graph.nodes[min(found)]["name"]
                notes.append(f'"{word}" was not found, so the closest name was used: {name}.')
                groups += self._group(word, found, notes)
        return groups, notes

    def _is_name(self, phrase: str, found: set[str], start: int) -> bool:
        """Guard against everyday words, since ATT&CK has tools called "at", "Net" and "Page"."""
        if name_key(phrase) == "whois":  # "Who is" is not the WHOIS technique
            return phrase.isupper()
        if " " in phrase or any(c.isdigit() for c in phrase):
            return True
        kinds = {self.graph.nodes[n]["type"] for n in found}
        if kinds <= {"Tactic", "Organization", "Mitigation", "DataComponent"}:
            return start > 0 and phrase[0].isupper()
        return not phrase.islower() or (len(phrase) >= 5 and phrase not in EVERYDAY)

    def _group(self, phrase: str, found: set[str], notes: list[str]) -> list[set[str]]:
        groups: list[set[str]] = []
        for node in sorted(found):
            if not any(node in group for group in groups):
                groups.append(self.same(node))
        # A name that only a report uses should not hide ATT&CK's entry of that exact name.
        exact = [g for g in groups if name_key(self.label(g)) == name_key(phrase)]
        if len(groups) > 1 and len(exact) != 1:
            names = ", ".join(f"{self.label(g)} ({self.main(g)})" for g in groups)
            notes.append(f'"{phrase}" can mean more than one thing: {names}.')
            return groups
        return exact or groups

    def same(self, node: str) -> set[str]:
        """Return every node for the same thing, following links that need no review."""
        group, queue = {node}, [node]
        while queue:
            current = queue.pop()
            edges = [
                *((t, p) for _, t, p in self.graph.out_edges(current, data=True)),
                *((s, p) for s, _, p in self.graph.in_edges(current, data=True)),
            ]
            for other, props in edges:
                linked = props["type"] in ("SAME_AS", "MAPS_TO") and not props["needs_review"]
                if (linked or props["type"] == "REVOKED_BY") and other not in group:
                    group.add(other)
                    queue.append(other)
        return group

    def main(self, group: set[str]) -> str:
        """Pick the node that names the group: the current ATT&CK entry if there is one."""
        return min(
            group,
            key=lambda n: (
                self.graph.nodes[n]["origin"] != "mitre",
                self.graph.nodes[n].get("status") != "active",
                n,
            ),
        )

    def label(self, group: set[str]) -> str:
        return self.graph.nodes[self.main(group)]["name"]

    def _title(self, node: str) -> str:
        props = self.graph.nodes[node]
        return props.get("full_name") or props["name"]

    # Step 2: what does the graph say about them?

    def _neighbours(self, groups: list[set[str]], hops: int):
        """Yield (edge, hop) for the statements within `hops` steps of the named entities."""
        frontier = set().union(*groups)
        seen_nodes, seen_edges = set(frontier), set()
        for hop in range(1, hops + 1):
            following = set()
            for node in sorted(frontier):
                edges = [
                    *self.graph.out_edges(node, keys=True, data=True),
                    *self.graph.in_edges(node, keys=True, data=True),
                ]
                for source, target, key, props in edges:
                    if props["type"] not in STATEMENTS or (source, target, key) in seen_edges:
                        continue
                    seen_edges.add((source, target, key))
                    yield (source, target, props), hop
                    following |= self.same(target if source == node else source)
            frontier = following - seen_nodes
            seen_nodes |= following

    def _with_subtechniques(self, group: set[str]) -> set[str]:
        """ "Which groups use phishing" should include spearphishing, a part of it."""
        children = {
            s
            for node in group
            for s, _, p in self.graph.in_edges(node, data=True)
            if p["type"] == "SUBTECHNIQUE_OF"
        }
        return group.union(*map(self.same, children)) if children else group

    def retrieve(self, question: str, hops: int = 1, max_tokens: int = 5000) -> Context:
        named, notes = self.find_entities(question)
        groups = [self._with_subtechniques(g) for g in named]
        budget = int(max_tokens * CHARS_PER_TOKEN)
        statements = list(self._neighbours(groups, hops)) if groups else []
        relations = {r for r, p in RELATION_HINTS.items() if re.search(p, question, re.I)}
        kinds = {k for k, p in TYPE_HINTS.items() if re.search(p, question, re.I)}

        profiles = [fact for group in named if (fact := self._profile(group))]
        shared, lists = self._facts(groups, statements, relations, kinds)
        facts = shared + profiles + lists
        ranked = self._rank(question, groups, statements, relations, kinds)
        evidence = _fit(facts, "F", budget * 0.3)
        evidence += _fit([self._statement(*edge) for edge in ranked], "G", budget * 0.35)
        room = budget - sum(len(e.text) for e in evidence)
        evidence += _fit(self._passages(question, groups, ranked), "S", room)
        return Context(
            question, [f"{self.label(g)} ({self.main(g)})" for g in named], evidence, notes
        )

    def _profile(self, group: set[str]) -> Evidence | None:
        """Say what the thing is: ATT&CK's description, its other names, and IDs it replaced."""
        main = self.main(group)
        props = self.graph.nodes[main]
        if props["origin"] != "mitre":
            return None
        text = f"{self._title(main)} ({main}) is a {props['type']} in MITRE ATT&CK."
        if props["aliases"]:
            text += f" Also called {', '.join(props['aliases'][:12])}."
        old = [n for n in sorted(group) if self.graph.nodes[n].get("status") == "revoked"]
        if old:
            text += f" It replaced {', '.join(f'{self._title(n)} ({n})' for n in old)}."
        text += " " + props["description"][:500]
        title = f"MITRE ATT&CK {self.graph.graph['attack_version']}"
        return Evidence("", text.strip(), title, props.get("url"), nodes=[main])

    def _facts(self, groups, statements, relations, kinds) -> tuple[list[Evidence], list[Evidence]]:
        """Count and list neighbours in code, because language models count badly."""
        lists: dict[tuple, dict[str, set[str]]] = {}
        for (source, target, props), hop in statements:
            if hop > 1:
                continue
            for number, group in enumerate(groups):
                for near, far, forward in ((source, target, True), (target, source, False)):
                    if near in group and far not in group:
                        other = self.main(self.same(far))
                        kind = self.graph.nodes[other]["type"]
                        key = (number, props["type"], forward, kind)
                        lists.setdefault(key, {}).setdefault(other, set()).add(
                            "guess" if self._guess(far) or self._guess(near) else props["origin"]
                        )

        def relevant(key) -> bool:
            _, relation, _, kind = key
            if relations and kinds:
                return relation in relations or kind in kinds
            return relation in relations or kind in kinds or not (relations or kinds)

        common, facts = [], []
        shared: dict[tuple, list[set[str]]] = {}
        for key, others in lists.items():
            shared.setdefault(key[1:], []).append({n for n, o in others.items() if o != {"guess"}})
        for key, sets in shared.items():
            both = set.intersection(*sets)
            if len(groups) > 1 and len(sets) == len(groups) and relevant((0, *key)):
                names = " and ".join(self.label(g) for g in groups)
                text = f"{names} have {len(both)} in common ({_describe(*key, many=True)})."
                common.append(self._fact(text, both, groups[0]))
        for key in sorted(filter(relevant, lists), key=lambda k: (k[0], k[1:])):
            others = lists[key]
            number, relation, forward, kind = key
            guesses = {n for n, origins in others.items() if origins == {"guess"}}
            reports = sum("report" in s for s in others.values())
            name = f"{self.label(groups[number])} ({self.main(groups[number])})"
            text = f"{name}: {_describe(relation, forward, kind)}: {len(others) - len(guesses)}"
            text += f", {reports} of them in our reports." if reports else "."
            # Next to a list of things in common, the full lists only confuse a small model.
            compared = len(groups) > 1 and len(shared[key[1:]]) == len(groups)
            listed = set() if compared else set(others) - guesses
            facts.append(self._fact(text, listed, groups[number]))
        return common, facts

    def _guess(self, node: str) -> bool:
        """Say whether a model, and not the report, chose the ATT&CK technique for this node."""
        edges = self.graph.out_edges(node, data=True)
        return any(p["type"] == "MAPS_TO" and p["method"] == "llm" for _, _, p in edges)

    def _fact(self, text: str, others: set[str], group: set[str]) -> Evidence:
        names = [f"{self._title(n)} ({n.split('/')[-1]})" for n in sorted(others)]
        listed = names[:60]
        if names:
            text += " " + "; ".join(listed)
            text += f"; and {len(names) - 60} more" if len(names) > 60 else ""
        main = self.graph.nodes[self.main(group)]
        title = (
            f"Counted from the graph (MITRE ATT&CK {self.graph.graph['attack_version']} + reports)"
        )
        return Evidence("", text, title, main.get("url"), nodes=[self.main(group), *others])

    def _rank(self, question, groups, statements, relations, kinds) -> list[tuple]:
        """Put the statements that fit the question best first."""
        reach: Counter = Counter()
        ends = {}
        for position, ((source, target, _props), _) in enumerate(statements):
            ends[position] = (self.main(self.same(source)), self.main(self.same(target)))
            for number, group in enumerate(groups):
                if source in group or target in group:
                    for end in set(ends[position]):
                        reach[end, number] += 1
        texts = {
            str(i): f"{self.graph.nodes[s]['name']} {self.graph.nodes[t]['name']} "
            f"{p.get('evidence', '')}"
            for i, ((s, t, p), _) in enumerate(statements)
        }
        words = Index(texts).scores(question)
        best = max(words.values(), default=1) or 1
        scored = []
        for i, ((source, target, props), hop) in enumerate(statements):
            score = 2 * words[str(i)] / best
            inside = [any(end in g for g in groups) for end in (source, target)]
            far = target if inside[0] else source
            score += 1.5 * (props["type"] in relations)
            score += 1.0 * (self.graph.nodes[far]["type"] in kinds)
            score += 1.0 * (props["origin"] == "report")
            score -= 0.5 * bool(props.get("background"))
            if len(groups) > 1:
                links = max(sum(reach[end, n] > 0 for n in range(len(groups))) for end in ends[i])
                score += 2.0 * (links > 1) + 2.0 * all(inside)
            scored.append((score / hop, -i))
        order = sorted(scored, reverse=True)
        return [statements[-i][0] for _, i in order]

    def _statement(self, source: str, target: str, props: dict) -> Evidence:
        graph = self.graph
        names, guess = [], ""
        for node in (source, target):
            main = self.main(self.same(node))
            name = self._title(node)
            official = graph.nodes[main]
            if self._guess(node):
                guess = f" (Possible ATT&CK match, guessed by a model: {self._title(main)}, {main})"
            elif official["origin"] == "mitre":
                same = name_key(name) == name_key(self._title(main))
                name += f" ({main})" if same else f" ({main} {self._title(main)})"
            names.append(name)
        text = f"{names[0]} {VERBS[props['type']]} {names[1]}."
        quote = props.get("evidence") or None
        if quote:
            text += f' Evidence: "{quote[:600]}"'
        if props["origin"] == "mitre":
            page = graph.nodes[source].get("url")
            title = f"MITRE ATT&CK {graph.graph['attack_version']}"
            cited = [r["name"] for r in props.get("references", [])]
            title += f", citing {', '.join(cited[:3])}" if cited else ""
            return Evidence("", text, title, page, quote=quote, nodes=[source, target])
        report = graph.nodes[f"report:{props['report_id']}"]
        if props["background"]:
            text += " (background, not the main subject of the report)"
        text += guess
        if props["implied"]:
            text += " (the name comes from the report's title, not from this sentence)"
        text += f" Report: {report['name']}"
        return Evidence(
            "", text, report["name"], report.get("url"), props["page"], quote, [source, target]
        )

    # Step 3: which passages in the reports help?

    def _passages(self, question: str, groups: list[set[str]], ranked: list[tuple]) -> list:
        scores = self.chunks.scores(question)
        best = max(scores.values(), default=1) or 1
        scores = Counter({k: v / best for k, v in scores.items()})
        wanted = set(terms(question))
        if groups:
            for group in groups:
                seen = {
                    t
                    for node in group
                    for _, t, p in self.graph.out_edges(node, data=True)
                    if p["type"] == "OBSERVED_IN"
                }
                # Reports that the LLM has not read yet can still mention the name.
                names = {self.graph.nodes[n]["name"] for n in group}
                names |= {a for n in group for a in self.graph.nodes[n].get("aliases", [])}
                pattern = re.compile(
                    "|".join(rf"(?<!\w){re.escape(n)}(?!\w)" for n in names if len(n) > 3)
                    or r"(?!)",
                    re.IGNORECASE,
                )
                rare = {w for name in names for w in terms(name)}
                for chunk in set().union(*(self.chunks.postings.get(w, {}) for w in rare)):
                    if pattern.search(self.graph.nodes[chunk]["text"]):
                        seen.add(chunk)
                for chunk in seen:
                    scores[chunk] += 1
            scores = Counter({k: v for k, v in scores.items() if v >= 1})
            for *_, props in ranked[:20]:
                if props.get("chunk_id"):
                    scores[props["chunk_id"]] += 0.5
        else:
            # Nothing in the graph matched, so a passage must have most of the question's words.
            scores = Counter(
                {
                    k: v
                    for k, v in scores.items()
                    if sum(k in self.chunks.postings.get(w, {}) for w in wanted) > len(wanted) * 0.6
                }
            )
        passages = []
        for chunk, _ in sorted(scores.items(), key=lambda item: (-item[1], item[0]))[:12]:
            props = self.graph.nodes[chunk]
            report = self.graph.nodes[f"report:{props['report_id']}"]
            page = f", page {props['page']}" if props["page"] else ""
            text = f"Passage from {report['name']}{page}:\n{props['text']}"
            passages.append(
                Evidence("", text, report["name"], report.get("url"), props["page"], nodes=[chunk])
            )
        return passages


def _describe(relation: str, forward: bool, kind: str, many: bool = False) -> str:
    words = {
        "USES": ("{k} it uses", "{k} that use it"),
        "EXPLOITS": ("{k} it exploits", "{k} that exploit it"),
        "ATTRIBUTED_TO": ("{k} it is attributed to", "{k} attributed to it"),
        "TARGETS": ("{k} it targets", "{k} that target it"),
        "MITIGATES": ("{k} it mitigates", "{k} that mitigate it"),
        "DETECTS": ("{k} it helps detect", "{k} that help detect it"),
        "IN_TACTIC": ("{k} it belongs to", "{k} in it"),
    }
    text = words[relation][0 if forward else 1].format(k=PLURALS[kind])
    if many:
        for one, several in MANY.items():
            text = text.replace(one, several)
    return text


def _fit(items: list[Evidence], prefix: str, room: float) -> list[Evidence]:
    """Number the items and keep the first ones that fit."""
    kept = []
    for item in items:
        if room < len(item.text):
            if len(item.text) > 400 and room > 400 and prefix == "F":
                item.text = item.text[: int(room) - 20].rsplit(";", 1)[0] + "; and more"
            else:
                continue
        room -= len(item.text)
        item.id = f"{prefix}{len(kept) + 1}"
        kept.append(item)
    return kept

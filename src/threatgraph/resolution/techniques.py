"""Map attacker behaviour described in a report to MITRE ATT&CK techniques.

Search proposes up to a dozen candidates and the LLM picks one of them or none, so it can never
invent a technique ID.
"""

import logging
import math
import re
from pathlib import Path

from pydantic import BaseModel

from .. import prompts
from ..files import name_key, read_json, write_json
from ..llm import LLM, LLMError
from ..search import Index
from .names import Link, current_id, replacements

log = logging.getLogger(__name__)

TECHNIQUE_ID = re.compile(r"\bT\d{4}(?:\.\d{3})?\b")
CANDIDATES = 12


class Choice(BaseModel):
    technique_id: str


class TechniqueMapper:
    def __init__(self, mitre: dict, cache: Path, llm: LLM | None = None, embeddings: bool = False):
        self.llm = llm
        self.cache_path = cache
        self.cache: dict[str, dict] = read_json(cache) if cache.exists() else {}
        self.template = prompts.load("technique_mapping")
        self.replaced_by = replacements(mitre)
        names = {n["id"]: n["name"] for n in mitre["nodes"]}
        self.techniques = {
            n["id"]: {
                "name": n.get("full_name") or n["name"],
                "description": n["description"],
            }
            for n in mitre["nodes"]
            if n["type"] == "Technique" and n["status"] == "active"
        }
        self.by_name: dict[str, set[str]] = {}
        for technique_id, technique in self.techniques.items():
            for name in {names[technique_id], technique["name"]}:
                self.by_name.setdefault(name_key(name), set()).add(technique_id)
        # The name counts three times as much as a word in the description.
        texts = {
            i: f"{t['name']} {t['name']} {t['name']} {t['description'][:1500]}"
            for i, t in self.techniques.items()
        }
        self.index = Index(texts)
        self.vectors = self._technique_vectors() if llm and embeddings else None

    def _technique_vectors(self) -> dict[str, list[float]]:
        path = self.cache_path.with_name("technique_vectors.json")
        texts = {i: f"{t['name']}. {t['description'][:500]}" for i, t in self.techniques.items()}
        key = prompts.fingerprint(self.llm.embed_model, *texts.values())
        if path.exists() and (saved := read_json(path))["key"] == key:
            return saved["vectors"]
        vectors = dict(zip(texts, self.llm.embed(list(texts.values())), strict=True))
        write_json(path, {"key": key, "vectors": vectors})
        return vectors

    def candidates(self, behaviour: str, evidence: str) -> list[str]:
        scores = self.index.scores(behaviour)
        for technique_id, score in self.index.scores(evidence).items():
            scores[technique_id] += score / 2
        ranked = [i for i, _ in scores.most_common(CANDIDATES)]
        if self.vectors:
            [query] = self.llm.embed([f"{behaviour}. {evidence}"])
            near = sorted(self.vectors, key=lambda i: -_cosine(query, self.vectors[i]))
            half = CANDIDATES // 2
            ranked = list(dict.fromkeys(ranked[:half] + near[:half] + ranked[half:]))[:CANDIDATES]
        return ranked

    def resolve(self, behaviour: str, evidence: str) -> Link | None:
        for text in (behaviour, evidence):
            ids = {current_id(i, self.replaced_by) for i in TECHNIQUE_ID.findall(text)}
            ids &= self.techniques.keys()
            if len(ids) == 1:
                return Link(ids.pop(), "stated_id", 1.0)
        named = self.by_name.get(name_key(behaviour), set())
        if len(named) == 1:
            return Link(next(iter(named)), "exact", 1.0)
        return self._ask(behaviour, evidence)

    def _ask(self, behaviour: str, evidence: str) -> Link | None:
        # Without a model (`build-graph --no-llm`), use what earlier runs already decided.
        asked = prompts.fingerprint(self.template, behaviour, evidence)
        saved = self.cache.get(asked)
        if self.llm and (not saved or saved["model"] != self.llm.model):
            options = self.candidates(behaviour, evidence)
            if not options:
                return None
            lines = [
                f"- {i} {self.techniques[i]['name']}: {self.techniques[i]['description'][:200]}"
                for i in options
            ]
            prompt = prompts.fill(
                self.template,
                behaviour=behaviour,
                evidence=evidence,
                candidates="\n".join(line.replace("\n", " ") for line in lines),
            )
            try:
                answer = self.llm.structured(prompt, Choice, max_tokens=60).technique_id
            except LLMError as error:
                if "No valid JSON" not in str(error):
                    raise
                log.warning("Could not map %r: %s", behaviour, error)
                return None
            match = TECHNIQUE_ID.search(answer)
            chosen = match.group() if match and match.group() in options else None
            saved = {"model": self.llm.model, "behaviour": behaviour, "technique_id": chosen}
            self.cache[asked] = saved
            if len(self.cache) % 20 == 0:
                self.save()
        if saved and saved["technique_id"] in self.techniques:
            return Link(saved["technique_id"], "llm", 0.7)
        return None

    def save(self) -> None:
        if self.cache:
            write_json(self.cache_path, self.cache)


def _cosine(a: list[float], b: list[float]) -> float:
    dot = sum(x * y for x, y in zip(a, b, strict=True))
    return dot / (math.hypot(*a) * math.hypot(*b) or 1)

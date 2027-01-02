"""Ask the LLM for entities and relationships in each chunk, keeping only what the text supports."""

import json
import logging
import re
from collections import Counter
from collections.abc import Iterable
from datetime import UTC, datetime
from pathlib import Path

from tqdm import tqdm

from .. import prompts
from ..files import name_key
from ..ingestion.documents import locate_quote, plain_text
from ..llm import LLM, LLMError
from ..schema import EXTRACTABLE, Behaviour, Extraction, NodeType, Relationship, RelationType

log = logging.getLogger(__name__)

_CVE = re.compile(r"CVE-\d{4}-\d{4,7}", re.IGNORECASE)
_HASH = re.compile(r"\b[a-fA-F0-9]{32,64}\b")


def has_prose(text: str) -> bool:
    """Say whether a chunk is worth sending to the LLM, and not just a list of hashes."""
    return len(re.findall(r"\b[a-z]{3,}\b", _HASH.sub("", text))) >= 30


def _is_name(alias: str) -> bool:
    """Small models also list descriptions, such as "espionage-style campaigns", as aliases."""
    return (
        bool(name_key(alias))
        and len(alias.split()) <= 4
        and any(c.isupper() or c.isdigit() for c in alias)
    )


def verify(
    extraction: Extraction, chunk: dict, title: str = ""
) -> tuple[list[dict], list[dict], Counter]:
    """Drop names that are not in the text, quotes that were reworded, and impossible pairs."""
    text, text_key, title_key = chunk["text"], name_key(chunk["text"]), name_key(title)
    dropped: Counter = Counter()
    entities: dict[tuple[str, str], dict] = {}
    lookup: dict[str, list[dict]] = {}
    implied = set()  # names that are only in the title, for "the malware" and "the group"

    for entity in extraction.entities:
        name = " ".join(entity.name.split())
        if entity.type == NodeType.VULNERABILITY:
            cve = _CVE.search(name)
            name = cve.group().upper() if cve else ""
        key = name_key(name)
        if not key or (key not in text_key and key not in title_key):
            dropped["name not in text"] += 1
            log.debug("Name not in the text: %s", entity.name)
            continue
        if key not in text_key:
            implied.add((entity.type, name))
        aliases = [
            a
            for a in entity.aliases
            if _is_name(a) and name_key(a) in text_key and name_key(a) != key
        ]
        kept = entities.setdefault(
            (entity.type, key), {"type": entity.type, "name": name, "aliases": []}
        )
        kept["aliases"] = list(dict.fromkeys([*kept["aliases"], *aliases]))
        for known in {key, *map(name_key, aliases)}:
            if kept not in lookup.setdefault(known, []):
                lookup[known].append(kept)

    relationships: list[dict] = []

    def add(source: str, kind: str, targets: list[dict], claim: Behaviour | Relationship) -> None:
        span = locate_quote(claim.evidence, text)
        if not span or len(claim.evidence.split()) < 2:
            dropped["evidence not in text"] += 1
            log.debug("Not in the text: %s", claim.evidence)
            return
        may_be_source, may_be_target = EXTRACTABLE[RelationType(kind)]
        starts = lookup.get(name_key(source), [])
        if kind == "ATTRIBUTED_TO" and any(s["type"] == "ThreatActor" for s in starts):
            starts, targets = targets, starts  # often given the wrong way round
        for start in starts:
            for end in targets:
                fits = start["type"] in may_be_source and end["type"] in may_be_target
                if fits and start is not end:
                    ends = [(x["type"], x["name"]) for x in (start, end)]
                    relationships.append(
                        {
                            "source": list(ends[0]),
                            "target": list(ends[1]),
                            "type": kind,
                            "evidence": plain_text(text[slice(*span)]),
                            "start": chunk["start"] + span[0],
                            "background": claim.background,
                            "implied": any(e in implied for e in ends),
                        }
                    )
                    return
        dropped["pair not allowed"] += 1
        log.debug("Not allowed: %s %s %s", source, kind, [t["name"] for t in targets])

    for item in extraction.behaviours:
        name = " ".join(item.behaviour.split())
        # A behaviour is named in the model's own words, so only its evidence can be checked.
        technique = {"type": "Technique", "name": name, "aliases": []}
        before = len(relationships)
        add(item.who, "USES", [technique], item)
        if len(relationships) > before:
            entities.setdefault(("Technique", name_key(name)), technique)
    for item in extraction.relationships:
        add(item.source, item.type, lookup.get(name_key(item.target), []), item)

    used = {tuple(end) for r in relationships for end in (r["source"], r["target"])}
    kept = [e for e in entities.values() if (e["type"], e["name"]) not in implied - used]
    return kept, relationships, dropped


def _prompt(template: str, report: dict, chunk: dict) -> str:
    return prompts.fill(
        template, title=report["title"], section=chunk["section"] or "-", text=chunk["text"]
    )


def read_results(path: Path) -> dict[str, dict]:
    """Read one report's results. The last line for a chunk wins."""
    if not path.exists():
        return {}
    results = {}
    for line in path.read_text(encoding="utf-8").splitlines():
        try:
            record = json.loads(line)
        except json.JSONDecodeError:
            continue  # the run was interrupted while writing this line
        results[record["chunk_id"]] = record
    return results


def extract_report(
    data: dict, output: Path, llm: LLM, limit: int | None = None, progress: bool = True
) -> Counter:
    """Extract one report. Chunks already done with the same model and prompt are skipped."""
    template = prompts.load("extraction")
    path = output / f"{data['report']['id']}.jsonl"
    path.parent.mkdir(parents=True, exist_ok=True)
    done = read_results(path)
    totals: Counter = Counter()
    chunks: Iterable[dict] = data["chunks"][:limit]
    if progress:
        chunks = tqdm(chunks, desc=data["report"]["id"][:40], unit="chunk")
    with path.open("a", encoding="utf-8") as handle:
        if handle.tell() and not path.read_bytes().endswith(b"\n"):
            handle.write("\n")
        for chunk in chunks:
            if not has_prose(chunk["text"]):
                totals["skipped, no prose"] += 1
                continue
            prompt = _prompt(template, data["report"], chunk)
            key = prompts.fingerprint(llm.model, prompt)
            old = done.get(chunk["id"])
            if old and old["key"] == key and "error" not in old:
                totals["already done"] += 1
                continue
            record = {
                "chunk_id": chunk["id"],
                "key": key,
                "model": llm.model,
                "extracted_at": datetime.now(UTC).isoformat(timespec="seconds"),
            }
            tokens = llm.usage.prompt_tokens, llm.usage.completion_tokens
            try:
                entities, relationships, dropped = verify(
                    llm.structured(prompt, Extraction), chunk, data["report"]["title"]
                )
            except LLMError as error:
                if "No valid JSON" not in str(error):
                    raise  # Ollama is down or the model is missing, so every chunk would fail
                log.warning("%s: %s", chunk["id"], error)
                record["error"] = str(error)
                totals["failed"] += 1
            else:
                record |= {
                    "entities": entities,
                    "relationships": relationships,
                    "dropped": dict(dropped),
                }
                totals["extracted"] += 1
                totals["entities"] += len(entities)
                totals["relationships"] += len(relationships)
                totals["dropped"] += dropped.total()
            record["tokens"] = [
                llm.usage.prompt_tokens - tokens[0],
                llm.usage.completion_tokens - tokens[1],
            ]
            handle.write(json.dumps(record, ensure_ascii=False) + "\n")
            handle.flush()
    return totals


def current_results(data: dict, folder: Path) -> list[tuple[dict, dict]]:
    """Return (chunk, result) for the chunks with a result for their present text."""
    template = prompts.load("extraction")
    results = read_results(folder / f"{data['report']['id']}.jsonl")
    pairs = []
    for chunk in data["chunks"]:
        result = results.get(chunk["id"])
        if not result or "error" in result:
            continue
        if result["key"] == prompts.fingerprint(
            result["model"], _prompt(template, data["report"], chunk)
        ):
            pairs.append((chunk, result))
    return pairs

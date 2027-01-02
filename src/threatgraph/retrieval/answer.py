"""Write an answer from the evidence, then check its citations in code."""

import re
from dataclasses import dataclass, field

from .. import prompts
from ..llm import LLM
from .context import Context, Evidence

NO_ANSWER = "The graph and reports do not contain enough evidence to answer this question."

_CITATION = re.compile(r"\[\s*([FGS]\d+(?:\s*[,;]\s*[FGS]\d+)*)\s*\]")
_ID = re.compile(r"\b(?:T\d{4}(?:\.\d{3})?|[GSMC]\d{4}|CVE-\d{4}-\d{4,7})\b")


@dataclass
class Answer:
    text: str
    sources: list[Evidence] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    found: bool = True


# Not after the number of a list item ("1. APT29") or an abbreviation ("P.A.S. Webshell").
_SENTENCE_END = r"(?<!^\d\.)(?<!^\d\d\.)(?<!\.[A-Z]\.)(?<=[.!?\]])\s+(?![\[(])(?=[A-Z*\d-])"


def sentences(text: str) -> list[str]:
    """Split into sentences and bullets, keeping a citation with the sentence before it."""
    parts = []
    for line in text.splitlines():
        line = line.strip()
        # Headings and lines that only introduce a list make no claim.
        if line and not line.startswith("#") and not (line.endswith(":") and "[" not in line):
            parts += re.split(_SENTENCE_END, line)
    return [p for p in parts if re.search(r"\w", _CITATION.sub("", p))]


def check(text: str, context: Context) -> Answer:
    """Remove citations that do not exist, and report sentences without real support."""
    evidence = {e.id: e for e in context.evidence}
    warnings, cited = [], []

    def valid(match: re.Match) -> str:
        ids = re.split(r"\s*[,;]\s*", match.group(1))
        for bad in [i for i in ids if i not in evidence]:
            warnings.append(f"Removed a citation to evidence that does not exist: {bad}")
        good = [i for i in ids if i in evidence]
        cited.extend(good)
        return "".join(f"[{i}]" for i in good)

    text = _CITATION.sub(valid, text)
    listed: list[str] = []  # the citation in "These groups use it [F1]:" covers the list below it
    for sentence in sentences(text):
        ids = [i for group in _CITATION.findall(sentence) for i in re.split(r"\W+", group)]
        bullet = re.match(r"[-*\u2022]\s|\d+[.)]\s", sentence)
        if not bullet:
            listed = ids if _CITATION.sub("", sentence).rstrip(" .*").endswith(":") else []
        elif not ids:
            ids = listed
        if not ids:
            warnings.append(f"No citation: {sentence}")
            continue
        support = " ".join(evidence[i].text for i in ids) + context.question
        missing = [x for x in _ID.findall(_CITATION.sub("", sentence)) if x not in support]
        if missing:
            names = ", ".join(dict.fromkeys(missing))
            warnings.append(f"The cited evidence does not mention {names}: {sentence}")
    sources = [evidence[i] for i in dict.fromkeys(cited)]
    return Answer(text, sources, warnings)


def answer(context: Context, llm: LLM) -> Answer:
    if not context.evidence:
        return Answer(NO_ANSWER, found=False)
    prompt = prompts.fill(
        prompts.load("answer"), context=context.as_prompt(), question=context.question
    )
    text = llm.chat(prompt)
    if not text or "NOT_FOUND" in text[:40]:
        return Answer(NO_ANSWER, found=False)
    result = check(text, context)
    if not result.sources:
        # Small models sometimes forget the citations. Ask once more before giving up.
        text = llm.chat(prompt + "\nEvery sentence must end with an evidence ID such as [G1].\n")
        if "NOT_FOUND" in text[:40]:
            return Answer(NO_ANSWER, found=False)
        result = check(text, context)
    if not result.sources:
        result.warnings.insert(0, "This answer cites no evidence. Do not rely on it.")
    return result

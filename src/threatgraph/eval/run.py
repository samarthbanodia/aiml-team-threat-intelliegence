"""Ask the test questions and check for the expected facts."""

import re
from pathlib import Path

from ..files import read_json
from ..llm import LLM
from ..retrieval.answer import answer
from ..retrieval.context import Retriever


def has_fact(fact: str, text: str) -> bool:
    """A fact is a name or ID. "A|B" means that either form counts."""
    return any(
        re.search(rf"(?<![\w.]){re.escape(form)}(?!\w)", text, re.IGNORECASE)
        for form in fact.split("|")
    )


def run(
    questions: Path, retriever: Retriever, llm: LLM | None, hops: int, max_tokens: int, show=print
) -> list[dict]:
    """Check what retrieval found and, with a model, what the answer says."""
    results = []
    for number, item in enumerate(read_json(questions), 1):
        context = retriever.retrieve(item["question"], hops, max_tokens)
        facts = item["facts"]
        needed = item.get("at_least", len(facts))
        found = [f for f in facts if has_fact(f, context.as_prompt())]
        result = {
            "question": item["question"],
            "needed": needed,
            "retrieved": min(len(found), needed),
            "missing": [f for f in facts if f not in found],
        }
        if not facts:  # a question that the evidence cannot answer
            result["retrieval_ok"] = True
        else:
            result["retrieval_ok"] = len(found) >= needed
        if llm:
            reply = answer(context, llm)
            stated = [f for f in facts if has_fact(f, reply.text)]
            result["answer"] = reply.text
            result["answer_ok"] = (len(stated) >= needed) if facts else not reply.found
            result["warnings"] = reply.warnings
        results.append(result)
        marks = [f"retrieval {'ok' if result['retrieval_ok'] else 'MISSED'}"]
        if llm:
            marks.append(f"answer {'ok' if result['answer_ok'] else 'WRONG'}")
            marks.append(f"{len(result['warnings'])} warnings")
        show(f"{number:2}. {item['question']}\n    {', '.join(marks)}")
    return results

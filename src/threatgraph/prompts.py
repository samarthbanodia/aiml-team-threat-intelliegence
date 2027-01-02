"""Load the prompt files in prompts/."""

import hashlib
import re
from pathlib import Path

FOLDER = Path(__file__).resolve().parents[2] / "prompts"


def load(name: str) -> str:
    return (FOLDER / f"{name}.txt").read_text(encoding="utf-8")


def fill(template: str, **values: str) -> str:
    """Replace {name} markers in one pass, so braces inside the values are left alone."""
    return re.sub(r"\{(\w+)\}", lambda m: values.get(m.group(1), m.group()), template)


def fingerprint(*parts: str) -> str:
    """Identify a model, prompt and input, so cached results are reused only while they match."""
    return hashlib.sha256("\0".join(parts).encode()).hexdigest()[:16]

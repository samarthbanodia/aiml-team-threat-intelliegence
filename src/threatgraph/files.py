"""Small helpers for files and names that several stages share."""

import json
import os
import re
from pathlib import Path


def name_key(name: str) -> str:
    """Reduce a name to letters and digits, so "Fancy Bear" and "FANCY-BEAR" match."""
    return re.sub(r"[\W_]+", "", name.casefold())


def name_keys(name: str) -> set[str]:
    """Also allow the short form: reports write "Lazarus" for MITRE's "Lazarus Group"."""
    short = re.sub(
        r"(\s+(apt|hacking|threat|group|team|gang))+$", "", name.strip(), flags=re.IGNORECASE
    )
    return {name_key(name)} | ({name_key(short)} if len(short) >= 5 else set())


def write_json(path: Path, data) -> None:
    """Write through a temporary file, so an interrupted run never leaves half a file."""
    path.parent.mkdir(parents=True, exist_ok=True)
    partial = path.with_name(path.name + ".part")
    partial.write_text(json.dumps(data, ensure_ascii=False, indent=1), encoding="utf-8")
    os.replace(partial, path)


def read_json(path: Path):
    return json.loads(path.read_text(encoding="utf-8"))

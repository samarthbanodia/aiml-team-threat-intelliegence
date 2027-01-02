"""Turn a folder of threat reports into chunk files that the extraction step can read."""

import csv
import hashlib
import logging
import re
from dataclasses import asdict
from pathlib import Path

from tqdm import tqdm

from ..files import read_json, write_json
from .documents import CHUNK_CHARS, parse_file, split_chunks
from .indicators import find_indicators

log = logging.getLogger(__name__)

SUFFIXES = {".pdf", ".html", ".htm", ".txt"}
FIELDS = ("url", "title", "publisher", "published")


def read_metadata(path: Path) -> dict[str, dict]:
    """Read the optional CSV that gives each file its title, publisher, date and link."""
    if not path.exists():
        return {}
    with path.open(newline="", encoding="utf-8-sig") as handle:
        return {
            row["file"]: {k: row.get(k) or None for k in FIELDS} for row in csv.DictReader(handle)
        }


def report_id(path: Path) -> str:
    return re.sub(r"[^a-z0-9]+", "-", path.stem.casefold()).strip("-")


def find_files(source: Path) -> list[Path]:
    """List the reports in a folder, or the single report given."""
    if source.is_file():
        return [source]
    if not source.is_dir():
        raise FileNotFoundError(f"{source} does not exist")
    files = sorted(p for p in source.rglob("*") if p.suffix.lower() in SUFFIXES)
    seen: dict[str, Path] = {}
    for path in files:
        other = seen.setdefault(report_id(path), path)
        if other != path:
            raise ValueError(f"{other} and {path} would get the same report ID. Rename one.")
    return files


def ingest_file(
    path: Path, output: Path, metadata: dict[str, dict], size: int = CHUNK_CHARS, overlap: int = 0
) -> dict | None:
    """Write one report's chunks. Returns None if nothing changed since last time."""
    rid = report_id(path)
    target = output / f"{rid}.json"
    described = {k: None for k in FIELDS} | metadata.get(path.name, {})
    report = {
        "id": rid,
        "file": path.name,
        "sha256": hashlib.sha256(path.read_bytes()).hexdigest(),
        "chunking": [size, overlap],
        **described,
        "title": described["title"] or path.stem,
    }
    if target.exists() and report.items() <= read_json(target)["report"].items():
        return None
    parsed = parse_file(path)
    report |= {"page_starts": parsed.page_starts, "ocr_pages": parsed.ocr_pages}
    chunks = [
        {"id": f"{rid}:{i}", "report_id": rid, "index": i}
        | asdict(chunk)
        | {"indicators": find_indicators(chunk.text)}
        for i, chunk in enumerate(split_chunks(parsed, size, overlap))
    ]
    data = {"report": report, "chunks": chunks}
    write_json(target, data)
    return data


def ingest(
    source: Path, output: Path, metadata: dict[str, dict], size: int = CHUNK_CHARS, overlap: int = 0
) -> dict[str, list]:
    """Ingest every report. One bad file is reported and does not stop the rest."""
    done: dict[str, list] = {"loaded": [], "unchanged": [], "failed": []}
    for path in tqdm(find_files(source), desc="Reading reports", unit="report"):
        try:
            data = ingest_file(path, output, metadata, size, overlap)
        except (OSError, ValueError, RuntimeError) as error:
            log.error("%s: %s", path.name, error)
            done["failed"].append(path.name)
        else:
            done["loaded" if data else "unchanged"].append(path.name)
    return done


def load_chunk_files(folder: Path) -> list[dict]:
    return [read_json(p) for p in sorted(folder.glob("*.json"))]

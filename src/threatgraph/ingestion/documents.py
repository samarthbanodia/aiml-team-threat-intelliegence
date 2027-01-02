"""Turn a report file into plain text that remembers its pages and headings."""

import os
import re
import shutil
import subprocess
from bisect import bisect_right
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from io import BytesIO
from pathlib import Path

import pypdfium2 as pdfium

MIN_TEXT = 100  # a page with fewer readable characters than this is treated as a scan
OCR_DPI = 300
OCR_WORKERS = min(4, os.cpu_count() or 1)
CHUNK_CHARS = 2000  # about 500 tokens


@dataclass
class ParsedReport:
    text: str
    # Where each page begins in `text`. Empty for web pages, which have no pages.
    page_starts: list[int] = field(default_factory=list)
    ocr_pages: list[int] = field(default_factory=list)

    def page_at(self, offset: int) -> int | None:
        """The 1-based page that holds a position in the text."""
        return bisect_right(self.page_starts, offset) or None


@dataclass
class Chunk:
    text: str
    start: int  # position in the report's full text
    end: int
    page: int | None  # page where the chunk starts
    page_end: int | None
    section: str | None  # nearest heading, for web pages


def parse_file(path: Path) -> ParsedReport:
    if path.suffix.lower() == ".pdf":
        report = _parse_pdf(path)
    elif path.suffix.lower() in (".html", ".htm"):
        report = _parse_html(path)
    elif path.suffix.lower() == ".txt":
        report = ParsedReport(_tidy(path.read_text(encoding="utf-8", errors="replace")))
    else:
        raise ValueError(f"{path.name}: only PDF, HTML and TXT reports are supported")
    if not report.text.strip():
        raise ValueError(f"{path.name}: no text found")
    return report


def _parse_html(path: Path) -> ParsedReport:
    import trafilatura  # slow to load, and only this step needs it

    def extract(tables: bool) -> str:
        return (
            trafilatura.extract(
                path.read_bytes(),
                output_format="markdown",
                include_tables=tables,
                include_comments=False,
            )
            or ""
        )

    def prose(text: str) -> int:
        return sum(len(line) for line in text.splitlines() if not line.startswith("|"))

    # A very large table can make Trafilatura mistake it for the whole article.
    text, without_tables = extract(True), extract(False)
    if prose(without_tables) > 1.5 * prose(text):
        text = without_tables
    return ParsedReport(text=text)


def _parse_pdf(path: Path) -> ParsedReport:
    pages, scans = [], {}
    with pdfium.PdfDocument(path) as pdf, ThreadPoolExecutor(OCR_WORKERS) as pool:
        for number, page in enumerate(pdf, start=1):
            text = _tidy(page.get_textpage().get_text_bounded())
            if len(re.sub(r"\s", "", text)) < MIN_TEXT:
                # PDFium is not thread-safe, so only Tesseract runs in the pool.
                scans[number] = pool.submit(_ocr, _render(page))
            pages.append(text)
        ocr_pages = []
        for number, job in scans.items():
            scanned = _tidy(job.result())
            if len(scanned) > len(pages[number - 1]):
                pages[number - 1] = scanned
                ocr_pages.append(number)
    pages = _drop_running_lines(pages)
    starts, position = [], 0
    for text in pages:
        starts.append(position)
        position += len(text) + 2
    return ParsedReport("\n\n".join(pages), starts, ocr_pages)


def locate_quote(quote: str, text: str) -> tuple[int, int] | None:
    """Find where a quote sits in a text, or None if it is not there.

    Differences in spacing, quotation marks, capitals and Markdown signs are ignored. Any other
    difference means that the words were changed, and the quote cannot be used as evidence.
    """
    plain = str.maketrans("\u2018\u2019\u201c\u201d", "''\"\"")
    words = re.sub(r"[*`\\]", "", quote.translate(plain)).split()
    if not words:
        return None
    # Search without the Markdown signs, then go back to positions in the real text.
    places = [i for i, c in enumerate(text) if c not in "*`\\"]
    bare = "".join(text[i] for i in places).translate(plain)
    match = re.search(r"\s+".join(map(re.escape, words)), bare, re.IGNORECASE)
    return (places[match.start()], places[match.end() - 1] + 1) if match else None


def plain_text(markdown: str) -> str:
    """Remove bold and code signs and escapes, to show a quote the way a reader sees it."""
    text = re.sub(r"\*\*|`", "", markdown)
    return " ".join(re.sub(r"\\([^\w\s]|_)", r"\1", text).split())


def _tidy(text: str) -> str:
    text = text.replace("\r\n", "\n").replace("\r", "\n")
    # PDFium marks a word broken across lines with one of these characters.
    text = re.sub("[\ufffe\u0002\u00ad]\n?", "", text)
    return "\n".join(line.strip() for line in text.split("\n")).strip()


def _render(page: pdfium.PdfPage) -> bytes:
    image = BytesIO()
    page.render(scale=OCR_DPI / 72).to_pil().save(image, format="PNG")
    return image.getvalue()


def _ocr(image: bytes) -> str:
    if not shutil.which("tesseract"):
        raise RuntimeError(
            "This PDF has scanned pages. Install Tesseract to read them (docs/setup.md)."
        )
    command = ["tesseract", "stdin", "stdout", "-l", "eng", "--dpi", str(OCR_DPI)]
    # One thread each, because several pages are read at once.
    env = os.environ | {"OMP_THREAD_LIMIT": "1"}
    done = subprocess.run(command, input=image, capture_output=True, check=True, env=env)
    return done.stdout.decode("utf-8")


def _drop_running_lines(pages: list[str]) -> list[str]:
    """Remove headers and footers: lines near a page edge that repeat on most pages."""

    def key(line: str) -> str:
        return re.sub(r"\d+", "#", line)

    def edges(lines: list[str]) -> set[int]:
        return {i for i in range(len(lines)) if i < 2 or i >= len(lines) - 2}

    split = [page.split("\n") for page in pages]
    counts = Counter(k for lines in split for k in {key(lines[i]) for i in edges(lines)} if k)
    running = {k for k, n in counts.items() if n >= 4 and n > len(pages) / 2}
    return [
        "\n".join(
            line
            for i, line in enumerate(lines)
            if i not in edges(lines) or key(line) not in running
        ).strip()
        for lines in split
    ]


_HEADING = re.compile(r"^#{1,6} +(.+)$", re.MULTILINE)
_BREAK = re.compile(r"\n\s*\n|(?<=[.!?])\s+")


def split_chunks(report: ParsedReport, size: int = CHUNK_CHARS, overlap: int = 0) -> list[Chunk]:
    """Split at headings, then at paragraph or sentence ends, into pieces of up to `size`.

    With `overlap`, each piece also repeats about that many characters from the one before.
    """
    if not 0 <= overlap < size // 4:
        raise ValueError("overlap must be less than a quarter of the chunk size")
    text = report.text
    # PDF text has no reliable headings, and a line starting with "#" there is just text.
    headings = [] if report.page_starts else list(_HEADING.finditer(text))
    names = {h.start(): re.sub(r"[*_`]", "", h.group(1)).strip() for h in headings}
    bounds = sorted({0, *names, len(text)})
    chunks = []
    section = None
    for start, end in zip(bounds, bounds[1:], strict=False):
        section = names.get(start, section)
        for a, b in _pieces(text, start, end, size - overlap):
            if overlap and a > start:
                wanted = max(start, a - overlap)
                space = re.compile(r"\s+").search(text, wanted, a)
                a = space.end() if space else a
            chunks.append(Chunk(text[a:b], a, b, report.page_at(a), report.page_at(b - 1), section))
    return chunks


def _pieces(text: str, start: int, end: int, size: int):
    while start < end:
        while start < end and text[start].isspace():
            start += 1
        if start == end:
            return
        stop = end
        if end - start > size:
            window = text[start : start + size]
            cuts = [m.start() for m in _BREAK.finditer(window) if m.start() > size // 4]
            space = max(window.rfind(" "), window.rfind("\n"))
            stop = start + (cuts[-1] if cuts else space if space > 0 else size)
        finish = stop
        while text[finish - 1].isspace():
            finish -= 1
        yield start, finish
        start = stop

import shutil
from io import BytesIO

import pypdfium2 as pdfium
import pytest
from reportlab.lib.utils import ImageReader
from reportlab.pdfgen.canvas import Canvas

from threatgraph.ingestion import reports
from threatgraph.ingestion.documents import (
    ParsedReport,
    locate_quote,
    parse_file,
    plain_text,
    split_chunks,
)

BODY = [
    "The group sent emails with malicious documents attached.",
    "The documents dropped a downloader called SOURFACE on each host.",
    "It then contacted a server at mail[.]example to fetch more code.",
]


def write_pdf(path, pages=5):
    canvas = Canvas(str(path))
    for number in range(1, pages + 1):
        canvas.drawString(72, 800, f"{number} vendor.example")
        for line, text in enumerate(BODY):
            canvas.drawString(72, 700 - 20 * line, text)
        canvas.drawString(72, 600, f"Marker for sheet {'ABCDEFGH'[number - 1]}.")
        canvas.showPage()
    canvas.save()
    return path


def scan_pdf(source, target):
    """Copy a PDF as images only, like a scanner would."""
    canvas = Canvas(str(target))
    with pdfium.PdfDocument(source) as pdf:
        for page in pdf:
            image = BytesIO()
            page.render(scale=200 / 72).to_pil().save(image, format="PNG")
            canvas.setPageSize(page.get_size())
            canvas.drawImage(ImageReader(image), 0, 0, *page.get_size())
            canvas.showPage()
    canvas.save()
    return target


def test_pdf_keeps_pages_and_drops_running_headers(tmp_path):
    parsed = parse_file(write_pdf(tmp_path / "a.pdf"))
    assert "vendor.example" not in parsed.text
    assert parsed.ocr_pages == []
    for page, letter in enumerate("ABCDE", start=1):
        assert parsed.page_at(parsed.text.index(f"sheet {letter}")) == page


@pytest.mark.skipif(not shutil.which("tesseract"), reason="Tesseract is not installed")
def test_scanned_pdf_is_read_with_ocr(tmp_path):
    original = write_pdf(tmp_path / "a.pdf", pages=2)
    parsed = parse_file(scan_pdf(original, tmp_path / "scan.pdf"))
    assert parsed.ocr_pages == [1, 2]
    assert locate_quote(BODY[0], parsed.text)
    assert parsed.page_at(parsed.text.index("sheet B")) == 2


def test_html_keeps_sections_and_skips_scripts(tmp_path):
    path = tmp_path / "a.html"
    path.write_text(
        "<html><body><nav>Menu</nav><article><h1>Report</h1>"
        f"<p>{' '.join(BODY)}</p><h2>Delivery</h2><p>{BODY[0] * 3}</p>"
        "<script>steal()</script></article></body></html>"
    )
    chunks = split_chunks(parse_file(path))
    assert chunks[-1].section == "Delivery"
    assert chunks[-1].page is None
    assert all("steal" not in c.text for c in chunks)


def test_html_falls_back_when_only_a_table_was_found(tmp_path, monkeypatch):
    # Seen on a Wiz post: the package table was kept and the whole article was lost.
    def extract(_, include_tables, **kwargs):
        return "| package | 1.2.3 |" if include_tables else " ".join(BODY)

    monkeypatch.setattr("trafilatura.extract", extract)
    (tmp_path / "a.html").write_text("<html></html>")
    assert parse_file(tmp_path / "a.html").text == " ".join(BODY)


def test_chunks_cover_all_the_text_and_keep_positions():
    sentence = "APT28 used a new tool in this campaign. "
    text = sentence * 60 + "A" * 900 + " end."
    parsed = ParsedReport(text, page_starts=[0, 1200])
    chunks = split_chunks(parsed, size=500)
    assert all(len(c.text) <= 500 and text[c.start : c.end] == c.text for c in chunks)
    assert "".join("".join(c.text.split()) for c in chunks) == "".join(text.split())
    assert chunks[0].text.endswith(".")
    assert (chunks[0].page, chunks[-1].page) == (1, 2)


def test_other_file_types_are_refused(tmp_path):
    (tmp_path / "a.docx").write_text("x")
    with pytest.raises(ValueError, match="only PDF, HTML and TXT"):
        parse_file(tmp_path / "a.docx")


def test_overlap_repeats_the_end_of_the_last_chunk():
    text = " ".join(f"word{i}" for i in range(300))
    chunks = split_chunks(ParsedReport(text), size=500, overlap=100)
    assert all(len(c.text) <= 500 and text[c.start : c.end] == c.text for c in chunks)
    for before, after in zip(chunks, chunks[1:], strict=False):
        assert 0 < before.end - after.start <= 100
    with pytest.raises(ValueError, match="overlap"):
        split_chunks(ParsedReport(text), size=500, overlap=400)


def test_quotes_are_found_across_line_breaks_but_not_when_reworded():
    text = "They used\n  \u201cSOURFACE\u201d on hosts."
    start, end = locate_quote('used "SOURFACE" on', text)
    assert text[start:end] == "used\n  \u201cSOURFACE\u201d on"
    assert locate_quote("They deployed SOURFACE", text) is None
    assert locate_quote("  ", text) is None
    marked = "It is **Bold\\_RAT**, a loader."
    start, end = locate_quote("it is Bold_RAT, a", marked)
    assert plain_text(marked[start:end]) == "It is Bold_RAT, a"


def test_ingest_reads_a_folder_once_and_reports_bad_files(tmp_path):
    source, output = tmp_path / "in", tmp_path / "out"
    (source / "2024").mkdir(parents=True)
    write_pdf(source / "2024" / "Vendor A.pdf")
    (source / "broken.pdf").write_text("not a pdf")
    described = {"Vendor A.pdf": {"url": "https://v.example", "title": "Title"}}
    done = reports.ingest(source, output, described)
    assert done == {"loaded": ["Vendor A.pdf"], "unchanged": [], "failed": ["broken.pdf"]}
    [data] = reports.load_chunk_files(output)
    assert data["report"]["id"] == "vendor-a"
    assert data["report"]["title"] == "Title"
    assert data["chunks"][0]["page"] == 1
    assert reports.ingest(source, output, described)["unchanged"] == ["Vendor A.pdf"]
    described["Vendor A.pdf"]["title"] = "New title"
    assert reports.ingest(source, output, described)["loaded"] == ["Vendor A.pdf"]


def test_two_files_with_one_id_are_refused(tmp_path):
    (tmp_path / "a b.txt").write_text("x")
    (tmp_path / "a-b.txt").write_text("y")
    with pytest.raises(ValueError, match="same report ID"):
        reports.find_files(tmp_path)

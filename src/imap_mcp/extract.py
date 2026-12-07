"""Attachment content extraction.

Rules: detect the type from magic bytes (never the filename), never execute anything, enforce
size / page / character limits, and run parsers in a separate process with a hard timeout.
"""

from __future__ import annotations

import csv
import io
import multiprocessing as mp
import zipfile
from dataclasses import dataclass, field
from typing import Any

# ------------------------------------------------------------------ type detection

TEXT_TYPES = {"text/plain", "text/csv", "text/html", "text/markdown", "text/calendar", "application/json", "application/xml", "text/xml"}
IMAGE_TYPES = {"image/png", "image/jpeg", "image/gif", "image/webp"}
MAX_ZIP_UNCOMPRESSED = 200 * 1024 * 1024
MAX_ZIP_RATIO = 200


_EXECUTABLE_MAGIC = (
    b"MZ",  # Windows PE
    b"\x7fELF",  # Linux
    b"\xfe\xed\xfa\xce", b"\xfe\xed\xfa\xcf", b"\xce\xfa\xed\xfe", b"\xcf\xfa\xed\xfe",  # Mach-O
    b"\xca\xfe\xba\xbe",  # Mach-O fat / Java class
)


class UnsupportedType(ValueError):
    pass


def detect_type(data: bytes, declared_type: str, filename: str) -> str:
    """Return a normalized kind: pdf, docx, xlsx, png, jpeg, gif, webp, text, csv, html.

    Binary formats are recognised only by their magic bytes. Text formats fall back to the
    declared type or extension, and only if the bytes really look like text.
    """
    head = data[:16]
    if head.startswith(_EXECUTABLE_MAGIC):
        raise UnsupportedType("executable files are never read")
    if head.startswith(b"%PDF-") or b"%PDF-" in data[:1024]:
        return "pdf"
    if head.startswith(b"\x89PNG\r\n\x1a\n"):
        return "png"
    if head.startswith(b"\xff\xd8\xff"):
        return "jpeg"
    if head.startswith((b"GIF87a", b"GIF89a")):
        return "gif"
    if head.startswith(b"RIFF") and data[8:12] == b"WEBP":
        return "webp"
    if head.startswith(b"PK\x03\x04"):
        try:
            with zipfile.ZipFile(io.BytesIO(data)) as zf:
                names = set(zf.namelist())
        except zipfile.BadZipFile:
            raise UnsupportedType("corrupt zip container") from None
        if "word/document.xml" in names:
            return "docx"
        if "xl/workbook.xml" in names:
            return "xlsx"
        raise UnsupportedType("zip archives and unknown Office formats are not supported")
    if head.startswith(b"\xd0\xcf\x11\xe0"):
        raise UnsupportedType("legacy Office files (.doc/.xls/.ppt) are not supported (macro risk)")
    if _looks_like_text(data):
        decl = declared_type.lower()
        name = filename.lower()
        if decl == "message/rfc822" or name.endswith(".eml"):
            return "eml"
        if decl.startswith("message/"):
            return "text"
        if decl == "text/html" or name.endswith((".html", ".htm")):
            return "html"
        if decl == "text/csv" or name.endswith((".csv", ".tsv")):
            return "csv"
        if decl in TEXT_TYPES or decl.startswith("text/") or name.endswith((".txt", ".md", ".json", ".xml", ".ics", ".log")):
            return "text"
    raise UnsupportedType(f"unsupported or unrecognised file type ({declared_type or 'unknown'})")


def _looks_like_text(data: bytes) -> bool:
    sample = data[:8192]
    if b"\x00" in sample:
        return False
    try:
        sample.decode("utf-8")
        return True
    except UnicodeDecodeError as e:
        if e.start >= len(sample) - 4:  # truncated multibyte char at the cut
            return True
    try:
        text = sample.decode("latin-1")
    except UnicodeDecodeError:
        return False
    printable = sum(1 for c in text if c.isprintable() or c in "\r\n\t")
    return printable / max(1, len(text)) > 0.95


def _decode_text(data: bytes) -> str:
    for cs in ("utf-8-sig", "utf-16" if data[:2] in (b"\xff\xfe", b"\xfe\xff") else None, "cp1252", "latin-1"):
        if not cs:
            continue
        try:
            return data.decode(cs)
        except UnicodeDecodeError:
            continue
    return data.decode("utf-8", errors="replace")


def _check_zip(data: bytes) -> None:
    with zipfile.ZipFile(io.BytesIO(data)) as zf:
        total = 0
        for info in zf.infolist():
            total += info.file_size
            if info.compress_size and info.file_size / info.compress_size > MAX_ZIP_RATIO and info.file_size > 10 * 1024 * 1024:
                raise UnsupportedType("document looks like a zip bomb (compression ratio too high)")
        if total > MAX_ZIP_UNCOMPRESSED:
            raise UnsupportedType("document expands to more than 200 MB")


# ------------------------------------------------------------------ result


@dataclass
class Extracted:
    kind: str
    text: str = ""
    images: list[tuple[bytes, str]] = field(default_factory=list)  # (data, mime)
    pages_total: int = 0
    pages_read: int = 0
    ocr_pages: list[int] = field(default_factory=list)
    image_pages: list[int] = field(default_factory=list)
    hidden_chars: int = 0
    notes: list[str] = field(default_factory=list)


# ------------------------------------------------------------------ extractors (run in child process)


def _pdf(data: bytes, max_pages: int, max_chars: int, ocr: bool, max_image_pages: int) -> Extracted:
    from pypdf import PdfReader

    reader = PdfReader(io.BytesIO(data), strict=False)
    if reader.is_encrypted:
        try:
            if not reader.decrypt(""):
                raise UnsupportedType("PDF is password protected")
        except Exception:
            raise UnsupportedType("PDF is password protected") from None
    total = len(reader.pages)
    out = Extracted(kind="pdf", pages_total=total)
    parts: list[str] = []
    textless: list[int] = []
    chars = 0
    for i in range(min(total, max_pages)):
        try:
            t = reader.pages[i].extract_text() or ""
        except Exception:
            t = ""
        out.pages_read = i + 1
        if len(t.strip()) < 10:
            textless.append(i)
            parts.append(f"--- page {i + 1} ---\n")
        else:
            parts.append(f"--- page {i + 1} ---\n{t.strip()}\n")
        chars += len(t)
        if chars > max_chars * 2:
            out.notes.append(f"stopped reading after page {i + 1} (text limit)")
            break
    if total > max_pages:
        out.notes.append(f"only the first {max_pages} of {total} pages were read")

    if textless:
        rendered = _render_pdf_pages(data, textless[: max(max_image_pages, 10) if ocr else max_image_pages])
        ocr_fn = _ocr_available() if ocr else None
        for page_idx, png in rendered:
            if ocr_fn is not None:
                try:
                    text = ocr_fn(png)
                except Exception:
                    text = ""
                if text.strip():
                    parts[page_idx] = f"--- page {page_idx + 1} (OCR) ---\n{text.strip()}\n"
                    out.ocr_pages.append(page_idx + 1)
                    continue
            if len(out.images) < max_image_pages:
                out.images.append((png, "image/png"))
                out.image_pages.append(page_idx + 1)
        skipped = [p + 1 for p in textless if p + 1 not in out.ocr_pages and p + 1 not in out.image_pages]
        if skipped:
            out.notes.append(f"pages without a text layer not shown: {skipped[:20]}")
    out.text = "\n".join(parts).strip()
    return out


def _render_pdf_pages(data: bytes, pages: list[int], scale: float = 2.0) -> list[tuple[int, bytes]]:
    import pypdfium2 as pdfium

    out = []
    pdf = pdfium.PdfDocument(data)
    try:
        for idx in pages:
            page = pdf[idx]
            try:
                w, h = page.get_size()
                s = min(scale, 2400 / max(w, h, 1))  # cap the longest side at 2400 px
                img = page.render(scale=s).to_pil()
                buf = io.BytesIO()
                img.convert("RGB").save(buf, format="PNG", optimize=True)
                out.append((idx, buf.getvalue()))
            finally:
                page.close()
    finally:
        pdf.close()
    return out


def _docx(data: bytes, max_chars: int) -> Extracted:
    _check_zip(data)
    import docx

    d = docx.Document(io.BytesIO(data))
    out = Extracted(kind="docx")
    lines: list[str] = []
    chars = 0

    def para_text(p) -> str:
        visible = []
        for run in p.runs:
            if run.font is not None and run.font.hidden:
                out.hidden_chars += len(run.text)
                continue
            visible.append(run.text)
        # Fall back to p.text when runs are empty (e.g. text inside hyperlinks).
        return "".join(visible) if p.runs else p.text

    for block in _iter_docx_blocks(d):
        if isinstance(block, str):
            lines.append(block)
        else:
            lines.append(para_text(block))
        chars += len(lines[-1])
        if chars > max_chars * 2:
            out.notes.append("stopped reading (text limit)")
            break
    out.text = "\n".join(lines).strip()
    return out


def _iter_docx_blocks(d):
    from docx.table import Table
    from docx.text.paragraph import Paragraph

    body = d.element.body
    for child in body.iterchildren():
        tag = child.tag.rsplit("}", 1)[-1]
        if tag == "p":
            yield Paragraph(child, d)
        elif tag == "tbl":
            table = Table(child, d)
            for row in table.rows:
                cells = []
                for cell in row.cells:
                    cells.append(" ".join(p.text for p in cell.paragraphs).strip())
                yield " | ".join(cells)


def _xlsx(data: bytes, max_chars: int) -> Extracted:
    _check_zip(data)
    import openpyxl

    wb = openpyxl.load_workbook(io.BytesIO(data), read_only=True, data_only=True, keep_links=False)
    out = Extracted(kind="xlsx")
    buf = io.StringIO()
    writer = csv.writer(buf)
    try:
        for ws in wb.worksheets:
            if ws.sheet_state != "visible":
                out.notes.append(f"hidden sheet skipped: {ws.title}")
                continue
            buf.write(f"--- sheet: {ws.title} ---\n")
            for row in ws.iter_rows(values_only=True):
                if all(v is None for v in row):
                    continue
                writer.writerow(["" if v is None else v for v in row])
                if buf.tell() > max_chars * 2:
                    out.notes.append("stopped reading (text limit)")
                    raise StopIteration
    except StopIteration:
        pass
    finally:
        wb.close()
    out.text = buf.getvalue().strip()
    return out


def _image(data: bytes, max_bytes: int) -> Extracted:
    from PIL import Image

    Image.MAX_IMAGE_PIXELS = 50_000_000
    with Image.open(io.BytesIO(data)) as im:
        im.load()
        if getattr(im, "n_frames", 1) > 1:
            im.seek(0)
        img = im.convert("RGB") if im.mode not in ("RGB", "L") else im.copy()
    # Re-encoding strips metadata such as EXIF GPS location.
    longest = max(img.size)
    if longest > 2000:
        ratio = 2000 / longest
        img = img.resize((max(1, int(img.width * ratio)), max(1, int(img.height * ratio))))
    quality = 85
    while True:
        buf = io.BytesIO()
        img.save(buf, format="JPEG", quality=quality, optimize=True)
        if buf.tell() <= max_bytes or quality <= 40:
            break
        quality -= 15
    out = Extracted(kind="image")
    out.images.append((buf.getvalue(), "image/jpeg"))
    out.notes.append("image re-encoded as JPEG; metadata (EXIF, GPS) removed")
    return out


def _eml(data: bytes, max_chars: int) -> Extracted:
    """An attached email: headers, body text and the names of its own attachments (not their content)."""
    from .mime import parse_message

    p = parse_message(data[: 25 * 1024 * 1024])
    lines = [f"From: {p.from_}", f"To: {p.to}"]
    if p.cc:
        lines.append(f"Cc: {p.cc}")
    lines += [f"Date: {p.date}", f"Subject: {p.subject}", ""]
    lines.append(p.body[: max_chars * 2])
    out = Extracted(kind="eml", hidden_chars=p.hidden_html_chars)
    if p.attachments:
        lines.append("")
        lines.append("Attachments inside this email (not opened): " + ", ".join(f"{a.filename} ({a.content_type}, {a.size} bytes)" for a in p.attachments))
        out.notes.append("attachments inside an attached email are listed but not opened; save the .eml and open it in a mail app if needed")
    out.text = "\n".join(lines).strip()
    return out


def _csv(data: bytes) -> Extracted:
    return Extracted(kind="csv", text=_decode_text(data))


def _text(data: bytes) -> Extracted:
    return Extracted(kind="text", text=_decode_text(data))


def _html(data: bytes) -> Extracted:
    from .mime import html_to_text

    text, hidden = html_to_text(_decode_text(data))
    return Extracted(kind="html", text=text, hidden_chars=hidden)


# ------------------------------------------------------------------ OCR


def _ocr_available():
    try:
        from .ocr import ocr_png, vision_available
    except Exception:
        return None
    return ocr_png if vision_available() else None


def ocr_is_available() -> bool:
    return _ocr_available() is not None


# ------------------------------------------------------------------ dispatch


def extract_sync(kind: str, data: bytes, opts: dict[str, Any]) -> Extracted:
    if kind == "pdf":
        return _pdf(data, opts["max_pages"], opts["max_chars"], opts["ocr"], opts["max_image_pages"])
    if kind == "docx":
        return _docx(data, opts["max_chars"])
    if kind == "xlsx":
        return _xlsx(data, opts["max_chars"])
    if kind in ("png", "jpeg", "gif", "webp"):
        return _image(data, opts["max_image_bytes"])
    if kind == "csv":
        return _csv(data)
    if kind == "eml":
        return _eml(data, opts["max_chars"])
    if kind == "html":
        return _html(data)
    if kind == "text":
        return _text(data)
    raise UnsupportedType(kind)


def _child(conn, kind, data, opts):
    try:
        conn.send(("ok", extract_sync(kind, data, opts)))
    except UnsupportedType as e:
        conn.send(("unsupported", str(e)))
    except Exception as e:  # parser errors: report the type only
        conn.send(("error", f"{type(e).__name__}"))
    finally:
        conn.close()


class ExtractionError(RuntimeError):
    pass


def extract(kind: str, data: bytes, opts: dict[str, Any], timeout_s: float, _target=_child) -> Extracted:
    """Run the extractor in a separate process so a hostile file cannot hang or crash the server."""
    ctx = mp.get_context("spawn")
    parent, child = ctx.Pipe(duplex=False)
    proc = ctx.Process(target=_target, args=(child, kind, data, opts), daemon=True)
    proc.start()
    child.close()
    try:
        if not parent.poll(timeout_s):
            raise ExtractionError(f"parsing took longer than {timeout_s:.0f} s and was stopped")
        try:
            status, payload = parent.recv()
        except EOFError:
            raise ExtractionError("the parser process crashed") from None
    finally:
        if proc.is_alive():
            proc.kill()
        proc.join(5)
        parent.close()
    if status == "ok":
        return payload
    if status == "unsupported":
        raise UnsupportedType(payload)
    raise ExtractionError(f"could not parse the file ({payload})")

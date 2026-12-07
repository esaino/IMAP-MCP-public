"""Drafts (Phase 4). The only module allowed to write to the mailbox, and only with IMAP APPEND.

Nothing here sends email. Drafts land in the Drafts folder for the user to review and send.

Outgoing attachments are local files, read only from the folders listed in drafts.attachment_dirs
(none by default). Their type comes from the file's magic bytes and must agree with its extension,
and their names are reduced to a safe character set before they reach a MIME header.
"""

from __future__ import annotations

import email.utils
import hashlib
import imaplib
import io
import os
import re
import stat
import time
import unicodedata
import zipfile
from dataclasses import dataclass
from email.message import EmailMessage
from pathlib import Path

from .backend import Backend, IMAPConnection, MailError, quote_mailbox
from .config import Config
from .mime import ParsedMessage

MAX_RECIPIENTS = 20
MAX_BODY = 100_000


class DraftError(ValueError):
    pass


def _single_line(value: str, field: str, max_len: int = 500) -> str:
    if value is None:
        return ""
    if any(c in value for c in "\r\n\x00"):
        raise DraftError(f"{field} must be a single line")
    value = value.strip()
    if len(value) > max_len:
        raise DraftError(f"{field} is too long")
    return value


def _addresses(value: str | None, field: str) -> list[str]:
    value = _single_line(value or "", field, 4000)
    if not value:
        return []
    pairs = email.utils.getaddresses([value])
    out = []
    for name, addr in pairs:
        if not re.fullmatch(r"[^@\s<>\"',;]+@[^@\s<>\"',;]+\.[^@\s<>\"',;]+", addr or ""):
            raise DraftError(f"invalid address in {field}: {addr or name!r}")
        out.append(email.utils.formataddr((name, addr)) if name else addr)
    if len(out) > MAX_RECIPIENTS:
        raise DraftError(f"too many recipients in {field} (max {MAX_RECIPIENTS})")
    return out


# ------------------------------------------------------------------ attachments


@dataclass(frozen=True)
class Attachment:
    filename: str  # sanitised, as it appears in the draft
    content_type: str
    data: bytes
    path: str  # resolved local path, for the audit log and the "send it myself" answer

    @property
    def size(self) -> int:
        return len(self.data)

    @property
    def sha256(self) -> str:
        return hashlib.sha256(self.data).hexdigest()

    def summary(self) -> dict:
        return {"filename": self.filename, "content_type": self.content_type, "size_bytes": self.size, "path": self.path}


_EXECUTABLE_MAGIC = (
    b"MZ", b"\x7fELF", b"#!",
    b"\xfe\xed\xfa\xce", b"\xfe\xed\xfa\xcf", b"\xce\xfa\xed\xfe", b"\xcf\xfa\xed\xfe", b"\xca\xfe\xba\xbe",
)

# kind -> (MIME type, extensions the file may have)
_TYPES = {
    "pdf": ("application/pdf", (".pdf",)),
    "png": ("image/png", (".png",)),
    "jpeg": ("image/jpeg", (".jpg", ".jpeg")),
    "gif": ("image/gif", (".gif",)),
    "webp": ("image/webp", (".webp",)),
    "heic": ("image/heic", (".heic", ".heif")),
    "docx": ("application/vnd.openxmlformats-officedocument.wordprocessingml.document", (".docx",)),
    "xlsx": ("application/vnd.openxmlformats-officedocument.spreadsheetml.sheet", (".xlsx",)),
    "pptx": ("application/vnd.openxmlformats-officedocument.presentationml.presentation", (".pptx",)),
    "txt": ("text/plain", (".txt",)),
    "csv": ("text/csv", (".csv",)),
    "md": ("text/markdown", (".md",)),
}


def _detect_kind(data: bytes, ext: str) -> str:
    """The file's kind from its bytes. Only the text kinds use the extension, and only for real UTF-8 text."""
    head = data[:16]
    if head.startswith(_EXECUTABLE_MAGIC):
        raise DraftError("executables and scripts cannot be attached")
    if head.startswith(b"%PDF-"):
        return "pdf"
    if head.startswith(b"\x89PNG\r\n\x1a\n"):
        return "png"
    if head.startswith(b"\xff\xd8\xff"):
        return "jpeg"
    if head.startswith((b"GIF87a", b"GIF89a")):
        return "gif"
    if head.startswith(b"RIFF") and data[8:12] == b"WEBP":
        return "webp"
    if data[4:12] in (b"ftypheic", b"ftypheix", b"ftypmif1", b"ftypheif"):
        return "heic"
    if head.startswith(b"PK\x03\x04"):
        try:
            with zipfile.ZipFile(io.BytesIO(data)) as zf:
                names = set(zf.namelist())
        except zipfile.BadZipFile:
            raise DraftError("corrupt zip container") from None
        if any(n.lower().endswith("vbaproject.bin") for n in names):
            raise DraftError("macro-enabled Office files cannot be attached")
        for kind, marker in (("docx", "word/document.xml"), ("xlsx", "xl/workbook.xml"), ("pptx", "ppt/presentation.xml")):
            if marker in names:
                return kind
        raise DraftError("zip archives cannot be attached")
    if b"\x00" not in data[:8192] and ext in (".txt", ".csv", ".md"):
        try:
            data.decode("utf-8")
        except UnicodeDecodeError:
            raise DraftError("text attachments must be UTF-8") from None
        return ext[1:]
    raise DraftError("unsupported file type (allowed: PDF, images, Word/Excel/PowerPoint .docx/.xlsx/.pptx, .txt, .csv, .md)")


def safe_filename(name: str, max_len: int = 120) -> str:
    """Reduce a file name to letters, digits, space and ._-()[] so it cannot break a MIME header.

    Control characters, quotes, semicolons, slashes and Unicode format characters (such as the
    right-to-left override used to disguise "exe.pdf") all become "_".
    """
    name = unicodedata.normalize("NFC", os.path.basename(name.replace("\\", "/")))
    name = "".join(c if c.isalnum() or c in " ._-()[]" else "_" for c in name)
    name = re.sub(r"_{2,}", "_", re.sub(r" {2,}", " ", name)).strip(" ._") or "attachment"
    stem, dot, ext = name.rpartition(".")
    if not dot:
        stem, ext = name, ""
    ext = ext[:10]
    stem = stem[: max_len - len(ext) - 1].rstrip(" ._") or "attachment"
    return f"{stem}.{ext}" if ext else stem


def _roots(cfg: Config) -> list[Path]:
    return [Path(d).expanduser().resolve() for d in cfg.drafts.attachment_dirs]


def _read_one(path: str, roots: list[Path], max_bytes: int) -> Attachment:
    path = _single_line(path, "attachment path", 2000)
    if not path:
        raise DraftError("empty attachment path")
    p = Path(path).expanduser()
    if not p.is_absolute():
        p = roots[0] / p
    try:
        real = p.resolve(strict=True)  # follows symlinks, so a link out of the folder is caught below
    except (OSError, RuntimeError):
        raise DraftError(f"attachment not found: {path}") from None
    root = next((r for r in roots if real != r and real.is_relative_to(r)), None)
    if root is None:
        raise DraftError(f"attachment is outside the allowed folders (drafts.attachment_dirs): {path}")
    if any(part.startswith(".") for part in real.relative_to(root).parts):
        raise DraftError(f"hidden files cannot be attached: {path}")
    try:
        fd = os.open(real, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except OSError as e:
        raise DraftError(f"cannot open attachment {path}: {e.strerror}") from None
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise DraftError(f"not a regular file: {path}")
        if st.st_size > max_bytes:
            raise DraftError(f"attachment too large: {path} ({st.st_size} bytes, max {max_bytes})")
        with os.fdopen(fd, "rb", closefd=False) as fh:
            data = fh.read(max_bytes + 1)
    finally:
        os.close(fd)
    if len(data) > max_bytes:
        raise DraftError(f"attachment too large: {path} (max {max_bytes} bytes)")
    if not data:
        raise DraftError(f"attachment is empty: {path}")
    filename = safe_filename(real.name)
    ext = os.path.splitext(filename)[1].lower()
    kind = _detect_kind(data, ext)
    mime, exts = _TYPES[kind]
    if ext not in exts:
        raise DraftError(f"{path}: the content is {kind.upper()} but the name ends in {ext or 'no extension'}")
    return Attachment(filename, mime, data, str(real))


def load_attachments(cfg: Config, paths: list[str] | None) -> list[Attachment]:
    """Read local files to attach. Deny by default: drafts.attachment_dirs must list the allowed folders."""
    if not paths:
        return []
    d = cfg.drafts
    if not d.attachment_dirs:
        raise DraftError("attachments are disabled: the owner has not set drafts.attachment_dirs in the imap-mcp config")
    if len(paths) > d.max_attachments:
        raise DraftError(f"too many attachments (max {d.max_attachments})")
    roots = _roots(cfg)
    out = [_read_one(p, roots, d.max_attachment_bytes) for p in paths]
    if len({a.path for a in out}) != len(out):
        raise DraftError("the same file is listed twice")
    total = sum(a.size for a in out)
    if total > d.max_total_attachment_bytes:
        raise DraftError(f"attachments too large in total ({total} bytes, max {d.max_total_attachment_bytes})")
    return out


def _attach(msg: EmailMessage, attachments: list[Attachment]) -> None:
    for a in attachments:
        maintype, subtype = a.content_type.split("/", 1)
        msg.add_attachment(a.data, maintype=maintype, subtype=subtype, filename=a.filename)


# ------------------------------------------------------------------ messages


def _from_address(cfg: Config) -> str:
    return cfg.drafts.from_address or cfg.account.username


def _new_message(cfg: Config, to: list[str], cc: list[str], subject: str, body: str) -> EmailMessage:
    if not to:
        raise DraftError("at least one recipient is required")
    if len(body) > MAX_BODY:
        raise DraftError("body is too long")
    sender = _from_address(cfg)
    msg = EmailMessage()
    msg["From"] = sender
    msg["To"] = ", ".join(to)
    if cc:
        msg["Cc"] = ", ".join(cc)
    msg["Subject"] = subject
    msg["Date"] = email.utils.formatdate(localtime=True)
    domain = sender.rsplit("@", 1)[-1] if "@" in sender else None
    msg["Message-ID"] = email.utils.make_msgid(domain=domain)
    msg["X-Drafted-By"] = "imap-mcp (AI-assisted draft, not sent)"
    msg.set_content(body.replace("\r\n", "\n"))
    return msg


def build_draft(
    cfg: Config, to: str, subject: str, body: str, cc: str | None = None, attachments: list[Attachment] | None = None
) -> EmailMessage:
    try:
        msg = _new_message(cfg, _addresses(to, "to"), _addresses(cc, "cc"), _single_line(subject, "subject"), body or "")
        _attach(msg, attachments or [])
        return msg
    except DraftError:
        raise
    except Exception as e:  # header errors from the email package
        raise DraftError(f"could not build the draft: {e}") from None


def _quote(original: ParsedMessage) -> str:
    who = original.from_ or "the sender"
    when = original.date or "an earlier date"
    quoted = "\n".join("> " + line for line in (original.body or "").splitlines()[:400])
    return f"\n\nOn {when}, {who} wrote:\n{quoted}\n"


def build_reply(
    cfg: Config, original: ParsedMessage, body: str, reply_all: bool = False, attachments: list[Attachment] | None = None
) -> EmailMessage:
    me = _from_address(cfg).lower()
    # Rebuild the address from parsed parts so decoded display names with commas are quoted properly.
    name, addr = original.from_name, original.from_address
    to = [email.utils.formataddr((name, addr)) if name else addr] if addr else []
    cc: list[str] = []
    if reply_all:
        for addr_line in (original.to, original.cc):
            for name, addr in email.utils.getaddresses([addr_line or ""]):
                if addr and addr.lower() != me and addr.lower() != original.from_address:
                    cc.append(email.utils.formataddr((name, addr)) if name else addr)
    subject = original.subject or ""
    if not re.match(r"(?i)^\s*re\s*:", subject):
        subject = f"Re: {subject}".strip()
    to_list = _addresses(", ".join(to), "to")
    cc_list = _addresses(", ".join(dict.fromkeys(cc)), "cc") if cc else []
    msg = _new_message(cfg, to_list, cc_list, _single_line(subject[:500], "subject"), (body or "") + _quote(original))
    if original.message_id:
        msg["In-Reply-To"] = original.message_id
        refs = original.references + [original.message_id]
        msg["References"] = " ".join(dict.fromkeys(refs[-20:]))
    _attach(msg, attachments or [])
    return msg


def append_draft(backend: Backend, folder: str, msg: EmailMessage) -> dict:
    data = msg.as_bytes().replace(b"\r\n", b"\n").replace(b"\n", b"\r\n")

    def op(conn: IMAPConnection) -> dict:
        typ, resp = conn.append(quote_mailbox(folder), "(\\Draft \\Seen)", imaplib.Time2Internaldate(time.time()), data)  # type: ignore[attr-defined]
        if typ != "OK":
            raise MailError(f"could not save the draft to {folder!r} (does the folder exist?)")
        text = resp[0].decode("latin-1", "replace") if resp and isinstance(resp[0], bytes) else ""
        m = re.search(r"APPENDUID \d+ (\d+)", text)
        return {"saved_to_folder": folder, "uid": int(m.group(1)) if m else None, "message_id": msg["Message-ID"]}

    return backend.run(op)

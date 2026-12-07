"""MIME parsing that never raises on malformed mail."""

from __future__ import annotations

import email
import email.header
import email.policy
import email.utils
import re
from dataclasses import dataclass, field
from email.message import Message
from html.parser import HTMLParser

from .sanitize import clean_header, clean_text


@dataclass
class AttachmentInfo:
    id: str  # "p<N>": index of the leaf part in depth-first order
    filename: str
    content_type: str
    size: int  # decoded bytes
    inline: bool

    def as_dict(self) -> dict:
        return {
            "id": self.id,
            "filename": self.filename,
            "content_type": self.content_type,
            "size_bytes": self.size,
            "inline": self.inline,
        }


@dataclass
class AuthResults:
    spf: str | None = None
    dkim: str | None = None
    dmarc: str | None = None
    raw_present: bool = False

    def as_dict(self) -> dict:
        verdict = "unknown"
        if self.raw_present:
            vals = [self.spf, self.dkim, self.dmarc]
            if self.dmarc == "pass" or (self.spf == "pass" and self.dkim == "pass"):
                verdict = "pass"
            elif any(v in ("fail", "softfail", "permerror") for v in vals):
                verdict = "fail"
            else:
                verdict = "partial"
        return {"spf": self.spf, "dkim": self.dkim, "dmarc": self.dmarc, "verdict": verdict}


@dataclass
class ParsedMessage:
    from_: str
    from_address: str
    from_name: str
    to: str
    cc: str
    subject: str
    date: str
    message_id: str
    in_reply_to: str
    references: list[str]
    body: str
    body_source: str  # "text", "html" or "none"
    attachments: list[AttachmentInfo] = field(default_factory=list)
    auth: AuthResults = field(default_factory=AuthResults)
    hidden_html_chars: int = 0


# ---------------------------------------------------------------- headers


def decode_header_value(raw: object) -> str:
    if raw is None:
        return ""
    s = str(raw)
    try:
        parts = email.header.decode_header(s)
    except Exception:
        return clean_header(s)
    out = []
    for value, charset in parts:
        if isinstance(value, bytes):
            out.append(_decode_bytes(value, charset))
        else:
            out.append(value)
    return clean_header("".join(out))


def _decode_bytes(data: bytes, charset: str | None) -> str:
    for cs in (charset, "utf-8", "latin-1"):
        if not cs:
            continue
        try:
            return data.decode(cs)
        except (LookupError, UnicodeDecodeError):
            continue
    return data.decode("utf-8", errors="replace")


def _header(msg: Message, name: str) -> str:
    try:
        values = msg.get_all(name) or []
    except Exception:
        return ""
    return decode_header_value(values[0]) if values else ""


def _address(value: str) -> str:
    try:
        _, addr = email.utils.parseaddr(value)
    except Exception:
        return ""
    return addr.lower()


_AUTH_RE = re.compile(r"\b(spf|dkim|dmarc)\s*=\s*([a-z]+)", re.IGNORECASE)


# authserv-ids of the receiving server. iCloud writes one header per check (spf.icloud.com,
# dkim-verifier.icloud.com, dmarc.icloud.com, ...), all above anything the sender could add.
TRUSTED_AUTHSERV: tuple[str, ...] = ("icloud.com", "me.com")


def set_trusted_authserv(servers: tuple[str, ...]) -> None:
    """Set the receiving server's authserv-ids for this process (one account per server process)."""
    global TRUSTED_AUTHSERV
    TRUSTED_AUTHSERV = tuple(servers)


def _authserv_trusted(value: str, trusted: tuple[str, ...]) -> bool:
    authserv = value.split(";", 1)[0].strip().split()[0].lower() if value.strip() else ""
    return any(authserv == t or authserv.endswith("." + t) for t in trusted)


def parse_auth_results(msg: Message, trusted: tuple[str, ...] | None = None) -> AuthResults:
    """Read SPF/DKIM/DMARC verdicts from the receiving server's Authentication-Results headers.

    Only the contiguous block at the top whose authserv-id belongs to the receiving server is
    trusted; anything below it (or after a foreign header) could have been added by the sender.
    If the topmost header is not from a trusted server, it alone is used (generic IMAP servers).
    """
    trusted = TRUSTED_AUTHSERV if trusted is None else trusted
    try:
        values = [" ".join(str(v).split()) for v in (msg.get_all("Authentication-Results") or [])]
    except Exception:
        values = []
    res = AuthResults()
    if not values:
        return res
    res.raw_present = True
    block: list[str] = []
    for v in values:
        if _authserv_trusted(v, trusted):
            block.append(v)
        else:
            break
    if not block:
        block = values[:1]
    dkim: list[str] = []
    for text in block:
        for method, result in _AUTH_RE.findall(text):
            method, result = method.lower(), result.lower()
            if method == "dkim":
                dkim.append(result)
            elif getattr(res, method) is None:
                setattr(res, method, result)
    if dkim:
        # Several signatures are common; one valid signature is enough.
        res.dkim = "pass" if "pass" in dkim else dkim[0]
    return res
    res.raw_present = True
    text = str(values[0])
    for method, result in _AUTH_RE.findall(text):
        method, result = method.lower(), result.lower()
        if getattr(res, method) is None:
            setattr(res, method, result)
    return res


# ---------------------------------------------------------------- html


class _HTMLToText(HTMLParser):
    _BLOCK = {"p", "div", "br", "tr", "li", "h1", "h2", "h3", "h4", "h5", "h6", "table", "blockquote", "section", "article", "hr"}
    _SKIP = {"script", "style", "head", "title", "noscript", "template", "svg"}
    _VOID = {"br", "img", "hr", "meta", "link", "input", "area", "base", "col", "embed", "source", "track", "wbr"}
    _HIDDEN_STYLE = re.compile(
        r"display\s*:\s*none|visibility\s*:\s*hidden|font-size\s*:\s*0(?![.\d]*[1-9])|opacity\s*:\s*0(?![.\d]*[1-9])",
        re.IGNORECASE,
    )

    MAX_DEPTH = 256
    MAX_CLOSE_SCAN = 64

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.parts: list[str] = []
        self.hidden_chars = 0
        self.overflow = False
        self._stack: list[tuple[str, bool]] = []  # (tag, suppresses)
        self._hidden_depth = 0  # number of suppressing entries on the stack (O(1) check)
        self._href: list[str | None] = []

    def _suppressed(self) -> bool:
        return self._hidden_depth > 0 or self.overflow

    def handle_starttag(self, tag, attrs):
        a = {k.lower(): (v or "") for k, v in attrs}
        hidden = tag in self._SKIP or "hidden" in a or bool(self._HIDDEN_STYLE.search(a.get("style", "")))
        if tag in self._BLOCK and not self._suppressed():
            self.parts.append("\n")
        if tag == "li" and not self._suppressed():
            self.parts.append("- ")
        if tag == "img" and not self._suppressed():
            alt = a.get("alt", "").strip()
            if alt:
                self.parts.append(f"[image: {alt}]")
        if tag in self._VOID:
            return
        if len(self._stack) >= self.MAX_DEPTH:
            # Pathological nesting: stop emitting text rather than risk quadratic work or leaking hidden text.
            self.overflow = True
            return
        self._stack.append((tag, hidden))
        if hidden:
            self._hidden_depth += 1
        if tag == "a":
            self._href.append(a.get("href"))

    def handle_startendtag(self, tag, attrs):
        self.handle_starttag(tag, attrs)

    def handle_endtag(self, tag):
        if tag in self._VOID:
            return
        # Pop to the matching tag (searching only near the top); tolerate sloppy HTML.
        lo = max(-1, len(self._stack) - 1 - self.MAX_CLOSE_SCAN)
        for i in range(len(self._stack) - 1, lo, -1):
            if self._stack[i][0] == tag:
                suppressed_before = self._suppressed()
                self._hidden_depth -= sum(1 for _, h in self._stack[i:] if h)
                del self._stack[i:]
                if tag == "a" and self._href:
                    href = self._href.pop()
                    if href and href.startswith(("http://", "https://", "mailto:")) and not suppressed_before:
                        self.parts.append(f" <{href}>")
                break
        if tag in self._BLOCK and not self._suppressed():
            self.parts.append("\n")

    def handle_data(self, data):
        if self._suppressed():
            if self._stack and self._stack[-1][0] not in self._SKIP:
                self.hidden_chars += len(data.strip())
            return
        self.parts.append(data)


MAX_HTML_CHARS = 2_000_000


def html_to_text(html: str) -> tuple[str, int]:
    """Convert HTML to plain text. Returns (text, count of hidden characters dropped)."""
    p = _HTMLToText()
    try:
        p.feed(html[:MAX_HTML_CHARS])
        p.close()
    except Exception:
        pass
    text = "".join(p.parts)
    text = re.sub(r"[ \t ]+", " ", text)
    text = re.sub(r" *\n *", "\n", text)
    text = re.sub(r"\n{3,}", "\n\n", text)
    return text.strip(), p.hidden_chars


# ---------------------------------------------------------------- parts


def _part_bytes(part: Message) -> bytes:
    if part.get_content_maintype() == "message":
        inner = part.get_payload()
        if isinstance(inner, list) and inner and isinstance(inner[0], Message):
            try:
                return inner[0].as_bytes()
            except Exception:
                return str(inner[0]).encode("utf-8", errors="replace")
    try:
        payload = part.get_payload(decode=True)
    except Exception:
        payload = None
    if isinstance(payload, bytes):
        return payload
    raw = part.get_payload()
    if isinstance(raw, str):
        return raw.encode("utf-8", errors="replace")
    return b""


def _part_text(part: Message) -> str:
    data = _part_bytes(part)
    try:
        charset = part.get_content_charset()
    except Exception:
        charset = None
    return _decode_bytes(data, charset)


def _filename(part: Message) -> str:
    try:
        name = part.get_filename()
    except Exception:
        name = None
    if not name:
        try:
            name = part.get_param("name")
            if isinstance(name, tuple):  # RFC 2231
                name = email.utils.collapse_rfc2231_value(name)
        except Exception:
            name = None
    return decode_header_value(name) if name else ""


def leaf_parts(msg: Message) -> list[Message]:
    """Depth-first leaves. Attached messages (message/*) are opaque leaves: their content is an
    attachment, never part of the outer body."""
    leaves: list[Message] = []

    def rec(part: Message, depth: int) -> None:
        if depth > 50:
            return
        if part.get_content_maintype() == "multipart" and part.is_multipart():
            for sub in part.get_payload():
                if isinstance(sub, Message):
                    rec(sub, depth + 1)
        else:
            leaves.append(part)

    try:
        rec(msg, 0)
    except Exception:
        pass
    return leaves


def _is_attachment(part: Message) -> tuple[bool, bool]:
    """Return (is_attachment, inline)."""
    try:
        disp = (part.get_content_disposition() or "").lower()
    except Exception:
        disp = ""
    ctype = part.get_content_type().lower()
    name = _filename(part)
    if disp == "attachment":
        return True, False
    if ctype.startswith(("text/plain", "text/html")) and not name:
        return False, False
    if name or not ctype.startswith("multipart/"):
        return True, disp == "inline" or bool(part.get("Content-ID"))
    return False, False


def parse_message(raw: bytes) -> ParsedMessage:
    try:
        msg = email.message_from_bytes(raw, policy=email.policy.compat32)
    except Exception:
        msg = email.message_from_string(raw.decode("utf-8", errors="replace"))

    from_ = _header(msg, "From")
    # Parse the address from the raw header: decoding first could expose an unquoted comma in the name.
    try:
        raw_name, raw_addr = email.utils.parseaddr(str(msg.get("From") or ""))
    except Exception:
        raw_name, raw_addr = "", ""
    if not raw_addr:
        # Malformed but common: an unquoted comma in the display name ("Doe, John <j@x.example>").
        m = re.search(r"^(.*?)\s*<([^<>@\s]+@[^<>\s]+)>\s*$", from_)
        if m:
            raw_name, raw_addr = m.group(1).strip().strip('"'), m.group(2)
    refs_raw = _header(msg, "References")
    parsed = ParsedMessage(
        from_=from_,
        from_address=(raw_addr or _address(from_)).lower(),
        from_name=decode_header_value(raw_name),
        to=_header(msg, "To"),
        cc=_header(msg, "Cc"),
        subject=_header(msg, "Subject"),
        date=_header(msg, "Date"),
        message_id=_header(msg, "Message-ID"),
        in_reply_to=_header(msg, "In-Reply-To"),
        references=re.findall(r"<[^<>\s]+>", refs_raw),
        body="",
        body_source="none",
        auth=parse_auth_results(msg),
    )

    plain: list[str] = []
    html: list[str] = []
    hidden = 0
    for idx, part in enumerate(leaf_parts(msg), start=1):
        is_att, inline = _is_attachment(part)
        ctype = part.get_content_type().lower()
        if is_att:
            parsed.attachments.append(
                AttachmentInfo(
                    id=f"p{idx}",
                    filename=_filename(part) or f"part{idx}",
                    content_type=ctype,
                    size=len(_part_bytes(part)),
                    inline=inline,
                )
            )
        elif ctype == "text/plain":
            plain.append(_part_text(part))
        elif ctype == "text/html":
            html.append(_part_text(part))

    if any(p.strip() for p in plain):
        parsed.body = clean_text("\n\n".join(plain)).strip()
        parsed.body_source = "text"
    elif html:
        text, hidden = html_to_text("\n".join(html))
        parsed.body = clean_text(text)
        parsed.body_source = "html"
    parsed.hidden_html_chars = hidden
    return parsed


def get_part(raw: bytes, part_id: str) -> Message | None:
    if not re.fullmatch(r"p\d{1,4}", part_id):
        return None
    try:
        msg = email.message_from_bytes(raw, policy=email.policy.compat32)
    except Exception:
        return None
    leaves = leaf_parts(msg)
    idx = int(part_id[1:])
    if 1 <= idx <= len(leaves):
        return leaves[idx - 1]
    return None


def part_payload(part: Message) -> bytes:
    return _part_bytes(part)

"""Parsing of imaplib FETCH and LIST responses, plus BODYSTRUCTURE interpretation."""

from __future__ import annotations

import base64
import email.utils
import re
import urllib.parse
from dataclasses import dataclass
from typing import Any

from .mime import AttachmentInfo, decode_header_value


class Literal(bytes):
    """A string that arrived as an IMAP literal ({n}\\r\\n...)."""


class ParseError(ValueError):
    pass


_LITERAL_TAIL = re.compile(rb"\{(\d+)\+?\}$")


def _tokenize(text: bytes, out: list[Any]) -> None:
    i, n = 0, len(text)
    while i < n:
        c = text[i : i + 1]
        if c in (b" ", b"\r", b"\n", b"\t"):
            i += 1
        elif c in (b"(", b")"):
            out.append(c.decode())
            i += 1
        elif c == b'"':
            i += 1
            buf = bytearray()
            while i < n and text[i : i + 1] != b'"':
                if text[i : i + 1] == b"\\" and i + 1 < n:
                    i += 1
                buf += text[i : i + 1]
                i += 1
            i += 1
            out.append(bytes(buf))
        else:
            start = i
            depth = 0
            while i < n:
                ch = text[i : i + 1]
                if ch == b"[":
                    depth += 1
                elif ch == b"]":
                    depth -= 1
                elif depth == 0 and ch in (b" ", b"(", b")", b"\r", b"\n"):
                    break
                i += 1
            atom = text[start:i].decode("latin-1")
            out.append(None if atom.upper() == "NIL" else _Atom(atom))


class _Atom(str):
    pass


def tokenize_response(data: list[Any]) -> list[Any]:
    tokens: list[Any] = []
    for item in data:
        if item is None:
            continue
        if isinstance(item, tuple):
            head, lit = item[0], item[1]
            m = _LITERAL_TAIL.search(head)
            if m:
                head = head[: m.start()]
            _tokenize(head, tokens)
            tokens.append(Literal(lit))
        else:
            _tokenize(item, tokens)
    return tokens


def _parse_list(tokens: list[Any], pos: int) -> tuple[list[Any], int]:
    if tokens[pos] != "(":
        raise ParseError("expected (")
    pos += 1
    out: list[Any] = []
    while pos < len(tokens):
        t = tokens[pos]
        if t == "(":
            sub, pos = _parse_list(tokens, pos)
            out.append(sub)
        elif t == ")":
            return out, pos + 1
        else:
            out.append(t)
            pos += 1
    raise ParseError("unterminated list")


def parse_fetch(data: list[Any]) -> list[dict[str, Any]]:
    """Parse the data list returned by imaplib's uid('FETCH', ...)."""
    tokens = tokenize_response(data)
    results: list[dict[str, Any]] = []
    pos = 0
    while pos < len(tokens):
        t = tokens[pos]
        if isinstance(t, _Atom) and t.isdigit() and pos + 1 < len(tokens) and tokens[pos + 1] == "(":
            items, pos = _parse_list(tokens, pos + 1)
            msg: dict[str, Any] = {}
            for i in range(0, len(items) - 1, 2):
                key = str(items[i]).upper()
                if key.startswith("BODY["):
                    key = "BODY[" + key[5:]
                msg[key] = items[i + 1]
            results.append(msg)
        else:
            pos += 1
    return results


def as_text(v: Any) -> str:
    if v is None:
        return ""
    if isinstance(v, bytes):
        return v.decode("utf-8", errors="replace")
    return str(v)


# ---------------------------------------------------------------- LIST

_LIST_RE = re.compile(rb'^\((?P<flags>[^)]*)\) (?P<delim>"[^"]*"|NIL) (?P<name>.+)$')


@dataclass
class MailboxInfo:
    name: str
    delimiter: str
    flags: list[str]


def decode_modified_utf7(s: str) -> str:
    """IMAP mailbox names use modified UTF-7 (RFC 3501 5.1.3)."""
    out, i = [], 0
    while i < len(s):
        if s[i] == "&":
            j = s.find("-", i)
            if j == -1:
                out.append(s[i:])
                break
            if j == i + 1:
                out.append("&")
            else:
                b64 = s[i + 1 : j].replace(",", "/")
                b64 += "=" * (-len(b64) % 4)
                try:
                    out.append(base64.b64decode(b64).decode("utf-16-be"))
                except Exception:
                    out.append(s[i : j + 1])
            i = j + 1
        else:
            out.append(s[i])
            i += 1
    return "".join(out)


def encode_modified_utf7(s: str) -> str:
    out, buf = [], []

    def flush():
        if buf:
            b = base64.b64encode("".join(buf).encode("utf-16-be")).decode().rstrip("=").replace("/", ",")
            out.append("&" + b + "-")
            buf.clear()

    for ch in s:
        if 0x20 <= ord(ch) <= 0x7E:
            flush()
            out.append("&-" if ch == "&" else ch)
        else:
            buf.append(ch)
    flush()
    return "".join(out)


def parse_list_response(data: list[Any]) -> list[MailboxInfo]:
    boxes: list[MailboxInfo] = []
    for item in data:
        if item is None:
            continue
        if isinstance(item, tuple):
            line = _LITERAL_TAIL.sub(b"", item[0]).rstrip() + b' "' + item[1] + b'"'
        else:
            line = item
        m = _LIST_RE.match(line)
        if not m:
            continue
        flags = m.group("flags").decode("latin-1").split()
        delim = m.group("delim").decode("latin-1").strip('"')
        name = m.group("name").decode("latin-1").strip()
        if name.startswith('"') and name.endswith('"'):
            name = name[1:-1].replace('\\"', '"').replace("\\\\", "\\")
        boxes.append(MailboxInfo(name=decode_modified_utf7(name), delimiter=delim, flags=flags))
    return boxes


# ---------------------------------------------------------------- BODYSTRUCTURE


def _params(v: Any) -> dict[str, str]:
    out: dict[str, str] = {}
    if isinstance(v, list):
        for i in range(0, len(v) - 1, 2):
            out[as_text(v[i]).lower()] = as_text(v[i + 1])
    return out


def _rfc2231(value: str, extended: bool) -> str:
    """Decode an RFC 2231 value: charset'language'percent-encoded."""
    if not extended:
        return value
    parts = value.split("'", 2)
    if len(parts) != 3:
        return urllib.parse.unquote(value)
    charset, _lang, encoded = parts
    data = urllib.parse.unquote_to_bytes(encoded)
    for cs in (charset or "utf-8", "utf-8", "latin-1"):
        try:
            return data.decode(cs)
        except (LookupError, UnicodeDecodeError):
            continue
    return data.decode("utf-8", errors="replace")


def _param_filename(params: dict[str, str], base: str) -> str:
    if base in params:
        return decode_header_value(params[base])
    if f"{base}*" in params:
        return decode_header_value(_rfc2231(params[f"{base}*"], True))
    # RFC 2231 continuations: name*0*, name*1 ...
    pieces = []
    for k, val in params.items():
        m = re.fullmatch(rf"{base}\*(\d+)(\*?)", k)
        if m:
            pieces.append((int(m.group(1)), bool(m.group(2)), val))
    if not pieces:
        return ""
    pieces.sort()
    if pieces[0][1]:
        charset_prefix, _, first = pieces[0][2].partition("'")
        lang, _, first = first.partition("'")
        encoded = first + "".join(v if ext else urllib.parse.quote(v) for _, ext, v in pieces[1:])
        return decode_header_value(_rfc2231(f"{charset_prefix}'{lang}'{encoded}", True))
    return decode_header_value("".join(v for _, _, v in pieces))


def _leaves(bs: list[Any], out: list[list[Any]]) -> None:
    if bs and isinstance(bs[0], list):  # multipart: parts then subtype
        for part in bs:
            if isinstance(part, list):
                _leaves(part, out)
            else:
                break
        return
    # Attached messages (message/*) are opaque leaves, matching mime.leaf_parts.
    out.append(bs)


def attachments_from_bodystructure(bs: list[Any]) -> tuple[list[AttachmentInfo], bool]:
    """Return (attachments, has_text_body). Ids match mime.parse_message's leaf numbering."""
    leaves: list[list[Any]] = []
    try:
        _leaves(bs, leaves)
    except Exception:
        return [], True
    atts: list[AttachmentInfo] = []
    has_text = False
    for idx, leaf in enumerate(leaves, start=1):
        try:
            ctype = (as_text(leaf[0]) + "/" + as_text(leaf[1])).lower()
            params = _params(leaf[2])
            cid = as_text(leaf[3])
            enc = as_text(leaf[5]).lower()
            size = int(as_text(leaf[6]) or 0)
        except Exception:
            continue
        # Extension data position: text/* has a lines field; message/rfc822 has envelope, body, lines.
        ext = 8 if ctype.startswith("text/") else 10 if ctype == "message/rfc822" else 7
        disp_type, disp_params = "", {}
        if len(leaf) > ext + 1 and isinstance(leaf[ext + 1], list) and leaf[ext + 1]:
            disp = leaf[ext + 1]
            disp_type = as_text(disp[0]).lower()
            disp_params = _params(disp[1]) if len(disp) > 1 else {}
        name = _param_filename(disp_params, "filename") or _param_filename(params, "name")
        if disp_type == "attachment":
            is_att, inline = True, False
        elif ctype in ("text/plain", "text/html") and not name:
            is_att, inline = False, False
            has_text = True
        elif name or not ctype.startswith("multipart/"):
            is_att, inline = True, disp_type == "inline" or bool(cid)
        else:
            is_att, inline = False, False
        if not is_att:
            continue
        decoded = size * 3 // 4 if enc == "base64" else size
        atts.append(AttachmentInfo(id=f"p{idx}", filename=name or f"part{idx}", content_type=ctype, size=decoded, inline=inline))
    return atts, has_text

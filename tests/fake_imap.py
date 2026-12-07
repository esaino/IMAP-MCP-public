"""An in-process fake of imaplib.IMAP4 good enough to exercise the real backend code.

It returns responses in the same shapes imaplib does (tuples for literals), generates
BODYSTRUCTURE from the stored messages, emulates \\Seen being set by non-PEEK fetches,
and records every command so tests can prove the server never writes.
"""

from __future__ import annotations

import email
import email.policy
import email.utils
import imaplib
import re
from dataclasses import dataclass, field
from datetime import datetime, timezone
from email.message import Message

from imap_mcp.imap_parse import encode_modified_utf7


@dataclass
class StoredMessage:
    uid: int
    raw: bytes
    flags: set[str] = field(default_factory=set)


class FakeMailbox:
    def __init__(self) -> None:
        self.folders: dict[str, list[StoredMessage]] = {}
        self.next_uid: dict[str, int] = {}
        self.password = "app-specific-test-password"
        self.commands: list[tuple] = []
        self.fail_login = False

    def add_folder(self, name: str) -> None:
        self.folders.setdefault(name, [])
        self.next_uid.setdefault(name, 1)

    def add(self, folder: str, raw: bytes, flags: set[str] | None = None) -> int:
        self.add_folder(folder)
        uid = self.next_uid[folder]
        self.next_uid[folder] += 1
        self.folders[folder].append(StoredMessage(uid, raw, set(flags or ())))
        return uid

    def factory(self, account) -> "FakeIMAP":
        return FakeIMAP(self)


def _unquote(s: str) -> str:
    s = s.strip()
    if len(s) >= 2 and s[0] == '"' and s[-1] == '"':
        s = s[1:-1].replace('\\"', '"').replace("\\\\", "\\")
    return s


class FakeIMAP:
    def __init__(self, box: FakeMailbox) -> None:
        self.box = box
        self.selected: str | None = None
        self.readonly = True
        self.literal: bytes | None = None
        self.logged_in = False

    def _rec(self, *cmd) -> None:
        self.box.commands.append(cmd)

    # --------------------------------------------------------------- basics

    def login(self, user, password):
        self._rec("LOGIN", user)
        if self.box.fail_login or password != self.box.password:
            raise imaplib.IMAP4.error("[AUTHENTICATIONFAILED] Authentication failed.")
        self.logged_in = True
        return "OK", [b"LOGIN completed"]

    def logout(self):
        self._rec("LOGOUT")
        return "BYE", [b""]

    def noop(self):
        return "OK", [b""]

    def list(self, directory='""', pattern="*"):
        self._rec("LIST")
        out = []
        for name in self.box.folders:
            flags = {
                "INBOX": "\\HasNoChildren",
                "Drafts": "\\HasNoChildren \\Drafts",
                "Draft": "\\HasNoChildren \\Drafts",  # Yahoo
                "Sent Messages": "\\HasNoChildren \\Sent",
                "Sent": "\\HasNoChildren \\Sent",  # Yahoo
                "Bulk": "\\HasNoChildren \\Junk",  # Yahoo
            }.get(
                name, "\\HasNoChildren"
            )
            out.append(f'({flags}) "/" "{encode_modified_utf7(name)}"'.encode())
        return "OK", out

    def _decode_name(self, raw: str) -> str:
        from imap_mcp.imap_parse import decode_modified_utf7

        return decode_modified_utf7(_unquote(raw))

    def select(self, mailbox="INBOX", readonly=False):
        name = self._decode_name(mailbox)
        self._rec("EXAMINE" if readonly else "SELECT", name)
        if name not in self.box.folders:
            return "NO", [b"Mailbox does not exist"]
        self.selected = name
        self.readonly = readonly
        return "OK", [str(len(self.box.folders[name])).encode()]

    def status(self, mailbox, names):
        name = self._decode_name(mailbox)
        self._rec("STATUS", name)
        if name not in self.box.folders:
            return "NO", [b"no such mailbox"]
        msgs = self.box.folders[name]
        unseen = sum(1 for m in msgs if "\\Seen" not in m.flags)
        return "OK", [f'"{name}" (MESSAGES {len(msgs)} UNSEEN {unseen})'.encode()]

    def append(self, mailbox, flags, date_time, message):
        name = self._decode_name(mailbox)
        self._rec("APPEND", name, flags)
        if name not in self.box.folders:
            return "NO", [b"[TRYCREATE] no such mailbox"]
        fl = set(re.findall(r"\\\w+", flags or ""))
        uid = self.box.add(name, message, fl)
        return "OK", [f"[APPENDUID 1 {uid}] APPEND completed".encode()]

    # Commands the server must never use. They exist so a stray call is recorded, not an AttributeError.
    def store(self, *a):
        self._rec("STORE", *a)
        return "OK", [b""]

    def expunge(self):
        self._rec("EXPUNGE")
        return "OK", [b""]

    def copy(self, *a):
        self._rec("COPY", *a)
        return "OK", [b""]

    def delete(self, *a):
        self._rec("DELETE", *a)
        return "OK", [b""]

    # --------------------------------------------------------------- UID

    def uid(self, command, *args):
        command = command.upper()
        self._rec("UID", command, *args)
        if self.selected is None:
            raise imaplib.IMAP4.error("no mailbox selected")
        if command == "SEARCH":
            return self._search(list(args))
        if command == "FETCH":
            return self._fetch(args[0], args[1])
        return "BAD", [b"unsupported"]

    def _search(self, args: list[str]):
        literal = self.literal
        self.literal = None
        if args[:2] == ["CHARSET", "UTF-8"]:
            args = args[2:]
        tokens = []
        for a in args:
            tokens.extend(_split_args(a))
        if literal is not None:
            tokens.append(literal.decode("utf-8"))
        msgs = self.box.folders[self.selected]
        pos = 0

        def parse_one(i):
            key = tokens[i].upper()
            if key == "ALL":
                return (lambda m: True), i + 1
            if key == "UNSEEN":
                return (lambda m: "\\Seen" not in m.flags), i + 1
            if key == "SEEN":
                return (lambda m: "\\Seen" in m.flags), i + 1
            if key == "NOT":
                f, j = parse_one(i + 1)
                return (lambda m: not f(m)), j
            if key == "OR":
                f1, j = parse_one(i + 1)
                f2, k = parse_one(j)
                return (lambda m: f1(m) or f2(m)), k
            if key in ("FROM", "TO", "CC", "SUBJECT"):
                val = _unquote(tokens[i + 1]).lower()
                return (lambda m, key=key, val=val: val in _hdr(m.raw, key).lower()), i + 2
            if key == "HEADER":
                name, val = _unquote(tokens[i + 1]), _unquote(tokens[i + 2]).lower()
                return (lambda m, name=name, val=val: val in _hdr(m.raw, name).lower()), i + 3
            if key in ("TEXT", "BODY"):
                val = _unquote(tokens[i + 1]).lower()
                return (lambda m, val=val: val in _text_of(m.raw).lower()), i + 2
            if key in ("SINCE", "BEFORE"):
                d = datetime.strptime(_unquote(tokens[i + 1]), "%d-%b-%Y").date()
                if key == "SINCE":
                    return (lambda m, d=d: _date_of(m.raw) >= d), i + 2
                return (lambda m, d=d: _date_of(m.raw) < d), i + 2
            raise imaplib.IMAP4.error(f"unsupported search key {key}")

        preds = []
        while pos < len(tokens):
            f, pos = parse_one(pos)
            preds.append(f)
        uids = [m.uid for m in msgs if all(p(m) for p in preds)]
        return "OK", [" ".join(str(u) for u in uids).encode()]

    def _fetch(self, uid_set: str, items: str):
        wanted = []
        for part in uid_set.split(","):
            if ":" in part:
                a, b = part.split(":")
                wanted.extend(range(int(a), int(b) + 1 if b != "*" else 10**9))
            else:
                wanted.append(int(part))
        msgs = [m for m in self.box.folders[self.selected] if m.uid in set(wanted)]
        up = items.upper()
        out: list = []
        for seq, m in enumerate(msgs, start=1):
            segs: list = [f"{seq} (UID {m.uid}"]
            if "FLAGS" in up:
                segs.append(" FLAGS (" + " ".join(sorted(m.flags)) + ")")
            if "RFC822.SIZE" in up:
                segs.append(f" RFC822.SIZE {len(m.raw)}")
            if "BODYSTRUCTURE" in up:
                segs.append(" BODYSTRUCTURE ")
                segs.extend(bodystructure(email.message_from_bytes(m.raw, policy=email.policy.compat32)))
            hm = re.search(r"BODY(\.PEEK)?\[HEADER\.FIELDS \(([^)]*)\)\]", items, re.IGNORECASE)
            if hm:
                names = hm.group(2).split()
                segs.append(f" BODY[HEADER.FIELDS ({hm.group(2)})] ")
                segs.append(_header_fields(m.raw, names))
                if not hm.group(1) and not self.readonly:
                    m.flags.add("\\Seen")
            if re.search(r"BODY(\.PEEK)?\[\]", items, re.IGNORECASE):
                segs.append(" BODY[] ")
                segs.append(m.raw)
                if "BODY[]" in up and "PEEK" not in up and not self.readonly:
                    m.flags.add("\\Seen")
            segs.append(")")
            out.extend(_to_imaplib(segs))
        return "OK", out or [None]


# ------------------------------------------------------------------ helpers


def _split_args(a: str) -> list[str]:
    return re.findall(r'"(?:[^"\\]|\\.)*"|\S+', a)


def _msg(raw: bytes) -> Message:
    return email.message_from_bytes(raw, policy=email.policy.compat32)


def _hdr(raw: bytes, name: str) -> str:
    from imap_mcp.mime import decode_header_value

    return " ".join(decode_header_value(v) for v in (_msg(raw).get_all(name) or []))


def _text_of(raw: bytes) -> str:
    from imap_mcp.mime import parse_message

    p = parse_message(raw)
    return p.subject + "\n" + p.body


def _date_of(raw: bytes):
    d = _msg(raw).get("Date")
    try:
        return email.utils.parsedate_to_datetime(d).astimezone(timezone.utc).date()
    except Exception:
        return datetime(1970, 1, 1).date()


def _header_fields(raw: bytes, names: list[str]) -> bytes:
    head = raw.split(b"\r\n\r\n", 1)[0] if b"\r\n\r\n" in raw else raw.split(b"\n\n", 1)[0]
    lines = re.split(rb"\r?\n(?![ \t])", head)
    wanted = {n.upper().encode() for n in names}
    keep = [ln for ln in lines if ln.split(b":", 1)[0].strip().upper() in wanted]
    return b"\r\n".join(keep) + b"\r\n\r\n"


class Lit(bytes):
    pass


def _q(s: str | None):
    if s is None:
        return "NIL"
    if all(32 <= ord(c) < 127 for c in s) and '"' not in s and "\\" not in s:
        return f'"{s}"'
    return Lit(s.encode("utf-8"))


def _plist(params: list[tuple[str, str]]) -> list:
    if not params:
        return ["NIL"]
    out: list = ["("]
    for i, (k, v) in enumerate(params):
        out += [("" if i == 0 else " "), _q(k.upper()), " ", _q(v)]
    out.append(")")
    return out


def _raw_params(part: Message, header: str) -> list[tuple[str, str]]:
    value = part.get(header)
    if not value:
        return []
    out = []
    for piece in re.split(r";(?=(?:[^\"]*\"[^\"]*\")*[^\"]*$)", str(value))[1:]:
        if "=" in piece:
            k, v = piece.split("=", 1)
            out.append((k.strip(), _unquote(v.strip())))
    return out


def bodystructure(part: Message) -> list:
    ctype = part.get_content_type()
    maintype, subtype = ctype.split("/", 1)
    if part.is_multipart() and maintype == "multipart":
        out: list = ["("]
        for sub in part.get_payload():
            out += bodystructure(sub)
        out += [" ", _q(subtype.upper()), " "]
        out += _plist(_raw_params(part, "Content-Type"))
        out += [" NIL NIL NIL)"]
        return out
    params = _raw_params(part, "Content-Type")
    enc = (part.get("Content-Transfer-Encoding") or "7bit").strip().upper()
    cid = part.get("Content-ID")
    out = ["(", _q(maintype.upper()), " ", _q(subtype.upper()), " "]
    out += _plist(params)
    out += [" ", _q(cid), " NIL ", _q(enc), " "]
    if ctype == "message/rfc822":
        inner = part.get_payload()[0]
        body = inner.as_bytes()
        out += [str(len(body)), " NIL "]
        out += bodystructure(inner)
        out += [f" {body.count(b'\\n')}"]
    else:
        payload = part.get_payload()
        size = len(payload.encode("utf-8", errors="replace")) if isinstance(payload, str) else 0
        out += [str(size)]
        if maintype == "text":
            out += [f" {payload.count(chr(10)) if isinstance(payload, str) else 0}"]
    disp = part.get("Content-Disposition")
    out += [" NIL "]  # md5
    if disp:
        dtype = str(disp).split(";", 1)[0].strip().upper()
        out += ["(", _q(dtype), " "] + _plist(_raw_params(part, "Content-Disposition")) + [")"]
    else:
        out += ["NIL"]
    out += [" NIL NIL)"]
    return out


def _to_imaplib(segs: list) -> list:
    """Turn segments (str / bytes / Lit) into imaplib's response list shape."""
    out: list = []
    buf = b""
    for s in segs:
        if isinstance(s, Lit) or (isinstance(s, bytes) and not isinstance(s, Lit)):
            data = bytes(s)
            out.append((buf + f"{{{len(data)}}}".encode(), data))
            buf = b""
        else:
            buf += s.encode("utf-8")
    out.append(buf)
    return out

"""IMAP access. Read-only by construction: only EXAMINE, LIST, STATUS, UID SEARCH and UID FETCH with PEEK.

The one write (APPEND for drafts) lives in drafts.py and goes through `run()`.
"""

from __future__ import annotations

import imaplib
import re
import ssl
import threading
from typing import Any, Callable, Protocol, TypeVar

from .config import AccountConfig
from .credentials import SecretProvider
from .imap_parse import MailboxInfo, encode_modified_utf7, parse_fetch, parse_list_response

T = TypeVar("T")

SUMMARY_HEADERS = (
    "FROM TO CC SUBJECT DATE MESSAGE-ID IN-REPLY-TO REFERENCES CONTENT-TYPE AUTHENTICATION-RESULTS"
)


class MailError(RuntimeError):
    """An error safe to show to the model (never contains credentials)."""


class IMAPConnection(Protocol):
    def login(self, user: str, password: str) -> Any: ...
    def logout(self) -> Any: ...
    def list(self, directory: str = ..., pattern: str = ...) -> Any: ...
    def select(self, mailbox: str = ..., readonly: bool = ...) -> Any: ...
    def status(self, mailbox: str, names: str) -> Any: ...
    def uid(self, command: str, *args: Any) -> Any: ...
    def noop(self) -> Any: ...


ConnectionFactory = Callable[[AccountConfig], IMAPConnection]


def default_connection_factory(account: AccountConfig) -> IMAPConnection:
    ctx = ssl.create_default_context()  # verifies certificates and hostname
    return imaplib.IMAP4_SSL(account.host, account.port, ssl_context=ctx, timeout=account.timeout_s)


def _uid_of(item: dict[str, Any]) -> int | None:
    try:
        return int(str(item.get("UID")))
    except (TypeError, ValueError):
        return None


def quote_mailbox(name: str) -> str:
    enc = encode_modified_utf7(name)
    return '"' + enc.replace("\\", "\\\\").replace('"', '\\"') + '"'


class Backend:
    def __init__(
        self,
        account: AccountConfig,
        secrets: SecretProvider,
        factory: ConnectionFactory = default_connection_factory,
    ) -> None:
        self._account = account
        self._secrets = secrets
        self._factory = factory
        self._conn: IMAPConnection | None = None
        self._selected: str | None = None
        self._lock = threading.RLock()

    # ------------------------------------------------------------ connection

    def _connect(self) -> IMAPConnection:
        try:
            conn = self._factory(self._account)
        except (OSError, ssl.SSLError, imaplib.IMAP4.error) as e:
            raise MailError(f"could not connect to {self._account.host}:{self._account.port}: {type(e).__name__}") from None
        password = self._secrets.get_password(self._account.keychain_service, self._account.username)
        try:
            conn.login(self._account.username, password)
        except imaplib.IMAP4.error:
            raise MailError("login failed: check the username and the app-specific password in the Keychain") from None
        finally:
            del password
        return conn

    def _ensure(self) -> IMAPConnection:
        if self._conn is None:
            self._conn = self._connect()
            self._selected = None
        return self._conn

    def run(self, fn: Callable[[IMAPConnection], T]) -> T:
        """Run fn with a live connection, reconnecting once if the server dropped us."""
        with self._lock:
            for attempt in (1, 2):
                conn = self._ensure()
                try:
                    return fn(conn)
                except (imaplib.IMAP4.abort, OSError, ssl.SSLError):
                    self._conn = None
                    self._selected = None
                    if attempt == 2:
                        raise MailError("connection to the mail server was lost") from None
            raise AssertionError("unreachable")

    def close(self) -> None:
        with self._lock:
            if self._conn is not None:
                try:
                    self._conn.logout()
                except Exception:
                    pass
            self._conn = None
            self._selected = None

    def _examine(self, conn: IMAPConnection, folder: str) -> None:
        if self._selected == folder:
            return
        typ, data = conn.select(quote_mailbox(folder), readonly=True)
        if typ != "OK":
            self._selected = None
            raise MailError(f"folder not found or not accessible: {folder}")
        self._selected = folder

    # ------------------------------------------------------------ read operations

    def list_mailboxes(self) -> list[MailboxInfo]:
        def op(conn: IMAPConnection) -> list[MailboxInfo]:
            typ, data = conn.list()
            if typ != "OK":
                raise MailError("LIST failed")
            return parse_list_response(data)

        return self.run(op)

    def status(self, folder: str) -> dict[str, int]:
        def op(conn: IMAPConnection) -> dict[str, int]:
            typ, data = conn.status(quote_mailbox(folder), "(MESSAGES UNSEEN)")
            if typ != "OK" or not data or data[0] is None:
                return {}
            text = data[0].decode("latin-1") if isinstance(data[0], bytes) else str(data[0])
            return {k.lower(): int(v) for k, v in re.findall(r"(MESSAGES|UNSEEN) (\d+)", text)}

        return self.run(op)

    def search(self, folder: str, criteria: list[str], charset_literal: bytes | None = None) -> list[int]:
        """UID SEARCH. If charset_literal is given, the criteria's last item must be a key expecting it."""

        def op(conn: IMAPConnection) -> list[int]:
            self._examine(conn, folder)
            if charset_literal is not None:
                conn.literal = charset_literal  # type: ignore[attr-defined]
                typ, data = conn.uid("SEARCH", "CHARSET", "UTF-8", *criteria)
            else:
                typ, data = conn.uid("SEARCH", *criteria)
            if typ != "OK":
                raise MailError("search failed (the server rejected the query)")
            uids: list[int] = []
            for chunk in data:
                if chunk:
                    uids.extend(int(x) for x in chunk.split() if x.isdigit())
            return uids

        return self.run(op)

    def fetch_summaries(self, folder: str, uids: list[int]) -> list[dict[str, Any]]:
        if not uids:
            return []

        def op(conn: IMAPConnection) -> list[dict[str, Any]]:
            self._examine(conn, folder)
            uid_set = ",".join(str(u) for u in uids)
            typ, data = conn.uid(
                "FETCH",
                uid_set,
                f"(UID FLAGS RFC822.SIZE BODYSTRUCTURE BODY.PEEK[HEADER.FIELDS ({SUMMARY_HEADERS})])",
            )
            if typ != "OK":
                raise MailError("fetch failed")
            # Skip unsolicited FETCH responses (e.g. flag changes pushed by the server) and anything not asked for.
            wanted = set(uids)
            return [it for it in parse_fetch(data) if _uid_of(it) in wanted]

        return self.run(op)

    def fetch_raw(self, folder: str, uid: int, max_bytes: int) -> bytes:
        def op(conn: IMAPConnection) -> bytes:
            self._examine(conn, folder)
            typ, data = conn.uid("FETCH", str(uid), "(UID RFC822.SIZE)")
            items = [it for it in (parse_fetch(data) if typ == "OK" else []) if _uid_of(it) == uid and "RFC822.SIZE" in it]
            if not items:
                raise MailError(f"message {uid} not found in {folder}")
            size = int(str(items[0]["RFC822.SIZE"]))
            if size > max_bytes:
                raise MailError(f"message is {size} bytes, above the limit of {max_bytes} bytes")
            typ, data = conn.uid("FETCH", str(uid), "(UID BODY.PEEK[])")
            items = [it for it in (parse_fetch(data) if typ == "OK" else []) if _uid_of(it) == uid]
            for it in items:
                body = it.get("BODY[]")
                if isinstance(body, bytes):
                    return bytes(body)
            raise MailError(f"message {uid} not found in {folder}")

        return self.run(op)

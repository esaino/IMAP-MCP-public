from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from typing import Any

import pytest
from mcp import Client
from mcp.types import ElicitResult, ErrorData

import fixtures as fx
from fake_imap import FakeMailbox
from imap_mcp.audit import AuditLog
from imap_mcp.backend import Backend
from imap_mcp.config import parse_config
from imap_mcp.credentials import StaticSecretProvider
from imap_mcp.server import MailServer


_INLINE = re.compile(r"\[\[/?[0-9a-f]{12}\]\]")


def unwrap(obj):
    if isinstance(obj, str):
        return _INLINE.sub("", obj)
    if isinstance(obj, list):
        return [unwrap(x) for x in obj]
    if isinstance(obj, dict):
        return {k: unwrap(v) for k, v in obj.items()}
    return obj


@pytest.fixture(autouse=True)
def _reset_trusted_authserv():
    """The trusted authserv-ids are per process; reset them so tests cannot leak into each other."""
    from imap_mcp import mime

    mime.set_trusted_authserv(("icloud.com", "me.com"))
    yield
    mime.set_trusted_authserv(("icloud.com", "me.com"))


@pytest.fixture
def anyio_backend():
    return "asyncio"


@pytest.fixture
def mailbox() -> FakeMailbox:
    box = FakeMailbox()
    for f in ("INBOX", "Sent Messages", "Drafts", "Junk", "Archive/2025", "Café ☕"):
        box.add_folder(f)
    box.add("INBOX", fx.plain())
    box.add("INBOX", fx.html_only(), {"\\Seen"})
    box.add("INBOX", fx.injection())
    box.add(
        "INBOX",
        fx.with_attachments(
            [
                ("statement.pdf", "application/pdf", fx.make_pdf(["Balance 1,234.56 GBP", "Page two text here"])),
                ("report.docx", "application/vnd.openxmlformats-officedocument.wordprocessingml.document", fx.make_docx()),
                ("expenses.xlsx", "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet", fx.make_xlsx()),
                ("photo.jpg", "image/jpeg", fx.make_jpeg_with_exif()),
                ("fake.pdf", "application/pdf", b"MZ\x90\x00 this is really an exe"),
            ]
        ),
    )
    box.add("INBOX", fx.non_ascii_filename())
    box.add("INBOX", fx.forwarded_with_inner_attachment())
    for folder, raw in fx.thread():
        box.add(folder, raw)
    box.add("Junk", fx.with_attachments([("x.pdf", "application/pdf", fx.make_pdf(["junk"]))], frm="Spam <s@spam.example>", mid="<junk@spam.example>"))
    return box


def make_config(tmp_path, **overrides) -> Any:
    data: dict[str, Any] = {
        "account": {"username": "me@icloud.com"},
        "state_dir": str(tmp_path / "state"),
        "attachments": {"save_dir": str(tmp_path / "downloads"), "approval": "client"},
        "drafts": {"confirm": "none"},
    }
    for section, values in overrides.items():
        if isinstance(values, dict):
            data.setdefault(section, {}).update(values)
        else:
            data[section] = values
    return parse_config(data)


@dataclass
class Harness:
    box: FakeMailbox
    server: MailServer
    answers: list[Any] = field(default_factory=list)  # queued elicitation answers
    prompts: list[str] = field(default_factory=list)
    elicitation: bool = True
    mode: str = "auto"  # "auto" negotiates 2026-07-28 (input-required flow); "legacy" uses the back-channel

    async def _elicit(self, context, params):
        self.prompts.append(params.message)
        if not self.answers:
            return ElicitResult(action="decline")
        a = self.answers.pop(0)
        if a in ("decline", "cancel"):
            return ElicitResult(action=a)
        return ElicitResult(action="accept", content={"decision": a})

    async def call(self, tool: str, **args) -> tuple[bool, list]:
        kwargs = {"elicitation_callback": self._elicit} if self.elicitation else {}
        async with Client(self.server.mcp, mode=self.mode, **kwargs) as c:
            res = await c.call_tool(tool, args)
        return res.is_error, res.content

    async def call_json(self, tool: str, **args) -> dict:
        """Call a tool and decode its JSON, with inline [[nonce]]...[[/nonce]] field markers removed."""
        return unwrap(await self.call_raw_json(tool, **args))

    async def call_raw_json(self, tool: str, **args) -> dict:
        err, content = await self.call(tool, **args)
        assert not err, content[0].text if content else "error"
        return json.loads(content[0].text)

    async def error(self, tool: str, **args) -> str:
        err, content = await self.call(tool, **args)
        assert err, f"expected an error, got {content[0].text[:300] if content else content}"
        return content[0].text


@pytest.fixture(params=["auto", "legacy"])
def protocol_mode(request):
    return request.param


@pytest.fixture
def make_harness(mailbox, tmp_path, protocol_mode):
    def _make(elicitation: bool = True, **cfg_overrides) -> Harness:
        cfg = make_config(tmp_path, **cfg_overrides)
        backend = Backend(cfg.account, StaticSecretProvider(mailbox.password), factory=mailbox.factory)
        audit = AuditLog(cfg.state_path / "audit.jsonl")
        return Harness(mailbox, MailServer(cfg, backend, audit), elicitation=elicitation, mode=protocol_mode)

    return _make


@pytest.fixture
def harness(make_harness) -> Harness:
    return make_harness()

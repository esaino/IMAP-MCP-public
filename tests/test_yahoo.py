"""Yahoo Mail (and other providers) through the same server, one server process per account."""

from __future__ import annotations

import email
import json
import tomllib

import pytest

import fixtures as fx
from conftest import Harness
from fake_imap import FakeMailbox
from imap_mcp import approval_dialog
from imap_mcp.audit import AuditLog
from imap_mcp.backend import Backend
from imap_mcp.config import ConfigError, example_config, parse_config
from imap_mcp.credentials import StaticSecretProvider
from imap_mcp.mime import parse_auth_results
from imap_mcp.server import MailServer

pytestmark = pytest.mark.anyio

YAHOO_AUTH_PASS = (
    "atlas220.free.mail.bf1.yahoo.com; dkim=pass header.i=@bank.example header.s=s1; "
    "spf=pass smtp.mailfrom=bank.example; dmarc=pass(p=REJECT) header.from=bank.example;"
)
YAHOO_AUTH_FAIL = "atlas101.free.mail.ne1.yahoo.com; dkim=perm_fail header.i=@bank.example; spf=softfail smtp.mailfrom=bank.example; dmarc=fail(p=REJECT) header.from=bank.example;"


# ------------------------------------------------------------------ config


def test_yahoo_preset():
    cfg = parse_config({"account": {"provider": "yahoo", "username": "me@yahoo.com"}})
    assert cfg.account.host == "imap.mail.yahoo.com" and cfg.account.port == 993
    assert cfg.label == "Yahoo" and cfg.trusted_authserv == ("yahoo.com",)


def test_icloud_is_still_the_default():
    cfg = parse_config({"account": {"username": "me@icloud.com"}})
    assert cfg.account.host == "imap.mail.me.com" and cfg.label == "iCloud"


def test_other_provider_needs_a_host_and_bad_provider_rejected():
    with pytest.raises(ConfigError, match="host is required"):
        parse_config({"account": {"provider": "other", "username": "x@y.example"}})
    cfg = parse_config({"account": {"provider": "other", "username": "x@y.example", "host": "imap.y.example", "label": "Work"}})
    assert cfg.label == "Work" and cfg.trusted_authserv == ()
    with pytest.raises(ConfigError, match="provider must be"):
        parse_config({"account": {"provider": "hotmail", "username": "x"}})


def test_yahoo_example_config_is_isolated_from_icloud():
    cfg = parse_config(tomllib.loads(example_config("yahoo")))
    icloud = parse_config(tomllib.loads(example_config("icloud")))
    assert cfg.account.keychain_service == "imap-mcp-yahoo" != icloud.account.keychain_service
    assert cfg.state_path != icloud.state_path  # separate audit logs
    assert cfg.drafts.folder == "" and cfg.attachments.default_policy == "ask" and cfg.drafts.enabled is False


def test_cli_init_config_yahoo(tmp_path, monkeypatch):
    from imap_mcp import cli

    monkeypatch.setenv("IMAP_MCP_CONFIG", str(tmp_path / "yahoo.toml"))
    assert cli.main(["init-config", "--provider", "yahoo"]) == 0
    assert 'provider = "yahoo"' in (tmp_path / "yahoo.toml").read_text()


# ------------------------------------------------------------------ server against a Yahoo-like mailbox


@pytest.fixture
def yahoo_box() -> FakeMailbox:
    box = FakeMailbox()
    for f in ("Inbox", "Draft", "Sent", "Bulk", "Trash", "Archive"):
        box.add_folder(f)
    box.add("Inbox", fx.plain(auth=YAHOO_AUTH_PASS, mid="<y1@bank.example>"))
    box.add("Inbox", fx.with_attachments([("statement.pdf", "application/pdf", fx.make_pdf(["Yahoo statement 42"]))], auth=YAHOO_AUTH_FAIL, mid="<y2@x>"))
    return box


def _yahoo_harness(box, tmp_path, protocol_mode, **extra) -> Harness:
    data = {
        "state_dir": str(tmp_path / "state-yahoo"),
        "account": {"provider": "yahoo", "username": "me@yahoo.com", "keychain_service": "imap-mcp-yahoo"},
        "attachments": {"approval": "client"},
    }
    for k, v in extra.items():
        data.setdefault(k, {}).update(v)
    cfg = parse_config(data)
    backend = Backend(cfg.account, StaticSecretProvider(box.password), factory=box.factory)
    return Harness(box, MailServer(cfg, backend, AuditLog(cfg.state_path / "audit.jsonl")), mode=protocol_mode)


async def test_yahoo_folders_search_and_read(yahoo_box, tmp_path, protocol_mode):
    h = _yahoo_harness(yahoo_box, tmp_path, protocol_mode)
    names = {m["name"]: m for m in (await h.call_json("list_mailboxes"))["mailboxes"]}
    assert {"Inbox", "Draft", "Sent", "Bulk"} <= set(names)
    assert "\\Junk" in names["Bulk"]["special_use"] and "\\Drafts" in names["Draft"]["special_use"]
    r = await h.call_json("search_messages", folder="Inbox")
    assert [x["uid"] for x in r["results"]] == [2, 1]
    m = await h.call_json("get_message", folder="Inbox", uid=1)
    assert m["subject"] == "Hello"


async def test_yahoo_sender_auth_trusted(yahoo_box, tmp_path, protocol_mode):
    h = _yahoo_harness(yahoo_box, tmp_path, protocol_mode)
    assert (await h.call_json("get_message", folder="Inbox", uid=1))["sender_auth"]["verdict"] == "pass"
    assert (await h.call_json("get_message", folder="Inbox", uid=2))["sender_auth"]["verdict"] == "fail"


def test_yahoo_header_ignored_for_icloud_account_beyond_first():
    """A forged yahoo.com header below the receiving server's block must not count for an iCloud account."""
    m = email.message_from_string(
        "Authentication-Results: spf.icloud.com; spf=fail\n"
        "Authentication-Results: dmarc.icloud.com; dmarc=fail\n"
        f"Authentication-Results: {YAHOO_AUTH_PASS}\n\nbody"
    )
    r = parse_auth_results(m, ("icloud.com", "me.com")).as_dict()
    assert r["verdict"] == "fail" and r["dkim"] is None


async def test_yahoo_draft_goes_to_draft_folder(yahoo_box, tmp_path, protocol_mode, monkeypatch):
    shown = []
    monkeypatch.setattr(approval_dialog, "available", lambda: True)
    monkeypatch.setattr(approval_dialog, "ask", lambda title, body, buttons, t=120: shown.append(title) or approval_dialog.CREATE_DRAFT)
    h = _yahoo_harness(yahoo_box, tmp_path, protocol_mode, drafts={"enabled": True})
    r = await h.call_json("create_draft", to="a@b.example", subject="Hi", body="Hello")
    assert r["saved_to_folder"] == "Draft"
    assert len(yahoo_box.folders["Draft"]) == 1
    assert email.message_from_bytes(yahoo_box.folders["Draft"][0].raw)["From"] == "me@yahoo.com"
    assert "Yahoo: me@yahoo.com" in shown[0]


async def test_attachment_dialog_names_the_account(yahoo_box, tmp_path, protocol_mode, monkeypatch):
    titles = []
    monkeypatch.setattr(approval_dialog, "available", lambda: True)
    monkeypatch.setattr(approval_dialog, "ask", lambda title, body, buttons, t=120: titles.append(title) or approval_dialog.ALLOW_ONCE)
    h = _yahoo_harness(yahoo_box, tmp_path, protocol_mode, attachments={"approval": "macos"})
    err, content = await h.call("read_attachment", folder="Inbox", uid=2, attachment_id="p2")
    assert not err and "Yahoo statement 42" in content[1].text
    assert titles == ["Email attachment access (Yahoo: me@yahoo.com)"]


async def test_missing_drafts_folder_is_a_clear_error(tmp_path, protocol_mode, monkeypatch):
    box = FakeMailbox()
    box.add_folder("Inbox")
    monkeypatch.setattr(approval_dialog, "available", lambda: True)
    monkeypatch.setattr(approval_dialog, "ask", lambda *a, **k: approval_dialog.CREATE_DRAFT)
    h = _yahoo_harness(box, tmp_path, protocol_mode, drafts={"enabled": True})
    assert "no Drafts folder found" in await h.error("create_draft", to="a@b.example", subject="Hi", body="x")


async def test_instructions_name_the_account(yahoo_box, tmp_path, protocol_mode):
    h = _yahoo_harness(yahoo_box, tmp_path, protocol_mode)
    assert "Yahoo account me@yahoo.com" in h.server.mcp.instructions

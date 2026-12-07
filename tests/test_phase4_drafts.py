"""Phase 4: drafts (APPEND to Drafts only, never send), plus save_attachment and stdio smoke test."""

from __future__ import annotations

import email
import email.utils
import json
import os
import sys

import pytest

pytestmark = pytest.mark.anyio


async def test_draft_tools_hidden_unless_enabled(harness):
    from mcp import Client

    async with Client(harness.server.mcp) as c:
        names = {t.name for t in (await c.list_tools()).tools}
    assert "create_draft" not in names and "reply_draft" not in names


async def test_create_draft(make_harness, mailbox):
    h = make_harness(drafts={"enabled": True})
    r = await h.call_json("create_draft", to="Leader <leader@club.example>", subject="Picnic kit", body="Hi,\nWhat should we bring?", cc="helper@club.example")
    assert r["saved_to_folder"] == "Drafts" and "Nothing was sent" in r["note"]
    stored = mailbox.folders["Drafts"][-1]
    assert {"\\Draft", "\\Seen"} <= stored.flags
    msg = email.message_from_bytes(stored.raw)
    assert msg["To"] == "Leader <leader@club.example>" and msg["Cc"] == "helper@club.example"
    assert msg["From"] == "me@icloud.com"
    assert msg["X-Drafted-By"].startswith("imap-mcp")
    assert b"\r\n" in stored.raw and b"What should we bring?" in stored.raw
    # The only write command ever issued was APPEND.
    writes = [c for c in mailbox.commands if c[0] in ("APPEND", "STORE", "EXPUNGE", "COPY", "DELETE", "SELECT")]
    assert [c[0] for c in writes] == ["APPEND"]


async def test_draft_tools_annotated_as_non_destructive_writes(make_harness):
    from mcp import Client

    h = make_harness(drafts={"enabled": True})
    async with Client(h.server.mcp) as c:
        tools = {t.name: t for t in (await c.list_tools()).tools}
    for n in ("create_draft", "reply_draft"):
        assert tools[n].annotations.read_only_hint is False
        assert tools[n].annotations.destructive_hint is False


async def test_reply_draft_threads_and_quotes(make_harness, mailbox):
    h = make_harness(drafts={"enabled": True})
    r = await h.call_json("reply_draft", folder="INBOX", uid=8, body="Thanks, see you there.")
    msg = email.message_from_bytes(mailbox.folders["Drafts"][-1].raw)
    assert msg["Subject"] == "Re: Picnic plan"
    assert msg["In-Reply-To"] == "<t3@club.example>"
    assert msg["References"] == "<t1@club.example> <t2@icloud.com> <t3@club.example>"
    assert msg["To"] == "Leader <leader@club.example>"
    body = msg.get_payload(decode=True).decode()
    assert body.startswith("Thanks, see you there.") and "> Great, booked." in body


async def test_reply_all_excludes_me(make_harness, mailbox):
    import fixtures as fx

    uid = mailbox.add("INBOX", fx.plain(extra={"Cc": "Me <me@icloud.com>, Other <other@example.com>"}, mid="<ra@x>"))
    h = make_harness(drafts={"enabled": True})
    await h.call_json("reply_draft", folder="INBOX", uid=uid, body="ok", reply_all=True)
    msg = email.message_from_bytes(mailbox.folders["Drafts"][-1].raw)
    assert "other@example.com" in msg["Cc"] and "me@icloud.com" not in msg["Cc"]


@pytest.mark.parametrize(
    "args,err",
    [
        ({"to": "not-an-address", "subject": "x", "body": "y"}, "invalid address"),
        ({"to": "a@b.example\r\nBcc: evil@x.example", "subject": "x", "body": "y"}, "single line"),
        ({"to": "a@b.example", "subject": "hi\r\nBcc: evil@x.example", "body": "y"}, "single line"),
        ({"to": ", ".join(f"u{i}@x.example" for i in range(25)), "subject": "x", "body": "y"}, "too many"),
    ],
)
async def test_draft_validation(make_harness, args, err):
    h = make_harness(drafts={"enabled": True})
    assert err in await h.error("create_draft", **args)


async def test_missing_drafts_folder(make_harness):
    h = make_harness(drafts={"enabled": True, "folder": "NoSuchFolder"})
    assert "could not save the draft" in await h.error("create_draft", to="a@b.example", subject="x", body="y")


def test_drafts_module_has_no_send_path():
    import imap_mcp.drafts as d

    src = open(d.__file__).read()
    assert "smtplib" not in src and "sendmail" not in src and "send_message" not in src


# ------------------------------------------------------------------ save_attachment (opt-in)


async def test_save_attachment_hidden_by_default(harness):
    from mcp import Client

    async with Client(harness.server.mcp) as c:
        assert "save_attachment" not in {t.name for t in (await c.list_tools()).tools}


async def test_save_attachment_jail_and_no_overwrite(make_harness, tmp_path, mailbox):
    import fixtures as fx

    uid = mailbox.add("INBOX", fx.with_attachments([("../../etc/passwd", "text/plain", b"hello")], mid="<trav@x>"))
    h = make_harness(attachments={"save_enabled": True})
    h.answers = ["allow_once", "allow_once"]
    r1 = await h.call_json("save_attachment", folder="INBOX", uid=uid, attachment_id="p2")
    r2 = await h.call_json("save_attachment", folder="INBOX", uid=uid, attachment_id="p2")
    d = tmp_path / "downloads"
    assert os.path.dirname(r1["saved_to"]) == str(d) and os.path.dirname(r2["saved_to"]) == str(d)
    assert r1["saved_to"] != r2["saved_to"]
    assert sorted(os.listdir(d)) == ["passwd", "passwd-1"]
    assert oct(os.stat(r1["saved_to"]).st_mode & 0o777) == "0o600"
    assert len(h.prompts) == 2


async def test_save_attachment_refuses_symlinked_dir(make_harness, tmp_path):
    real = tmp_path / "elsewhere"
    real.mkdir()
    (tmp_path / "downloads").symlink_to(real)
    h = make_harness(attachments={"save_enabled": True})
    h.answers = ["allow_once"]
    assert "not a real directory" in await h.error("save_attachment", folder="INBOX", uid=4, attachment_id="p2")
    assert os.listdir(real) == []


# ------------------------------------------------------------------ stdio smoke test


async def test_stdio_server_starts_and_lists_tools(tmp_path):
    from mcp import Client, StdioServerParameters

    cfg = tmp_path / "config.toml"
    cfg.write_text(f'state_dir = "{tmp_path / "state"}"\n\n[account]\nusername = "me@icloud.com"\n\n[drafts]\nenabled = true\n')
    params = StdioServerParameters(
        command=sys.executable,
        args=["-m", "imap_mcp.cli"],
        env={**os.environ, "IMAP_MCP_CONFIG": str(cfg)},
    )
    async with Client(params, mode="legacy") as c:
        names = {t.name for t in (await c.list_tools()).tools}
    assert {"list_mailboxes", "search_messages", "get_message", "get_thread", "read_attachment", "request_attachment_access", "create_draft", "reply_draft"} <= names
    assert "send_email" not in names


def test_cli_missing_config(tmp_path, monkeypatch, capsys):
    from imap_mcp import cli

    monkeypatch.setenv("IMAP_MCP_CONFIG", str(tmp_path / "nope.toml"))
    assert cli.main(["serve"]) == 2
    assert cli.main(["check"]) == 2
    assert cli.main(["init-config"]) == 0
    assert (tmp_path / "nope.toml").exists()
    assert oct((tmp_path / "nope.toml").stat().st_mode & 0o777) == "0o600"
    assert cli.main(["init-config"]) == 1


def test_cli_check_with_fake(tmp_path, monkeypatch, capsys, mailbox):
    from imap_mcp import backend, cli, credentials

    cfg = tmp_path / "c.toml"
    cfg.write_text(f'state_dir = "{tmp_path / "state"}"\n[account]\nusername = "me@icloud.com"\n[folders]\ndeny = ["Junk"]\n')
    monkeypatch.setenv("IMAP_MCP_CONFIG", str(cfg))
    monkeypatch.setattr(credentials.KeychainSecretProvider, "get_password", lambda self, s, a: mailbox.password)
    monkeypatch.setattr(backend, "default_connection_factory", mailbox.factory)
    monkeypatch.setattr(backend.Backend.__init__, "__defaults__", (mailbox.factory,))
    assert cli.main(["check"]) == 0
    out = capsys.readouterr().out
    assert "connection: ok" in out and "Junk  (hidden by config)" in out
    assert mailbox.password not in out


@pytest.mark.parametrize("from_header", [b"=?utf-8?q?Doe=2C_John?= <j@x.example>", b"Doe, John <j@x.example>"])
async def test_reply_to_sender_with_comma_in_name(make_harness, mailbox, from_header):
    raw = b"From: " + from_header + b"\r\nTo: me@icloud.com\r\nSubject: Hi\r\nMessage-ID: <comma@x>\r\n\r\nbody\r\n"
    uid = mailbox.add("INBOX", raw)
    h = make_harness(drafts={"enabled": True})
    await h.call_json("reply_draft", folder="INBOX", uid=uid, body="ok")
    msg = email.message_from_bytes(mailbox.folders["Drafts"][-1].raw)
    assert email.utils.parseaddr(msg["To"]) == ("Doe, John", "j@x.example")


async def test_saved_file_is_quarantined(make_harness, tmp_path):
    import subprocess

    h = make_harness(attachments={"save_enabled": True})
    h.answers = ["allow_once"]
    r = await h.call_json("save_attachment", folder="INBOX", uid=4, attachment_id="p2")
    if sys.platform == "darwin":
        out = subprocess.run(["xattr", "-p", "com.apple.quarantine", r["saved_to"]], capture_output=True, text=True)
        assert out.returncode == 0 and "imap-mcp" in out.stdout

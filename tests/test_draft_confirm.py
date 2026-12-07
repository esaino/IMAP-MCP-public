"""Drafts ask the owner first (drafts.confirm = "macos"): create the draft, or hand back the text to send manually."""

from __future__ import annotations

import email

import pytest

from imap_mcp import approval_dialog

pytestmark = pytest.mark.anyio


@pytest.fixture
def dialog(monkeypatch):
    class D:
        answers: list[str] = []
        shown: list[tuple[str, str, list[str]]] = []

    def fake_ask(title, body, buttons, timeout_s=120):
        D.shown.append((title, body, buttons))
        return D.answers.pop(0) if D.answers else "timeout"

    monkeypatch.setattr(approval_dialog, "available", lambda: True)
    monkeypatch.setattr(approval_dialog, "ask", fake_ask)
    D.answers, D.shown = [], []
    return D


def _h(make_harness):
    return make_harness(drafts={"enabled": True, "confirm": "macos"})


async def test_create_draft_after_owner_confirms(make_harness, mailbox, dialog):
    dialog.answers = [approval_dialog.CREATE_DRAFT]
    before = len(mailbox.folders["Drafts"])
    r = await _h(make_harness).call_json("create_draft", to="Leader <leader@club.example>", subject="Picnic kit", body="Hi,\nWhat should we bring?")
    assert r["draft_created"] is True and len(mailbox.folders["Drafts"]) == before + 1
    title, body, buttons = dialog.shown[0]
    assert title == "Email draft (iCloud: me@icloud.com)"
    assert "To: Leader <leader@club.example>" in body and "Subject: Picnic kit" in body and "What should we bring?" in body
    # The safe choice is first: it is the default button and what Escape picks.
    assert buttons == [approval_dialog.SEND_MANUALLY, approval_dialog.CREATE_DRAFT]


@pytest.mark.parametrize("answer, reason", [
    (approval_dialog.SEND_MANUALLY, "chose to send this email manually"),
    ("timeout", "in time"),
    ("error", "could not be shown"),
])
async def test_manual_or_unanswered_saves_nothing_and_returns_text(make_harness, mailbox, dialog, answer, reason):
    dialog.answers = [answer]
    before = len(mailbox.folders["Drafts"])
    r = await _h(make_harness).call_json("create_draft", to="leader@club.example", subject="Picnic kit", body="Hi,\nWhat should we bring?", cc="helper@club.example")
    assert r["draft_created"] is False and reason in r["reason"]
    assert r["to"] == "leader@club.example" and r["cc"] == "helper@club.example" and r["subject"] == "Picnic kit"
    assert r["body"].startswith("Hi,\nWhat should we bring?")
    assert len(mailbox.folders["Drafts"]) == before
    assert not [c for c in mailbox.commands if c[0] == "APPEND"]


async def test_reply_manual_returns_threaded_text(make_harness, mailbox, dialog):
    dialog.answers = [approval_dialog.SEND_MANUALLY]
    r = await _h(make_harness).call_json("reply_draft", folder="INBOX", uid=8, body="Thanks, see you there.")
    assert r["draft_created"] is False and r["subject"] == "Re: Picnic plan"
    assert r["in_reply_to"] == "<t3@club.example>"
    assert r["body"].startswith("Thanks, see you there.") and "> Great, booked." in r["body"]
    assert "save this reply" in dialog.shown[0][1]


async def test_reply_created_after_confirm(make_harness, mailbox, dialog):
    dialog.answers = [approval_dialog.CREATE_DRAFT]
    r = await _h(make_harness).call_json("reply_draft", folder="INBOX", uid=8, body="Thanks, see you there.")
    assert r["draft_created"] is True
    msg = email.message_from_bytes(mailbox.folders["Drafts"][-1].raw)
    assert msg["In-Reply-To"] == "<t3@club.example>"


async def test_confirm_none_saves_without_asking(make_harness, mailbox, dialog):
    r = await make_harness(drafts={"enabled": True, "confirm": "none"}).call_json("create_draft", to="leader@club.example", subject="x", body="y")
    assert r["draft_created"] is True and dialog.shown == []


def test_default_is_to_ask():
    from imap_mcp.config import DraftsConfig

    assert DraftsConfig().confirm == "macos"


def test_escape_returns_first_button():
    cmd = approval_dialog.build_command("t", "b", [approval_dialog.SEND_MANUALLY, approval_dialog.CREATE_DRAFT], 5)
    assert "return item 4 of argv" in cmd[2] and cmd[6] == approval_dialog.SEND_MANUALLY

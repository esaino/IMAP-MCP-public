"""Approval through a native macOS dialog shown by the server (attachments.approval = "macos")."""

from __future__ import annotations

import json

import pytest

from imap_mcp import approval_dialog
from imap_mcp.authz import Grants

pytestmark = pytest.mark.anyio


@pytest.fixture
def dialog(monkeypatch):
    """Fake dialog: queue answers, record what was shown."""

    class D:
        answers: list[str] = []
        shown: list[tuple[str, list[str]]] = []

    def fake_ask(title, body, buttons, timeout_s=120):
        D.shown.append((body, buttons))
        return D.answers.pop(0) if D.answers else "timeout"

    monkeypatch.setattr(approval_dialog, "available", lambda: True)
    monkeypatch.setattr(approval_dialog, "ask", fake_ask)
    D.answers, D.shown = [], []
    return D


def _mac(make_harness, **att):
    return make_harness(attachments={"approval": "macos", **att})


async def _read(h, uid, att):
    return await h.call("read_attachment", folder="INBOX", uid=uid, attachment_id=att)


async def test_allow_once_via_dialog_never_uses_client_prompt(make_harness, dialog):
    h = _mac(make_harness)
    dialog.answers = [approval_dialog.ALLOW_ONCE]
    err, content = await _read(h, 4, "p2")
    assert not err and "Balance 1,234.56" in content[1].text
    assert h.prompts == []  # the chat client was never asked
    body, buttons = dialog.shown[0]
    assert "statement.pdf" in body and "statements@bank.example" in body
    assert buttons[0] == approval_dialog.DENY  # deny is default and cancel button


async def test_works_when_client_cannot_show_prompts(make_harness, dialog):
    h = make_harness(elicitation=False, attachments={"approval": "macos"})
    dialog.answers = [approval_dialog.ALLOW_ONCE]
    err, _ = await _read(h, 4, "p2")
    assert not err


@pytest.mark.parametrize(
    "answer,text",
    [(approval_dialog.DENY, "user declined"), ("timeout", "nobody answered"), ("error", "could not be shown")],
)
async def test_dialog_refusals(make_harness, dialog, tmp_path, answer, text):
    h = _mac(make_harness)
    dialog.answers = [answer]
    err, content = await _read(h, 4, "p2")
    assert err and text in content[0].text
    ev = [json.loads(x) for x in (tmp_path / "state" / "audit.jsonl").read_text().splitlines() if '"attachment_access"' in x]
    assert ev[-1]["decision"] == "deny" and ev[-1]["client_answer"] == f"macos:{answer}"


async def test_allow_this_email_grants_other_attachments(make_harness, dialog):
    h = _mac(make_harness)
    dialog.answers = [approval_dialog.ALLOW_EMAIL]
    assert not (await _read(h, 4, "p2"))[0]
    assert not (await _read(h, 4, "p3"))[0]
    assert len(dialog.shown) == 1


async def test_batch_dialog(make_harness, dialog):
    h = _mac(make_harness)
    dialog.answers = [approval_dialog.ALLOW_LISTED]
    r = await h.call_json("request_attachment_access", folder="INBOX", uids=[4, 5, 6])
    assert sorted(r["granted"]) == [4, 5, 6]
    body, buttons = dialog.shown[0]
    assert "3 email(s)" in body and "recibo" in body and buttons == [approval_dialog.DENY, approval_dialog.ALLOW_LISTED]
    assert not (await _read(h, 5, "p2"))[0]
    assert len(dialog.shown) == 1


async def test_batch_dialog_timeout(make_harness, dialog):
    h = _mac(make_harness)
    dialog.answers = ["timeout"]
    r = await h.call_json("request_attachment_access", folder="INBOX", uids=[4])
    assert r["granted"] == [] and r["approval_not_completed"] is True


async def test_config_deny_rule_still_wins(make_harness, dialog):
    h = _mac(make_harness, rules=[{"sender": "@bank.example", "policy": "deny"}])
    err, content = await _read(h, 4, "p2")
    assert err and "blocked by the configuration" in content[0].text and dialog.shown == []


async def test_client_mode_unchanged(make_harness, dialog):
    h = make_harness(attachments={"approval": "client"})
    h.answers = ["allow_once"]
    assert not (await _read(h, 4, "p2"))[0]
    assert dialog.shown == [] and len(h.prompts) == 1


def test_dialog_text_passed_as_arguments_not_script():
    evil = 'x" & (do shell script "touch /tmp/pwned") & "'
    cmd = approval_dialog.build_command("t", f"Subject: {evil}", [approval_dialog.DENY, approval_dialog.ALLOW_ONCE], 60)
    assert cmd[0:2] == ["osascript", "-e"]
    assert evil not in cmd[2]  # never interpolated into the script
    assert f"Subject: {evil}" in cmd[4:]


def test_default_is_macos():
    from imap_mcp.config import Config, ConfigError, parse_config

    assert Config().attachments.approval == "macos"
    with pytest.raises(ConfigError):
        parse_config({"attachments": {"approval": "whatever"}})


def test_grants_expire(monkeypatch):
    import time as _time

    now = [1000.0]
    monkeypatch.setattr(_time, "monotonic", lambda: now[0])
    g = Grants(ttl_s=60)
    g.grant_messages([("INBOX", 4)])
    assert g.allows("INBOX", 4)
    now[0] += 61
    assert not g.allows("INBOX", 4)

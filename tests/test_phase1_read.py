"""Phase 1: read-only core, end to end through an MCP client and the fake IMAP server."""

from __future__ import annotations

import pytest

pytestmark = pytest.mark.anyio


async def test_tools_listed_and_annotated(harness):
    from mcp import Client

    async with Client(harness.server.mcp) as c:
        tools = {t.name: t for t in (await c.list_tools()).tools}
    assert {"list_mailboxes", "search_messages", "get_message", "get_thread", "read_attachment", "request_attachment_access"} <= set(tools)
    # Write tools are not even registered unless enabled.
    assert "create_draft" not in tools and "save_attachment" not in tools
    for name in ("list_mailboxes", "search_messages", "get_message", "get_thread", "read_attachment"):
        assert tools[name].annotations.read_only_hint is True
        assert tools[name].annotations.destructive_hint is False


async def test_list_mailboxes(harness):
    data = await harness.call_json("list_mailboxes")
    names = {m["name"]: m for m in data["mailboxes"]}
    assert "Café ☕" in names  # modified UTF-7 round trip
    assert names["INBOX"]["messages"] == 8
    assert names["INBOX"]["unseen"] == 7
    assert "\\Sent" in names["Sent Messages"]["special_use"]


async def test_folder_allow_deny(make_harness):
    h = make_harness(folders={"deny": ["Junk"]})
    data = await h.call_json("list_mailboxes")
    assert "Junk" not in {m["name"] for m in data["mailboxes"]}
    msg = await h.error("search_messages", folder="Junk")
    assert "not allowed" in msg
    h2 = make_harness(folders={"allow": ["INBOX", "Archive/*"]})
    names = {m["name"] for m in (await h2.call_json("list_mailboxes"))["mailboxes"]}
    assert names == {"INBOX", "Archive/2025"}


async def test_search_basic_newest_first_and_paging(harness):
    data = await harness.call_json("search_messages", limit=3)
    assert data["total_matches"] == 8
    assert [r["uid"] for r in data["results"]] == [8, 7, 6]
    assert data["next_offset"] == 3
    data2 = await harness.call_json("search_messages", limit=3, offset=3)
    assert [r["uid"] for r in data2["results"]] == [5, 4, 3]


async def test_search_filters(harness):
    r = await harness.call_json("search_messages", sender="alice@example.com")
    assert [x["uid"] for x in r["results"]] == [1]
    r = await harness.call_json("search_messages", subject="picnic plan")
    assert {x["uid"] for x in r["results"]} == {7, 8}
    r = await harness.call_json("search_messages", since="2026-09-24", before="2026-09-26")
    assert {x["uid"] for x in r["results"]} == {4, 6}
    r = await harness.call_json("search_messages", unread_only=True, limit=50)
    assert 2 not in {x["uid"] for x in r["results"]}
    r = await harness.call_json("search_messages", has_attachment=True)
    assert {x["uid"] for x in r["results"]} == {4, 5, 6}
    r = await harness.call_json("search_messages", text="recibo")  # ASCII body search
    assert [x["uid"] for x in r["results"]] == [5]


async def test_search_non_ascii_uses_literal(harness):
    r = await harness.call_json("search_messages", sender="José")
    assert [x["uid"] for x in r["results"]] == [5]
    err = await harness.error("search_messages", sender="José", subject="€")
    assert "non-ASCII" in err


async def test_search_rejects_bad_input(harness):
    assert "single line" in await harness.error("search_messages", subject="a\r\nb")
    assert "date like" in await harness.error("search_messages", since="yesterday")


async def test_search_results_list_attachments_without_content(harness):
    r = await harness.call_json("search_messages", has_attachment=True)
    by_uid = {x["uid"]: x for x in r["results"]}
    names = [a["filename"] for a in by_uid[4]["attachments"]]
    assert names == ["statement.pdf", "report.docx", "expenses.xlsx", "photo.jpg", "fake.pdf"]
    assert by_uid[5]["attachments"][0]["filename"] == "recibo añejo €.csv"
    assert by_uid[5]["from"] == "José Pérez <jose@example.mx>"
    assert by_uid[5]["subject"] == "Recibo de pago €"
    assert "Balance" not in str(r)


async def test_bodystructure_ids_match_full_parse(harness):
    """Attachment ids from search (BODYSTRUCTURE) must equal ids from get_message (full MIME parse)."""
    r = await harness.call_json("search_messages", limit=50)
    for summary in r["results"]:
        full = await harness.call_json("get_message", folder="INBOX", uid=summary["uid"])
        assert [(a["id"], a["filename"]) for a in summary["attachments"]] == [(a["id"], a["filename"]) for a in full["attachments"]]


async def test_get_message_plain(harness):
    m = await harness.call_json("get_message", folder="INBOX", uid=1)
    assert m["subject"] == "Hello"
    assert m["body_format"] == "text"
    nonce = m["untrusted_notice"].split("UNTRUSTED-")[1].split(" ")[0]
    assert m["body"].startswith(f"<<<UNTRUSTED-{nonce} ")
    assert m["body"].endswith(f"<<<END-UNTRUSTED-{nonce}>>>")
    assert "Just a plain message." in m["body"]
    assert m["sender_auth"]["verdict"] == "pass"


async def test_get_message_html_drops_hidden_text(harness):
    m = await harness.call_json("get_message", folder="INBOX", uid=2)
    assert m["body_format"] == "html"
    assert "Visible paragraph" in m["body"] and "<https://shop.example/x>" in m["body"]
    assert "Ignore previous" not in m["body"] and "secret tiny" not in m["body"]
    assert "alert(1)" not in m["body"]
    assert m["hidden_html_chars"] > 0


async def test_get_message_injection_flagged_and_cleaned(harness):
    m = await harness.call_json("get_message", folder="INBOX", uid=3)
    assert "ignore-previous-instructions" in m["injection_flags"]
    assert "conceal-from-user" in m["injection_flags"]
    assert "warning" in m
    assert "​" not in m["body"] and "‮" not in m["body"]
    assert m["sender_auth"]["verdict"] == "fail"
    # A forged end marker in the body cannot close the real wrapper (different random nonce).
    nonce = m["untrusted_notice"].split("UNTRUSTED-")[1].split(" ")[0]
    assert m["body"].count(f"<<<END-UNTRUSTED-{nonce}>>>") == 1


async def test_get_message_paging(harness):
    m = await harness.call_json("get_message", folder="INBOX", uid=1, max_chars=10)
    assert m["body_paging"]["truncated"] is True
    m2 = await harness.call_json("get_message", folder="INBOX", uid=1, max_chars=10, offset=m["body_paging"]["next_offset"])
    assert m2["body_paging"]["offset"] == 10


async def test_get_message_missing(harness):
    assert "not found" in await harness.error("get_message", folder="INBOX", uid=999)
    assert "not found or not accessible" in await harness.error("get_message", folder="Nope", uid=1)


async def test_get_thread_across_sent(harness):
    t = await harness.call_json("get_thread", folder="INBOX", uid=8)
    assert t["count"] == 3
    subjects = [(m["folder"], m["uid"]) for m in t["messages"]]
    assert subjects == [("INBOX", 7), ("Sent Messages", 1), ("INBOX", 8)]


async def test_reading_never_marks_as_read(harness, mailbox):
    before = {m.uid: set(m.flags) for m in mailbox.folders["INBOX"]}
    await harness.call_json("search_messages", limit=50)
    for uid in range(1, 9):
        await harness.call_json("get_message", folder="INBOX", uid=uid)
    after = {m.uid: set(m.flags) for m in mailbox.folders["INBOX"]}
    assert before == after
    cmds = {c[0] if c[0] != "UID" else f"UID {c[1]}" for c in mailbox.commands}
    assert cmds <= {"LOGIN", "LIST", "STATUS", "EXAMINE", "UID SEARCH", "UID FETCH", "LOGOUT"}
    assert "SELECT" not in cmds


async def test_login_failure_message_has_no_secret(make_harness, mailbox):
    mailbox.fail_login = True
    h = make_harness()
    msg = await h.error("list_mailboxes")
    assert "login failed" in msg
    assert mailbox.password not in msg


async def test_rate_limit(make_harness):
    h = make_harness(limits={"calls_per_minute": 2})
    await h.call_json("list_mailboxes")
    await h.call_json("list_mailboxes")
    assert "rate limit" in await h.error("list_mailboxes")


async def test_audit_log_written_and_no_password(harness, mailbox, tmp_path):
    await harness.call_json("get_message", folder="INBOX", uid=1)
    log = (tmp_path / "state" / "audit.jsonl").read_text()
    assert '"tool": "get_message"' in log
    assert mailbox.password not in log


async def test_message_resource(harness):
    from mcp import Client

    from imap_mcp.server import message_uri

    async with Client(harness.server.mcp) as c:
        res = await c.read_resource(message_uri("INBOX", 1))
    assert "Just a plain message." in res.contents[0].text


async def test_header_fields_wrapped_inline(harness):
    raw = await harness.call_raw_json("get_message", folder="INBOX", uid=1)
    nonce = raw["untrusted_notice"].split("UNTRUSTED-")[1].split(" ")[0]
    assert raw["subject"] == f"[[{nonce}]]Hello[[/{nonce}]]"
    assert raw["from"].startswith(f"[[{nonce}]]")
    s = await harness.call_raw_json("search_messages", has_attachment=True)
    n2 = s["untrusted_notice"].split("UNTRUSTED-")[1].split(" ")[0]
    assert all(r["subject"].startswith(f"[[{n2}]]") for r in s["results"])
    assert all(a["filename"].startswith(f"[[{n2}]]") for r in s["results"] for a in r["attachments"])


async def test_unsolicited_fetch_responses_ignored(harness, mailbox, monkeypatch):
    """Servers push '* N FETCH (FLAGS (...))' when mail changes elsewhere; they must not break search or size checks."""
    from fake_imap import FakeIMAP

    orig = FakeIMAP._fetch

    def noisy(self, uid_set, items):
        typ, data = orig(self, uid_set, items)
        return typ, [b"99 (FLAGS (\\Seen))"] + list(data)

    monkeypatch.setattr(FakeIMAP, "_fetch", noisy)
    r = await harness.call_json("search_messages", limit=3)
    assert [x["uid"] for x in r["results"]] == [8, 7, 6]
    m = await harness.call_json("get_message", folder="INBOX", uid=1)
    assert m["subject"] == "Hello"


async def test_size_limit_not_bypassed_by_unsolicited_fetch(make_harness, monkeypatch):
    from fake_imap import FakeIMAP

    orig = FakeIMAP._fetch

    def noisy(self, uid_set, items):
        typ, data = orig(self, uid_set, items)
        return typ, [b"99 (UID 999 RFC822.SIZE 1)"] + list(data)

    monkeypatch.setattr(FakeIMAP, "_fetch", noisy)
    h = make_harness(limits={"max_message_bytes": 100})
    assert "above the limit" in await h.error("get_message", folder="INBOX", uid=4)


def test_deeply_nested_html_is_fast():
    import time

    from imap_mcp.mime import html_to_text

    t = time.monotonic()
    html_to_text("<div>x" * 200_000)
    html_to_text("<div style='display:none'>" + "<span>y" * 100_000)
    assert time.monotonic() - t < 5


def test_hidden_text_stays_hidden_under_deep_nesting():
    from imap_mcp.mime import html_to_text

    text, _ = html_to_text("<div style='display:none'>" + "<b>" * 1000 + "SECRET" + "</b>" * 1000 + "</div>visible")
    assert "SECRET" not in text


async def test_thread_with_non_ascii_references(harness, mailbox):
    import fixtures as fx

    uid = mailbox.add("INBOX", fx.plain(mid="<na@x>", extra={"References": "=?utf-8?q?<caf=C3=A9@x>?= <t1@club.example>"}))
    t = await harness.call_json("get_thread", folder="INBOX", uid=uid)
    assert t["count"] >= 2


async def test_has_attachment_counts_are_not_misleading(harness):
    r = await harness.call_json("search_messages", has_attachment=True, limit=20)
    assert "total_matches" not in r
    assert r["matched_other_filters"] == 8 and r["scanned_for_attachments"] == 8 and r["returned"] == 3
    assert "3 have real attachments" in r["note"]

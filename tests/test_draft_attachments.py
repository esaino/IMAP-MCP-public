"""Draft attachments: local files from drafts.attachment_dirs only (deny by default), typed by content, safely named."""

from __future__ import annotations

import email
import email.policy
import os

import pytest

import fixtures as fx
from imap_mcp import approval_dialog
from imap_mcp.config import ConfigError, parse_config
from imap_mcp.drafts import safe_filename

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


@pytest.fixture
def outbox(tmp_path):
    d = tmp_path / "outbox"
    d.mkdir()
    return d


def _h(make_harness, outbox, **drafts):
    return make_harness(drafts={"enabled": True, "attachment_dirs": [str(outbox)], **drafts})


def _write(path, data: bytes):
    path.write_bytes(data)
    return str(path)


def _parts(raw: bytes):
    msg = email.message_from_bytes(raw, policy=email.policy.default)
    return msg, list(msg.iter_attachments())


def _appends(mailbox):
    return [c for c in mailbox.commands if c[0] == "APPEND"]


# ------------------------------------------------------------------ end to end


async def test_expense_claim_with_four_pdfs(make_harness, mailbox, outbox, dialog):
    files = {
        "Expense claim form.pdf": fx.make_pdf(["Expense claim", "Total 123.45 GBP"]),
        "Receipt 1 train.pdf": fx.make_pdf(["Train 45.00"]),
        "Receipt 2 hotel.pdf": fx.make_pdf(["Hotel 60.00"]),
        "Receipt 3 dinner.pdf": fx.make_pdf(["Dinner 18.45"]),
    }
    paths = [_write(outbox / n, d) for n, d in files.items()]
    dialog.answers = [approval_dialog.CREATE_DRAFT]
    r = await _h(make_harness, outbox, confirm="macos").call_json(
        "create_draft", to="payroll@example.com", subject="Expense claim", body="Hi,\nPlease find my claim attached.", attachments=paths
    )
    assert r["draft_created"] is True and [a["filename"] for a in r["attachments"]] == list(files)
    assert all("path" not in a for a in r["attachments"])
    msg, atts = _parts(mailbox.folders["Drafts"][-1].raw)
    assert msg.get_content_type() == "multipart/mixed"
    assert msg.get_body(("plain",)).get_content().replace("\r\n", "\n").startswith("Hi,\nPlease find my claim attached.")
    assert [(a.get_filename(), a.get_content_type()) for a in atts] == [(n, "application/pdf") for n in files]
    assert [a.get_content() for a in atts] == list(files.values())
    # The dialog listed every attachment before anything was saved.
    body = dialog.shown[0][1]
    assert "with attachments" in body and "Attachments (4," in body
    for n in files:
        assert f"• {n} (" in body
    assert [c[0] for c in mailbox.commands if c[0] in ("APPEND", "STORE", "EXPUNGE", "COPY", "SELECT")] == ["APPEND"]


async def test_reply_with_attachment_stays_threaded(make_harness, mailbox, outbox):
    p = _write(outbox / "notes.txt", "Kit list: tent, stove\n".encode())
    r = await _h(make_harness, outbox).call_json("reply_draft", folder="INBOX", uid=8, body="Kit list attached.", attachments=[p])
    msg, atts = _parts(mailbox.folders["Drafts"][-1].raw)
    assert r["draft_created"] and msg["In-Reply-To"] == "<t3@club.example>" and msg["Subject"] == "Re: Picnic plan"
    body = msg.get_body(("plain",)).get_content().replace("\r\n", "\n")
    assert body.startswith("Kit list attached.") and "> Great, booked." in body
    assert [(a.get_filename(), a.get_content_type()) for a in atts] == [("notes.txt", "text/plain")]


async def test_relative_path_is_inside_first_allowed_dir(make_harness, mailbox, outbox):
    (outbox / "claims").mkdir()
    _write(outbox / "claims" / "form.pdf", fx.make_pdf(["form"]))
    await _h(make_harness, outbox).call_json("create_draft", to="a@b.example", subject="x", body="y", attachments=["claims/form.pdf"])
    assert _parts(mailbox.folders["Drafts"][-1].raw)[1][0].get_filename() == "form.pdf"


async def test_manual_choice_returns_attachment_list(make_harness, mailbox, outbox, dialog):
    p = _write(outbox / "receipt.pdf", fx.make_pdf(["r"]))
    dialog.answers = [approval_dialog.SEND_MANUALLY]
    r = await _h(make_harness, outbox, confirm="macos").call_json("create_draft", to="a@b.example", subject="x", body="y", attachments=[p])
    assert r["draft_created"] is False and r["body"].startswith("y")
    assert r["attachments"][0]["filename"] == "receipt.pdf" and r["attachments"][0]["path"] == os.path.realpath(p)
    assert "attach them" in r["note"] and not _appends(mailbox)


async def test_dialog_keeps_attachment_list_when_body_is_long(make_harness, outbox, dialog):
    paths = [_write(outbox / f"{'very long receipt name ' * 4}{i}.pdf", fx.make_pdf([str(i)])) for i in range(10)]
    dialog.answers = [approval_dialog.SEND_MANUALLY]
    await _h(make_harness, outbox, confirm="macos").call_json("create_draft", to="a@b.example", subject="x", body="z" * 5000, attachments=paths)
    body = dialog.shown[0][1]
    assert len(body) <= approval_dialog.MAX_BODY and body.count("• ") == 10 and "Subject: x" in body


async def test_audit_records_attachment_hashes(make_harness, outbox):
    import hashlib
    import json

    data = fx.make_pdf(["r"])
    h = _h(make_harness, outbox)
    await h.call_json("create_draft", to="a@b.example", subject="x", body="y", attachments=[_write(outbox / "r.pdf", data)])
    events = [json.loads(line) for line in h.server.audit.path.read_text().splitlines()]
    saved = next(e for e in events if e["event"] == "draft_saved")
    assert saved["attachments"][0]["sha256"] == hashlib.sha256(data).hexdigest()


# ------------------------------------------------------------------ where files may come from


async def test_attachments_denied_by_default(make_harness, mailbox, outbox):
    p = _write(outbox / "r.pdf", fx.make_pdf(["r"]))
    h = make_harness(drafts={"enabled": True})
    assert "attachment_dirs" in await h.error("create_draft", to="a@b.example", subject="x", body="y", attachments=[p])
    assert not _appends(mailbox)


async def test_outside_allowed_dir_refused(make_harness, mailbox, outbox, tmp_path):
    other = _write(tmp_path / "secret.pdf", fx.make_pdf(["secret"]))
    h = _h(make_harness, outbox)
    for p in (other, str(outbox / ".." / "secret.pdf"), "../secret.pdf", str(outbox)):
        assert "outside the allowed folders" in await h.error("create_draft", to="a@b.example", subject="x", body="y", attachments=[p])
    assert not _appends(mailbox)


async def test_symlink_out_of_allowed_dir_refused(make_harness, outbox, tmp_path):
    target = _write(tmp_path / "secret.pdf", fx.make_pdf(["secret"]))
    os.symlink(target, outbox / "innocent.pdf")
    os.symlink(tmp_path, outbox / "dir")
    h = _h(make_harness, outbox)
    for p in ("innocent.pdf", "dir/secret.pdf"):
        assert "outside the allowed folders" in await h.error("create_draft", to="a@b.example", subject="x", body="y", attachments=[p])


async def test_hidden_files_and_non_files_refused(make_harness, outbox):
    (outbox / ".private").mkdir()
    _write(outbox / ".private" / "r.pdf", fx.make_pdf(["r"]))
    _write(outbox / ".hidden.pdf", fx.make_pdf(["r"]))
    (outbox / "folder").mkdir()
    os.mkfifo(outbox / "pipe.pdf")
    h = _h(make_harness, outbox)
    for p, err in ((".private/r.pdf", "hidden"), (".hidden.pdf", "hidden"), ("folder", "not a regular file"), ("pipe.pdf", "not a regular file"), ("missing.pdf", "not found")):
        assert err in await h.error("create_draft", to="a@b.example", subject="x", body="y", attachments=[p])


# ------------------------------------------------------------------ limits


async def test_count_and_size_limits(make_harness, outbox):
    paths = [_write(outbox / f"r{i}.pdf", fx.make_pdf([str(i)])) for i in range(3)]
    big = _write(outbox / "big.txt", b"a" * 5000)
    h = _h(make_harness, outbox, max_attachments=2, max_attachment_bytes=4000, max_total_attachment_bytes=4000)
    assert "too many attachments" in await h.error("create_draft", to="a@b.example", subject="x", body="y", attachments=paths)
    assert "too large" in await h.error("create_draft", to="a@b.example", subject="x", body="y", attachments=[big])
    assert "same file" in await h.error("create_draft", to="a@b.example", subject="x", body="y", attachments=[paths[0], "r0.pdf"])
    two = [_write(outbox / f"t{i}.txt", b"b" * 2500) for i in range(2)]
    assert "in total" in await h.error("create_draft", to="a@b.example", subject="x", body="y", attachments=two)


# ------------------------------------------------------------------ types


@pytest.mark.parametrize(
    "name, data, err",
    [
        ("invoice.pdf", b"MZ\x90\x00 really an exe", "executables"),
        ("run.txt", b"#!/bin/sh\nrm -rf ~\n", "executables"),
        ("invoice.pdf", b"just text pretending", "unsupported file type"),
        ("report.docx", fx.make_pdf(["pdf with a docx name"]), "content is PDF"),
        ("bundle.zip", b"PK\x03\x04garbage", "corrupt zip"),
        ("archive.pdf", None, "zip archives"),
        ("macro.docx", None, "macro-enabled"),
        ("legacy.doc", b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1 old office", "unsupported file type"),
        ("latin1.txt", "café".encode("latin-1"), "UTF-8"),
        ("empty.pdf", b"", "empty"),
    ],
)
async def test_unsafe_or_mismatched_types_refused(make_harness, outbox, name, data, err):
    import io
    import zipfile

    if data is None:
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w") as zf:
            zf.writestr("word/document.xml" if "macro" in name else "notes.txt", "x")
            if "macro" in name:
                zf.writestr("word/vbaProject.bin", "x")
        data = buf.getvalue()
    p = _write(outbox / name, data)
    assert err in await _h(make_harness, outbox).error("create_draft", to="a@b.example", subject="x", body="y", attachments=[p])


async def test_office_and_image_types(make_harness, mailbox, outbox):
    paths = [_write(outbox / "r.docx", fx.make_docx()), _write(outbox / "s.xlsx", fx.make_xlsx()), _write(outbox / "p.JPG", fx.make_jpeg_with_exif())]
    await _h(make_harness, outbox).call_json("create_draft", to="a@b.example", subject="x", body="y", attachments=paths)
    types = [a.get_content_type() for a in _parts(mailbox.folders["Drafts"][-1].raw)[1]]
    assert types == [
        "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
        "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
        "image/jpeg",
    ]


# ------------------------------------------------------------------ filenames


async def test_hostile_filename_cannot_inject_headers(make_harness, mailbox, outbox):
    h = _h(make_harness, outbox)
    # A name with a line break never even gets past the path check.
    crlf = _write(outbox / 'a\r\nBcc: x@evil.example.pdf', fx.make_pdf(["r"]))
    assert "single line" in await h.error("create_draft", to="a@b.example", subject="x", body="y", attachments=[crlf])
    p = _write(outbox / 'evil"; Bcc= x@evil.example; a=\u202e.pdf', fx.make_pdf(["r"]))
    await h.call_json("create_draft", to="a@b.example", subject="x", body="y", attachments=[p])
    raw = mailbox.folders["Drafts"][-1].raw
    msg, atts = _parts(raw)
    assert msg["Bcc"] is None and b"Bcc:" not in raw
    fn = atts[0].get_filename()
    assert fn.endswith(".pdf") and not any(c in fn for c in "\"';=\r\n\u202e")


@pytest.mark.parametrize(
    "name, expected",
    [
        ("Receipt 1 (train).pdf", "Receipt 1 (train).pdf"),
        ("Recibo café.pdf", "Recibo café.pdf"),
        ("invoice‮fdp.exe", "invoice_fdp.exe"),  # right-to-left override cannot disguise the extension
        ('a"b;c\r\nd.pdf', "a_b_c_d.pdf"),
        ("../../etc/passwd", "passwd"),
        ("....", "attachment"),
        ("x" * 300 + ".pdf", "x" * 116 + ".pdf"),
    ],
)
def test_safe_filename(name, expected):
    assert safe_filename(name) == expected


# ------------------------------------------------------------------ config


@pytest.mark.parametrize("dirs", [["/"], ["~"], ["relative/folder"], [""]])
def test_broad_or_relative_attachment_dirs_rejected(dirs):
    with pytest.raises(ConfigError):
        parse_config({"account": {"username": "me@icloud.com"}, "drafts": {"attachment_dirs": dirs}})


def test_attachments_off_by_default():
    from imap_mcp.config import DraftsConfig

    assert DraftsConfig().attachment_dirs == []

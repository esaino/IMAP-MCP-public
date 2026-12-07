# IMAP-MCP Roadmap

A purpose-built MCP server for iCloud Mail over IMAP. Read-only first, attachments behind explicit authorisation, sending only much later and behind confirmation.

Status (December 2026): Phases 0 to 4 built, tested against a fake IMAP server, independently reviewed and validated against real iCloud Mail. Yahoo support added (fake-server tests only). Phases 5 and 6 are not planned. The threat model is in [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md).

## Principles

1. **Client-agnostic.** Talks to iCloud's IMAP/SMTP directly. Switching from Mail.app to Outlook or anything else changes nothing.
2. **Read-only is enforced in code, not config.** Phases 1 to 3 contain no code that deletes, moves, flags or sends. Always fetch with `BODY.PEEK[]` so reading never marks mail as read.
3. **Email content is untrusted data.** Every body and attachment is wrapped in nonce-tagged markers, cleaned of invisible characters and labelled as untrusted.
4. **Reading and sending never happen in the same step.** No tool both reads and sends data out.
5. **Small and auditable.** Few dependencies, pinned versions, no code you cannot review in one sitting.
6. **Secrets stay in the macOS Keychain.** Never in config, env files, logs or error messages.

## Landscape summary (why build our own)

| Project | Strength | Gap for us |
|---|---|---|
| ni-c/imap-mcp (TS) | Best security design: read-only default, tool allow/deny lists, nonce-wrapped content, attachment extraction | About 1 star, TypeScript, young |
| ai-zerolab/mcp-email-server (Py) | Most popular Python option, keyring support | No documented read-only mode or attachment reading |
| codefuturist/email-mcp (TS) | 47 tools, resources, prompts, IDLE watcher | No read-only mode, attachments only as base64 |
| hugoheinzson/imap-2-mcp (Py) | PDF/DOCX/XLSX text, attachment search, drafts only | Small project |
| klodr/gmail-mcp (TS) | Recipient allowlist, path jails, audit log, dry run | Gmail only |

Several popular projects were archived in 2026, and a malicious MCP server (`postmark-mcp`, Sep 2025) quietly BCC'd every sent email to an attacker. Both are good reasons to own the code.

## Phase 0: Foundations

- Python project managed with `uv`, official `mcp` SDK (FastMCP), stdlib `imaplib` and `email`.
- Config file (`~/.config/imap-mcp/config.toml`): host, username, allowed folders, limits. No secrets.
- Password read from the Keychain (`security find-generic-password`), removed from memory after login is established.
- Audit log to a local file (tool name, folder, UID, timestamp), never shown to the model.
- Test suite against a fake IMAP server, plus a manual smoke test script.
- Register with Claude Code (`claude mcp add`).

## Phase 1: Read-only core

Tools (all annotated `readOnlyHint: true`):

- `list_mailboxes`: folders with counts.
- `search_messages`: by folder, sender, recipient, subject, text, date range, unread, has-attachment. Returns summaries plus attachment metadata (name, type, size, ID), never attachment content.
- `get_message`: headers and body as clean text (HTML converted), with an attachment list.
- `get_thread`: messages sharing a thread, by References / In-Reply-To.

Safeguards: nonce-wrapped content, zero-width and bidi characters stripped, result and body size caps with paging, TLS certificate verification, per-folder allowlist.

## Phase 2: Attachments behind authorisation

Attachment metadata is always visible. Content needs authorisation through three layers:

1. **Policy in config** per folder or sender: `deny`, `ask` (default) or `allow`.
2. **Ask at call time** with MCP elicitation (Claude Code supports it): "Claude wants to read `invoice.pdf` (240 KB) from your bank, 12 Sep. Allow once / Allow for this message / Deny." After a search, `request_attachment_access` asks once for the whole result set, which covers "I authorize it in the search".
3. **Fallback** for clients without elicitation: Claude Code's normal per-tool approval on `read_attachment`.

Tools:

- `read_attachment`: extracts text in memory. PDF (`pypdf`), DOCX (`python-docx`), XLSX/CSV (`openpyxl`), plain text, HTML. Images returned as MCP image content so Claude can see them. Output capped with paging.
- OCR for scanned PDFs and images using the macOS Vision framework (`pyobjc`), installed as an optional `ocr` extra. Used only when a PDF has no text layer. On non-Mac systems the server skips OCR and returns page images instead.
- `save_attachment` (optional, off by default): writes to one jail folder only, no symlinks, no overwriting.

Safeguards: type allowlist checked by magic bytes, not the file name; size, page and time limits on parsing; never executes or opens files in other apps; no macros.

## Phase 3: Hardening and quality

- Show SPF, DKIM and DMARC results from the `Authentication-Results` header, so spoofed senders are visible.
- Flag likely prompt-injection text in bodies and attachments (flag, do not silently drop).
- MCP resources for mailboxes and messages (`imap://INBOX/{uid}`).
- Rate limits and a request budget per session.

## Phase 4: Drafts (the safe path to "sending")

- `create_draft` / `reply_draft`: writes the email into iCloud's Drafts folder with IMAP `APPEND`. You review and press send in your own mail client, whichever it is.
- Covers most of the value of sending with almost none of the risk. Tool annotated as a write, off by default.
- Confirmation dialog before every draft (2026-10-07): create it, or get the text back and send it manually.
- Attachments from local files (2026-10-07): only from `drafts.attachment_dirs` (deny by default), count and size caps, type from content, sanitised names, listed in the confirmation dialog.

## Phase 5: Sending (only if drafts are not enough)

- `send_email` over SMTP, disabled unless turned on in config.
- Mandatory elicitation showing the full recipients, subject and body before sending. No send if the client cannot ask.
- Recipient allowlist, daily cap, dry-run mode, header sanitisation (CRLF injection).
- Outgoing attachments only from the folders in `drafts.attachment_dirs` (already enforced for drafts).
- Consider: sending disabled in any session where attachments or untrusted content were read (breaks the "lethal trifecta").

## Phase 6: Nice to have

- Local full-text index (SQLite FTS5) for fast search, including inside attachments.
- `find_unreplied`, calendar invite (ICS) extraction, newsletter/unsubscribe detection.
- Multiple accounts. Note: Outlook.com and Microsoft 365 accounts need OAuth, not app passwords. Using the Outlook app with iCloud needs nothing extra.

## Decisions

- 2026-09-29: Attachment policy is `ask` everywhere for now. No `allow` rules.
- 2026-09-29: Drafts (Phase 4) are the ceiling. Phase 5 (sending) and Phase 6 are not built until the owner explicitly says so.
- 2026-09-29: OCR included in Phase 2 via macOS Vision, as an optional Mac-only extra.
- 2026-10-07: Drafts may carry attachments, because common tasks (for example an expense claim with receipts) cannot be drafted without them. Local files from an allow-listed folder only; still no sending.

> **Historical record.** This is the brief given to the AI coding agent that built Phases 0 to 4 on 2026-09-29, kept unchanged to show how the work was scoped and bounded. Some details have since moved on (for example the threat model now lives in `docs/THREAT_MODEL.md`).

# Goal: build IMAP-MCP through Phase 4 of ROADMAP.md

Build a Python MCP server that gives Claude safe access to an iCloud Mail account over IMAP.
Implement **Phases 0, 1, 2, 3 and 4** of [ROADMAP.md](ROADMAP.md) (read it first; its
Principles and Decisions sections are binding). Do **not** implement Phase 5 (sending) or
Phase 6. The owner is away; work unattended and leave the repo in a clean, tested state.

## Hard rules (never break these)

1. **No real mail account.** Never connect to iCloud or any real IMAP/SMTP server, never call
   `security` or read the macOS Keychain, never ask for or invent real credentials. Everything is
   tested against an in-process fake IMAP server or a fake client with fixture emails.
2. **No sending code.** No SMTP, no `smtplib` import, no tool that sends mail. Phase 4 drafts are
   saved with IMAP `APPEND` to the Drafts folder only.
3. **Read-only by construction** in Phases 1 to 3: no code path that issues `STORE`, `EXPUNGE`,
   `MOVE`, `COPY`, `DELETE`, `CREATE` or `RENAME`. Always fetch with `BODY.PEEK[...]`. Add a test
   that scans the source to prove it (the only allowed write is `APPEND` in the drafts module).
4. **Attachments default to `ask`** everywhere. Content is only returned after authorization.
   If the client does not support elicitation, the tool refuses with a clear message (never
   silently allows). There is no `allow` rule in the default config.
5. Do not change anything outside this repository. Do not edit `~/.claude*`, do not run
   `claude mcp add`, do not push to git remotes. Local commits are fine.
6. Avoid em dashes in docs and messages.

## Tech choices

- Python 3.12 via `uv` (already installed; `uv python install 3.12` is done). `pyproject.toml`
  with a `src/imap_mcp/` layout, console script `imap-mcp`. Pin dependency lower bounds.
- Official MCP Python SDK (`mcp`, FastMCP), stdio transport. Use `ctx.elicit()` for
  authorization prompts and set tool annotations (`readOnlyHint`, `destructiveHint`,
  `openWorldHint`) on every tool.
- stdlib `imaplib` and `email` for IMAP and MIME. Keep the IMAP layer behind a small interface so
  tests can inject a fake.
- Attachments: `pypdf`, `python-docx`, `openpyxl`; HTML to text with the stdlib or a small, well
  maintained library. OCR through macOS Vision with `pyobjc-framework-Vision` (and Quartz) as an
  **optional extra** `ocr`, used only when a PDF page has no text layer; if unavailable, return
  the page as an image instead. Rendering PDF pages to images may use `pypdfium2`.
- `pytest` for tests. `uv run pytest -q` must pass after every task.

## Functional scope

**Phase 0**: config at `~/.config/imap-mcp/config.toml` (path overridable by env var
`IMAP_MCP_CONFIG`; tests use a temp path) with host `imap.mail.me.com`, port 993, username,
folder allowlist, limits, attachment policy, `drafts.enabled = false`. Password from the macOS
Keychain via a `SecretProvider` interface (real one shells out to
`security find-generic-password -s imap-mcp -a <username> -w`; tests use a fake). Password never
logged, never in errors, never in tool output. Audit log (JSON lines) to a file in
`~/.local/state/imap-mcp/` (overridable), never returned to the model. TLS with certificate
verification. A `imap-mcp check` subcommand that tests login and lists folders (for the owner to
run later).

**Phase 1**: tools `list_mailboxes`, `search_messages`, `get_message`, `get_thread`, as described
in ROADMAP.md. Search filters: folder, from, to, subject, text, since, before, unread,
has_attachment, limit. Results include attachment metadata (id, filename, type, size) and never
attachment content. Bodies: prefer text/plain, else HTML converted to text. Wrap every piece of
email-derived content in untrusted markers with a random per-call nonce, strip zero-width and
bidi control characters, cap sizes with paging (offset/limit or page tokens). Decode RFC 2047
headers and odd charsets robustly; never crash on malformed mail.

**Phase 2**: `read_attachment` (text extraction for PDF, DOCX, XLSX, CSV, TXT, HTML; images
returned as MCP image content; OCR fallback as above) and `save_attachment` (disabled by default,
jail directory only, no symlink following, never overwrite). Authorization flow: policy lookup by
folder and sender (`deny` / `ask` / `allow`, default `ask`); on `ask`, elicit with filename, size,
sender, date and subject, offering allow once / allow all attachments of this message / deny.
Support authorizing a whole search result set in one prompt (for example a
`search_messages(..., request_attachment_access=True)` flow or a dedicated tool; design it and
document it), scoped to that session and those message ids only. Type allowlist by magic bytes,
not file extension. Limits on bytes, pages, characters and parse time. Never execute files.

**Phase 3**: parse `Authentication-Results` and show SPF, DKIM and DMARC verdicts in message
output; flag (do not remove) likely prompt-injection phrases; MCP resources for mailboxes and
messages; per-session rate limit.

**Phase 4**: `create_draft` and `reply_draft` (correct `In-Reply-To` / `References`, quoted
original), appended to the Drafts folder with the `\Draft` flag. Disabled unless
`drafts.enabled = true`. Plain text only, no attachments. Annotated as a non-destructive write.

## Deliverables

- Working package, tests covering each phase (including fake IMAP end to end, malformed MIME,
  injection wrapping, authorization allow/deny/unsupported paths, read-only source scan).
- `README.md`: what it does, security model, setup steps for the owner (create an Apple
  app-specific password, `security add-generic-password -s imap-mcp -a you@icloud.com -w`,
  write config, `imap-mcp check`, then the exact `claude mcp add` command to run themselves).
- `SECURITY.md`: threat model (prompt injection, exfiltration, malicious files, credential scope,
  third-party personal data) and how each is handled.
- `STATE.md`: what is done, what is untested against real iCloud, next steps.
- Update ROADMAP.md status line when finished.

## Done means

`uv run pytest -q` passes, the server starts over stdio and lists its tools in a smoke test, all
five phases' tools exist as specified, and the docs above are written.

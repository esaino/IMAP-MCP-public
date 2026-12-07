# IMAP-MCP

A local [Model Context Protocol](https://modelcontextprotocol.io) server that lets an AI assistant read a personal mailbox (iCloud Mail, Yahoo Mail or any IMAP account) under permissions the mailbox owner controls.

> **Status: first public release (0.1).** A personal project, shared as a starting point. It works for my own use on macOS; expect rough edges, and read the limitations below before pointing it at a mailbox you care about.

The main design question is how much an agent should be allowed to do with private data and untrusted input, and who decides each time it wants to do more. The answer here is a ladder of permissions:

| Step | What the agent can do | Who decides |
|---|---|---|
| Read | List folders, search, read message bodies and threads. Never changes the mailbox | Enforced in code |
| Attachments | Read the content of one attachment, or of one email's attachments | The owner, in a native macOS dialog, every time |
| Drafts | Save a draft to the Drafts folder, optionally with local files from an allow-listed folder | Off by default; the owner confirms each draft in a native dialog |
| Send | Nothing. There is no sending code | Not built, by design |

Email is treated as hostile input throughout: anyone on the internet can put text in front of the model, so nothing an email says can widen what the agent is allowed to do.

## Threat model in brief

A mailbox combines the three ingredients of the "lethal trifecta": private data, content written by strangers, and (if you allow it) a way to send data out. The design removes or gates the third and makes the first two as hard to abuse as possible.

| Threat | Design response |
|---|---|
| Prompt injection in an email or attachment | Bodies and attachment text wrapped in markers with a per-call random nonce and labelled as data; invisible, bidi and control characters stripped; hidden HTML and Word content removed and counted; likely injection phrases flagged (not silently removed) so the owner sees the attempt. Above all, there is no tool to send, forward, delete or move, so a successful injection has nothing dangerous to call |
| Exfiltration | No SMTP code (a test fails if `smtplib` appears). Drafts only, off by default, each confirmed in a dialog that lists recipients and attachments. Draft attachments only from folders the owner lists, checked after resolving symlinks |
| Reading attachments behind the owner's back | Attachment content is gated by an approval the model cannot answer: a native macOS dialog shown by the server process itself, outside the chat. Deny is the default button, no answer means deny, and grants expire |
| Mailbox changes | IMAP `EXAMINE` and `BODY.PEEK` only, so reading never even marks mail as read. A test walks the source and fails on any IMAP write command outside the drafts module |
| Malicious files | Type from magic bytes, never the file name; parsing in a separate process with a timeout; size, page, pixel and zip-bomb limits; executables, archives and macro-capable Office formats refused; images re-encoded to strip EXIF |
| Spoofed senders | SPF, DKIM and DMARC verdicts read only from the receiving provider's own `Authentication-Results` headers, shown to the model and in approval dialogs |
| Credential exposure | Password in the macOS Keychain only, read at login; never in config, environment, logs, audit entries or tool output (tested) |

The full threat model, with residual risks, is in [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md). To report a vulnerability, see [SECURITY.md](SECURITY.md).

## Design choices

- **Read-only first, enforced in code, not configuration.** IMAP has no read-only credential: an app password grants full mailbox access. So the guarantee has to live in the code, and a test proves it.
- **Approval outside the model's reach.** MCP clients can ask the user through elicitation, but support varies and some clients cancel the prompt without showing it. A native dialog raised by the server works with any client, and neither the model nor a malicious email can answer it. Email text is passed to the dialog as arguments, never interpolated into the script. The client prompt is still available (`attachments.approval = "client"`), and a client that cannot show it gets a refusal, never a silent allow.
- **Write tools are invisible until enabled.** `create_draft`, `reply_draft` and `save_attachment` are not registered at all unless the owner turns them on, so the model cannot even see them.
- **Drafts are the ceiling.** The agent can prepare an email; a person presses send in their own mail app. The draft dialog's default button is "I'll send it myself", which saves nothing and hands the full text back.
- **Explicit grants over implicit ones.** Batch access (`request_attachment_access`) takes an explicit list of up to 20 emails and shows every one in the dialog, so a new email arriving between prompt and grant is never covered by accident.
- **An audit trail the model never sees.** Every tool call and every approval decision goes to a local JSON-lines log.
- **One server per account.** Each mailbox has its own config, Keychain item, audit log and dialogs that name the account.

## Tools

| Tool | What it does | Enabled |
|---|---|---|
| `list_mailboxes` | Folders with message and unread counts | always |
| `search_messages` | Search one folder by sender, recipient, subject, text, dates, unread, has-attachment. Newest first, paged. Lists attachments (name, type, size), never their content | always |
| `get_message` | Headers, sender authentication verdict, attachment list, body as clean text, paged | always |
| `get_thread` | The conversation (this folder plus Sent), oldest first | always |
| `request_attachment_access` | One approval dialog covering the attachments of up to 20 listed emails | always |
| `read_attachment` | Text from PDF (with macOS OCR for scanned pages), Word, Excel, CSV, text and HTML; images returned for the model to see. Asks first | always |
| `save_attachment` | Save an attachment into one download folder. Asks first | `attachments.save_enabled = true` |
| `create_draft`, `reply_draft` | Save a plain-text draft (threaded for replies), optionally with local files attached. Asks first. Never sends | `drafts.enabled = true`; attachments also need `drafts.attachment_dirs` |

## Running it

Requirements: macOS (the Keychain, the approval dialogs and OCR use macOS services), Python 3.12 and [uv](https://docs.astral.sh/uv/).

1. **Install.**
   ```bash
   git clone https://github.com/esaino/IMAP-MCP-public.git
   cd IMAP-MCP-public
   uv sync --extra ocr
   ```
   If the folder is inside iCloud Drive (for example `~/Documents`), create the virtual environment as `.venv.nosync` with a `.venv` symlink to it first, because iCloud hides files in a normal `.venv` and Python then ignores them.

2. **Create an app-specific password** for your mail provider. For iCloud: [account.apple.com](https://account.apple.com), **Sign-In and Security**, **App-Specific Passwords**. You can revoke it there at any time.

3. **Store it in the Keychain.** For iCloud use your primary `@icloud.com` address as the account, even if you mostly use a custom domain (iCloud rejects custom-domain IMAP logins; set `drafts.from_address` to draft from the custom domain).
   ```bash
   security add-generic-password -s imap-mcp -a you@icloud.com -w
   ```
   It prompts for the password, so it never reaches your shell history.

4. **Write the config** and set `account.username`. The file holds no secrets and rejects unknown keys.
   ```bash
   .venv/bin/imap-mcp init-config            # or: init-config --provider yahoo
   ```
   It is written to `~/.config/imap-mcp/config.toml` (or `$IMAP_MCP_CONFIG`) and documents every option: folder allow and deny lists, attachment rules (`deny`, `ask`, `allow`; default `ask`, no `allow` rules shipped), limits and drafts.

5. **Check the connection.**
   ```bash
   .venv/bin/imap-mcp check
   ```

6. **Register it with your MCP client.** It is a stdio server, so any client that runs local MCP servers can use it. With Claude Code:
   ```bash
   claude mcp add imap-mcp --scope user -- "$(pwd)/.venv/bin/imap-mcp"
   ```
   For a second account, run another instance with its own config: `-e IMAP_MCP_CONFIG=~/.config/imap-mcp/yahoo.toml`.

To let the agent prepare drafts, set `[drafts] enabled = true`. To let drafts carry files, add a dedicated folder under `drafts.attachment_dirs` (the root and home folders are refused as too broad).

Files it writes: the config, an audit log at `~/.local/state/imap-mcp/audit.jsonl`, and saved attachments in `~/Downloads/imap-mcp/` only if saving is enabled.

## Tests

```bash
uv run --extra ocr pytest -q
```

Tests never touch a real mailbox. They run against an in-process fake IMAP server that speaks `imaplib`'s response format, emulates the `\Seen` flag and records every command, so the suite can prove that reading leaves mail unread. Each end-to-end test runs through a real MCP client under both current MCP protocol generations. Fixtures use invented people and reserved `example` domains only.

## Limitations

- **macOS only** in practice: credentials come from the Keychain and approvals use native dialogs.
- **Read-only is a code guarantee, not a credential guarantee.** The app password could do anything IMAP allows; the protection is that this code never asks it to.
- **Injection detection is heuristic.** Flags will miss novel phrasing. The real defence is that no tool on this server can act on an injected instruction, but other tools in the same agent session (web access, shell, other mail servers) could. Combine servers with care.
- **A narrow side channel remains.** IMAP text search runs over the whole message, attachments included, so a compromised model could probe attachment content one yes/no search at a time. Rate limiting slows this; it does not prevent it.
- **Reading mail sends it to your model provider**, including other people's personal data. Use folder and sender `deny` rules for content that should never leave the machine.
- **Client prompts vary.** Some MCP clients advertise elicitation but cancel the prompt; this is why the native dialog is the default.
- **Validated against real iCloud Mail only.** Yahoo and other providers are implemented and tested against the fake server, not yet against the real service.
- **A personal project at version 0.1.** It has had an independent adversarial review by a separate AI agent (findings and fixes are in the threat model), not a third-party security audit.

## How it was built

I built IMAP-MCP with AI coding agents (Claude Code). I set the brief, the security requirements and the permission model, made the design decisions recorded in [ROADMAP.md](ROADMAP.md), and reviewed the code, the tests and the findings of an independent adversarial review run by a separate agent. Every finding from that review was fixed with a regression test. The original agent brief is in [GOAL.md](GOAL.md).

## Licence

See [LICENSE](LICENSE).

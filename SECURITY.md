# Security policy

IMAP-MCP gives an AI assistant access to a private mailbox, so security reports are welcome and taken seriously.

## Reporting a vulnerability

Please report vulnerabilities privately through GitHub: open the repository's **Security** tab and choose **Report a vulnerability**. Do not open a public issue for anything that could put a user's mailbox at risk.

Useful details: the version or commit, your MCP client, the configuration involved (with addresses and paths removed), and the steps or the email that triggers the problem. If the trigger is an email, a minimal synthetic `.eml` is ideal. Please never send real mail containing other people's data.

This is a personal project maintained in spare time. I aim to acknowledge a report within a week and to agree a disclosure date with you once a fix is understood.

## What counts as a vulnerability

The project makes specific guarantees. Anything that breaks one of them is in scope:

- **The mailbox is never changed** except by saving a draft when drafts are enabled. Any path to `STORE`, `EXPUNGE`, `MOVE`, `COPY`, `DELETE`, flag changes or marking mail as read.
- **Nothing is sent.** Any way to make the server send, forward or relay mail, or to make a draft carry recipients, attachments or headers other than those shown in the confirmation dialog (when confirmation is on).
- **Attachment content needs the owner's approval.** Any way for the model, an email or an MCP client to obtain attachment content without an approval, to answer or skip the approval dialog, or to widen a grant beyond what the dialog showed.
- **Draft attachments stay inside the allow-listed folders.** Any way to attach a file from elsewhere (symlinks, path tricks, type confusion).
- **Untrusted content stays marked as untrusted.** Any way for email content to escape the nonce-wrapped markers, or to reach the approval dialog's script as code.
- **Secrets stay in the Keychain.** Any path that puts the password into config, logs, the audit trail, tool output or error messages.
- **Hostile files are contained.** Crashes, hangs or resource exhaustion of the server process caused by an email or attachment, or any way a parsed file gets executed or opened by another application.

## Out of scope

- Prompt injection that misleads the model in conversation without crossing one of the boundaries above. The server reduces and flags it; it cannot prevent a model from being persuaded. Reports of a bypass of the markers or the flagging are still welcome as hardening.
- The side channel through IMAP text search, already documented in the threat model.
- Risks created by other tools or MCP servers running in the same agent session.
- Issues that need an attacker who already controls the owner's macOS account, Keychain or MCP client configuration.
- Vulnerabilities in dependencies with no exploitable path through this server (please report those upstream).

## Supported versions

Only the latest release on the default branch receives fixes.

## Design and threat model

The controls, their tests and the remaining risks are described in [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md).

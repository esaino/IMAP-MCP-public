"""Configuration loading.

The config file holds no secrets. The password lives in the macOS Keychain (see secrets.py).
"""

from __future__ import annotations

import os
import tomllib
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Literal

Policy = Literal["deny", "ask", "allow"]

CONFIG_ENV = "IMAP_MCP_CONFIG"
DEFAULT_CONFIG_PATH = Path("~/.config/imap-mcp/config.toml")
DEFAULT_STATE_DIR = Path("~/.local/state/imap-mcp")


class ConfigError(ValueError):
    pass


# Provider presets: IMAP host, the authserv-ids whose Authentication-Results headers are trusted,
# and a display label. Any other IMAP server works with provider = "other" and an explicit host.
PROVIDERS: dict[str, dict[str, Any]] = {
    "icloud": {"host": "imap.mail.me.com", "auth_servers": ["icloud.com", "me.com"], "label": "iCloud"},
    "yahoo": {"host": "imap.mail.yahoo.com", "auth_servers": ["yahoo.com"], "label": "Yahoo"},
    "other": {"host": "", "auth_servers": [], "label": "Email"},
}


@dataclass
class AccountConfig:
    username: str = ""
    provider: str = "icloud"
    label: str = ""  # shown in approval dialogs; defaults to the provider's label
    auth_servers: list[str] = field(default_factory=list)  # empty = the provider's defaults
    host: str = "imap.mail.me.com"
    port: int = 993
    keychain_service: str = "imap-mcp"
    timeout_s: float = 30.0


@dataclass
class FolderConfig:
    # Empty allow list means every folder is visible. Deny always wins.
    allow: list[str] = field(default_factory=list)
    deny: list[str] = field(default_factory=list)


@dataclass
class LimitsConfig:
    max_search_results: int = 50
    max_body_chars: int = 20_000
    max_thread_messages: int = 25
    max_message_bytes: int = 25 * 1024 * 1024
    max_attachment_bytes: int = 20 * 1024 * 1024
    max_attachment_chars: int = 30_000
    max_pdf_pages: int = 50
    max_image_bytes: int = 5 * 1024 * 1024
    parse_timeout_s: float = 20.0
    calls_per_minute: int = 60


@dataclass
class AttachmentRule:
    policy: Policy
    folder: str | None = None
    sender: str | None = None  # exact address or "@domain"


@dataclass
class AttachmentConfig:
    default_policy: Policy = "ask"
    # How "ask" asks: "macos" = native dialog shown by the server (works in any client, cannot be
    # answered by the model); "client" = MCP elicitation shown by the chat client.
    approval: Literal["macos", "client"] = "macos"
    approval_timeout_s: int = 120
    grant_ttl_s: int = 3600  # "allow this email" grants expire (desktop apps reuse one server process)
    rules: list[AttachmentRule] = field(default_factory=list)
    ocr: bool = True
    save_enabled: bool = False
    save_dir: str = "~/Downloads/imap-mcp"


@dataclass
class DraftsConfig:
    enabled: bool = False
    folder: str = ""  # empty = the folder the server marks as \\Drafts (iCloud "Drafts", Yahoo "Draft")
    from_address: str = ""  # defaults to the account username
    # Before saving a draft, ask the owner: "macos" = native dialog (create the draft, or get the text
    # back to send manually); "none" = save without asking.
    confirm: Literal["macos", "none"] = "macos"
    confirm_timeout_s: int = 300
    # Local folders drafts may attach files from. Empty = no attachments (deny by default).
    attachment_dirs: list[str] = field(default_factory=list)
    max_attachments: int = 10
    max_attachment_bytes: int = 14 * 1024 * 1024  # per file
    max_total_attachment_bytes: int = 14 * 1024 * 1024  # about 19 MB once base64-encoded; iCloud's limit is 20 MB


@dataclass
class Config:
    account: AccountConfig = field(default_factory=AccountConfig)
    folders: FolderConfig = field(default_factory=FolderConfig)
    limits: LimitsConfig = field(default_factory=LimitsConfig)
    attachments: AttachmentConfig = field(default_factory=AttachmentConfig)
    drafts: DraftsConfig = field(default_factory=DraftsConfig)
    state_dir: str = str(DEFAULT_STATE_DIR)

    @property
    def label(self) -> str:
        return self.account.label or PROVIDERS.get(self.account.provider, PROVIDERS["other"])["label"]

    @property
    def trusted_authserv(self) -> tuple[str, ...]:
        servers = self.account.auth_servers or PROVIDERS.get(self.account.provider, PROVIDERS["other"])["auth_servers"]
        return tuple(x.lower() for x in servers)

    @property
    def state_path(self) -> Path:
        return Path(self.state_dir).expanduser()

    def folder_visible(self, folder: str) -> bool:
        if _matches_any(folder, self.folders.deny):
            return False
        return not self.folders.allow or _matches_any(folder, self.folders.allow)


def _matches_any(folder: str, patterns: list[str]) -> bool:
    f = folder.casefold()
    for p in patterns:
        p = p.casefold()
        if p.endswith("/*"):
            if f == p[:-2] or f.startswith(p[:-1]):
                return True
        elif f == p:
            return True
    return False


_POLICIES = ("deny", "ask", "allow")


def _build(cls: type, data: dict[str, Any], section: str) -> Any:
    known = cls.__dataclass_fields__
    unknown = set(data) - set(known)
    if unknown:
        raise ConfigError(f"unknown key(s) in [{section}]: {', '.join(sorted(unknown))}")
    return cls(**data)


def parse_config(data: dict[str, Any]) -> Config:
    data = dict(data)
    cfg = Config()
    if "account" in data:
        acct = dict(data.pop("account"))
        provider = acct.get("provider", "icloud")
        if provider not in PROVIDERS:
            raise ConfigError(f"account.provider must be one of: {', '.join(PROVIDERS)}")
        if "host" not in acct:
            if not PROVIDERS[provider]["host"]:
                raise ConfigError('account.host is required when provider = "other"')
            acct["host"] = PROVIDERS[provider]["host"]
        cfg.account = _build(AccountConfig, acct, "account")
    if "folders" in data:
        cfg.folders = _build(FolderConfig, data.pop("folders"), "folders")
    if "limits" in data:
        cfg.limits = _build(LimitsConfig, data.pop("limits"), "limits")
    if "attachments" in data:
        att = dict(data.pop("attachments"))
        rules = [_build(AttachmentRule, r, "attachments.rules") for r in att.pop("rules", [])]
        cfg.attachments = _build(AttachmentConfig, att, "attachments")
        cfg.attachments.rules = rules
    if "drafts" in data:
        cfg.drafts = _build(DraftsConfig, data.pop("drafts"), "drafts")
    if "state_dir" in data:
        cfg.state_dir = str(data.pop("state_dir"))
    if data:
        raise ConfigError(f"unknown top-level key(s): {', '.join(sorted(data))}")

    if cfg.attachments.approval not in ("macos", "client"):
        raise ConfigError('attachments.approval must be "macos" or "client"')
    if cfg.attachments.default_policy not in _POLICIES:
        raise ConfigError("attachments.default_policy must be deny, ask or allow")
    if cfg.drafts.confirm not in ("macos", "none"):
        raise ConfigError('drafts.confirm must be "macos" or "none"')
    home = Path.home().resolve()
    for d in cfg.drafts.attachment_dirs:
        if not isinstance(d, str) or not d.strip():
            raise ConfigError("drafts.attachment_dirs entries must be folder paths")
        resolved = Path(d).expanduser().resolve()
        if not Path(d).expanduser().is_absolute():
            raise ConfigError(f"drafts.attachment_dirs must be absolute paths (or start with ~): {d}")
        if resolved == Path("/") or resolved == home or resolved in home.parents:
            raise ConfigError(f"drafts.attachment_dirs is too broad: {d} (pick a dedicated folder)")
    for r in cfg.attachments.rules:
        if r.policy not in _POLICIES:
            raise ConfigError(f"attachment rule policy must be deny, ask or allow, got {r.policy!r}")
        if r.folder is None and r.sender is None:
            raise ConfigError("attachment rule needs a folder or a sender")
    return cfg


def config_path() -> Path:
    return Path(os.environ.get(CONFIG_ENV, str(DEFAULT_CONFIG_PATH))).expanduser()


def load_config(path: Path | None = None) -> Config:
    path = path or config_path()
    if not path.exists():
        raise ConfigError(f"config file not found: {path} (see README, 'Setup')")
    with path.open("rb") as fh:
        try:
            data = tomllib.load(fh)
        except tomllib.TOMLDecodeError as e:
            raise ConfigError(f"invalid TOML in {path}: {e}") from None
    cfg = parse_config(data)
    if not cfg.account.username:
        raise ConfigError("account.username is required")
    return cfg


_EXAMPLE_TEMPLATE = """\
# imap-mcp configuration. No secrets here: the password is in the macOS Keychain.

[account]
provider = "{provider}"
username = "{username}"
host = "{host}"
port = 993
keychain_service = "{keychain_service}"
{state_dir}
[folders]
# Empty allow list = all folders visible. Deny always wins. "Name/*" matches subfolders.
allow = []
deny = []

[attachments]
# deny | ask | allow. "ask" prompts you every time an attachment is opened.
default_policy = "ask"
# How to ask: "macos" (a native dialog, works in every app) or "client" (the chat app's prompt).
approval = "macos"
approval_timeout_s = 120
# How long "Allow this email" lasts, in seconds.
grant_ttl_s = 3600
ocr = true
save_enabled = false
save_dir = "~/Downloads/imap-mcp"

# Example rules (first match wins):
# [[attachments.rules]]
# folder = "Spam"
# policy = "deny"

[drafts]
enabled = false
# Leave empty to use the server's Drafts folder automatically.
folder = ""
# Ask before each draft: "macos" (dialog: create the draft or send it manually yourself) or "none".
confirm = "macos"
confirm_timeout_s = 300
# Folders drafts may attach local files from. Empty = no attachments. Use a dedicated folder.
attachment_dirs = []
# attachment_dirs = ["~/Documents/Outbox"]
max_attachments = 10

[limits]
max_search_results = 50
calls_per_minute = 60
"""


def example_config(provider: str = "icloud") -> str:
    if provider not in PROVIDERS or provider == "other":
        raise ConfigError(f"no preset for provider {provider!r}")
    if provider == "icloud":
        values = {"username": "you@icloud.com", "keychain_service": "imap-mcp", "state_dir": ""}
    else:
        values = {
            "username": f"you@{provider}.com",
            "keychain_service": f"imap-mcp-{provider}",
            "state_dir": f'\n# Separate audit log per account\nstate_dir = "~/.local/state/imap-mcp/{provider}"\n',
        }
    # state_dir is a top-level key, so it must come before the first [section]: move it up.
    text = _EXAMPLE_TEMPLATE.format(provider=provider, host=PROVIDERS[provider]["host"], **values)
    if values["state_dir"]:
        text = text.replace(values["state_dir"], "\n", 1)
        header, rest = text.split("[account]", 1)
        text = header + values["state_dir"].lstrip("\n") + "\n[account]" + rest
    return text


EXAMPLE_CONFIG = example_config("icloud")

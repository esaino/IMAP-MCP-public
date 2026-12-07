"""Command line: `imap-mcp` (serve over stdio), `imap-mcp check`, `imap-mcp init-config`."""

from __future__ import annotations

import argparse
import sys

from .audit import AuditLog
from .backend import Backend, MailError
from .config import PROVIDERS, ConfigError, config_path, example_config, load_config
from .credentials import KeychainSecretProvider, SecretError


def _build(cfg):
    backend = Backend(cfg.account, KeychainSecretProvider())
    audit = AuditLog(cfg.state_path / "audit.jsonl")
    return backend, audit


def cmd_serve() -> int:
    from .server import MailServer

    try:
        cfg = load_config()
    except ConfigError as e:
        print(f"imap-mcp: {e}", file=sys.stderr)
        return 2
    backend, audit = _build(cfg)
    audit.record("server_start", drafts=cfg.drafts.enabled, save=cfg.attachments.save_enabled)
    MailServer(cfg, backend, audit).mcp.run("stdio")
    return 0


def cmd_check() -> int:
    try:
        cfg = load_config()
    except ConfigError as e:
        print(f"config: {e}")
        return 2
    print(f"config: {config_path()} ok ({cfg.label}: user {cfg.account.username}, host {cfg.account.host})")
    backend, audit = _build(cfg)
    try:
        boxes = backend.list_mailboxes()
    except (MailError, SecretError) as e:
        print(f"connection: FAILED: {e}")
        return 1
    print(f"connection: ok, {len(boxes)} folders")
    for b in boxes:
        visible = "" if cfg.folder_visible(b.name) else "  (hidden by config)"
        print(f"  {b.name}{visible}")
    from .extract import ocr_is_available

    print(f"ocr: {'available (macOS Vision)' if ocr_is_available() else 'not available (pages will be returned as images)'}")
    print(f"drafts: {'enabled' if cfg.drafts.enabled else 'disabled'} | save_attachment: {'enabled' if cfg.attachments.save_enabled else 'disabled'}")
    print(f"audit log: {audit.path}")
    backend.close()
    return 0


def cmd_init_config(provider: str = "icloud") -> int:
    path = config_path()
    if path.exists():
        print(f"{path} already exists; not overwriting")
        return 1
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    path.write_text(example_config(provider))
    path.chmod(0o600)
    print(f"wrote {path}; edit account.username")
    return 0


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="imap-mcp", description="MCP server for email over IMAP (iCloud, Yahoo, others)")
    ap.add_argument("command", nargs="?", default="serve", choices=["serve", "check", "init-config"])
    ap.add_argument("--provider", default="icloud", choices=[p for p in PROVIDERS if p != "other"], help="preset for init-config")
    args = ap.parse_args(argv)
    if args.command == "check":
        return cmd_check()
    if args.command == "init-config":
        return cmd_init_config(args.provider)
    return cmd_serve()


if __name__ == "__main__":
    sys.exit(main())

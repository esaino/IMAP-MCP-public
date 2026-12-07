"""Attachment authorization: config policy, per-session grants and the user-prompt models.

With the default policy ("ask"), attachment content is only returned after the user answers a
prompt shown by the MCP client (MCP elicitation, driven by the SDK's resolvers so it works on
both the pre-2026 back-channel and the 2026-07-28 input-required flow). If the client cannot show
prompts, access is refused.
"""

from __future__ import annotations

import time
from dataclasses import dataclass, field
from typing import Literal

from pydantic import BaseModel, Field

from .config import AttachmentConfig, Policy, _matches_any


class AttachmentDecision(BaseModel):
    decision: Literal["allow_once", "allow_message", "deny"] = Field(
        description="allow_once: this attachment only. allow_message: all attachments of this email for this session. deny: do not open."
    )


class BatchDecision(BaseModel):
    decision: Literal["allow_listed", "deny"] = Field(
        description="allow_listed: allow attachments of exactly the emails listed, for this session. deny: do not allow."
    )


class AccessDenied(PermissionError):
    pass


def policy_for(cfg: AttachmentConfig, folder: str, sender: str) -> Policy:
    sender = (sender or "").lower()
    for rule in cfg.rules:
        if rule.folder is not None and not _matches_any(folder, [rule.folder]):
            continue
        if rule.sender is not None:
            want = rule.sender.lower()
            if want.startswith("@"):
                if not sender.endswith(want):
                    continue
            elif sender != want:
                continue
        return rule.policy
    return cfg.default_policy


@dataclass
class Grants:
    """Per-email grants held by this server process, each expiring after ttl_s.

    One process may serve several client sessions (the desktop app reuses it), so grants expire
    instead of relying on the process ending with the session.
    """

    ttl_s: float = 3600
    messages: dict[tuple[str, int], float] = field(default_factory=dict)  # key -> expiry (monotonic)

    def allows(self, folder: str, uid: int) -> bool:
        exp = self.messages.get((folder, uid))
        if exp is None:
            return False
        if time.monotonic() >= exp:
            del self.messages[(folder, uid)]
            return False
        return True

    def grant_messages(self, keys: list[tuple[str, int]]) -> None:
        exp = time.monotonic() + self.ttl_s
        for k in keys:
            self.messages[k] = exp


def client_supports_elicitation(ctx) -> bool:
    try:
        caps = ctx.request_context.session.client_capabilities
    except Exception:
        return False
    return caps is not None and getattr(caps, "elicitation", None) is not None


NO_ELICITATION = (
    "Attachment access needs your approval, but this MCP client cannot show approval prompts "
    "(MCP elicitation). Access refused. Use a client that supports elicitation (Claude Code does), "
    "or add an explicit 'allow' rule for this folder or sender in the config file."
)


class RateLimiter:
    def __init__(self, per_minute: int) -> None:
        self.per_minute = per_minute
        self._calls: list[float] = []

    def check(self) -> None:
        now = time.monotonic()
        self._calls = [t for t in self._calls if now - t < 60]
        if self.per_minute > 0 and len(self._calls) >= self.per_minute:
            raise PermissionError(
                f"rate limit reached ({self.per_minute} calls per minute); wait a moment before trying again"
            )
        self._calls.append(now)

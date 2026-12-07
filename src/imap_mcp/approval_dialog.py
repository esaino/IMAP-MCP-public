"""Out-of-band approval with a native macOS dialog.

The dialog is shown by the server itself, outside the chat, so neither the model nor the MCP
client can answer it. Email-derived text is passed to osascript as arguments (argv), never
interpolated into the script, so a crafted subject cannot inject AppleScript.
"""

from __future__ import annotations

import subprocess
import sys

DENY = "Deny"
ALLOW_ONCE = "Allow once"
ALLOW_EMAIL = "Allow this email"
ALLOW_LISTED = "Allow listed emails"
SEND_MANUALLY = "I'll send it myself"
CREATE_DRAFT = "Create draft"

# The script only ever reads its arguments. The first button is the default and the cancel button,
# so Escape picks the safe answer ("Deny", or "I'll send it myself" for drafts).
_SCRIPT = """on run argv
    set theTitle to item 1 of argv
    set theBody to item 2 of argv
    set theTimeout to (item 3 of argv) as integer
    set theButtons to items 4 thru -1 of argv
    try
        set r to display dialog theBody with title theTitle buttons theButtons default button 1 cancel button 1 giving up after theTimeout with icon caution
    on error number -128
        return item 4 of argv
    end try
    if gave up of r then return "__timeout__"
    return button returned of r
end run"""

MAX_BODY = 900


def available() -> bool:
    return sys.platform == "darwin"


def build_command(title: str, body: str, buttons: list[str], timeout_s: int) -> list[str]:
    body = body if len(body) <= MAX_BODY else body[: MAX_BODY - 1] + "…"
    return ["osascript", "-e", _SCRIPT, title, body, str(int(timeout_s)), *buttons]


def ask(title: str, body: str, buttons: list[str], timeout_s: int = 120) -> str:
    """Show the dialog and return the button pressed, or 'timeout' / 'error'. Blocking.

    buttons[0] must be the deny button: it is the default and the cancel button.
    """
    if not available():
        return "error"
    try:
        proc = subprocess.run(
            build_command(title, body, buttons, timeout_s),
            capture_output=True,
            text=True,
            timeout=timeout_s + 15,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired):
        return "error"
    if proc.returncode != 0:
        return "error"
    answer = proc.stdout.strip()
    if answer == "__timeout__":
        return "timeout"
    return answer if answer in buttons else "error"

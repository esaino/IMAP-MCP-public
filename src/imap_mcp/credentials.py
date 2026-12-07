"""Password lookup. The real provider reads the macOS Keychain; tests use StaticSecretProvider."""

from __future__ import annotations

import subprocess
from typing import Protocol


class SecretError(RuntimeError):
    pass


class SecretProvider(Protocol):
    def get_password(self, service: str, account: str) -> str: ...


class KeychainSecretProvider:
    """Reads a generic password with `security find-generic-password -s SERVICE -a ACCOUNT -w`."""

    def get_password(self, service: str, account: str) -> str:
        try:
            proc = subprocess.run(
                ["security", "find-generic-password", "-s", service, "-a", account, "-w"],
                capture_output=True,
                text=True,
                timeout=30,
                check=False,
            )
        except (OSError, subprocess.TimeoutExpired) as e:
            raise SecretError(f"could not run the macOS 'security' tool: {type(e).__name__}") from None
        if proc.returncode != 0:
            # stderr never contains the secret, but keep the message generic anyway.
            raise SecretError(
                f"no Keychain item for service {service!r} and account {account!r} "
                "(see README, 'Store the password')"
            )
        pw = proc.stdout.rstrip("\n")
        if not pw:
            raise SecretError("Keychain item is empty")
        return pw


class StaticSecretProvider:
    def __init__(self, password: str) -> None:
        self._password = password

    def get_password(self, service: str, account: str) -> str:
        return self._password

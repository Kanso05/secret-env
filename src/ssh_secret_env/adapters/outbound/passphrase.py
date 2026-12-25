"""Output adapters: where the passphrase comes from."""

import warnings
from dataclasses import dataclass, field
from getpass import GetPassWarning, getpass
from pathlib import Path

from ...domain.model import PassphraseRequired, SecretError


class TerminalPassphrase:
    """Masked prompt on the terminal, even if standard input is redirected."""

    def get(self) -> bytes:
        with warnings.catch_warnings():
            # Without a terminal, getpass falls back to a visible prompt: refuse it.
            warnings.simplefilter("error", GetPassWarning)
            try:
                return getpass("Private key passphrase: ").encode()
            except (GetPassWarning, EOFError):
                raise SecretError(
                    "key is protected and there is no terminal: use --passphrase-file"
                ) from None


@dataclass(frozen=True)
class FilePassphrase:
    path: Path

    def get(self) -> bytes:
        return self.path.read_bytes().rstrip(b"\r\n")


@dataclass(frozen=True)
class SuppliedPassphrase:
    """Passphrase passed by the calling code: a library never prompts on screen."""

    value: str | None = field(repr=False)

    def get(self) -> bytes:
        if self.value is None:
            raise PassphraseRequired("private key is protected: the passphrase is required")
        return self.value.encode()

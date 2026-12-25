"""Output ports: what the core expects from the outside."""

from pathlib import Path
from typing import Protocol

from ..domain.model import VariableName


class Engine(Protocol):
    """Encryption with an SSH public key, decryption with a private key.

    Raises SecretError for a refusal, OSError if the key file is unreadable.
    """

    def encrypt(self, plain: bytes, public_key: Path) -> bytes: ...

    def decrypt(self, cipher: bytes, private_key: Path, passphrase: bytes | None) -> bytes:
        """Raises PassphraseRequired if the key is protected and passphrase is None."""
        ...


class PassphraseSource(Protocol):
    def get(self) -> bytes: ...


class Environment(Protocol):
    def set(self, name: VariableName, value: str) -> None: ...

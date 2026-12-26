"""Output ports: what the core expects from the outside."""

from pathlib import Path
from typing import Protocol

from ..domain.keys import PublicKey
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


class KeyCatalog(Protocol):
    def find(self, location: Path) -> list[PublicKey]: ...

    def private_key_id(self, private_key: Path) -> str | None:
        """The key_id of the pair behind a private key, if it can be read without a passphrase."""
        ...


class EnvFiles(Protocol):
    def get(self, path: Path, name: VariableName) -> str | None:
        """The value of a variable in a .env file; None if the file or the variable is missing."""
        ...

    def set(self, path: Path, name: VariableName, value: str) -> None:
        """Creates or replaces the variable, leaving every other line untouched."""
        ...


class Environment(Protocol):
    def set(self, name: VariableName, value: str) -> None: ...

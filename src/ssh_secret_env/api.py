"""Python API: composes the core for use as a library."""

import os
from pathlib import Path

from .adapters.outbound.key_directory import KeyDirectory
from .adapters.outbound.passphrase import SuppliedPassphrase
from .application.services import SecretService
from .composition import DEFAULT_ENGINE, create_engine


def encrypt(text: str, public_key: str | os.PathLike[str], *, engine: str = DEFAULT_ENGINE) -> str:
    """Encrypts a text with an SSH public key, Ed25519 or RSA.

    Returns a single-line base64 value. Raises SecretError if the text or the key is
    rejected, OSError if the key file is unreadable.
    """
    service = SecretService(create_engine(engine), SuppliedPassphrase(None), KeyDirectory())
    return service.encrypt(text, Path(public_key).expanduser())


def decrypt(
    text: str,
    private_key: str | os.PathLike[str],
    *,
    passphrase: str | None = None,
    engine: str = DEFAULT_ENGINE,
) -> str:
    """Decrypts a value returned by encrypt, with the matching private key.

    Raises PassphraseRequired if the key is protected and the passphrase is missing,
    SecretError for any other refusal, OSError if the key file is unreadable.
    """
    service = SecretService(create_engine(engine), SuppliedPassphrase(passphrase), KeyDirectory())
    return service.decrypt(text, Path(private_key).expanduser())

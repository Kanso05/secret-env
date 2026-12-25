"""Output adapter: encryption with pyrage, in the standard age format."""

from pathlib import Path

import pyrage
from cryptography.exceptions import UnsupportedAlgorithm
from cryptography.hazmat.primitives.serialization import (
    Encoding,
    NoEncryption,
    PrivateFormat,
    load_pem_private_key,
    load_ssh_private_key,
)

from ...domain.model import PassphraseRequired, SecretError


class PyrageEngine:
    def encrypt(self, plain: bytes, public_key: Path) -> bytes:
        try:
            recipient = pyrage.ssh.Recipient.from_str(public_key.read_text())
        except (pyrage.RecipientError, ValueError) as error:
            raise SecretError("unsupported public key: Ed25519 or RSA expected") from error
        return pyrage.encrypt(plain, [recipient])

    def decrypt(self, cipher: bytes, private_key: Path, passphrase: bytes | None) -> bytes:
        # pyrage rejects a protected key: cryptography unlocks it, in memory only.
        content = private_key.read_bytes()
        load = load_ssh_private_key if b"BEGIN OPENSSH" in content else load_pem_private_key
        try:
            key = load(content, passphrase)
        except TypeError as error:
            raise PassphraseRequired("private key is protected by a passphrase") from error
        except (ValueError, UnsupportedAlgorithm) as error:
            raise SecretError("incorrect passphrase or unreadable private key") from error
        try:
            pem = key.private_bytes(Encoding.PEM, PrivateFormat.OpenSSH, NoEncryption())
            return pyrage.decrypt(cipher, [pyrage.ssh.Identity.from_buffer(pem)])
        except (pyrage.IdentityError, pyrage.DecryptError) as error:
            raise SecretError(
                "decryption failed: wrong key, altered text or another engine"
            ) from error

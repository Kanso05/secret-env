"""Output adapter: encryption with pyage (the "age" package on PyPI)."""

import io
import warnings
from pathlib import Path

with warnings.catch_warnings():
    # pyage imports the DSA types deprecated by cryptography, unused here.
    warnings.simplefilter("ignore")
    from age.file import Decryptor, Encryptor
    from age.keyloader import load_ssh_private_key
    from age.keys.ed25519 import Ed25519PublicKey
    from age.keys.rsa import RSAPublicKey
    from age.openssh_keys import WrongPassphrase

from ...domain.model import PassphraseRequired, SecretError

_PUBLIC_KEYS = {b"ssh-ed25519": Ed25519PublicKey, b"ssh-rsa": RSAPublicKey}


class PyageEngine:
    def encrypt(self, plain: bytes, public_key: Path) -> bytes:
        # No resolve_public_key: for an unknown key it returns an empty list and pyage
        # then encrypts with no recipient. The secret would be lost without an error.
        content = public_key.read_bytes().strip()
        key_type = _PUBLIC_KEYS.get(content.partition(b" ")[0])
        if key_type is None:
            raise SecretError("unsupported public key: Ed25519 or RSA expected")
        try:
            key = key_type.from_ssh_public_key(content)
        except ValueError as error:
            raise SecretError("unreadable public key") from error
        output = io.BytesIO()
        with Encryptor([key], output) as stream:
            stream.write(plain)
        return output.getvalue()

    def decrypt(self, cipher: bytes, private_key: Path, passphrase: bytes | None) -> bytes:
        try:
            key = load_ssh_private_key(str(private_key), passphrase)
        except (WrongPassphrase, TypeError) as error:
            if passphrase is None:
                raise PassphraseRequired("private key is protected by a passphrase") from error
            raise SecretError("incorrect passphrase") from error
        except (ValueError, NotImplementedError) as error:
            raise SecretError("incorrect passphrase or unreadable private key") from error
        if key is None:
            private_key.stat()  # pyage also returns None for a missing file: raises OSError
            raise SecretError("unsupported private key: Ed25519 or RSA expected")
        try:
            with Decryptor([key], io.BytesIO(cipher)) as stream:
                return stream.read()
        except Exception as error:  # pyage raises AssertionError, InvalidTag, etc.
            raise SecretError(
                "decryption failed: wrong key, altered text or another engine"
            ) from error

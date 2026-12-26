"""SSH public keys: what can be read from a public key file or from a private key file."""

import base64
import hashlib
import re
import struct
from dataclasses import dataclass
from pathlib import Path

SUPPORTED_TYPES = ("ssh-ed25519", "ssh-rsa")

_OPENSSH_MAGIC = b"openssh-key-v1\0"
_OPENSSH_BLOCK = re.compile(
    r"-----BEGIN OPENSSH PRIVATE KEY-----(.*?)-----END OPENSSH PRIVATE KEY-----", re.DOTALL
)


@dataclass(frozen=True)
class PublicKey:
    path: Path
    type: str
    fingerprint: str
    comment: str
    key_id: str


def key_id(blob: bytes) -> str:
    """Identifier of a key: SHA-1 of its public blob, base64 without padding.

    It is what `ssh-keygen -E sha1 -lf KEY.pub` prints after "SHA1:". It only selects a value in a
    table: it protects nothing, so SHA-1 is enough.
    """
    return base64.b64encode(hashlib.sha1(blob, usedforsecurity=False).digest()).decode().rstrip("=")


def parse_public_key(path: Path, text: str) -> PublicKey | None:
    """Reads a one-line OpenSSH public key; None if it is not a supported one."""
    lines = text.strip().splitlines()
    if len(lines) != 1:
        return None
    fields = lines[0].split(maxsplit=2)
    if len(fields) < 2 or fields[0] not in SUPPORTED_TYPES:
        return None
    try:
        blob = base64.b64decode(fields[1], validate=True)
    except ValueError:
        return None
    digest = base64.b64encode(hashlib.sha256(blob).digest()).decode().rstrip("=")
    comment = fields[2] if len(fields) > 2 else ""
    return PublicKey(path, fields[0], f"SHA256:{digest}", comment, key_id(blob))


def private_key_id(text: str) -> str | None:
    """Identifier of the key pair behind an OpenSSH private key, without its passphrase.

    The openssh-key-v1 format stores the public key in clear, even in a protected file.
    None for any other format (such as a PEM RSA key) or an unreadable file.
    """
    found = _OPENSSH_BLOCK.search(text)
    if not found:
        return None
    try:
        raw = base64.b64decode("".join(found[1].split()), validate=True)
        if not raw.startswith(_OPENSSH_MAGIC):
            return None
        position = len(_OPENSSH_MAGIC)

        def read_string() -> bytes:
            nonlocal position
            (size,) = struct.unpack_from(">I", raw, position)
            value = raw[position + 4 : position + 4 + size]
            if len(value) != size:
                raise ValueError("truncated")
            position += 4 + size
            return value

        read_string()  # cipher
        read_string()  # kdf
        read_string()  # kdf options
        (count,) = struct.unpack_from(">I", raw, position)
        position += 4
        if count < 1:
            return None
        return key_id(read_string())
    except (ValueError, struct.error):
        return None

"""SSH public keys: what can be read from a public key file."""

import base64
import hashlib
from dataclasses import dataclass
from pathlib import Path

SUPPORTED_TYPES = ("ssh-ed25519", "ssh-rsa")


@dataclass(frozen=True)
class PublicKey:
    path: Path
    type: str
    fingerprint: str
    comment: str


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
    return PublicKey(path, fields[0], f"SHA256:{digest}", fields[2] if len(fields) > 2 else "")

"""SSH key pairs generated on the fly."""

from dataclasses import dataclass
from pathlib import Path

import pytest
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, rsa
from cryptography.hazmat.primitives.serialization import (
    BestAvailableEncryption,
    Encoding,
    NoEncryption,
    PrivateFormat,
    PublicFormat,
)

PASSPHRASE = "passphrase é"


@dataclass(frozen=True)
class Pair:
    public: Path
    private: Path


@pytest.fixture(scope="session")
def keys(tmp_path_factory) -> dict[str, Pair]:
    """Every key is protected by PASSPHRASE, except "free"."""
    directory = tmp_path_factory.mktemp("keys")
    protected = BestAvailableEncryption(PASSPHRASE.encode())
    models = {
        "ed25519": (ed25519.Ed25519PrivateKey.generate(), PrivateFormat.OpenSSH, protected),
        "rsa": (rsa.generate_private_key(65537, 3072), PrivateFormat.OpenSSH, protected),
        "rsa_pem": (
            rsa.generate_private_key(65537, 2048),
            PrivateFormat.TraditionalOpenSSL,
            protected,
        ),
        "free": (ed25519.Ed25519PrivateKey.generate(), PrivateFormat.OpenSSH, NoEncryption()),
        "ecdsa": (ec.generate_private_key(ec.SECP256R1()), PrivateFormat.OpenSSH, protected),
    }
    pairs = {}
    for name, (key, private_format, protection) in models.items():
        pair = Pair(directory / f"{name}.pub", directory / name)
        pair.private.write_bytes(key.private_bytes(Encoding.PEM, private_format, protection))
        pair.public.write_bytes(
            key.public_key().public_bytes(Encoding.OpenSSH, PublicFormat.OpenSSH) + b" test\n"
        )
        pairs[name] = pair
    return pairs


@pytest.fixture
def passphrase_file(tmp_path) -> Path:
    file = tmp_path / "passphrase"
    file.write_text(PASSPHRASE + "\n", encoding="utf-8")
    return file


@pytest.fixture(params=["pyrage", "pyage"])
def engine(request) -> str:
    return request.param

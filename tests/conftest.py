"""Paires de clés SSH générées à la volée."""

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

PASSPHRASE = "phrase de passe é"


@dataclass(frozen=True)
class Paire:
    publique: Path
    privee: Path


@pytest.fixture(scope="session")
def cles(tmp_path_factory) -> dict[str, Paire]:
    """Toutes les clés sont protégées par PASSPHRASE, sauf « libre »."""
    dossier = tmp_path_factory.mktemp("cles")
    protegee = BestAvailableEncryption(PASSPHRASE.encode())
    modeles = {
        "ed25519": (ed25519.Ed25519PrivateKey.generate(), PrivateFormat.OpenSSH, protegee),
        "rsa": (rsa.generate_private_key(65537, 3072), PrivateFormat.OpenSSH, protegee),
        "rsa_pem": (
            rsa.generate_private_key(65537, 2048),
            PrivateFormat.TraditionalOpenSSL,
            protegee,
        ),
        "libre": (ed25519.Ed25519PrivateKey.generate(), PrivateFormat.OpenSSH, NoEncryption()),
        "ecdsa": (ec.generate_private_key(ec.SECP256R1()), PrivateFormat.OpenSSH, protegee),
    }
    paires = {}
    for nom, (cle, format_prive, protection) in modeles.items():
        paire = Paire(dossier / f"{nom}.pub", dossier / nom)
        paire.privee.write_bytes(cle.private_bytes(Encoding.PEM, format_prive, protection))
        paire.publique.write_bytes(
            cle.public_key().public_bytes(Encoding.OpenSSH, PublicFormat.OpenSSH) + b" test\n"
        )
        paires[nom] = paire
    return paires


@pytest.fixture
def fichier_passphrase(tmp_path) -> Path:
    fichier = tmp_path / "passphrase"
    fichier.write_text(PASSPHRASE + "\n", encoding="utf-8")
    return fichier


@pytest.fixture(params=["pyrage", "pyage"])
def moteur(request) -> str:
    return request.param

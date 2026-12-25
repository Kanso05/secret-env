"""Adaptateur de sortie : chiffrement avec pyrage, au format age standard."""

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

from ...domaine.modele import ErreurSecret, PassphraseRequise


class MoteurPyrage:
    def chiffrer(self, clair: bytes, cle_publique: Path) -> bytes:
        try:
            destinataire = pyrage.ssh.Recipient.from_str(cle_publique.read_text())
        except (pyrage.RecipientError, ValueError) as erreur:
            raise ErreurSecret(
                "clé publique non prise en charge : Ed25519 ou RSA attendu"
            ) from erreur
        return pyrage.encrypt(clair, [destinataire])

    def dechiffrer(self, chiffre: bytes, cle_privee: Path, passphrase: bytes | None) -> bytes:
        # pyrage refuse une clé protégée : cryptography la déverrouille, en mémoire seulement.
        contenu = cle_privee.read_bytes()
        charger = load_ssh_private_key if b"BEGIN OPENSSH" in contenu else load_pem_private_key
        try:
            cle = charger(contenu, passphrase)
        except TypeError as erreur:
            raise PassphraseRequise("clé privée protégée par passphrase") from erreur
        except (ValueError, UnsupportedAlgorithm) as erreur:
            raise ErreurSecret("passphrase incorrecte ou clé privée illisible") from erreur
        try:
            pem = cle.private_bytes(Encoding.PEM, PrivateFormat.OpenSSH, NoEncryption())
            return pyrage.decrypt(chiffre, [pyrage.ssh.Identity.from_buffer(pem)])
        except (pyrage.IdentityError, pyrage.DecryptError) as erreur:
            raise ErreurSecret(
                "déchiffrement impossible : mauvaise clé, texte altéré ou autre moteur"
            ) from erreur

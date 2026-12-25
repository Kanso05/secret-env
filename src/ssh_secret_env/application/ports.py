"""Ports de sortie : ce que le cœur attend de l'extérieur."""

from pathlib import Path
from typing import Protocol

from ..domaine.modele import NomVariable


class Moteur(Protocol):
    """Chiffrement par clé publique SSH, déchiffrement par clé privée.

    Lève ErreurSecret pour un refus, OSError si le fichier de clé est illisible.
    """

    def chiffrer(self, clair: bytes, cle_publique: Path) -> bytes: ...

    def dechiffrer(self, chiffre: bytes, cle_privee: Path, passphrase: bytes | None) -> bytes:
        """Lève PassphraseRequise si la clé est protégée et que passphrase vaut None."""
        ...


class SourcePassphrase(Protocol):
    def obtenir(self) -> bytes: ...


class Environnement(Protocol):
    def definir(self, nom: NomVariable, valeur: str) -> None: ...

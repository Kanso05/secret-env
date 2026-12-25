"""Adaptateurs de sortie : provenance de la passphrase."""

import warnings
from dataclasses import dataclass, field
from getpass import GetPassWarning, getpass
from pathlib import Path

from ...domaine.modele import ErreurSecret, PassphraseRequise


class PassphraseTerminal:
    """Saisie masquée sur le terminal, même si l'entrée standard est redirigée."""

    def obtenir(self) -> bytes:
        with warnings.catch_warnings():
            # Sans terminal, getpass se rabat sur une saisie visible : on refuse.
            warnings.simplefilter("error", GetPassWarning)
            try:
                return getpass("Passphrase de la clé privée : ").encode()
            except (GetPassWarning, EOFError):
                raise ErreurSecret(
                    "clé protégée et aucun terminal : utilise --passphrase-fichier"
                ) from None


@dataclass(frozen=True)
class PassphraseFichier:
    chemin: Path

    def obtenir(self) -> bytes:
        return self.chemin.read_bytes().rstrip(b"\r\n")


@dataclass(frozen=True)
class PassphraseFournie:
    """Passphrase passée par le code appelant : une librairie ne demande rien à l'écran."""

    valeur: str | None = field(repr=False)

    def obtenir(self) -> bytes:
        if self.valeur is None:
            raise PassphraseRequise("clé privée protégée : la passphrase est requise")
        return self.valeur.encode()

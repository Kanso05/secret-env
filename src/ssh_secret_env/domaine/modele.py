"""Règles métier, sans dépendance technique."""

import re
from dataclasses import dataclass


class ErreurSecret(Exception):
    """Échec attendu ; le message est affiché tel quel à l'utilisateur."""


class PassphraseRequise(ErreurSecret):
    """La clé privée est protégée et aucune passphrase n'a été fournie."""


@dataclass(frozen=True)
class NomVariable:
    valeur: str

    def __post_init__(self) -> None:
        # Le nom est inséré dans une instruction évaluée par le shell :
        # seul un identificateur strict empêche l'injection de commandes.
        if not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", self.valeur):
            raise ErreurSecret(f"nom de variable invalide : {self.valeur!r}")


def verifier_texte(texte: str) -> str:
    """Refuse ce qu'une variable d'environnement ne peut pas porter utilement."""
    if not texte:
        raise ErreurSecret("texte vide")
    if "\0" in texte:
        raise ErreurSecret("une variable d'environnement ne peut pas contenir d'octet nul")
    return texte

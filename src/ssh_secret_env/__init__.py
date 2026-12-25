"""Chiffre et déchiffre des secrets avec une paire de clés SSH."""

from .api import chiffrer, dechiffrer
from .domaine.modele import ErreurSecret, PassphraseRequise

__all__ = ["ErreurSecret", "PassphraseRequise", "chiffrer", "dechiffrer"]
